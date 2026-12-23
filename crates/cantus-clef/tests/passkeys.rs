//! Passkey activation and sign-in against both stores.
#![cfg(feature = "webauthn")]
#[path = "support/authenticator.rs"]
mod authenticator;

use authenticator::Authenticator;
use cantus_clef::{
    AuthenticatedSession, ClefError, ClefService, ClefStore, MemoryClefStore, PasskeyRegistration,
    RegisterUserRequest, TotpCredentialRecord, UserId, Username,
    webauthn::{Assertion, Registration, RelyingParty, TTL_MS, bound_challenge, client_data},
};
use cantus_fermata::{Argon2Params, EpochKey, SigningKeyPair};

type Result<T> = std::result::Result<T, ClefError>;
const T0: u64 = 1_790_000_000_000;
const DOMAIN: &str = "example.test";
const PEER: &[u8] = b"192.0.2.1";

fn account<S: ClefStore>(store: S) -> Result<(ClefService<S>, UserId)> {
    let fast = Argon2Params {
        memory_kib: 1_024,
        iterations: 1,
        lanes: 1,
    };
    let service = ClefService::new(store, SigningKeyPair::generate()?, EpochKey::generate(1)?)
        .with_argon2_params(fast);
    service.bootstrap_default_workspace(T0)?;
    let request = RegisterUserRequest::new(Username::parse("ada")?, "Synthetic!Pass41");
    let user = service.register_user(&request, T0)?.user_id;
    Ok((service, user))
}

/// Runs the block with one registered account in each store.
macro_rules! both {
    (|$service:ident, $user:ident| $body:block) => {{
        let run = |($service, $user): (ClefService<MemoryClefStore>, UserId)| -> Result<()> {
            let $service = &$service;
            $body
        };
        run(account(MemoryClefStore::new())?)?;
        #[cfg(feature = "sqlite")]
        {
            type Sqlite = cantus_clef::SqliteClefStore;
            let run = |($service, $user): (ClefService<Sqlite>, UserId)| -> Result<()> {
                let $service = &$service;
                $body
            };
            run(account(Sqlite::open_in_memory()?)?)?;
        }
        Ok(())
    }};
}

fn revision<S: ClefStore>(service: &ClefService<S>, user: UserId) -> Result<u64> {
    let user = service.store().get_user(user)?;
    Ok(user.ok_or(ClefError::NotFound)?.revision)
}

fn creation<'a>(
    rp: &'a RelyingParty,
    key: &Authenticator,
    user: UserId,
) -> Result<(Registration<'a>, PasskeyRegistration)> {
    let pending = rp.register(user, T0)?;
    let json = client_data("create", DOMAIN, pending.challenge());
    let request = PasskeyRegistration {
        credential_id: key.id(user.as_bytes()),
        client_data: json.into_bytes(),
        attestation: key.create(DOMAIN, user.as_bytes()),
        sealed_master_key: vec![1],
        sealed_label: vec![2],
    };
    Ok((pending, request))
}

fn activate<S: ClefStore>(
    service: &ClefService<S>,
    rp: &RelyingParty,
    key: &mut Authenticator,
    user: UserId,
    revision: u64,
) -> Result<()> {
    let (pending, request) = creation(rp, key, user)?;
    let candidate = service.stage_passkey(pending, request, revision, T0)?;
    let pending = rp.authenticate(Some(user), T0)?;
    let json = client_data("get", DOMAIN, pending.challenge());
    let signed = key.sign(DOMAIN, json.as_bytes());
    let assertion = Assertion {
        id: &key.id(user.as_bytes()),
        user_handle: user.as_bytes(),
        client_data_json: json.as_bytes(),
        authenticator_data: &signed.data,
        signature: &signed.signature,
    };
    service.activate_passkey(candidate, pending, &assertion, T0)
}

fn sign_in<S: ClefStore>(
    service: &ClefService<S>,
    rp: &RelyingParty,
    key: &mut Authenticator,
    user: UserId,
    peer: &[u8],
    now: u64,
) -> Result<AuthenticatedSession> {
    let pending = service.begin_passkey_login(rp, Some(peer), T0)?;
    let json = client_data("get", rp.domain(), pending.challenge());
    let signed = key.sign(rp.domain(), json.as_bytes());
    let assertion = Assertion {
        id: &key.id(user.as_bytes()),
        user_handle: user.as_bytes(),
        client_data_json: json.as_bytes(),
        authenticator_data: &signed.data,
        signature: &signed.signature,
    };
    service.finish_passkey_login(rp, pending, &assertion, Some(peer), now)
}

#[test]
fn a_clone_a_removal_and_a_deadline_stop_sign_in() -> Result<()> {
    both!(|service, user| {
        let rp = RelyingParty::new(DOMAIN)?;
        let mut key = Authenticator::new(1, true);
        activate(service, &rp, &mut key, user, revision(service, user)?)?;
        let session = sign_in(service, &rp, &mut key, user, PEER, T0 + TTL_MS - 1)?;
        assert_eq!(session.token.claims.user_id, user);
        assert_eq!(session.encrypted_umk, Some(vec![1]));
        service.verify_session_token(&session.token, T0 + 1)?;

        // Signing in changes the counter but not the account.
        let settled = revision(service, user)?;
        let mut clone = Authenticator::new(1, true);
        clone.counter = Some(1);
        assert!(sign_in(service, &rp, &mut clone, user, PEER, T0).is_err());
        assert!(sign_in(service, &rp, &mut key, user, PEER, T0 + TTL_MS).is_err());
        assert_eq!(revision(service, user)?, settled);

        // A relay moved to another domain doesn't use the record, even for a good signature.
        let other = RelyingParty::new("other.test")?;
        assert!(sign_in(service, &other, &mut key, user, PEER, T0).is_err());
        sign_in(service, &rp, &mut key, user, PEER, T0)?;

        // Removal also ends the sessions that were open.
        let id = key.id(user.as_bytes());
        assert!(service.remove_passkey(user, &id)?);
        assert!(!service.remove_passkey(user, &id)?);
        assert_eq!(revision(service, user)?, settled + 1);
        assert!(
            service
                .verify_session_token(&session.token, T0 + 1)
                .is_err()
        );
        assert_eq!(
            sign_in(service, &rp, &mut key, user, PEER, T0).err(),
            Some(ClefError::PasskeyInvalid)
        );
        Ok(())
    })
}

#[test]
fn activation_needs_the_account_it_began_with() -> Result<()> {
    both!(|service, user| {
        let rp = RelyingParty::new(DOMAIN)?;
        let began = revision(service, user)?;
        activate(service, &rp, &mut Authenticator::new(1, false), user, began)?;
        assert_eq!(
            activate(service, &rp, &mut Authenticator::new(2, false), user, began),
            Err(ClefError::StaleRevision)
        );
        let current = revision(service, user)?;
        assert!(
            activate(
                service,
                &rp,
                &mut Authenticator::new(1, false),
                user,
                current
            )
            .is_err()
        );
        for size in [0, 4_097] {
            for label in [false, true] {
                let (pending, mut request) = creation(&rp, &Authenticator::new(3, false), user)?;
                let field = if label {
                    &mut request.sealed_label
                } else {
                    &mut request.sealed_master_key
                };
                field.resize(size, 1);
                let staged = service.stage_passkey(pending, request, current, T0);
                assert_eq!(staged.err(), Some(ClefError::PasskeyInvalid));
            }
        }
        assert_eq!(service.list_passkeys(user)?.len(), 1);
        assert_eq!(revision(service, user)?, current);
        Ok(())
    })
}

#[test]
fn a_second_factor_or_a_disabled_account_stops_passkeys() -> Result<()> {
    both!(|service, user| {
        let rp = RelyingParty::new(DOMAIN)?;
        let mut key = Authenticator::new(1, false);
        activate(service, &rp, &mut key, user, revision(service, user)?)?;
        service.set_user_disabled(user, true)?;
        assert!(sign_in(service, &rp, &mut key, user, PEER, T0).is_err());
        service.set_user_disabled(user, false)?;
        sign_in(service, &rp, &mut key, user, PEER, T0)?;
        let totp = TotpCredentialRecord {
            user_id: user,
            encrypted_secret: vec![1],
            last_used_step: None,
            enabled: true,
        };
        let current = revision(service, user)?;
        service.store().save_totp_credential(&totp, current)?;
        assert!(sign_in(service, &rp, &mut key, user, PEER, T0).is_err());
        assert!(service.begin_passkey_registration(&rp, user, T0).is_err());
        let mut second = Authenticator::new(2, false);
        let current = revision(service, user)?;
        assert!(activate(service, &rp, &mut second, user, current).is_err());
        Ok(())
    })
}

#[test]
fn only_one_of_two_checked_counters_is_stored() -> Result<()> {
    both!(|service, user| {
        let rp = RelyingParty::new(DOMAIN)?;
        let mut key = Authenticator::new(1, true);
        activate(service, &rp, &mut key, user, revision(service, user)?)?;
        let id = key.id(user.as_bytes());
        let checked = service.list_passkeys(user)?[0].verification_state;
        let with = |counter: u8| {
            let mut state = checked;
            state[80] = counter;
            state
        };
        let store = service.store();
        // Two sign-ins checked the same state, then finish as 10 and 6.
        assert!(store.advance_passkey(&id, &checked, &with(10))?);
        assert!(!store.advance_passkey(&id, &checked, &with(6))?);
        assert_eq!(service.list_passkeys(user)?[0].verification_state, with(10));
        assert!(!store.advance_passkey(b"missing", &checked, &with(11))?);
        Ok(())
    })
}

#[test]
fn failures_lock_out_only_the_peer_that_made_them() -> Result<()> {
    both!(|service, user| {
        let rp = RelyingParty::new(DOMAIN)?;
        let mut key = Authenticator::new(1, false);
        activate(service, &rp, &mut key, user, revision(service, user)?)?;
        let mut forged = Authenticator::new(1, false);
        let attacker = b"192.0.2.66";
        for _ in 0..5 {
            assert_eq!(
                sign_in(service, &rp, &mut forged, user, attacker, T0 + TTL_MS).err(),
                Some(ClefError::PasskeyInvalid)
            );
        }
        assert_eq!(
            sign_in(service, &rp, &mut key, user, attacker, T0).err(),
            Some(ClefError::RateLimited)
        );
        sign_in(service, &rp, &mut key, user, PEER, T0)?;

        let mut begins = 0;
        while service
            .begin_passkey_login(&rp, Some(b"192.0.2.77"), T0)
            .is_ok()
        {
            begins += 1;
        }
        assert_eq!(begins, 60);
        Ok(())
    })
}

#[test]
fn a_bound_challenge_fits_one_context() -> Result<()> {
    let rp = RelyingParty::new(DOMAIN)?;
    let user = UserId::from_bytes([2; 16]);
    let finish = |context: &[u8]| -> Result<()> {
        let mut key = Authenticator::new(1, false);
        let (pending, request) = creation(&rp, &key, user)?;
        let mut credential = pending.finish(
            &request.credential_id,
            &request.client_data,
            &request.attestation,
            T0,
        )?;
        let mut pending = rp.authenticate(None, T0)?;
        let nonce = pending.bind(b"relay one");
        let json = client_data("get", DOMAIN, &bound_challenge(&nonce, context));
        let signed = key.sign(DOMAIN, json.as_bytes());
        let assertion = Assertion {
            id: &key.id(user.as_bytes()),
            user_handle: user.as_bytes(),
            client_data_json: json.as_bytes(),
            authenticator_data: &signed.data,
            signature: &signed.signature,
        };
        pending.finish(&mut credential, &assertion, T0).map(|_| ())
    };
    finish(b"relay one")?;
    assert!(finish(b"relay two").is_err());
    assert!(finish(b"").is_err());
    Ok(())
}
