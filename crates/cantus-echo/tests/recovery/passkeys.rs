//! Passkeys on a live relay, signed by a software authenticator.
#[path = "../../../cantus-clef/tests/support/authenticator.rs"]
pub mod authenticator;

use super::*;
use authenticator::Authenticator;
use cantus_clef::PasskeyRegistration;
use cantus_clef::webauthn::{TTL_MS, client_data};
use cantus_echo::PasskeyProof;

pub const DOMAIN: &str = "example.test";
type Outcome<T> = std::result::Result<T, EchoError>;

pub fn proof(key: &mut Authenticator, user: UserId, challenge: &[u8; 32]) -> PasskeyProof {
    let client_data = client_data("get", DOMAIN, challenge).into_bytes();
    let signed = key.sign(DOMAIN, &client_data);
    PasskeyProof {
        credential_id: key.id(user.as_bytes()),
        user_handle: user.as_bytes().to_vec(),
        client_data,
        authenticator_data: signed.data,
        signature: signed.signature,
    }
}

fn creation(key: &Authenticator, user: UserId, challenge: &[u8; 32]) -> PasskeyRegistration {
    PasskeyRegistration {
        credential_id: key.id(user.as_bytes()),
        client_data: client_data("create", DOMAIN, challenge).into_bytes(),
        attestation: key.create(DOMAIN, user.as_bytes()),
        sealed_master_key: vec![7; 40],
        sealed_label: vec![8; 40],
    }
}

/// Everything before the last step. Returns the activation challenge.
pub fn stage(client: &EchoClient, key: &Authenticator, user: UserId) -> Outcome<[u8; 32]> {
    let challenge = client.begin_passkey_registration(user)?;
    client.stage_passkey(user, creation(key, user, &challenge))
}

pub fn add(client: &EchoClient, key: &mut Authenticator, user: UserId) -> Outcome<()> {
    let challenge = stage(client, key, user)?;
    client.activate_passkey(proof(key, user, &challenge))
}

fn sign_in(
    client: &EchoClient,
    key: &mut Authenticator,
    user: UserId,
) -> Outcome<AuthenticatedSession> {
    let challenge = client.begin_passkey_login()?;
    client.finish_passkey_login(proof(key, user, &challenge))
}

fn stored(relay: &Relay, user: UserId) -> Result<usize> {
    Ok(relay.server.clef().list_passkeys(user)?.len())
}

#[test]
fn removing_a_passkey_ends_every_session() -> Result<()> {
    let relay = Relay::start()?;
    let user = enrol(&relay, "ada")?.0.user_id;
    let first = relay.connect()?;
    login(&first, "ada", OLD)?;
    let mut hello = Authenticator::new(1, true);
    let mut phone = Authenticator::new(2, false);
    add(&first, &mut hello, user)?;

    // A second device signs in with one passkey and that login may add another.
    let second = relay.connect()?;
    let session = sign_in(&second, &mut hello, user)?;
    assert_eq!(session.token.claims.user_id, user);
    assert_eq!(session.encrypted_umk, Some(vec![7; 40]));
    session
        .token
        .verify(&relay.server.authority_verifying_key(), T0)?;
    assert!(pull(&second));
    add(&second, &mut phone, user)?;
    let listed = first.list_passkeys()?;
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].credential_id, hello.id(user.as_bytes()));

    // A bearer token can look but not change anything.
    let bearer = relay.connect()?;
    bearer.authenticate_session(&session.token)?;
    assert_eq!(bearer.list_passkeys()?, listed);
    assert!(bearer.begin_passkey_registration(user).is_err());
    assert!(bearer.remove_passkey(&listed[0].credential_id).is_err());
    assert!(relay.connect()?.list_passkeys().is_err());

    let watcher = relay.connect()?;
    watcher.authenticate_session(&session.token)?;
    thread::scope(|scope| -> Result<()> {
        let poll = scope.spawn(|| {
            let wait = Duration::from_millis(1_200);
            watcher.watch_octave(OpusId::DEFAULT, OctaveId::DEFAULT, 0, u64::MAX, wait)
        });
        thread::sleep(Duration::from_millis(300));
        second.remove_passkey(&listed[0].credential_id)?;
        assert!(poll.join().map_err(|_| "poll panicked")?.is_err());
        Ok(())
    })?;
    for client in [&first, &second, &bearer] {
        assert!(!pull(client));
    }
    assert!(
        relay
            .connect()?
            .authenticate_session(&session.token)
            .is_err()
    );
    assert!(sign_in(&relay.connect()?, &mut hello, user).is_err());
    let again = relay.connect()?;
    sign_in(&again, &mut phone, user)?;
    assert!(pull(&again));
    assert!(again.remove_passkey(&listed[0].credential_id).is_err());
    login(&relay.connect()?, "ada", OLD)?;
    Ok(())
}

#[test]
fn a_step_works_once_in_order_on_its_connection() -> Result<()> {
    let relay = Relay::start()?;
    let user = enrol(&relay, "ada")?.0.user_id;
    let owner = relay.connect()?;
    login(&owner, "ada", OLD)?;
    let mut key = Authenticator::new(1, false);

    // Creation out of order, twice, or with another credential's signature stores nothing.
    let challenge = owner.begin_passkey_registration(user)?;
    assert!(
        owner
            .activate_passkey(proof(&mut key, user, &challenge))
            .is_err()
    );
    assert!(
        owner
            .stage_passkey(user, creation(&key, user, &challenge))
            .is_err()
    );
    let challenge = stage(&owner, &key, user)?;
    let mut other = Authenticator::new(2, false);
    let mut forged = proof(&mut other, user, &challenge);
    forged.credential_id = key.id(user.as_bytes());
    assert!(owner.activate_passkey(forged).is_err());
    assert!(
        owner
            .activate_passkey(proof(&mut key, user, &challenge))
            .is_err()
    );
    let challenge = stage(&owner, &key, user)?;
    assert!(
        owner
            .finish_passkey_login(proof(&mut key, user, &challenge))
            .is_err()
    );
    assert_eq!(stored(&relay, user)?, 0);
    add(&owner, &mut key, user)?;

    let client = relay.connect()?;
    let old = client.begin_passkey_login()?;
    let challenge = client.begin_passkey_login()?;
    let good = proof(&mut key, user, &challenge);
    // Another connection can't finish it, and a newer begin replaced the first.
    assert!(relay.connect()?.finish_passkey_login(good.clone()).is_err());
    assert!(
        client
            .finish_passkey_login(proof(&mut key, user, &old))
            .is_err()
    );
    assert!(client.finish_passkey_login(good).is_err());
    // The nonce on its own is not what has to be signed.
    let EchoResponse::PasskeyChallenge(nonce) = client.call(&EchoRequest::BeginPasskeyLogin)?
    else {
        return Err("unexpected reply".into());
    };
    assert!(
        client
            .finish_passkey_login(proof(&mut key, user, &nonce))
            .is_err()
    );

    let challenge = client.begin_passkey_login()?;
    let good = proof(&mut key, user, &challenge);
    client.finish_passkey_login(good.clone())?;
    assert!(client.finish_passkey_login(good).is_err());
    Ok(())
}

#[test]
fn deadlines_and_account_changes_stop_an_enrolment() -> Result<()> {
    let relay = Relay::start()?;
    let user = enrol(&relay, "ada")?.0.user_id;
    let other = enrol(&relay, "bob")?.0.user_id;
    let client = relay.connect()?;
    let mut key = Authenticator::new(1, false);

    // The login is too old at exactly five minutes, wherever the enrolment stands.
    login(&client, "ada", OLD)?;
    relay.advance(5 * MINUTE - 1);
    let challenge = stage(&client, &key, user)?;
    relay.advance(1);
    assert!(
        client
            .activate_passkey(proof(&mut key, user, &challenge))
            .is_err()
    );
    assert!(client.begin_passkey_registration(user).is_err());

    // So is a challenge at exactly two minutes.
    login(&client, "ada", OLD)?;
    let challenge = stage(&client, &key, user)?;
    relay.advance(TTL_MS);
    assert!(
        client
            .activate_passkey(proof(&mut key, user, &challenge))
            .is_err()
    );

    // A creation has time for two prompts.
    for (wait, accepted) in [(2 * TTL_MS - 1, true), (2 * TTL_MS, false)] {
        login(&client, "ada", OLD)?;
        let request = creation(&key, user, &client.begin_passkey_registration(user)?);
        relay.advance(wait);
        assert_eq!(client.stage_passkey(user, request).is_ok(), accepted);
    }

    // Another change to the account makes it stale.
    login(&client, "ada", OLD)?;
    let challenge = stage(&client, &key, user)?;
    let rival = relay.connect()?;
    login(&rival, "ada", OLD)?;
    add(&rival, &mut Authenticator::new(2, false), user)?;
    assert!(
        client
            .activate_passkey(proof(&mut key, user, &challenge))
            .is_err()
    );

    // Switching accounts on the connection doesn't carry the enrolment over.
    let challenge = stage(&client, &key, user)?;
    login(&client, "bob", OLD)?;
    assert!(
        client
            .activate_passkey(proof(&mut key, user, &challenge))
            .is_err()
    );
    login(&client, "ada", OLD)?;
    let challenge = client.begin_passkey_registration(user)?;
    login(&client, "bob", OLD)?;
    assert!(
        client
            .stage_passkey(user, creation(&key, user, &challenge))
            .is_err()
    );
    assert_eq!((stored(&relay, user)?, stored(&relay, other)?), (1, 0));

    // A credential ID belongs to one account.
    let mut taken = creation(&key, other, &client.begin_passkey_registration(other)?);
    taken.credential_id = Authenticator::new(2, false).id(user.as_bytes());
    assert!(client.stage_passkey(other, taken).is_err());
    Ok(())
}

#[test]
fn a_second_factor_or_an_unprepared_relay_refuses_passkeys() -> Result<()> {
    let relay = Relay::start()?;
    let user = enrol(&relay, "ada")?.0.user_id;
    let client = relay.connect()?;
    login(&client, "ada", OLD)?;
    let mut key = Authenticator::new(1, false);
    add(&client, &mut key, user)?;
    let clef = relay.server.clef();
    let revision = clef.store().get_user(user)?.ok_or("no user")?.revision;
    let totp = TotpCredentialRecord {
        user_id: user,
        encrypted_secret: vec![1],
        last_used_step: None,
        enabled: true,
    };
    clef.store().save_totp_credential(&totp, revision)?;
    assert!(client.begin_passkey_registration(user).is_err());
    assert!(sign_in(&relay.connect()?, &mut key, user).is_err());

    for builder in [
        EchoServer::builder(),
        EchoServer::builder()
            .with_passkey_domain(DOMAIN)
            .allow_plaintext_dev(true),
        EchoServer::builder()
            .with_passkey_domain(DOMAIN)
            .allow_unauthenticated_relay_dev(true),
    ] {
        let server = builder.start()?;
        let client = EchoClient::builder().connect_to(server.local_addr());
        let client = match server.security() {
            cantus_echo::TransportSecurity::PlaintextDev => client.allow_plaintext_dev(true),
            cantus_echo::TransportSecurity::FermataChannel => {
                client.expect_server_key(server.node_verifying_key())
            }
        }
        .connect()?;
        assert!(client.call(&EchoRequest::BeginPasskeyLogin).is_err());
    }
    assert!(
        EchoServer::builder()
            .with_passkey_domain("Not a domain")
            .start()
            .is_err()
    );
    Ok(())
}

#[test]
fn a_passkey_prompt_may_outlast_the_login_limit() -> Result<()> {
    let limit = Duration::from_millis(1_000);
    let server = EchoServer::builder()
        .with_passkey_domain(DOMAIN)
        .with_auth_timeout(limit)
        .start()?;
    let connect = || {
        EchoClient::builder()
            .connect_to(server.local_addr())
            .expect_server_key(server.node_verifying_key())
            .connect()
    };
    let (prompting, idle) = (connect()?, connect()?);
    prompting.begin_passkey_login()?;
    thread::sleep(limit * 2);
    assert!(idle.server_info().is_err());
    prompting.server_info()?;
    Ok(())
}
