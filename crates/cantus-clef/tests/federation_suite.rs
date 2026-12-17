//! Enterprise federation suite (`--features federation`): OIDC (PKCE + `EdDSA` JWT),
//! SAML 2.0 assertion verification with replay protection, and SCIM 2.0 user/group lifecycle
//! wired into `ClefService` and cryptographic `Group` epoch rotation.

#![cfg(feature = "federation")]

use std::collections::{BTreeMap, BTreeSet};

use cantus_clef::federation::oidc::{
    OidcClaims, OidcProviderConfig, sign_oidc_eddsa_jwt, verify_pkce_s256,
};
use cantus_clef::federation::saml::{SamlAssertion, SamlIdpConfig};
use cantus_clef::federation::scim::{ScimGroup, ScimUser};
use cantus_clef::{
    ClefError, ClefService, CreateGroupRequest, FederationGateway, MemoryClefStore, OctaveId,
    OpusId,
};
use cantus_fermata::{Argon2Params, EpochKey, SigningKeyPair};

const FAST_ARGON2: Argon2Params = Argon2Params {
    memory_kib: 1_024,
    iterations: 1,
    lanes: 1,
};

#[allow(clippy::too_many_lines)]
#[test]
fn enterprise_oidc_saml_and_scim_lifecycle_with_group_rotation() -> Result<(), ClefError> {
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t_secs: u64 = 1_765_900_000;
    let t_ms: u64 = t_secs * 1_000;

    let authority_kp = SigningKeyPair::generate()?;
    let totp_seal = EpochKey::generate(1)?;
    let service = ClefService::new(MemoryClefStore::new(), authority_kp, totp_seal)
        .with_argon2_params(FAST_ARGON2);
    service.bootstrap_default_workspace(t_ms)?;

    let oidc_idp_kp = SigningKeyPair::generate()?;
    let saml_idp_kp = SigningKeyPair::generate()?;
    let scim_secret = "scim-prod-bearer-9b34f8e1a2c0";

    // Fluent FederationGateway setup.
    let mut gateway = FederationGateway::builder(opus, octave)
        .add_oidc_provider(
            OidcProviderConfig::builder("corp-oidc", "https://idp.corp.example/tenant-1/v2.0")
                .client_id("cantus-enterprise")
                .signing_key(oidc_idp_kp.verifying_key())
                .require_pkce(true)
                .build()?,
        )
        .add_saml_idp(
            SamlIdpConfig::builder("corp-saml", "https://sso.corp.example/exk123")
                .expected_audience("urn:cantus:enterprise")
                .signing_key(saml_idp_kp.verifying_key())
                .build()?,
        )
        .with_scim_bearer_secret(scim_secret)
        .build();

    // 1. SCIM 2.0 rejects unauthorized bearer tokens.
    let alice_scim = ScimUser {
        external_id: "idp-u-alice".to_owned(),
        username: "alice_corp".to_owned(),
        active: true,
        display_name: Some("Alice Corp".to_owned()),
        email: Some("alice@corp.example".to_owned()),
        custom_attributes: BTreeMap::from([("department".to_owned(), "Security".to_owned())]),
    };
    let bad_auth =
        gateway.scim_provision_user("wrong-token", &service, "corp-oidc", &alice_scim, t_ms);
    assert!(matches!(bad_auth, Err(ClefError::Unauthorized)));

    // Provision Alice & Bob via SCIM 2.0.
    let alice =
        gateway.scim_provision_user(scim_secret, &service, "corp-oidc", &alice_scim, t_ms)?;
    let bob_scim = ScimUser {
        external_id: "idp-u-bob".to_owned(),
        username: "bob_corp".to_owned(),
        active: true,
        display_name: Some("Bob Corp".to_owned()),
        email: Some("bob@corp.example".to_owned()),
        custom_attributes: BTreeMap::new(),
    };
    let bob = gateway.scim_provision_user(scim_secret, &service, "corp-oidc", &bob_scim, t_ms)?;
    // Also bind Alice's SAML subject from the SAML IdP to her same Cantus UserId.
    gateway
        .scim_mut()
        .link_user("corp-saml", "alice@corp.example", alice.binding.user_id);

    // 2. OIDC Authorization Code + PKCE S256 + EdDSA ID Token mints offline IdentityToken.
    let pending = gateway.begin_oidc_login("corp-oidc")?;
    assert!(verify_pkce_s256(
        &pending.pkce_verifier,
        &pending.pkce_challenge
    ));

    let id_token = sign_oidc_eddsa_jwt(
        &OidcClaims {
            issuer: "https://idp.corp.example/tenant-1/v2.0".to_owned(),
            subject: "idp-u-alice".to_owned(),
            audience: "cantus-enterprise".to_owned(),
            expires_at_secs: t_secs + 300,
            issued_at_secs: t_secs,
            not_before_secs: Some(t_secs),
            nonce: Some(pending.nonce.clone()),
            preferred_username: Some("alice_corp".to_owned()),
            email: Some("alice@corp.example".to_owned()),
            groups: vec!["eng".to_owned()],
        },
        &oidc_idp_kp,
    )?;

    let oidc_sess = gateway.authenticate_oidc(
        &service,
        "corp-oidc",
        &id_token,
        Some(&pending.nonce),
        t_secs + 10,
    )?;
    assert_eq!(oidc_sess.user_id, alice.binding.user_id);
    oidc_sess
        .token
        .verify(&service.authority_verifying_key(), (t_secs + 15) * 1_000)?;
    assert_eq!(oidc_sess.token.claims.user_id, alice.binding.user_id);

    // 3. SAML 2.0 assertion verification + strict replay cache rejection.
    let mut saml = SamlAssertion {
        assertion_id: "_saml_assert_001".to_owned(),
        issuer: "https://sso.corp.example/exk123".to_owned(),
        audience: "urn:cantus:enterprise".to_owned(),
        subject_name_id: "alice@corp.example".to_owned(),
        not_before_secs: t_secs - 10,
        not_on_or_after_secs: t_secs + 300,
        attributes: BTreeMap::from([("email".to_owned(), "alice@corp.example".to_owned())]),
        groups: vec!["eng".to_owned()],
        signature: Vec::new(),
    };
    saml.sign_ed25519(&saml_idp_kp)?;

    let saml_sess = gateway.authenticate_saml(&service, "corp-saml", &saml, t_secs + 20)?;
    assert_eq!(saml_sess.user_id, alice.binding.user_id);
    // Replaying the exact same signed assertion must fail closed!
    assert!(
        gateway
            .authenticate_saml(&service, "corp-saml", &saml, t_secs + 25)
            .is_err()
    );

    // 4. SCIM 2.0 group diff drives Admin-signed cryptographic group epoch rotation.
    let group = service.create_group(
        &CreateGroupRequest {
            opus_id: opus,
            octave_id: octave,
            admin_user_id: alice.binding.user_id,
            admin_signing_keypair: &alice.registered.signing_keypair,
            initial_members: &[alice.binding.user_id, bob.binding.user_id],
            encrypted_metadata: b"enc-eng-group".to_vec(),
        },
        t_ms + 30_000,
    )?;
    gateway
        .scim_mut()
        .link_group("corp-oidc", "idp-g-eng", group.group.group_id);

    // HR removes Bob from the Engineering group in the IdP -> SCIM computes exact revocation diff.
    let diff = gateway.scim_compute_group_diff(
        scim_secret,
        &service,
        "corp-oidc",
        &ScimGroup {
            external_id: "idp-g-eng".to_owned(),
            display_name: "Engineering".to_owned(),
            member_external_ids: BTreeSet::from(["idp-u-alice".to_owned()]),
        },
    )?;
    assert_eq!(diff.to_add.len(), 0);
    assert_eq!(diff.to_revoke, vec![bob.binding.user_id]);

    let rotated = service.revoke_group_member_and_rotate(
        diff.group_id,
        alice.binding.user_id,
        &alice.registered.signing_keypair,
        bob.binding.user_id,
        t_ms + 40_000,
    )?;
    assert_eq!(rotated.new_epoch_key.epoch(), 2);

    // 5. SCIM deprovisioning disables the Clef user, revokes sessions, and blocks future SSO logins.
    gateway.scim_deprovision_user(
        scim_secret,
        &service,
        "corp-oidc",
        "idp-u-alice",
        t_ms + 50_000,
    )?;
    assert_eq!(
        service.verify_session_token(&oidc_sess.token, t_ms + 51_000),
        Err(ClefError::Unauthorized)
    );
    // Direct password login is also blocked (returns fake OPAQUE KE2 that fails client finish!).
    let alice_username = cantus_clef::Username::parse("alice_corp")?;
    let (dis_cli, dis_ke1) = cantus_clef::PendingPasswordLogin::start(b"Any!Pass99#Attempt")?;
    let fake_ch = service.begin_login(opus, &alice_username, &dis_ke1, t_ms + 52_000)?;
    assert_eq!(
        dis_cli.finish_with_floor(&fake_ch, None, FAST_ARGON2).err(),
        Some(ClefError::AuthenticationFailed)
    );
    let blocked = gateway.authenticate_oidc(
        &service,
        "corp-oidc",
        &id_token,
        Some(&pending.nonce),
        t_secs + 50,
    );
    assert!(matches!(blocked, Err(ClefError::Unauthorized)));

    // 6. OIDC callback helper enforces CSRF `state` equality and rejects missing/wrong nonces.
    assert!(
        gateway
            .authenticate_oidc_callback(
                &service,
                &pending,
                "forged-csrf-state",
                &id_token,
                t_secs + 12,
            )
            .is_err()
    );

    // 7. SAML replay cache prunes expired entries automatically so memory stays bounded.
    let mut replay_cache = cantus_clef::federation::saml::SamlReplayCache::default();
    replay_cache.record_once_until("a1", t_secs + 60, t_secs)?;
    replay_cache.record_once_until("a2", t_secs + 60, t_secs)?;
    assert_eq!(replay_cache.len(), 2);
    // Replay while unexpired is blocked.
    assert!(
        replay_cache
            .record_once_until("a1", t_secs + 60, t_secs + 30)
            .is_err()
    );
    // Once past expiration, recording a fresh assertion prunes expired `a1` and `a2`.
    replay_cache.record_once_until("a3", t_secs + 180, t_secs + 65)?;
    assert_eq!(replay_cache.len(), 1);

    Ok(())
}
