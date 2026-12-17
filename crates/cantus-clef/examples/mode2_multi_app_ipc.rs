//! Minimal one-shot example: Mode 2 Local Identity Broker over encrypted OS IPC.
//!
//! Demonstrates how independent apps on one workstation ("todo" and "contacts") share a
//! single zero-knowledge SQLite `Clef` account while receiving cryptographically isolated
//! per-app keys and zero direct access to the root `UserMasterKey`.
//!
//! Run with:
//! `cargo run -p cantus-clef --features sqlite --example mode2_multi_app_ipc`

use std::time::Duration;

use cantus_clef::{
    ClefError, ClefService, LocalIdentityBroker, LocalIpcClient, LocalIpcServer, OctaveId, OpusId,
    RegisterUserRequest, SqliteClefStore, UserProfile, Username, prove_password_login,
};
use cantus_core::RecordId;
use cantus_fermata::{
    Argon2Params, EnvelopeContext, EpochKey, FermataError, PaddingProfile, SigningKeyPair,
    VaultEnvelope,
};

const DEMO_ARGON2: Argon2Params = Argon2Params {
    memory_kib: 1_024,
    iterations: 1,
    lanes: 1,
};

fn main() -> Result<(), ClefError> {
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_766_500_000_000;

    // 1. Open embedded SQLite Clef store and register a user with zero-knowledge split keys.
    let store = SqliteClefStore::open_in_memory()?;
    let clef = ClefService::new(store, SigningKeyPair::generate()?, EpochKey::generate(1)?)
        .with_argon2_params(DEMO_ARGON2);
    clef.bootstrap_default_workspace(t0)?;

    let username = Username::parse("alice")?;
    let password = "Sovereign!Vault88#Ok";
    clef.register_user(
        &RegisterUserRequest {
            opus_id: opus,
            octave_id: octave,
            username: username.clone(),
            password: password.to_owned(),
            profile: UserProfile::new(&username),
        },
        t0,
    )?;

    // 2. Authenticate via challenge-response and unlock the Mode 2 LocalIdentityBroker.
    let challenge = clef.begin_login(opus, &username, t0 + 10)?;
    let (proof, vault_kek) = prove_password_login(&challenge, password.as_bytes(), None)?;
    let session = clef.finish_password_login(&proof, t0 + 20)?;
    let master_key =
        ClefService::<SqliteClefStore>::unwrap_session_master_key(&session, &vault_kek)?;

    let mut broker = LocalIdentityBroker::new(clef.authority_verifying_key());
    broker.unlock(session.token, master_key, t0 + 30)?;

    // 3. Boot cross-process OS IPC daemon (Unix socket on Unix / pinned Noise loopback on Windows).
    let mut daemon = LocalIpcServer::builder(broker).start()?;
    let descriptor = daemon.descriptor().clone();
    println!("Mode 2 LocalIpcServer listening at {}", descriptor.endpoint);

    // 4. Two independent apps connect and request isolated per-app session grants.
    let todo_ipc = LocalIpcClient::connect(&descriptor, Duration::from_secs(5))?;
    let contacts_ipc = LocalIpcClient::connect(&descriptor, Duration::from_secs(5))?;

    let todo_grant = todo_ipc.request_app_session("todo", t0 + 40)?;
    let contacts_grant = contacts_ipc.request_app_session("contacts", t0 + 40)?;
    todo_grant
        .token
        .verify(&clef.authority_verifying_key(), t0 + 50)?;
    contacts_grant
        .token
        .verify(&clef.authority_verifying_key(), t0 + 50)?;
    assert_eq!(
        todo_grant.token.claims.user_id,
        contacts_grant.token.claims.user_id
    );

    // 5. Prove cryptographic isolation between "todo" and "contacts".
    let ctx = EnvelopeContext {
        opus_id: opus,
        octave_id: octave,
        record_id: RecordId::from_bytes([0xaa; 16]),
        version: 1,
    };
    let env = VaultEnvelope::seal_for_app(
        &ctx,
        b"Buy milk",
        &todo_grant.app_key,
        PaddingProfile::Bucket256,
    )?;
    assert_eq!(
        VaultEnvelope::open_with_app(&ctx, &env, &todo_grant.app_key)?,
        b"Buy milk"
    );
    assert_eq!(
        VaultEnvelope::open_with_app(&ctx, &env, &contacts_grant.app_key),
        Err(FermataError::RecipientNotFound)
    );
    println!("Shared verified user identity across 'todo' & 'contacts' with isolated AppKeys.");

    // 6. Locking the daemon wipes UMK immediately and rejects future grants.
    todo_ipc.lock()?;
    assert_eq!(
        contacts_ipc.request_app_session("contacts", t0 + 60).err(),
        Some(ClefError::Unauthorized)
    );
    println!("Locked local vault daemon -> subsequent app key requests rejected.");

    daemon.shutdown();
    Ok(())
}
