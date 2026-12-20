//! Minimal one-shot example: Full Sovereign Stack over a persistent `cantus-broker`.
//!
//! Demonstrates `cantus-broker.toml` config, passphrase-sealed `BrokerKeyBundle` persistence,
//! Mode 3 blind client registration & password auth over `cantus-fermata::channel` TCP,
//! encrypted `Cadence` sync between two devices, server restart continuity, and proof that
//! zero plaintext secrets exist anywhere inside the broker's SQLite file on disk.
//!
//! Run with:
//! `cargo run -p cantus-broker --example full_stack_broker`

use std::path::{Path, PathBuf};

use cantus_broker::{
    BrokerClient, BrokerConfig, BrokerError, BrokerKeyBundle, BrokerServer, PasswordPolicyPreset,
};
use cantus_cadence::{
    CadenceEngine, ConflictPolicy, DeviceId, FieldValue, MemoryCadenceStore, RecordId,
};
use cantus_clef::{
    AuthenticatedSession, ClefService, MemoryClefStore, OctaveId, OpusId, PasswordPolicy,
    PendingPasswordLogin, RegisterUserRequest, UserProfile, Username,
};
use cantus_fermata::{Argon2Params, EpochKey, VerifyingKey, random_array};

const DEMO_ARGON2: Argon2Params = Argon2Params {
    memory_kib: 1_024,
    iterations: 1,
    lanes: 1,
};

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = std::fs::remove_file(format!("{}-wal", self.0.display()));
        let _ = std::fs::remove_file(format!("{}-shm", self.0.display()));
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn verify_zero_plaintext_on_disk(db_path: &Path, secret_marker: &[u8]) -> Result<(), BrokerError> {
    let db_bytes = std::fs::read(db_path).map_err(|e| BrokerError::Io(e.to_string()))?;
    assert!(!contains_subslice(&db_bytes, secret_marker));
    println!(
        "Verified SQLite broker database ({} bytes) contains 0 bytes of plaintext secret.",
        db_bytes.len()
    );
    Ok(())
}

fn register_login_and_push(
    addr: std::net::SocketAddr,
    node_vk: VerifyingKey,
    task_id: RecordId,
    secret_text: &str,
    t0: u64,
) -> Result<(AuthenticatedSession, EpochKey), BrokerError> {
    let client = BrokerClient::builder()
        .connect_to(addr)
        .expect_server_key(node_vk)
        .connect()?;
    let username = Username::parse("sovereign_alice")?;
    let password = "Broker!Sovereign99#Ok";
    let _registered = client.register_blind_user_opaque_with_floor(
        &RegisterUserRequest {
            opus_id: OpusId::DEFAULT,
            octave_id: OctaveId::DEFAULT,
            username: username.clone(),
            password: password.to_owned(),
            profile: UserProfile::new(&username),
        },
        &PasswordPolicy::standard(),
        DEMO_ARGON2,
        t0,
    )?;

    let (pending, ke1) = PendingPasswordLogin::start(password.as_bytes())?;
    let challenge = client.begin_password_login(OpusId::DEFAULT, &username, &ke1)?;
    let (proof, vault_kek) = pending.finish_with_floor(&challenge, None, DEMO_ARGON2)?;
    let session = client.finish_password_login(&proof)?;
    let umk = ClefService::<MemoryClefStore>::unwrap_session_master_key(&session, &vault_kek)?;
    let epoch_key = umk
        .derive_app_key(OpusId::DEFAULT, OctaveId::DEFAULT, "tasks")?
        .as_epoch_key()?;

    let mut dev_a = CadenceEngine::new(
        MemoryCadenceStore::new(),
        OpusId::DEFAULT,
        OctaveId::DEFAULT,
        DeviceId::from_bytes([1; 16]),
        t0,
    );
    dev_a.set_field(
        task_id,
        "tasks",
        "title",
        FieldValue::Text(secret_text.to_owned()),
        ConflictPolicy::LastWriteWins,
        &epoch_key,
        t0 + 30,
    )?;
    dev_a.sync_with(&client, "broker", &epoch_key, t0 + 40)?;
    Ok((session, epoch_key))
}

fn main() -> Result<(), BrokerError> {
    let suffix = u64::from_be_bytes(random_array::<8>()?);
    let tmp = std::env::temp_dir();
    let db_path = tmp.join(format!("cantus_demo_{suffix:016x}.db"));
    let key_path = tmp.join(format!("cantus_demo_{suffix:016x}.keys"));
    let toml_path = tmp.join(format!("cantus_demo_{suffix:016x}.toml"));
    let (_g_db, _g_key, _g_toml) = (
        TempFileGuard(db_path.clone()),
        TempFileGuard(key_path.clone()),
        TempFileGuard(toml_path.clone()),
    );

    // 1. Write & reload zero-dependency TOML config + passphrase-sealed server key bundle.
    let cfg = BrokerConfig {
        bind: "127.0.0.1:0".to_owned(),
        db_path: Some(db_path.clone()),
        key_file: Some(key_path.clone()),
        io_timeout_secs: 5,
        allow_plaintext_dev: false,
        password_policy: PasswordPolicyPreset::Standard,
        registration_policy: cantus_broker::RegistrationPolicy::InviteOnly,
    };
    std::fs::write(&toml_path, cfg.to_toml_string()).map_err(|e| BrokerError::Io(e.to_string()))?;
    let loaded_cfg = BrokerConfig::from_toml_file(&toml_path)?;
    let pass = b"demo-server-seal-passphrase";
    let t0: u64 = 1_766_500_000_000;

    let bundle1 = BrokerKeyBundle::load_or_create_sealed(&key_path, pass, DEMO_ARGON2)?;
    let mut broker1 = BrokerServer::builder()
        .with_config(&loaded_cfg)
        .with_key_bundle(bundle1)
        .with_argon2_params(DEMO_ARGON2)
        .with_clock(move || t0 + 20)
        .start()?;
    let node_vk = broker1.node_verifying_key();
    broker1.clef().bootstrap_default_workspace(t0)?;
    println!(
        "Boot #1 listening on {} (node_key={}).",
        broker1.local_addr(),
        node_vk.key_id()
    );

    // 2. Client prepares blind Mode 3 registration, authenticates, and pushes an encrypted task.
    let task_id = RecordId::from_bytes([0xab; 16]);
    let secret_text = "ULTRA-SECRET-BROKER-PLAINTEXT-MARKER";
    let (session, epoch_key) =
        register_login_and_push(broker1.local_addr(), node_vk, task_id, secret_text, t0)?;
    broker1.shutdown();

    // 4. Restart broker from SQLite + sealed key bundle: pinned key & prior token stay valid!
    let bundle2 = BrokerKeyBundle::load_or_create_sealed(&key_path, pass, DEMO_ARGON2)?;
    let mut broker2 = BrokerServer::builder()
        .with_config(&loaded_cfg)
        .with_key_bundle(bundle2)
        .with_argon2_params(DEMO_ARGON2)
        .with_clock(move || t0 + 55)
        .start()?;
    assert_eq!(broker2.node_verifying_key(), node_vk);
    session
        .token
        .verify(&broker2.authority_verifying_key(), t0 + 50)?;

    let client2 = BrokerClient::builder()
        .connect_to(broker2.local_addr())
        .expect_server_key(node_vk)
        .connect()?;
    client2.authenticate_session(&session.token)?;
    let mut dev_b = CadenceEngine::new(
        MemoryCadenceStore::new(),
        OpusId::DEFAULT,
        OctaveId::DEFAULT,
        DeviceId::from_bytes([2; 16]),
        t0,
    );
    dev_b.sync_with(&client2, "broker", &epoch_key, t0 + 60)?;
    let synced = dev_b
        .get_record(task_id, &epoch_key)?
        .ok_or(BrokerError::Io("missing".to_owned()))?;
    println!(
        "Boot #2 preserved keys & token; Device B pulled: {:?}",
        synced.fields["title"].value
    );

    drop(client2);
    broker2.shutdown();
    verify_zero_plaintext_on_disk(&db_path, secret_text.as_bytes())
}
