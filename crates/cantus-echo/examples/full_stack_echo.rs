//! Minimal one-shot example: Full Sovereign Stack over a persistent `cantus-echo`.
//!
//! Demonstrates `cantus-echo.toml` config, passphrase-sealed `EchoKeyBundle` persistence,
//! Mode 3 blind client registration & password auth over `cantus-fermata::channel` TCP,
//! encrypted `Cadence` sync between two devices, server restart continuity, and proof that
//! zero plaintext secrets exist anywhere inside the echo's SQLite file on disk.
//!
//! Run with:
//! `cargo run -p cantus-echo --example full_stack_echo`

use std::path::{Path, PathBuf};

use cantus_cadence::{
    CadenceEngine, ConflictPolicy, DeviceId, FieldValue, MemoryCadenceStore, RecordId,
};
use cantus_clef::{
    AuthenticatedSession, ClefService, MemoryClefStore, OctaveId, OpusId, PasswordPolicy,
    PendingPasswordLogin, RegisterUserRequest, UserProfile, Username,
};
use cantus_echo::{
    EchoClient, EchoConfig, EchoError, EchoKeyBundle, EchoServer, PasswordPolicyPreset,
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

fn verify_zero_plaintext_on_disk(db_path: &Path, secret_marker: &[u8]) -> Result<(), EchoError> {
    let db_bytes = std::fs::read(db_path).map_err(|e| EchoError::Io(e.to_string()))?;
    assert!(!contains_subslice(&db_bytes, secret_marker));
    println!(
        "Verified SQLite echo database ({} bytes) contains 0 bytes of plaintext secret.",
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
) -> Result<(AuthenticatedSession, EpochKey), EchoError> {
    let client = EchoClient::builder()
        .connect_to(addr)
        .expect_server_key(node_vk)
        .connect()?;
    let username = Username::parse("sovereign_alice")?;
    let password = "Echo!Sovereign99#Ok";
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
    dev_a.sync_with(&client, "echo", &epoch_key, t0 + 40)?;
    Ok((session, epoch_key))
}

fn main() -> Result<(), EchoError> {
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
    let cfg = EchoConfig {
        bind: "127.0.0.1:0".to_owned(),
        db_path: Some(db_path.clone()),
        key_file: Some(key_path.clone()),
        io_timeout_secs: 5,
        allow_plaintext_dev: false,
        password_policy: PasswordPolicyPreset::Standard,
        registration_policy: cantus_echo::RegistrationPolicy::InviteOnly,
        ..EchoConfig::default()
    };
    std::fs::write(&toml_path, cfg.to_toml_string()).map_err(|e| EchoError::Io(e.to_string()))?;
    let loaded_cfg = EchoConfig::from_toml_file(&toml_path)?;
    let pass = b"demo-server-seal-passphrase";
    let t0: u64 = 1_766_500_000_000;

    let bundle1 = EchoKeyBundle::load_or_create_sealed(&key_path, pass, DEMO_ARGON2)?;
    let mut echo1 = EchoServer::builder()
        .with_config(&loaded_cfg)
        .with_key_bundle(bundle1)
        .with_argon2_params(DEMO_ARGON2)
        .with_clock(move || t0 + 20)
        .start()?;
    let node_vk = echo1.node_verifying_key();
    echo1.clef().bootstrap_default_workspace(t0)?;
    println!(
        "Boot #1 listening on {} (node_key={}).",
        echo1.local_addr(),
        node_vk.key_id()
    );

    // 2. Client prepares blind Mode 3 registration, authenticates, and pushes an encrypted task.
    let task_id = RecordId::from_bytes([0xab; 16]);
    let secret_text = "ULTRA-SECRET-ECHO-PLAINTEXT-MARKER";
    let (session, epoch_key) =
        register_login_and_push(echo1.local_addr(), node_vk, task_id, secret_text, t0)?;
    echo1.shutdown();

    // 4. Restart echo from SQLite + sealed key bundle: pinned key & prior token stay valid!
    let bundle2 = EchoKeyBundle::load_or_create_sealed(&key_path, pass, DEMO_ARGON2)?;
    let mut echo2 = EchoServer::builder()
        .with_config(&loaded_cfg)
        .with_key_bundle(bundle2)
        .with_argon2_params(DEMO_ARGON2)
        .with_clock(move || t0 + 55)
        .start()?;
    assert_eq!(echo2.node_verifying_key(), node_vk);
    session
        .token
        .verify(&echo2.authority_verifying_key(), t0 + 50)?;

    let client2 = EchoClient::builder()
        .connect_to(echo2.local_addr())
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
    dev_b.sync_with(&client2, "echo", &epoch_key, t0 + 60)?;
    let synced = dev_b
        .get_record(task_id, &epoch_key)?
        .ok_or(EchoError::Io("missing".to_owned()))?;
    println!(
        "Boot #2 preserved keys & token; Device B pulled: {:?}",
        synced.fields["title"].value
    );

    drop(client2);
    echo2.shutdown();
    verify_zero_plaintext_on_disk(&db_path, secret_text.as_bytes())
}
