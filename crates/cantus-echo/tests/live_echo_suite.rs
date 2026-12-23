//! End-to-end live integration tests for `cantus-echo`:
//! * Fluent `EchoServer::builder()` & `EchoClient::builder()`
//! * Mutual `cantus-fermata::channel` encrypted TCP framing (with MITM key-pinning rejection)
//! * Blind Mode 3 RFC 9807 `OPAQUE` password auth & per-connection session authorization
//! * Live multi-device `CadenceEngine` sync (fields, collaborative text, live cursors, attachments)
//! * Hostile Cloud zero-knowledge verification directly on raw SQLite database file bytes
//! * Opt-in `--allow-plaintext-dev` local debugging mode

use std::time::Duration;

use cantus_cadence::{
    CadenceEngine, CadenceError, ConflictPolicy, DeviceId, FieldValue, MemoryCadenceStore,
    OctaveId, OpusId, PresenceUpdate, RecordId,
};
use cantus_clef::{
    AttributeValue, PendingPasswordLogin, RegisterUserRequest, UserProfile, Username,
};
use cantus_echo::{
    EchoClient, EchoError, EchoServer, EnrolledUser, KitStore, NewPassword, TransportSecurity,
};
use cantus_fermata::{
    Argon2Params, EnvelopeContext, EpochKey, FermataError, SigningKeyPair, UserMasterKey,
    VaultEnvelope, random_array,
};
use cantus_tonic::{MigrationStatus, SecretBytes, UserId};

const FAST_ARGON2: Argon2Params = Argon2Params {
    memory_kib: 1_024,
    iterations: 1,
    lanes: 1,
};

struct TempDbGuard(std::path::PathBuf);

/// Keeps the private recovery file in memory. `before_save` sees the relay between begin and commit.
struct MemoryKit<'a> {
    saved: Vec<u8>,
    before_save: &'a dyn Fn(),
}

impl KitStore for MemoryKit<'_> {
    fn save(&mut self, private: &[u8]) -> std::io::Result<()> {
        (self.before_save)();
        self.saved = private.to_vec();
        Ok(())
    }
    fn reopen(&mut self) -> std::io::Result<SecretBytes> {
        Ok(SecretBytes::from_vec(self.saved.clone()))
    }
}

fn enrol(
    client: &EchoClient,
    request: &RegisterUserRequest,
    min_argon2: Argon2Params,
    invite: Option<[u8; 32]>,
    now_ms: u64,
) -> Result<EnrolledUser, EchoError> {
    client.enrol_account(
        request,
        &NewPassword {
            policy: &cantus_clef::PasswordPolicy::standard(),
            min_argon2,
        },
        invite,
        now_ms,
        &mut MemoryKit {
            saved: Vec::new(),
            before_save: &|| {},
        },
    )
}

#[test]
fn idle_echo_shutdown_does_not_require_a_client() -> Result<(), EchoError> {
    let mut server = EchoServer::builder().start()?;
    let shutdown = server.shutdown_handle();
    std::thread::sleep(Duration::from_millis(30));
    shutdown.trigger();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !server.accept_loop_finished() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(server.accept_loop_finished());
    server.shutdown();
    server.shutdown();
    Ok(())
}

impl Drop for TempDbGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let mut wal = self.0.as_os_str().to_os_string();
        wal.push("-wal");
        let _ = std::fs::remove_file(&wal);
        let mut shm = self.0.as_os_str().to_os_string();
        shm.push("-shm");
        let _ = std::fs::remove_file(&shm);
    }
}

#[allow(clippy::too_many_lines)]
#[test]
fn live_tcp_echo_blind_auth_sync_presence_blobs_and_zero_plaintext_on_disk() -> Result<(), EchoError>
{
    let rand_suffix = u64::from_be_bytes(random_array::<8>()?);
    let db_path = std::env::temp_dir().join(format!("cantus_live_echo_{rand_suffix:016x}.db"));
    let _cleanup = TempDbGuard(db_path.clone());

    let t0: u64 = 1_765_900_000_000;
    // 1. Start live SQLite-backed echo using fluent builder (encrypted FermataChannel by default).
    let mut echo = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_file(&db_path)
        .with_argon2_params(FAST_ARGON2)
        .with_clock(move || t0 + 200)
        .with_io_timeout(Duration::from_secs(5))
        .start()?;
    assert_eq!(echo.security(), TransportSecurity::FermataChannel);

    // Inspect pure-Rust migrations for both components.
    let (clef_migs, echo_migs) = echo.inspect_migrations()?;
    for reports in [&clef_migs, &echo_migs] {
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].status, MigrationStatus::Applied);
        assert_eq!(reports[0].version, 1);
    }

    // Bootstrap Opus/Octave & register Alice on the echo's Clef service.
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    echo.clef().bootstrap_default_workspace(t0)?;

    let alice_username = Username::parse("alice_sovereign")?;
    let alice_password = "Correct!Horse9Battery#Staple";
    let mut profile = UserProfile::new(&alice_username);
    profile.set_attribute(
        "email",
        AttributeValue::Text("alice.secret@home.local".to_owned()),
    );
    let registered = echo.clef().register_user(
        &RegisterUserRequest {
            opus_id: opus,
            octave_id: octave,
            username: alice_username.clone(),
            password: alice_password.to_owned(),
            profile,
        },
        t0,
    )?;

    // 2. MITM rejection: connecting with wrong pinned server key fails closed during handshake.
    let wrong_key = SigningKeyPair::generate()?.verifying_key();
    let mitm_attempt = EchoClient::builder()
        .connect_to(echo.local_addr())
        .expect_server_key(wrong_key)
        .connect();
    assert!(
        matches!(
            mitm_attempt,
            Err(EchoError::Fermata(FermataError::HandshakeFailed))
        ),
        "expected a pinned-key handshake failure, got {:?}",
        mitm_attempt.err()
    );

    // 3. Connect two live client devices over mutually authenticated FermataChannel TCP.
    let laptop_client = EchoClient::builder()
        .connect_to(echo.local_addr())
        .expect_server_key(echo.node_verifying_key())
        .with_io_timeout(Duration::from_secs(5))
        .connect()?;
    let phone_client = EchoClient::builder()
        .connect_to(echo.local_addr())
        .expect_server_key(echo.node_verifying_key())
        .with_io_timeout(Duration::from_secs(5))
        .connect()?;

    let info = laptop_client.server_info()?;
    assert_eq!(info.node_verifying_key, echo.node_verifying_key());
    assert_eq!(info.authority_verifying_key, echo.authority_verifying_key());
    assert_eq!(
        info.four_part_version,
        cantus_tonic::version_info().four_part
    );

    // 4. Blind Mode 3 zero-knowledge OPAQUE password login over live TCP.
    let (pending, ke1) = PendingPasswordLogin::start(alice_password.as_bytes())?;
    let challenge = laptop_client.begin_password_login(opus, &alice_username, &ke1)?;
    let (proof, vault_kek) = pending.finish_with_floor(&challenge, None, FAST_ARGON2)?;
    let session = laptop_client.finish_password_login(&proof)?;

    // Authenticate phone_client connection with Alice's signed IdentityToken.
    phone_client.authenticate_session(&session.token)?;

    // Offline verification of the Ed25519-signed IdentityToken using the echo's authority key.
    session
        .token
        .verify(&info.authority_verifying_key, t0 + 250)?;
    assert_eq!(session.token.claims.user_id, registered.user_id);

    // Unwrap Alice's UserMasterKey strictly on the client using client-only vault_kek.
    let enc_umk = session
        .encrypted_umk
        .ok_or_else(|| EchoError::Protocol("missing encrypted_umk".to_owned()))?;
    let umk_ctx = EnvelopeContext {
        opus_id: opus,
        octave_id: octave,
        record_id: RecordId::from_bytes(*registered.user_id.as_bytes()),
        version: session.credential_version,
    };
    let raw_umk = VaultEnvelope::open_with_epoch(&umk_ctx, &enc_umk, &vault_kek)?;
    let unlocked_umk = UserMasterKey::from_bytes(cantus_tonic::SecretBytes::from_vec(raw_umk))?;
    assert_eq!(
        unlocked_umk.derive_app_key(opus, octave, "todo")?.key_id(),
        registered
            .master_key
            .derive_app_key(opus, octave, "todo")?
            .key_id()
    );

    // 5. Two live CadenceEngines syncing over TCP through EchoClient (impl SyncTransport).
    let dev_laptop = DeviceId::from_bytes([0x01; 16]);
    let dev_phone = DeviceId::from_bytes([0x02; 16]);
    let epoch_key = EpochKey::generate(1)?;

    laptop_client.register_presence_peer(opus, octave, dev_laptop)?;
    phone_client.register_presence_peer(opus, octave, dev_phone)?;

    let mut laptop = CadenceEngine::new(MemoryCadenceStore::new(), opus, octave, dev_laptop, t0);
    let mut phone = CadenceEngine::new(MemoryCadenceStore::new(), opus, octave, dev_phone, t0);

    let note_id = RecordId::from_bytes([0x44; 16]);
    laptop.set_field(
        note_id,
        "journal",
        "title",
        FieldValue::Text("Ultra Secret Tax Return 2026".to_owned()),
        ConflictPolicy::LastWriteWins,
        &epoch_key,
        t0 + 1_000,
    )?;
    laptop.insert_text(
        note_id,
        "journal",
        "body",
        0,
        "Confidential home vault body.",
        &epoch_key,
        t0 + 1_010,
    )?;

    // Upload a chunked encrypted attachment over live TCP.
    let secret_pdf = b"PDF-SECRET-BANK-ACCOUNT-99887766-CANNOT-LEAK-TO-CLOUD".repeat(200);
    let manifest = laptop.store_attachment(&secret_pdf, &epoch_key, 4_096)?;
    let uploaded = laptop.push_attachment_chunks(&laptop_client, &manifest)?;
    assert_eq!(uploaded, manifest.chunk_hashes.len());

    // Push from laptop -> echo SQLite -> pull on phone over live TCP.
    let pushed = laptop.sync_with(&laptop_client, "echo", &epoch_key, t0 + 1_020)?;
    assert!(pushed.pushed_ops >= 2);
    let pulled = phone.sync_with(&phone_client, "echo", &epoch_key, t0 + 1_030)?;
    assert_eq!(pulled.applied_remote_ops, pushed.pushed_ops);

    let phone_rec = phone
        .get_record(note_id, &epoch_key)?
        .ok_or(CadenceError::NotFound)?;
    assert_eq!(
        phone_rec.fields["title"].value,
        FieldValue::Text("Ultra Secret Tax Return 2026".to_owned())
    );
    let FieldValue::CollaborativeText(ref crdt) = phone_rec.fields["body"].value else {
        return Err(EchoError::Cadence(CadenceError::FieldTypeMismatch));
    };
    assert_eq!(crdt.render_string(), "Confidential home vault body.");

    // Lazily fetch encrypted attachment chunks over live TCP and verify byte-exact equality.
    let fetched_pdf = phone.load_attachment(Some(&phone_client), &manifest, &epoch_key)?;
    assert_eq!(fetched_pdf, secret_pdf);

    // Live ephemeral cursor presence routed in-memory through the live TCP echo.
    let anchor = crdt.anchor_for_visible_pos(12);
    phone.publish_presence(
        &phone_client,
        &PresenceUpdate {
            opus_id: opus,
            octave_id: octave,
            user_id: UserId::from_bytes(*registered.user_id.as_bytes()),
            device_id: dev_phone,
            record_id: note_id,
            field_name: "body".to_owned(),
            cursor_anchor: anchor,
            selection_end: None,
            typing: true,
            updated_at_ms: t0 + 1_100,
        },
        &epoch_key,
    )?;
    assert_eq!(
        laptop.poll_presence(&laptop_client, &epoch_key, t0 + 1_110)?,
        1
    );
    assert_eq!(laptop.active_cursors(note_id, t0 + 1_120).len(), 1);

    // 6. Shut down echo cleanly and inspect raw SQLite file bytes on disk for zero leakage!
    drop(laptop_client);
    drop(phone_client);
    echo.shutdown();

    let raw_db_bytes = std::fs::read(&db_path)
        .map_err(|e| EchoError::Io(format!("read sqlite file failed: {e}")))?;
    assert_ne!(raw_db_bytes.len(), 0);
    let forbidden: &[&[u8]] = &[
        b"alice_sovereign",
        b"Correct!Horse9Battery#Staple",
        b"alice.secret@home.local",
        b"Ultra Secret Tax Return 2026",
        b"Confidential home vault body.",
        b"PDF-SECRET-BANK-ACCOUNT-99887766",
        b"journal",
    ];
    for needle in forbidden {
        assert!(
            !raw_db_bytes.windows(needle.len()).any(|w| w == *needle),
            "SQLite echo file leaked plaintext bytes!"
        );
    }

    Ok(())
}

#[test]
fn echo_explicit_plaintext_dev_mode_works_when_opted_in() -> Result<(), EchoError> {
    let mut echo = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_in_memory()
        .allow_plaintext_dev(true)
        .start()?;
    assert_eq!(echo.security(), TransportSecurity::PlaintextDev);

    let client = EchoClient::builder()
        .connect_to(echo.local_addr())
        .allow_plaintext_dev(true)
        .connect()?;
    assert!(client.server_verifying_key().is_none());

    let info = client.server_info()?;
    assert_eq!(
        info.four_part_version,
        cantus_tonic::version_info().four_part
    );

    drop(client);
    echo.shutdown();

    // Nothing is encrypted in this mode, so it never listens beyond this machine.
    let exposed = EchoServer::builder()
        .bind("0.0.0.0:0")
        .with_sqlite_in_memory()
        .allow_plaintext_dev(true)
        .start();
    assert!(matches!(exposed, Err(EchoError::Config(_))));
    Ok(())
}

#[test]
fn a_large_request_is_refused_before_sign_in() -> Result<(), EchoError> {
    use std::io::{Read, Write};

    let mut echo = EchoServer::builder()
        .with_sqlite_in_memory()
        .allow_plaintext_dev(true)
        .start()?;
    let io_err = |e: std::io::Error| EchoError::Io(e.to_string());
    // Only the length is sent. An accepted one keeps the connection open for the rest.
    let closed_at_once = |len: u32| -> Result<bool, EchoError> {
        let mut peer = std::net::TcpStream::connect(echo.local_addr()).map_err(io_err)?;
        peer.set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(io_err)?;
        peer.write_all(&len.to_be_bytes()).map_err(io_err)?;
        Ok(match peer.read(&mut [0u8; 1]) {
            Ok(n) => n == 0,
            Err(e) => e.kind() == std::io::ErrorKind::ConnectionReset,
        })
    };
    assert!(!closed_at_once(256 * 1024)?);
    assert!(closed_at_once(256 * 1024 + 1)?);
    echo.shutdown();
    Ok(())
}

#[test]
fn echo_restart_with_toml_config_and_sealed_keys_preserves_identities_and_tokens()
-> Result<(), EchoError> {
    use cantus_echo::{EchoConfig, EchoKeyBundle, PasswordPolicyPreset};

    let suffix = u64::from_be_bytes(random_array::<8>()?);
    let tmp = std::env::temp_dir();
    let db_path = tmp.join(format!("cantus_restart_{suffix:016x}.db"));
    let key_path = tmp.join(format!("cantus_restart_{suffix:016x}.keys"));
    let toml_path = tmp.join(format!("cantus_restart_{suffix:016x}.toml"));
    let _db_guard = TempDbGuard(db_path.clone());
    let _key_guard = TempDbGuard(key_path.clone());
    let _toml_guard = TempDbGuard(toml_path.clone());

    let cfg = EchoConfig {
        bind: "127.0.0.1:0".to_owned(),
        db_path: Some(db_path),
        key_file: Some(key_path.clone()),
        io_timeout_secs: 5,
        allow_plaintext_dev: false,
        password_policy: PasswordPolicyPreset::Standard,
        registration_policy: cantus_echo::RegistrationPolicy::InviteOnly,
        ..EchoConfig::default()
    };
    std::fs::write(&toml_path, cfg.to_toml_string()).map_err(|e| EchoError::Io(e.to_string()))?;

    let loaded_cfg = EchoConfig::from_toml_file(&toml_path)?;
    assert_eq!(loaded_cfg, cfg);

    let pass = b"sealed-server-passphrase";
    let t0: u64 = 1_766_100_000_000;

    // Boot #1: creates sealed key file, bootstraps user, mints token.
    let bundle1 = EchoKeyBundle::load_or_create_sealed(&key_path, pass, FAST_ARGON2)?;
    let mut echo1 = EchoServer::builder()
        .with_config(&loaded_cfg)
        .with_key_bundle(bundle1)
        .with_argon2_params(FAST_ARGON2)
        .with_clock(move || t0 + 20)
        .start()?;
    let node_vk_1 = echo1.node_verifying_key();
    let auth_vk_1 = echo1.authority_verifying_key();

    echo1.clef().bootstrap_default_workspace(t0)?;
    let username = Username::parse("persist_carol")?;
    let password = "Persist!Password88#Ok";
    echo1.clef().register_user(
        &RegisterUserRequest {
            opus_id: OpusId::DEFAULT,
            octave_id: OctaveId::DEFAULT,
            username: username.clone(),
            password: password.to_owned(),
            profile: UserProfile::new(&username),
        },
        t0,
    )?;

    let c1 = EchoClient::builder()
        .connect_to(echo1.local_addr())
        .expect_server_key(node_vk_1)
        .connect()?;
    let (p1, ke1) = PendingPasswordLogin::start(password.as_bytes())?;
    let ch1 = c1.begin_password_login(OpusId::DEFAULT, &username, &ke1)?;
    let (proof1, _) = p1.finish_with_floor(&ch1, None, FAST_ARGON2)?;
    let sess1 = c1.finish_password_login(&proof1)?;
    drop(c1);
    let shutdown_handle = echo1.shutdown_handle();
    shutdown_handle.trigger();
    echo1.shutdown();
    assert!(shutdown_handle.is_triggered());

    // Boot #2: reloads the exact same sealed keys (including OPAQUE setup!) & SQLite DB ->
    // pinned keys, prior tokens, AND fresh OPAQUE password logins all stay valid!
    let bundle2 = EchoKeyBundle::load_or_create_sealed(&key_path, pass, FAST_ARGON2)?;
    let mut echo2 = EchoServer::builder()
        .with_config(&loaded_cfg)
        .with_key_bundle(bundle2)
        .with_argon2_params(FAST_ARGON2)
        .with_clock(move || t0 + 50)
        .start()?;
    assert_eq!(echo2.node_verifying_key(), node_vk_1);
    assert_eq!(echo2.authority_verifying_key(), auth_vk_1);
    sess1
        .token
        .verify(&echo2.authority_verifying_key(), t0 + 30)?;

    let c2 = EchoClient::builder()
        .connect_to(echo2.local_addr())
        .expect_server_key(node_vk_1)
        .connect()?;
    assert_eq!(c2.server_info()?.node_verifying_key, node_vk_1);
    let (p2, ke1_2) = PendingPasswordLogin::start(password.as_bytes())?;
    let ch2 = c2.begin_password_login(OpusId::DEFAULT, &username, &ke1_2)?;
    let (proof2, _) = p2.finish_with_floor(&ch2, None, FAST_ARGON2)?;
    let sess2 = c2.finish_password_login(&proof2)?;
    sess2
        .token
        .verify(&echo2.authority_verifying_key(), t0 + 55)?;
    drop(c2);
    echo2.shutdown();
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn live_mode3_remote_blind_registration_and_signed_roster_rpcs() -> Result<(), EchoError> {
    use cantus_clef::{GroupRecord, RosterEventKind, SignedRosterEvent};
    use cantus_tonic::GroupId;

    let t0: u64 = 1_766_000_000_000;
    let mut echo = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_in_memory()
        .with_argon2_params(FAST_ARGON2)
        .with_clock(move || t0 + 30)
        .start()?;
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    echo.clef().bootstrap_default_workspace(t0)?;

    let client = EchoClient::builder()
        .connect_to(echo.local_addr())
        .expect_server_key(echo.node_verifying_key())
        .connect()?;
    let info = client.server_info()?;

    // 1. Client executes 2-step OPAQUE blind registration strictly client-side using a single-use
    //    admin invite token (default InviteOnly rejects uninvited registration)!
    let username = Username::parse("remote_bob")?;
    let mut profile = UserProfile::new(&username);
    profile.set_attribute("email", AttributeValue::Text("bob@remote.local".to_owned()));
    // Uninvited registration MUST be rejected under default InviteOnly!
    assert!(
        enrol(
            &client,
            &RegisterUserRequest {
                opus_id: opus,
                octave_id: octave,
                username: username.clone(),
                password: "Remote!Password99#Valid".to_owned(),
                profile: profile.clone(),
            },
            FAST_ARGON2,
            None,
            t0
        )
        .is_err()
    );
    let invite = echo.issue_registration_invite(opus, octave, 60_000)?;
    // Default MIN_PRODUCTION floor rejects FAST_ARGON2 server params even with a valid invite!
    assert!(
        enrol(
            &client,
            &RegisterUserRequest {
                opus_id: opus,
                octave_id: octave,
                username: username.clone(),
                password: "Remote!Password99#Valid".to_owned(),
                profile: profile.clone(),
            },
            Argon2Params::MIN_PRODUCTION,
            Some(invite),
            t0
        )
        .is_err()
    );
    let registered = enrol(
        &client,
        &RegisterUserRequest {
            opus_id: opus,
            octave_id: octave,
            username,
            password: "Remote!Password99#Valid".to_owned(),
            profile,
        },
        FAST_ARGON2,
        Some(invite),
        t0,
    )?;
    // Replaying the single-use invite token MUST fail!
    assert!(
        enrol(
            &client,
            &RegisterUserRequest {
                opus_id: opus,
                octave_id: octave,
                username: Username::parse("replay_bob")?,
                password: "Remote!Password99#Valid".to_owned(),
                profile: UserProfile::new(&Username::parse("replay_bob")?),
            },
            FAST_ARGON2,
            Some(invite),
            t0 + 1
        )
        .is_err()
    );

    // 2. Authenticate Bob via OPAQUE.
    let (bob_pending, bob_ke1) = PendingPasswordLogin::start(b"Remote!Password99#Valid")?;
    let bob_ch = client.begin_password_login(opus, &Username::parse("remote_bob")?, &bob_ke1)?;
    let (bob_proof, _) = bob_pending.finish_with_floor(&bob_ch, None, FAST_ARGON2)?;
    let bob_sess = client.finish_password_login(&bob_proof)?;

    bob_sess
        .token
        .verify(&info.authority_verifying_key, t0 + 35)?;

    // 3. Remote Admin-signed Group Creation & Roster Fetch over encrypted TCP!
    let group_id = GroupId::from_bytes(random_array::<16>()?);
    let group_rec = GroupRecord {
        group_id,
        opus_id: opus,
        octave_id: octave,
        admin_verifying_key: registered.signing_keypair.verifying_key(),
        current_epoch: 1,
        encrypted_metadata: b"enc-family-group".to_vec(),
        created_at_ms: t0 + 50,
    };
    let ev1 = SignedRosterEvent::create_signed(
        group_id,
        opus,
        octave,
        1,
        [0u8; 32],
        registered.user_id,
        t0 + 50,
        RosterEventKind::GroupCreated {
            initial_epoch: 1,
            grants: Vec::new(),
        },
        &registered.signing_keypair,
    )?;
    client.commit_group_create(&group_rec, &ev1)?;

    // Forged event signed by a rogue key must be rejected by the echo!
    let rogue_kp = SigningKeyPair::generate()?;
    let forged = SignedRosterEvent::create_signed(
        group_id,
        opus,
        octave,
        2,
        ev1.event_hash()?,
        registered.user_id,
        t0 + 60,
        RosterEventKind::MemberRevokedAndRotated {
            revoked_user_id: registered.user_id,
            new_epoch: 2,
            grants: Vec::new(),
        },
        &rogue_kp,
    )?;
    assert!(client.commit_roster_update(group_id, &forged).is_err());

    // Client pulls full roster over TCP via verified-by-default `list_group_roster` pinning admin key & hash!
    let (fetched, verified) = client.list_group_roster(
        group_id,
        &registered.signing_keypair.verifying_key(),
        1,
        Some(ev1.event_hash()?),
    )?;
    assert_eq!(fetched.len(), 1);
    assert_eq!(verified.current_epoch, 1);
    assert_eq!(verified.head_seq, 1);
    // Wrong pinned head hash MUST fail closed!
    assert!(
        client
            .list_group_roster(
                group_id,
                &registered.signing_keypair.verifying_key(),
                1,
                Some([0xff; 32]),
            )
            .is_err()
    );

    drop(client);
    echo.shutdown();
    Ok(())
}

#[test]
fn live_watch_octave_wakes_immediately_on_op_push_presence_and_times_out_cleanly()
-> Result<(), EchoError> {
    use std::thread;
    use std::time::{Duration, Instant};

    let mut echo = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_argon2_params(FAST_ARGON2)
        .start()?;
    let addr = echo.local_addr();
    let node_vk = echo.node_verifying_key();
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_766_800_000_000;
    let key = EpochKey::generate(1)?;
    echo.clef().bootstrap_default_workspace(t0)?;
    let watcher_user = Username::parse("watcher_user")?;
    echo.clef().register_user(
        &RegisterUserRequest::new(watcher_user.clone(), "Watcher!Pass99#Ok"),
        t0,
    )?;

    // 1. Watching with no incoming activity returns `timed_out: true` (after authenticating session).
    let watcher_client = EchoClient::builder()
        .connect_to(addr)
        .expect_server_key(node_vk)
        .connect()?;
    let (wp, wke1) = PendingPasswordLogin::start(b"Watcher!Pass99#Ok")?;
    let wch = watcher_client.begin_password_login(opus, &watcher_user, &wke1)?;
    let (wproof, _) = wp.finish_with_floor(&wch, None, FAST_ARGON2)?;
    let wsess = watcher_client.finish_password_login(&wproof)?;
    let idle = watcher_client.watch_octave(opus, octave, 0, 0, Duration::from_millis(60))?;
    assert!(idle.timed_out);
    assert!(!idle.has_new_ops);

    // 2. Start blocking `watch_octave` on a background thread, then push an encrypted op from Peer A.
    let started = Instant::now();
    let watcher_handle = thread::spawn(move || {
        watcher_client.watch_octave(opus, octave, 0, 0, Duration::from_secs(5))
    });

    thread::sleep(Duration::from_millis(40));
    let pusher_client = EchoClient::builder()
        .connect_to(addr)
        .expect_server_key(node_vk)
        .connect()?;
    pusher_client.authenticate_session(&wsess.token)?;
    let mut eng_a = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([1; 16]),
        t0,
    );
    eng_a.set_field(
        RecordId::from_bytes([0xde; 16]),
        "tasks",
        "title",
        FieldValue::Text("Instant push wake-up".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 10,
    )?;
    let _ = eng_a.sync_with(&pusher_client, "echo", &key, t0 + 20)?;

    let wake_ev = watcher_handle
        .join()
        .map_err(|_| EchoError::Io("watcher thread panicked".to_owned()))??;
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(wake_ev.has_new_ops);
    assert!(!wake_ev.timed_out);
    assert!(wake_ev.latest_op_seq >= 1);

    // 3. Presence broadcast also wakes a watcher cleanly!
    let dev_a = DeviceId::from_bytes([1; 16]);
    let dev_b = DeviceId::from_bytes([2; 16]);
    pusher_client.register_presence_peer(opus, octave, dev_a)?;
    pusher_client.register_presence_peer(opus, octave, dev_b)?;
    eng_a.publish_presence(
        &pusher_client,
        &PresenceUpdate {
            opus_id: opus,
            octave_id: octave,
            user_id: cantus_tonic::UserId::from_bytes([0x11; 16]),
            device_id: dev_a,
            record_id: RecordId::from_bytes([0xde; 16]),
            field_name: "title".to_owned(),
            cursor_anchor: cantus_cadence::CursorAnchor { after: None },
            selection_end: None,
            typing: true,
            updated_at_ms: t0 + 30,
        },
        &key,
    )?;

    let pres_ev = pusher_client.watch_octave(
        opus,
        octave,
        wake_ev.latest_op_seq,
        0,
        Duration::from_millis(500),
    )?;
    assert!(pres_ev.has_new_presence);
    assert!(!pres_ev.timed_out);

    drop(pusher_client);
    echo.shutdown();
    Ok(())
}

#[test]
fn live_echo_watcher_delivers_non_blocking_push_events_and_stops_cleanly() -> Result<(), EchoError>
{
    use std::sync::mpsc;

    let mut echo = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_argon2_params(FAST_ARGON2)
        .start()?;
    let addr = echo.local_addr();
    let node_vk = echo.node_verifying_key();
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_766_900_000_000;
    let key = EpochKey::generate(1)?;
    echo.clef().bootstrap_default_workspace(t0)?;
    let push_user = Username::parse("push_user")?;
    echo.clef().register_user(
        &RegisterUserRequest::new(push_user.clone(), "Push!User99#Ok"),
        t0,
    )?;

    // Spawn a non-blocking background push watcher on its own authenticated encrypted TCP connection.
    let watcher_client = EchoClient::builder()
        .connect_to(addr)
        .expect_server_key(node_vk)
        .connect()?;
    let (pp, pke1) = PendingPasswordLogin::start(b"Push!User99#Ok")?;
    let pch = watcher_client.begin_password_login(opus, &push_user, &pke1)?;
    let (pproof, _) = pp.finish_with_floor(&pch, None, FAST_ARGON2)?;
    let psess = watcher_client.finish_password_login(&pproof)?;
    let (ev_tx, ev_rx) = mpsc::channel();
    let mut watcher =
        watcher_client.spawn_watcher(opus, octave, 0, Duration::from_millis(40), move |ev| {
            let _ = ev_tx.send(ev);
        });

    // Push two encrypted ops from a peer and confirm non-blocking callback delivery.
    let pusher = EchoClient::builder()
        .connect_to(addr)
        .expect_server_key(node_vk)
        .connect()?;
    pusher.authenticate_session(&psess.token)?;
    let mut eng = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([9; 16]),
        t0,
    );

    let rec_id = RecordId::from_bytes([0xee; 16]);
    eng.set_field(
        rec_id,
        "notes",
        "title",
        FieldValue::Text("First pushed note".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 10,
    )?;
    let _ = eng.sync_with(&pusher, "echo", &key, t0 + 20)?;

    let ev1 = ev_rx
        .recv_timeout(Duration::from_secs(3))
        .map_err(|_| EchoError::Io("watcher did not receive first push event".to_owned()))?;
    assert!(ev1.has_new_ops);
    assert!(ev1.latest_op_seq >= 1);

    eng.set_field(
        rec_id,
        "notes",
        "title",
        FieldValue::Text("Second pushed note".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 30,
    )?;
    let _ = eng.sync_with(&pusher, "echo", &key, t0 + 40)?;

    let ev2 = ev_rx
        .recv_timeout(Duration::from_secs(3))
        .map_err(|_| EchoError::Io("watcher did not receive second push event".to_owned()))?;
    assert!(ev2.has_new_ops);
    assert!(ev2.latest_op_seq > ev1.latest_op_seq);

    watcher.stop();
    drop(pusher);
    echo.shutdown();
    Ok(())
}

#[test]
fn echo_client_requires_pinned_key_by_default() -> Result<(), EchoError> {
    let mut echo = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_in_memory()
        .with_argon2_params(FAST_ARGON2)
        .start()?;
    let t0: u64 = 1_767_200_000_000;
    echo.clef().bootstrap_default_workspace(t0)?;

    // 1. Unpinned FermataChannel connect MUST fail closed!
    let unpinned = EchoClient::builder()
        .connect_to(echo.local_addr())
        .connect();
    assert!(matches!(unpinned, Err(EchoError::Config(_))));

    // Explicit TOFU opt-in connects and exposes the server's verifying key for pinning.
    let tofu_client = EchoClient::builder()
        .connect_to(echo.local_addr())
        .allow_unpinned_tofu(true)
        .connect()?;
    assert_eq!(
        tofu_client.server_verifying_key(),
        Some(echo.node_verifying_key())
    );
    drop(tofu_client);

    echo.shutdown();
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn echo_enforces_rpc_session_authz_cross_octave_isolation_and_revocation() -> Result<(), EchoError>
{
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use cantus_cadence::SyncTransport;
    use cantus_clef::{GroupRecord, RosterEventKind, SignedRosterEvent};
    use cantus_tonic::GroupId;

    let t0: u64 = 1_767_300_000_000;
    let clock = Arc::new(AtomicU64::new(t0 + 20));
    let clock_reader = Arc::clone(&clock);
    let auth_kp = SigningKeyPair::generate()?;
    let auth_kp_clone = SigningKeyPair::from_seed(cantus_tonic::SecretBytes::from_vec(
        auth_kp.seed_bytes().to_vec(),
    ))?;
    let mut echo = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_in_memory()
        .with_authority_keys(auth_kp, EpochKey::generate(1)?)
        .with_argon2_params(FAST_ARGON2)
        .with_clock(move || clock_reader.load(Ordering::Acquire))
        .start()?;
    echo.clef().bootstrap_default_workspace(t0)?;
    let opus_a = OpusId::DEFAULT;
    let octave_a = OctaveId::DEFAULT;
    let opus_b = echo.clef().create_opus(b"second-org".to_vec(), t0)?.opus_id;
    let octave_b = echo
        .clef()
        .create_octave(opus_b, None, b"second-branch".to_vec(), t0)?
        .octave_id;

    let alice_name = Username::parse("authz_alice")?;
    let alice = echo.clef().register_user(
        &RegisterUserRequest {
            opus_id: opus_a,
            octave_id: octave_a,
            username: alice_name.clone(),
            password: "Authz!Alice99#Ok".to_owned(),
            profile: UserProfile::new(&alice_name),
        },
        t0,
    )?;

    // 1. Unauthenticated connection is rejected on Sync, WatchOctave, RegisterPresencePeer, and Roster RPCs!
    let unauth = EchoClient::builder()
        .connect_to(echo.local_addr())
        .expect_server_key(echo.node_verifying_key())
        .connect()?;
    assert!(unauth.pull_ops(opus_a, octave_a, 0, 10).is_err());
    assert!(
        unauth
            .watch_octave(opus_a, octave_a, 0, 0, Duration::from_millis(50))
            .is_err()
    );
    assert!(
        unauth
            .register_presence_peer(opus_a, octave_a, DeviceId::from_bytes([1; 16]))
            .is_err()
    );

    let grp_id = GroupId::from_bytes(random_array::<16>()?);
    let grp = GroupRecord {
        group_id: grp_id,
        opus_id: opus_a,
        octave_id: octave_a,
        admin_verifying_key: alice.signing_keypair.verifying_key(),
        current_epoch: 1,
        encrypted_metadata: b"enc-meta".to_vec(),
        created_at_ms: t0,
    };
    let ev1 = SignedRosterEvent::create_signed(
        grp_id,
        opus_a,
        octave_a,
        1,
        [0u8; 32],
        alice.user_id,
        t0,
        RosterEventKind::GroupCreated {
            initial_epoch: 1,
            grants: Vec::new(),
        },
        &alice.signing_keypair,
    )?;
    assert!(unauth.commit_group_create(&grp, &ev1).is_err());

    // 2. Authenticate Alice on (opus_a, octave_a) -> own Octave succeeds, cross-Opus/Octave fails!
    let (pa, ke1) = PendingPasswordLogin::start(b"Authz!Alice99#Ok")?;
    let ch = unauth.begin_password_login(opus_a, &alice_name, &ke1)?;
    let (proof, _) = pa.finish_with_floor(&ch, None, FAST_ARGON2)?;
    let sess = unauth.finish_password_login(&proof)?;

    assert!(unauth.pull_ops(opus_a, octave_a, 0, 10).is_ok());
    unauth.commit_group_create(&grp, &ev1)?;
    let (roster_events, roster_state) = unauth.list_group_roster(
        grp_id,
        &alice.signing_keypair.verifying_key(),
        1,
        Some(ev1.event_hash()?),
    )?;
    assert_eq!(roster_events.len(), 1);
    assert_eq!(roster_state.head_seq, 1);

    // Tokens issued by `cantus-echo` carry the explicit `"cantus-echo"` audience claim!
    assert_eq!(sess.token.claims.audience.as_deref(), Some("cantus-echo"));
    // Validly signed tokens with a different or missing audience MUST be rejected by AuthenticateSession!
    let mut other_aud_claims = sess.token.claims.clone();
    other_aud_claims.audience = Some("other-service".to_owned());
    let other_aud_token = cantus_clef::IdentityToken::sign(other_aud_claims, &auth_kp_clone)?;
    let mut no_aud_claims = sess.token.claims.clone();
    no_aud_claims.audience = None;
    let no_aud_token = cantus_clef::IdentityToken::sign(no_aud_claims, &auth_kp_clone)?;
    let aud_probe = EchoClient::builder()
        .connect_to(echo.local_addr())
        .expect_server_key(echo.node_verifying_key())
        .connect()?;
    assert!(aud_probe.authenticate_session(&other_aud_token).is_err());
    assert!(aud_probe.authenticate_session(&no_aud_token).is_err());
    drop(aud_probe);

    // Cross-tenant (opus_b, octave_b) MUST be rejected!
    assert!(unauth.pull_ops(opus_b, octave_b, 0, 10).is_err());
    assert!(
        unauth
            .watch_octave(opus_b, octave_b, 0, 0, Duration::from_millis(50))
            .is_err()
    );
    assert!(
        unauth
            .register_presence_peer(opus_b, octave_b, DeviceId::from_bytes([1; 16]))
            .is_err()
    );

    // 3. Server-side clock expiry MUST block further RPCs on an ALREADY-OPEN connection!
    clock.store(t0 + 4_000_000, Ordering::Release);
    assert!(unauth.pull_ops(opus_a, octave_a, 0, 10).is_err());
    clock.store(t0 + 50, Ordering::Release);
    assert!(unauth.pull_ops(opus_a, octave_a, 0, 10).is_ok());

    // 4. Revoking Alice's sessions immediately blocks further RPCs on her ALREADY-OPEN connection!
    echo.clef().revoke_user_sessions(alice.user_id, t0 + 100)?;
    assert!(unauth.pull_ops(opus_a, octave_a, 0, 10).is_err());
    assert!(
        unauth
            .list_group_roster(grp_id, &alice.signing_keypair.verifying_key(), 1, None)
            .is_err()
    );

    drop(unauth);
    echo.shutdown();
    Ok(())
}

#[test]
fn echo_shred_record_sync_purges_historical_ciphertexts_from_sqlite_relay() -> Result<(), EchoError>
{
    use cantus_cadence::{OpId, SyncTransport};

    let mut echo = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_in_memory()
        .with_argon2_params(FAST_ARGON2)
        .start()?;
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_767_400_000_000;
    echo.clef().bootstrap_default_workspace(t0)?;

    let username = Username::parse("shred_user")?;
    echo.clef().register_user(
        &RegisterUserRequest::new(username.clone(), "Shred!Pass99#Ok"),
        t0,
    )?;

    let client = EchoClient::builder()
        .connect_to(echo.local_addr())
        .expect_server_key(echo.node_verifying_key())
        .connect()?;
    let (p, ke1) = PendingPasswordLogin::start(b"Shred!Pass99#Ok")?;
    let ch = client.begin_password_login(opus, &username, &ke1)?;
    let (proof, _) = p.finish_with_floor(&ch, None, FAST_ARGON2)?;
    let _sess = client.finish_password_login(&proof)?;

    let key = EpochKey::generate(1)?;
    let rec_id = RecordId::from_bytes([0xcc; 16]);
    let mut dev_a = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([1; 16]),
        t0,
    );
    let mut dev_b = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([2; 16]),
        t0,
    );

    dev_a.set_field(
        rec_id,
        "secrets",
        "body",
        FieldValue::Text("secret draft 1".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 10,
    )?;
    dev_a.set_field(
        rec_id,
        "secrets",
        "body",
        FieldValue::Text("secret draft 2".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 20,
    )?;
    dev_a.sync_with(&client, "echo", &key, t0 + 30)?;
    assert_eq!(client.pull_ops(opus, octave, 0, 100)?.len(), 2);

    // Passing a nonexistent keep_op_id MUST fail closed without deleting ANY historical ops!
    assert!(
        client
            .purge_record_ops(opus, octave, rec_id, OpId::from_bytes([0xee; 16]))
            .is_err()
    );
    assert_eq!(client.pull_ops(opus, octave, 0, 100)?.len(), 2);

    // Shred on Device A and sync -> echo SQLite deletes both prior ciphertext rows and retains
    // ONLY the permanent ShredRecord tombstone!
    dev_a.shred_record(rec_id, "secrets", &key, t0 + 40)?;
    dev_a.sync_with(&client, "echo", &key, t0 + 50)?;
    let remaining = client.pull_ops(opus, octave, 0, 100)?;
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].record_id, rec_id);

    // Offline Device B syncs later and learns `rec_id` is permanently shredded!
    dev_b.sync_with(&client, "echo", &key, t0 + 60)?;
    assert!(
        dev_b
            .get_record(rec_id, &key)?
            .is_some_and(|r| r.is_shredded())
    );

    drop(client);
    echo.shutdown();
    Ok(())
}

#[test]
fn echo_budgets_unauthenticated_login_begins_per_peer_for_password_and_passkey()
-> Result<(), EchoError> {
    let mut echo = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_in_memory()
        .with_argon2_params(FAST_ARGON2)
        .with_passkey_domain("example.test")
        .start()?;
    let opus = OpusId::DEFAULT;
    let t0: u64 = 1_767_500_000_000;
    echo.clef().bootstrap_default_workspace(t0)?;

    let username = Username::parse("budget_user")?;
    let user = echo.clef().register_user(
        &RegisterUserRequest::new(username.clone(), "Budget!Pass99#Ok"),
        t0,
    )?;
    let connect = || {
        EchoClient::builder()
            .connect_to(echo.local_addr())
            .expect_server_key(echo.node_verifying_key())
            .connect()
    };
    let victim = connect()?;
    let flooder = connect()?;

    // The legitimate login is in flight (begin 1 of this peer's budget of 60)...
    let (pending, ke1) = PendingPasswordLogin::start(b"Budget!Pass99#Ok")?;
    let ch = victim.begin_password_login(opus, &username, &ke1)?;

    // ...while the same peer address spends the rest of the budget on unauthenticated begins,
    // both password (for an unknown account) and Passkey. (A flood for the SAME account from the
    // SAME peer address shares the victim's per-(user, peer) challenge slots by design.)
    let ghost = Username::parse("budget_ghost")?;
    for i in 0..59u32 {
        if i % 2 == 0 {
            let (_p, flood_ke1) = PendingPasswordLogin::start(b"irrelevant")?;
            flooder.begin_password_login(opus, &ghost, &flood_ke1)?;
        } else {
            flooder.begin_passkey_login()?;
        }
    }
    let (_p, flood_ke1) = PendingPasswordLogin::start(b"irrelevant")?;
    assert!(matches!(
        flooder.begin_password_login(opus, &ghost, &flood_ke1),
        Err(EchoError::Protocol(msg)) if msg.contains("too many")
    ));
    assert!(matches!(
        flooder.begin_passkey_login(),
        Err(EchoError::Protocol(msg)) if msg.contains("too many")
    ));

    // The in-flight challenge was neither evicted nor blocked by the flood.
    let (proof, _) = pending.finish_with_floor(&ch, None, FAST_ARGON2)?;
    let sess = victim.finish_password_login(&proof)?;
    assert_eq!(sess.token.claims.user_id, user.user_id);

    drop(victim);
    drop(flooder);
    echo.shutdown();
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn echo_enforces_open_isolated_opus_shred_anchor_purge_and_write_once_blobs()
-> Result<(), EchoError> {
    use cantus_cadence::SyncTransport;
    use cantus_clef::ClefStore;

    let mut echo = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_in_memory()
        .with_argon2_params(FAST_ARGON2)
        .with_registration_policy(cantus_echo::RegistrationPolicy::OpenIsolatedOpus)
        .start()?;

    let client = EchoClient::builder()
        .connect_to(echo.local_addr())
        .expect_server_key(echo.node_verifying_key())
        .connect()?;

    let opus_a = OpusId::from_bytes([0x91; 16]);
    let oct_a = OctaveId::from_bytes([0x92; 16]);
    let t0: u64 = 1_769_000_000_000;
    let alice_name = Username::parse("iso_alice")?;
    let alice_pw = "Isolated!Opus99#Ok";

    // 1. OpenIsolatedOpus allows creating a brand-new Opus + founding user.
    let _reg = enrol(
        &client,
        &RegisterUserRequest {
            opus_id: opus_a,
            octave_id: oct_a,
            username: alice_name.clone(),
            password: alice_pw.to_owned(),
            profile: UserProfile::new(&alice_name),
        },
        FAST_ARGON2,
        None,
        t0,
    )?;

    // 2. A stranger CANNOT join `opus_a` without an invite or authenticated session!
    let stranger_name = Username::parse("stranger_bob")?;
    assert!(
        enrol(
            &client,
            &RegisterUserRequest {
                opus_id: opus_a,
                octave_id: oct_a,
                username: stranger_name.clone(),
                password: "Stranger!Pass99#Ok".to_owned(),
                profile: UserProfile::new(&stranger_name),
            },
            FAST_ARGON2,
            None,
            t0 + 10
        )
        .is_err()
    );

    // 3. Authenticate Alice, push a normal op, and verify PurgeRecordOps REJECTS a non-shred anchor!
    let (pending, ke1) = PendingPasswordLogin::start(alice_pw.as_bytes())?;
    let ch = client.begin_password_login(opus_a, &alice_name, &ke1)?;
    let (proof, _) = pending.finish_with_floor(&ch, None, FAST_ARGON2)?;
    let _sess = client.finish_password_login(&proof)?;

    // Being a logged-in member is not an invitation: Alice cannot add users to her Octave.
    let carol_name = Username::parse("member_carol")?;
    assert!(
        enrol(
            &client,
            &RegisterUserRequest {
                opus_id: opus_a,
                octave_id: oct_a,
                username: carol_name.clone(),
                password: "Member!Carol99#Ok".to_owned(),
                profile: UserProfile::new(&carol_name),
            },
            FAST_ARGON2,
            None,
            t0 + 15
        )
        .is_err()
    );
    assert!(
        echo.clef()
            .store()
            .find_user_by_lookup_hash(opus_a, &carol_name.lookup_hash(opus_a))?
            .is_none()
    );

    let key = EpochKey::generate(1)?;
    let mut eng = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus_a,
        oct_a,
        DeviceId::from_bytes([0x93; 16]),
        t0 + 20,
    );
    let rec = RecordId::from_bytes([0x94; 16]);
    let normal_env = eng.set_field(
        rec,
        "notes",
        "title",
        FieldValue::Text("keep me".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 30,
    )?;
    eng.sync_with(&client, "echo", &key, t0 + 40)?;
    assert!(
        client
            .purge_record_ops(opus_a, oct_a, rec, normal_env.op_id)
            .is_err()
    );

    // 4. Content-addressed blob chunks: the relay stores a chunk only under the hash of its
    //    bytes, so nothing else can be planted under (or over) an existing chunk_hash.
    let chunk_hash = cantus_fermata::blake3_hash(b"original-ciphertext");
    let first_chunk = cantus_cadence::EncryptedBlobChunk {
        chunk_hash,
        opus_id: opus_a,
        octave_id: oct_a,
        fermata_envelope: b"original-ciphertext".to_vec(),
    };
    let overwrite_chunk = cantus_cadence::EncryptedBlobChunk {
        chunk_hash,
        opus_id: opus_a,
        octave_id: oct_a,
        fermata_envelope: b"forged-overwrite".to_vec(),
    };
    let planted_chunk = cantus_cadence::EncryptedBlobChunk {
        chunk_hash: [0xABu8; 32],
        opus_id: opus_a,
        octave_id: oct_a,
        fermata_envelope: b"junk-under-a-chosen-hash".to_vec(),
    };
    assert!(client.put_blob_chunk(&planted_chunk).is_err());
    assert!(
        client
            .fetch_blob_chunk(opus_a, oct_a, &[0xABu8; 32])?
            .is_none()
    );
    client.put_blob_chunk(&first_chunk)?;
    client.put_blob_chunk(&first_chunk)?;
    assert!(client.put_blob_chunk(&overwrite_chunk).is_err());
    let fetched = client
        .fetch_blob_chunk(opus_a, oct_a, &chunk_hash)?
        .ok_or_else(|| EchoError::Protocol("missing blob chunk".to_owned()))?;
    assert_eq!(fetched.fermata_envelope, b"original-ciphertext");

    drop(client);
    echo.shutdown();
    Ok(())
}

fn connect(echo: &EchoServer) -> Result<EchoClient, EchoError> {
    EchoClient::builder()
        .connect_to(echo.local_addr())
        .expect_server_key(echo.node_verifying_key())
        .connect()
}

fn register_via(
    client: &EchoClient,
    opus: OpusId,
    octave: OctaveId,
    name: &str,
    password: &str,
    invite: Option<[u8; 32]>,
    now_ms: u64,
) -> Result<EnrolledUser, EchoError> {
    let username = Username::parse(name)?;
    enrol(
        client,
        &RegisterUserRequest {
            opus_id: opus,
            octave_id: octave,
            username: username.clone(),
            password: password.to_owned(),
            profile: UserProfile::new(&username),
        },
        FAST_ARGON2,
        invite,
        now_ms,
    )
}

fn login_via(
    client: &EchoClient,
    opus: OpusId,
    name: &str,
    password: &str,
) -> Result<cantus_clef::AuthenticatedSession, EchoError> {
    let (pending, ke1) = PendingPasswordLogin::start(password.as_bytes())?;
    let ch = client.begin_password_login(opus, &Username::parse(name)?, &ke1)?;
    let (proof, _) = pending.finish_with_floor(&ch, None, FAST_ARGON2)?;
    client.finish_password_login(&proof)
}

#[test]
fn open_registration_cannot_touch_an_existing_octave_and_begin_persists_nothing()
-> Result<(), EchoError> {
    use cantus_clef::ClefStore;
    use cantus_fermata::HybridKeyPair;

    let mut echo = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_in_memory()
        .with_argon2_params(FAST_ARGON2)
        .with_registration_policy(cantus_echo::RegistrationPolicy::OpenIsolatedOpus)
        .start()?;
    let t0: u64 = 1_770_100_000_000;
    let clef = echo.clef();
    let escrow = HybridKeyPair::generate()?;
    let victim_opus = clef.create_opus(Vec::new(), t0)?;
    let victim_octave = clef.create_octave(
        victim_opus.opus_id,
        Some(escrow.public_key().clone()),
        b"victim-metadata".to_vec(),
        t0,
    )?;

    // An unauthenticated stranger names a fresh random Opus but the victim's Octave.
    let client = connect(&echo)?;
    let attacker_opus = OpusId::from_bytes(random_array::<16>()?);
    assert!(
        register_via(
            &client,
            attacker_opus,
            victim_octave.octave_id,
            "octave_thief",
            "Octave!Thief99#Ok",
            None,
            t0 + 1,
        )
        .is_err()
    );
    let stored = clef
        .store()
        .get_octave(victim_octave.octave_id)?
        .ok_or_else(|| EchoError::Protocol("victim octave vanished".to_owned()))?;
    assert_eq!(stored.opus_id, victim_opus.opus_id);
    assert_eq!(stored.escrow_public_key, victim_octave.escrow_public_key);
    assert_eq!(stored.encrypted_metadata, b"victim-metadata".to_vec());
    assert!(clef.store().get_opus(attacker_opus)?.is_none());

    // A legitimate begin for a brand-new Opus writes no rows; they appear when it commits.
    let new_opus = OpusId::from_bytes(random_array::<16>()?);
    let new_octave = OctaveId::from_bytes(random_array::<16>()?);
    let username = Username::parse("open_founder")?;
    let req = RegisterUserRequest {
        opus_id: new_opus,
        octave_id: new_octave,
        username: username.clone(),
        password: "Open!Founder99#Ok".to_owned(),
        profile: UserProfile::new(&username),
    };
    let empty_before_commit = || {
        assert_eq!(clef.store().get_opus(new_opus), Ok(None));
        assert_eq!(clef.store().get_octave(new_octave), Ok(None));
    };
    client.enrol_account(
        &req,
        &NewPassword {
            policy: &cantus_clef::PasswordPolicy::standard(),
            min_argon2: FAST_ARGON2,
        },
        None,
        t0 + 2,
        &mut MemoryKit {
            saved: Vec::new(),
            before_save: &empty_before_commit,
        },
    )?;
    assert!(clef.store().get_opus(new_opus)?.is_some());
    assert!(clef.store().get_octave(new_octave)?.is_some());

    drop(client);
    echo.shutdown();
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn invites_persist_bootstrap_a_workspace_survive_failed_attempts_and_hide_usernames()
-> Result<(), EchoError> {
    use cantus_clef::{ClefStore, SqliteClefStore};
    use cantus_echo::EchoRelayStore;

    let db_path = std::env::temp_dir().join(format!(
        "cantus_echo_invites_{}_{}.db",
        std::process::id(),
        u64::from_be_bytes(random_array::<8>()?)
    ));
    let _guard = TempDbGuard(db_path.clone());
    let opus = OpusId::from_bytes(random_array::<16>()?);
    let octave = OctaveId::from_bytes(random_array::<16>()?);
    let t0: u64 = 1_770_200_000_000;

    // Invites are minted before a restart and by a second process sharing the database file
    // (what `cantus-echo mint-invite` does); the workspace does not exist yet.
    let mut first = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_file(db_path.clone())
        .with_argon2_params(FAST_ARGON2)
        .with_clock(move || t0)
        .start()?;
    let founder_invite = first.issue_registration_invite(opus, octave, 600_000)?;
    let expired_invite = first.issue_registration_invite(opus, octave, 1_000)?;
    first.shutdown();
    drop(first);

    let mut echo = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_file(db_path.clone())
        .with_argon2_params(FAST_ARGON2)
        .with_clock(move || t0 + 5_000)
        .start()?;
    let cli_conn = EchoRelayStore::open_file_connection(&db_path)?;
    let cli_relay = EchoRelayStore::attach(&SqliteClefStore::from_shared(cli_conn)?)?;
    let second_invite = cli_relay.mint_registration_invite(opus, octave, t0 + 5_000, 600_000)?;
    drop(cli_relay);

    let client = connect(&echo)?;
    assert!(
        register_via(
            &client,
            opus,
            octave,
            "late",
            "Late!Comer99#Okay",
            Some(expired_invite),
            t0
        )
        .is_err()
    );
    assert!(echo.clef().store().get_opus(opus)?.is_none());

    // The first invite founds the Opus and Octave together with its user.
    let founder_pw = "Invite!Founder99#Ok";
    register_via(
        &client,
        opus,
        octave,
        "inv_founder",
        founder_pw,
        Some(founder_invite),
        t0,
    )?;
    assert!(echo.clef().store().get_octave(octave)?.is_some());
    assert!(
        register_via(
            &client,
            opus,
            octave,
            "replay",
            "Replay!Invite99#Ok",
            Some(founder_invite),
            t0
        )
        .is_err()
    );

    // A taken username looks like any other begin, fails only at finish with a generic
    // error, and does not burn the invite: the same invite then registers a free name.
    let taken = Username::parse("inv_founder")?;
    let taken_req = RegisterUserRequest {
        opus_id: opus,
        octave_id: octave,
        username: taken.clone(),
        password: "Second!Founder99#Ok".to_owned(),
        profile: UserProfile::new(&taken),
    };
    let err = enrol(&client, &taken_req, FAST_ARGON2, Some(second_invite), t0)
        .err()
        .map_or_else(String::new, |e| e.to_string());
    assert!(err.contains("registration could not be completed"), "{err}");
    assert!(!err.contains("exists"), "{err}");
    register_via(
        &client,
        opus,
        octave,
        "inv_second",
        "Second!Member99#Ok",
        Some(second_invite),
        t0,
    )?;
    login_via(&client, opus, "inv_second", "Second!Member99#Ok")?;

    drop(client);
    echo.shutdown();
    Ok(())
}

#[test]
fn slow_or_oversized_peers_are_cut_off_and_idle_connections_close() -> Result<(), EchoError> {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Instant;

    let mut echo = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_in_memory()
        .with_argon2_params(FAST_ARGON2)
        .with_io_timeout(Duration::from_secs(5))
        .with_handshake_timeout(Duration::from_millis(600))
        .with_idle_timeout(Duration::from_millis(700))
        .start()?;
    let io_err = |e: std::io::Error| EchoError::Io(e.to_string());
    // `true` once the server has closed the connection (EOF or reset) within `wait`.
    let closed_within = |stream: &mut TcpStream, wait: Duration| -> Result<bool, EchoError> {
        stream.set_read_timeout(Some(wait)).map_err(io_err)?;
        let mut buf = [0u8; 16];
        Ok(match stream.read(&mut buf) {
            Ok(n) => n == 0,
            Err(e) => !matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ),
        })
    };

    // One byte every 150 ms keeps resetting a per-read timeout, but not the handshake deadline.
    let mut trickle = TcpStream::connect(echo.local_addr()).map_err(io_err)?;
    let started = Instant::now();
    let mut cut_off = false;
    while started.elapsed() < Duration::from_secs(4) {
        if trickle.write_all(&[0u8]).is_err()
            || closed_within(&mut trickle, Duration::from_millis(150))?
        {
            cut_off = true;
            break;
        }
    }
    assert!(cut_off, "trickling peer still connected after 4s");
    assert!(started.elapsed() < Duration::from_secs(3));

    // A pre-handshake length prefix above the handshake cap is refused at once.
    let mut greedy = TcpStream::connect(echo.local_addr()).map_err(io_err)?;
    greedy
        .write_all(&(8u32 * 1024 * 1024).to_be_bytes())
        .map_err(io_err)?;
    assert!(closed_within(&mut greedy, Duration::from_millis(400))?);

    // After the handshake, a connection that completes no request is closed at the idle timeout.
    let client = connect(&echo)?;
    client.server_info()?;
    std::thread::sleep(Duration::from_millis(1_500));
    assert!(client.server_info().is_err());

    // The listener is unaffected and still serves new connections.
    assert!(!echo.accept_loop_finished());
    connect(&echo)?.server_info()?;
    echo.shutdown();
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn accounts_in_one_octave_cannot_read_or_change_each_others_relay_data() -> Result<(), EchoError> {
    use cantus_cadence::{
        EncryptedBlobChunk, EncryptedOpEnvelope, EncryptedPresenceFrame, OpId, SyncTransport,
    };

    let mut echo = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_in_memory()
        .with_argon2_params(FAST_ARGON2)
        .start()?;
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_770_300_000_000;
    echo.clef().bootstrap_default_workspace(t0)?;
    for (name, pw) in [
        ("apart_alice", "Apart!Alice99#Ok"),
        ("apart_bob", "Apart!Bobby88#Ok"),
    ] {
        echo.clef()
            .register_user(&RegisterUserRequest::new(Username::parse(name)?, pw), t0)?;
    }
    let alice = connect(&echo)?;
    login_via(&alice, opus, "apart_alice", "Apart!Alice99#Ok")?;
    let bob = connect(&echo)?;
    login_via(&bob, opus, "apart_bob", "Apart!Bobby88#Ok")?;

    let key = EpochKey::generate(1)?;
    let rec = RecordId::from_bytes([0x51; 16]);
    let (alice_device, bob_device) = (
        DeviceId::from_bytes([0x52; 16]),
        DeviceId::from_bytes([0x54; 16]),
    );
    let mut eng = CadenceEngine::new(MemoryCadenceStore::new(), opus, octave, alice_device, t0);
    let history = eng.set_field(
        rec,
        "notes",
        "body",
        FieldValue::Text("history".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 10,
    )?;
    eng.sync_with(&alice, "echo", &key, t0 + 20)?;
    let fermata_envelope = vec![7; 40];
    let chunk = EncryptedBlobChunk {
        chunk_hash: cantus_fermata::blake3_hash(&fermata_envelope),
        opus_id: opus,
        octave_id: octave,
        fermata_envelope,
    };
    alice.put_blob_chunk(&chunk)?;
    let ids = |client: &EchoClient| -> Result<Vec<OpId>, CadenceError> {
        let stored = client.pull_ops(opus, octave, 0, 100)?;
        Ok(stored.iter().map(|op| op.op_id).collect())
    };
    let shred = |id: u8| EncryptedOpEnvelope {
        op_id: OpId::from_bytes([id; 16]),
        is_shred: true,
        server_seq: None,
        fermata_envelope: b"opaque-shred-envelope".to_vec(),
        ..history.clone()
    };

    // Bob downloads nothing of Alice's, is not told that she wrote, and does not see her live edits.
    assert_eq!(ids(&bob)?, []);
    assert!(
        bob.fetch_blob_chunk(opus, octave, &chunk.chunk_hash)?
            .is_none()
    );
    alice.register_presence_peer(opus, octave, alice_device)?;
    bob.register_presence_peer(opus, octave, bob_device)?;
    alice.broadcast_presence(&EncryptedPresenceFrame {
        opus_id: opus,
        octave_id: octave,
        record_id: rec,
        sender_device_id: alice_device,
        fermata_envelope: vec![1; 16],
    })?;
    assert_eq!(bob.poll_presence(opus, octave, bob_device)?, []);
    let seen = bob.watch_octave(opus, octave, 0, 0, Duration::from_millis(50))?;
    assert!(seen.timed_out);
    assert_eq!((seen.latest_op_seq, seen.presence_version), (0, 0));

    // Bob marks Alice's record as deleted and purges it. Only his own log changes.
    let forged = shred(0x53);
    let acks = bob.push_ops(opus, octave, std::slice::from_ref(&forged))?;
    assert_eq!(acks, [(forged.op_id, 1)]);
    assert_eq!(bob.purge_record_ops(opus, octave, rec, forged.op_id)?, 0);
    assert_eq!(ids(&alice)?, [history.op_id]);

    // Taking an ID first does not stop Alice storing her own change under it.
    let own = shred(0x53);
    alice.push_ops(opus, octave, std::slice::from_ref(&own))?;
    assert_eq!(ids(&alice)?, [history.op_id, own.op_id]);
    // Bob cannot purge with a marker only Alice stored, while she can.
    let hers = shred(0x55);
    alice.push_ops(opus, octave, std::slice::from_ref(&hers))?;
    assert!(bob.purge_record_ops(opus, octave, rec, hers.op_id).is_err());
    assert_eq!(ids(&alice)?.len(), 3);

    // A new device of Alice's still gets her record.
    let mut fresh = CadenceEngine::new(MemoryCadenceStore::new(), opus, octave, bob_device, t0);
    fresh.sync_with(&alice, "echo", &key, t0 + 30)?;
    let restored = fresh.get_record(rec, &key)?.ok_or(CadenceError::NotFound)?;
    assert_eq!(
        restored.fields["body"].value,
        FieldValue::Text("history".to_owned())
    );
    assert_eq!(alice.purge_record_ops(opus, octave, rec, hers.op_id)?, 2);
    assert_eq!(ids(&alice)?, [hers.op_id]);

    drop(alice);
    drop(bob);
    echo.shutdown();
    Ok(())
}

#[test]
fn the_signed_in_account_chooses_the_log_with_session_checks_on_or_off() -> Result<(), EchoError> {
    use cantus_cadence::{EncryptedBlobChunk, SyncTransport};

    let (opus, octave) = (OpusId::DEFAULT, OctaveId::DEFAULT);
    let t0: u64 = 1_770_300_000_000;
    for checks_off in [false, true] {
        let mut echo = EchoServer::builder()
            .bind("127.0.0.1:0")
            .with_sqlite_in_memory()
            .with_argon2_params(FAST_ARGON2)
            .allow_unauthenticated_relay_dev(checks_off)
            .start()?;
        echo.clef().bootstrap_default_workspace(t0)?;
        for name in ["switch_one", "switch_two"] {
            echo.clef().register_user(
                &RegisterUserRequest::new(Username::parse(name)?, "Switch!Login99#Ok"),
                t0,
            )?;
        }
        let fermata_envelope = vec![3; 40];
        let chunk = EncryptedBlobChunk {
            chunk_hash: cantus_fermata::blake3_hash(&fermata_envelope),
            opus_id: opus,
            octave_id: octave,
            fermata_envelope,
        };
        let holds = |client: &EchoClient| {
            client
                .fetch_blob_chunk(opus, octave, &chunk.chunk_hash)
                .map(|found| found.is_some())
        };

        // One connection, two accounts in turn.
        let client = connect(&echo)?;
        login_via(&client, opus, "switch_one", "Switch!Login99#Ok")?;
        client.put_blob_chunk(&chunk)?;
        assert!(holds(&client)?);
        login_via(&client, opus, "switch_two", "Switch!Login99#Ok")?;
        assert!(!holds(&client)?);

        // Without a session there is no account log to reach: refused, or a separate shared one.
        let (guest, other) = (connect(&echo)?, connect(&echo)?);
        if checks_off {
            assert!(!holds(&guest)?);
            guest.put_blob_chunk(&chunk)?;
            assert!(holds(&other)?);
            assert!(!holds(&client)?);
        } else {
            assert!(holds(&guest).is_err());
        }
        drop((client, guest, other));
        echo.shutdown();
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn a_group_member_list_is_readable_only_by_its_members() -> Result<(), EchoError> {
    use cantus_clef::{GroupRecord, RosterEventKind, SignedRosterEvent, WrappedEpochGrant};
    use cantus_fermata::KeyId;
    use cantus_tonic::GroupId;

    let mut echo = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_in_memory()
        .with_argon2_params(FAST_ARGON2)
        .start()?;
    let (opus, octave) = (OpusId::DEFAULT, OctaveId::DEFAULT);
    let t0: u64 = 1_770_300_000_000;
    echo.clef().bootstrap_default_workspace(t0)?;
    let join = |name: &str| -> Result<(EchoClient, cantus_clef::RegisteredUser), EchoError> {
        let pw = "Roster!Member99#Ok";
        let user = echo
            .clef()
            .register_user(&RegisterUserRequest::new(Username::parse(name)?, pw), t0)?;
        let client = connect(&echo)?;
        login_via(&client, opus, name, pw)?;
        Ok((client, user))
    };
    let (owner, owner_user) = join("roster_owner")?;
    let (founder, founder_user) = join("roster_founder")?;
    let (member, member_user) = join("roster_member")?;
    let (outsider, _) = join("roster_outsider")?;

    let group_id = GroupId::from_bytes(random_array::<16>()?);
    let admin = owner_user.signing_keypair.verifying_key();
    // The relay never opens a grant, so any bytes will do.
    let grant = |user_id: UserId, epoch: u32| WrappedEpochGrant {
        recipient_user_id: user_id,
        epoch_key_id: KeyId::from_bytes([1; 16]),
        epoch,
        fermata_envelope: vec![1; 32],
    };
    let signed = |seq: u64, prev: [u8; 32], kind: RosterEventKind| {
        SignedRosterEvent::create_signed(
            group_id,
            opus,
            octave,
            seq,
            prev,
            owner_user.user_id,
            t0 + seq,
            kind,
            &owner_user.signing_keypair,
        )
    };
    let seen_by = |client: &EchoClient| {
        client
            .list_group_roster_unverified_raw(group_id)
            .map(|events| events.len())
    };

    let created = signed(
        1,
        [0; 32],
        RosterEventKind::GroupCreated {
            initial_epoch: 1,
            grants: vec![grant(founder_user.user_id, 1)],
        },
    )?;
    owner.commit_group_create(
        &GroupRecord {
            group_id,
            opus_id: opus,
            octave_id: octave,
            admin_verifying_key: admin,
            current_epoch: 1,
            encrypted_metadata: b"group".to_vec(),
            created_at_ms: t0,
        },
        &created,
    )?;
    assert_eq!(seen_by(&owner)?, 1);
    assert_eq!(seen_by(&founder)?, 1);
    assert!(seen_by(&member).is_err());

    let added = signed(
        2,
        created.event_hash()?,
        RosterEventKind::MemberAdded {
            user_id: member_user.user_id,
            epoch: 1,
            grant: grant(member_user.user_id, 1),
        },
    )?;
    owner.commit_roster_update(group_id, &added)?;
    assert_eq!(seen_by(&member)?, 2);

    // Someone who was removed can learn that, and nothing after it.
    let removed = signed(
        3,
        added.event_hash()?,
        RosterEventKind::MemberRevokedAndRotated {
            revoked_user_id: member_user.user_id,
            new_epoch: 2,
            grants: Vec::new(),
        },
    )?;
    owner.commit_roster_update(group_id, &removed)?;
    let (_, _) = member.list_group_roster(group_id, &admin, 3, Some(removed.event_hash()?))?;
    let replacement = join("roster_replacement")?;
    let replaced = signed(
        4,
        removed.event_hash()?,
        RosterEventKind::MemberAdded {
            user_id: replacement.1.user_id,
            epoch: 2,
            grant: grant(replacement.1.user_id, 2),
        },
    )?;
    owner.commit_roster_update(group_id, &replaced)?;
    assert_eq!(seen_by(&member)?, 3);
    assert_eq!(seen_by(&owner)?, 4);
    // Coming back shows everything again.
    let back = signed(
        5,
        replaced.event_hash()?,
        RosterEventKind::MemberAdded {
            user_id: member_user.user_id,
            epoch: 2,
            grant: grant(member_user.user_id, 2),
        },
    )?;
    owner.commit_roster_update(group_id, &back)?;
    assert_eq!(seen_by(&member)?, 5);

    // Anyone else gets the same answer as for a group that does not exist.
    let refused = |id| {
        outsider
            .list_group_roster_unverified_raw(id)
            .err()
            .map(|e| e.to_string())
    };
    assert!(refused(group_id).is_some());
    assert_eq!(refused(group_id), refused(GroupId::from_bytes([9; 16])));

    drop((owner, founder, member, outsider, replacement));
    echo.shutdown();
    Ok(())
}

#[test]
fn unauthenticated_connections_close_at_the_auth_deadline_however_active() -> Result<(), EchoError>
{
    use std::time::Instant;

    let mut echo = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_in_memory()
        .with_argon2_params(FAST_ARGON2)
        .with_auth_timeout(Duration::from_millis(1_500))
        .start()?;
    let t0: u64 = 1_770_400_000_000;
    echo.clef().bootstrap_default_workspace(t0)?;
    echo.clef().register_user(
        &RegisterUserRequest::new(Username::parse("slot_member")?, "Slot!Member99#Ok"),
        t0,
    )?;
    let pinger = connect(&echo)?;
    let member = connect(&echo)?;
    login_via(&member, OpusId::DEFAULT, "slot_member", "Slot!Member99#Ok")?;

    // A connection that never authenticates is closed at the deadline although it keeps
    // sending requests well inside the idle timeout...
    let started = Instant::now();
    let mut cut_off_after = None;
    while started.elapsed() < Duration::from_secs(5) {
        if pinger.server_info().is_err() {
            cut_off_after = Some(started.elapsed());
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let cut_off_after = cut_off_after.ok_or_else(|| {
        EchoError::Protocol("unauthenticated connection still open after 5s".to_owned())
    })?;
    assert!(cut_off_after < Duration::from_secs(3));

    // ...while a logged-in connection opened at the same time stays open.
    member.server_info()?;
    std::thread::sleep(Duration::from_millis(500));
    member.server_info()?;
    drop(member);
    echo.shutdown();
    Ok(())
}

#[test]
fn per_user_storage_quota_refuses_whole_requests_and_purges_credit_it_back() -> Result<(), EchoError>
{
    use cantus_cadence::{EncryptedBlobChunk, EncryptedOpEnvelope, OpId, SyncTransport};

    let mut echo = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_in_memory()
        .with_argon2_params(FAST_ARGON2)
        .with_user_storage_quota(4_096)
        .start()?;
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_770_500_000_000;
    echo.clef().bootstrap_default_workspace(t0)?;
    echo.clef().register_user(
        &RegisterUserRequest::new(Username::parse("quota_alice")?, "Quota!Alice99#Ok"),
        t0,
    )?;
    let alice = connect(&echo)?;
    login_via(&alice, opus, "quota_alice", "Quota!Alice99#Ok")?;

    let key = EpochKey::generate(1)?;
    let rec = RecordId::from_bytes([0x61; 16]);
    let mut eng = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x62; 16]),
        t0,
    );
    let base = eng.set_field(
        rec,
        "notes",
        "body",
        FieldValue::Text("base".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 10,
    )?;
    let op = |id: u8, len: usize, is_shred: bool| EncryptedOpEnvelope {
        op_id: OpId::from_bytes([id; 16]),
        is_shred,
        server_seq: None,
        fermata_envelope: vec![id; len],
        ..base.clone()
    };
    let chunk = |fill: u8, len: usize| {
        let fermata_envelope = vec![fill; len];
        EncryptedBlobChunk {
            chunk_hash: cantus_fermata::blake3_hash(&fermata_envelope),
            opus_id: opus,
            octave_id: octave,
            fermata_envelope,
        }
    };
    let stored_ops = || alice.pull_ops(opus, octave, 0, 100).map(|ops| ops.len());

    // Every op or chunk costs its envelope plus 128 bytes: 2,628 of the 4,096 are used here.
    alice.push_ops(opus, octave, &[op(1, 2_500, false)])?;
    assert_eq!(stored_ops()?, 1);
    // A request that would exceed the quota stores nothing, not even its ops that would fit.
    assert!(
        alice
            .push_ops(opus, octave, &[op(2, 100, false), op(3, 2_000, false)])
            .is_err()
    );
    assert_eq!(stored_ops()?, 1);
    // Blob chunks count against the same quota.
    let too_big = chunk(4, 1_500);
    assert!(alice.put_blob_chunk(&too_big).is_err());
    assert!(
        alice
            .fetch_blob_chunk(opus, octave, &too_big.chunk_hash)?
            .is_none()
    );
    alice.put_blob_chunk(&chunk(5, 1_000))?;
    // Re-sending stored data is not charged again.
    alice.push_ops(opus, octave, &[op(1, 2_500, false)])?;
    alice.put_blob_chunk(&chunk(5, 1_000))?;

    // Purging a record's history gives its bytes back.
    let shred = op(6, 10, true);
    alice.push_ops(opus, octave, std::slice::from_ref(&shred))?;
    assert!(
        alice
            .push_ops(opus, octave, &[op(7, 2_000, false)])
            .is_err()
    );
    assert_eq!(alice.purge_record_ops(opus, octave, rec, shred.op_id)?, 1);
    alice.push_ops(opus, octave, &[op(7, 2_000, false)])?;
    assert_eq!(stored_ops()?, 2);

    drop(alice);
    echo.shutdown();
    Ok(())
}

#[test]
fn serve_refuses_a_persistent_database_without_a_key_file() -> Result<(), EchoError> {
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Command, Stdio};
    use std::time::Instant;

    let io_err = |e: std::io::Error| EchoError::Io(e.to_string());
    let suffix = u64::from_be_bytes(random_array::<8>()?);
    let db_path = std::env::temp_dir().join(format!("cantus_no_keys_{suffix:016x}.db"));
    let _guard = TempDbGuard(db_path.clone());

    let mut child = Command::new(env!("CARGO_BIN_EXE_cantus-echo"))
        .args(["serve", "--bind", "127.0.0.1:0", "--db"])
        .arg(&db_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(io_err)?;
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(io_err)? {
            break Some(status);
        }
        if started.elapsed() > Duration::from_secs(10) {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let status = status.ok_or_else(|| {
        EchoError::Protocol("serve kept running on a database without a key file".to_owned())
    })?;
    assert!(!status.success());
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        pipe.read_to_string(&mut stderr).map_err(io_err)?;
    }
    assert!(
        stderr.contains("--keys"),
        "unexpected error output: {stderr}"
    );
    assert!(!db_path.exists());

    // An in-memory database still starts without a key file.
    let mut child = Command::new(env!("CARGO_BIN_EXE_cantus-echo"))
        .args(["serve", "--bind", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(io_err)?;
    let (mut line, mut pin) = (String::new(), String::new());
    let read = child.stdout.take().map(|out| {
        let mut out = BufReader::new(out);
        out.read_line(&mut line)?;
        out.read_line(&mut pin)
    });
    let _ = child.kill();
    let _ = child.wait();
    read.transpose().map_err(io_err)?;
    assert!(line.contains("listening on"), "unexpected output: {line}");
    let pin = pin.trim_end().strip_prefix("client pin: ").unwrap_or("");
    assert!(pin.len() == 64 && pin.bytes().all(|b| b.is_ascii_hexdigit()));
    Ok(())
}

#[test]
fn open_registration_never_claims_the_default_workspace() -> Result<(), EchoError> {
    use cantus_clef::ClefStore;

    let mut echo = EchoServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_in_memory()
        .with_argon2_params(FAST_ARGON2)
        .with_registration_policy(cantus_echo::RegistrationPolicy::OpenIsolatedOpus)
        .start()?;
    let client = EchoClient::builder()
        .connect_to(echo.local_addr())
        .expect_server_key(echo.node_verifying_key())
        .connect()?;
    let t0: u64 = 1_769_500_000_000;
    let fresh_opus = OpusId::from_bytes([0xa1; 16]);
    let fresh_octave = OctaveId::from_bytes([0xa2; 16]);
    let name = Username::parse("default_squatter")?;
    let register = |opus_id: OpusId, octave_id: OctaveId| {
        enrol(
            &client,
            &RegisterUserRequest {
                opus_id,
                octave_id,
                username: name.clone(),
                password: "Squatter!Pass99#Ok".to_owned(),
                profile: UserProfile::new(&name),
            },
            FAST_ARGON2,
            None,
            t0,
        )
    };

    // Operator invites target the default workspace, so a stranger must not found it.
    assert!(register(OpusId::DEFAULT, OctaveId::DEFAULT).is_err());
    assert!(register(OpusId::DEFAULT, fresh_octave).is_err());
    assert!(register(fresh_opus, OctaveId::DEFAULT).is_err());
    assert!(echo.clef().store().get_opus(OpusId::DEFAULT)?.is_none());
    assert!(echo.clef().store().get_octave(OctaveId::DEFAULT)?.is_none());

    // A fresh, non-default workspace is still open to self-signup.
    register(fresh_opus, fresh_octave)?;
    assert!(echo.clef().store().get_opus(fresh_opus)?.is_some());
    drop(client);
    echo.shutdown();
    Ok(())
}
