//! End-to-end live integration tests for `cantus-broker`:
//! * Fluent `.NET`-inspired `BrokerServer::builder()` & `BrokerClient::builder()`
//! * Mutual `cantus-fermata::channel` encrypted TCP framing (with MITM key-pinning rejection)
//! * Blind Mode 3 password login (plaintext username/password never cross the wire)
//! * Live multi-device `CadenceEngine` sync (fields, collaborative text, live cursors, attachments)
//! * Hostile Cloud zero-knowledge verification directly on raw SQLite database file bytes
//! * Opt-in `--allow-plaintext-dev` local debugging mode

use std::time::Duration;

use cantus_broker::{BrokerClient, BrokerError, BrokerServer, TransportSecurity};
use cantus_cadence::{
    CadenceEngine, CadenceError, ConflictPolicy, DeviceId, FieldValue, MemoryCadenceStore,
    OctaveId, OpusId, PresenceUpdate, RecordId,
};
use cantus_clef::{
    AttributeValue, RegisterUserRequest, UserProfile, Username, prove_password_login,
};
use cantus_core::{MigrationStatus, UserId};
use cantus_fermata::{
    Argon2Params, EnvelopeContext, EpochKey, FermataError, SigningKeyPair, UserMasterKey,
    VaultEnvelope, random_array,
};

const FAST_ARGON2: Argon2Params = Argon2Params {
    memory_kib: 1_024,
    iterations: 1,
    lanes: 1,
};

struct TempDbGuard(std::path::PathBuf);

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
fn live_tcp_broker_blind_auth_sync_presence_blobs_and_zero_plaintext_on_disk()
-> Result<(), BrokerError> {
    let rand_suffix = u64::from_be_bytes(random_array::<8>()?);
    let db_path = std::env::temp_dir().join(format!("cantus_live_broker_{rand_suffix:016x}.db"));
    let _cleanup = TempDbGuard(db_path.clone());

    // 1. Start live SQLite-backed broker using fluent builder (encrypted FermataChannel by default).
    let mut broker = BrokerServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_file(&db_path)
        .with_argon2_params(FAST_ARGON2)
        .with_io_timeout(Duration::from_secs(5))
        .start()?;
    assert_eq!(broker.security(), TransportSecurity::FermataChannel);

    // Inspect pure-Rust migrations for both components.
    let (clef_migs, broker_migs) = broker.inspect_migrations()?;
    assert_eq!(clef_migs.len(), 2);
    assert_eq!(clef_migs[0].status, MigrationStatus::Applied);
    assert_eq!(clef_migs[1].status, MigrationStatus::Applied);
    assert_eq!(broker_migs.len(), 1);
    assert_eq!(broker_migs[0].status, MigrationStatus::Applied);

    // Bootstrap Opus/Octave & register Alice on the broker's Clef service.
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_765_900_000_000;
    broker.clef().bootstrap_default_workspace(t0)?;

    let alice_username = Username::parse("alice_sovereign")?;
    let alice_password = "Correct!Horse9Battery#Staple";
    let mut profile = UserProfile::new(&alice_username);
    profile.set_attribute(
        "email",
        AttributeValue::Text("alice.secret@home.local".to_owned()),
    );
    let registered = broker.clef().register_user(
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
    let mitm_attempt = BrokerClient::builder()
        .connect_to(broker.local_addr())
        .expect_server_key(wrong_key)
        .connect();
    assert!(matches!(
        mitm_attempt,
        Err(BrokerError::Fermata(FermataError::HandshakeFailed))
    ));

    // 3. Connect two live client devices over mutually authenticated FermataChannel TCP.
    let laptop_client = BrokerClient::builder()
        .connect_to(broker.local_addr())
        .expect_server_key(broker.node_verifying_key())
        .with_io_timeout(Duration::from_secs(5))
        .connect()?;
    let phone_client = BrokerClient::builder()
        .connect_to(broker.local_addr())
        .expect_server_key(broker.node_verifying_key())
        .with_io_timeout(Duration::from_secs(5))
        .connect()?;

    let info = laptop_client.server_info()?;
    assert_eq!(info.node_verifying_key, broker.node_verifying_key());
    assert_eq!(
        info.authority_verifying_key,
        broker.authority_verifying_key()
    );
    assert_eq!(
        info.four_part_version,
        cantus_core::version_info().four_part
    );

    // 4. Blind Mode 3 zero-knowledge password login over live TCP.
    let challenge = laptop_client.begin_password_login(opus, &alice_username, t0 + 100)?;
    let (proof, vault_kek) = prove_password_login(&challenge, alice_password.as_bytes(), None)?;
    let session = laptop_client.finish_password_login(&proof, t0 + 200)?;

    // Offline verification of the Ed25519-signed IdentityToken using the broker's authority key.
    session
        .token
        .verify(&info.authority_verifying_key, t0 + 250)?;
    assert_eq!(session.token.claims.user_id, registered.user_id);

    // Unwrap Alice's UserMasterKey strictly on the client using client-only vault_kek.
    let enc_umk = session
        .encrypted_umk
        .ok_or_else(|| BrokerError::Protocol("missing encrypted_umk".to_owned()))?;
    let umk_ctx = EnvelopeContext {
        opus_id: opus,
        octave_id: octave,
        record_id: RecordId::from_bytes(*registered.user_id.as_bytes()),
        version: session.credential_version,
    };
    let raw_umk = VaultEnvelope::open_with_epoch(&umk_ctx, &enc_umk, &vault_kek)?;
    let unlocked_umk = UserMasterKey::from_bytes(cantus_core::SecretBytes::from_vec(raw_umk))?;
    assert_eq!(
        unlocked_umk.derive_app_key(opus, octave, "todo")?.key_id(),
        registered
            .master_key
            .derive_app_key(opus, octave, "todo")?
            .key_id()
    );

    // 5. Two live CadenceEngines syncing over TCP through BrokerClient (impl SyncTransport).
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

    // Push from laptop -> broker SQLite -> pull on phone over live TCP.
    let pushed = laptop.sync_with(&laptop_client, "broker", &epoch_key, t0 + 1_020)?;
    assert!(pushed.pushed_ops >= 2);
    let pulled = phone.sync_with(&phone_client, "broker", &epoch_key, t0 + 1_030)?;
    assert_eq!(pulled.applied_remote_ops, pushed.pushed_ops);

    let phone_rec = phone
        .get_record(note_id, &epoch_key)?
        .ok_or(CadenceError::NotFound)?;
    assert_eq!(
        phone_rec.fields["title"].value,
        FieldValue::Text("Ultra Secret Tax Return 2026".to_owned())
    );
    let FieldValue::CollaborativeText(ref crdt) = phone_rec.fields["body"].value else {
        return Err(BrokerError::Cadence(CadenceError::FieldTypeMismatch));
    };
    assert_eq!(crdt.render_string(), "Confidential home vault body.");

    // Lazily fetch encrypted attachment chunks over live TCP and verify byte-exact equality.
    let fetched_pdf = phone.load_attachment(Some(&phone_client), &manifest, &epoch_key)?;
    assert_eq!(fetched_pdf, secret_pdf);

    // Live ephemeral cursor presence routed in-memory through the live TCP broker.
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

    // 6. Shut down broker cleanly and inspect raw SQLite file bytes on disk for zero leakage!
    drop(laptop_client);
    drop(phone_client);
    broker.shutdown();

    let raw_db_bytes = std::fs::read(&db_path)
        .map_err(|e| BrokerError::Io(format!("read sqlite file failed: {e}")))?;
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
            "SQLite broker file leaked plaintext bytes!"
        );
    }

    Ok(())
}

#[test]
fn broker_explicit_plaintext_dev_mode_works_when_opted_in() -> Result<(), BrokerError> {
    let mut broker = BrokerServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_in_memory()
        .allow_plaintext_dev(true)
        .start()?;
    assert_eq!(broker.security(), TransportSecurity::PlaintextDev);

    let client = BrokerClient::builder()
        .connect_to(broker.local_addr())
        .allow_plaintext_dev(true)
        .connect()?;
    assert!(client.server_verifying_key().is_none());

    let info = client.server_info()?;
    assert_eq!(
        info.four_part_version,
        cantus_core::version_info().four_part
    );

    drop(client);
    broker.shutdown();
    Ok(())
}

#[test]
fn broker_restart_with_toml_config_and_sealed_keys_preserves_identities_and_tokens()
-> Result<(), BrokerError> {
    use cantus_broker::{BrokerConfig, BrokerKeyBundle, PasswordPolicyPreset};

    let suffix = u64::from_be_bytes(random_array::<8>()?);
    let tmp = std::env::temp_dir();
    let db_path = tmp.join(format!("cantus_restart_{suffix:016x}.db"));
    let key_path = tmp.join(format!("cantus_restart_{suffix:016x}.keys"));
    let toml_path = tmp.join(format!("cantus_restart_{suffix:016x}.toml"));
    let _db_guard = TempDbGuard(db_path.clone());
    let _key_guard = TempDbGuard(key_path.clone());
    let _toml_guard = TempDbGuard(toml_path.clone());

    let cfg = BrokerConfig {
        bind: "127.0.0.1:0".to_owned(),
        db_path: Some(db_path),
        key_file: Some(key_path.clone()),
        io_timeout_secs: 5,
        allow_plaintext_dev: false,
        password_policy: PasswordPolicyPreset::Standard,
    };
    std::fs::write(&toml_path, cfg.to_toml_string()).map_err(|e| BrokerError::Io(e.to_string()))?;

    let loaded_cfg = BrokerConfig::from_toml_file(&toml_path)?;
    assert_eq!(loaded_cfg, cfg);

    let pass = b"sealed-server-passphrase";
    let t0: u64 = 1_766_100_000_000;

    // Boot #1: creates sealed key file, bootstraps user, mints token.
    let bundle1 = BrokerKeyBundle::load_or_create_sealed(&key_path, pass, FAST_ARGON2)?;
    let mut broker1 = BrokerServer::builder()
        .with_config(&loaded_cfg)
        .with_key_bundle(bundle1)
        .with_argon2_params(FAST_ARGON2)
        .start()?;
    let node_vk_1 = broker1.node_verifying_key();
    let auth_vk_1 = broker1.authority_verifying_key();

    broker1.clef().bootstrap_default_workspace(t0)?;
    let username = Username::parse("persist_carol")?;
    let password = "Persist!Password88#Ok";
    broker1.clef().register_user(
        &RegisterUserRequest {
            opus_id: OpusId::DEFAULT,
            octave_id: OctaveId::DEFAULT,
            username: username.clone(),
            password: password.to_owned(),
            profile: UserProfile::new(&username),
        },
        t0,
    )?;

    let c1 = BrokerClient::builder()
        .connect_to(broker1.local_addr())
        .expect_server_key(node_vk_1)
        .connect()?;
    let ch1 = c1.begin_password_login(OpusId::DEFAULT, &username, t0 + 10)?;
    let (proof1, _) = prove_password_login(&ch1, password.as_bytes(), None)?;
    let sess1 = c1.finish_password_login(&proof1, t0 + 20)?;
    drop(c1);
    let shutdown_handle = broker1.shutdown_handle();
    shutdown_handle.trigger();
    broker1.shutdown();
    assert!(shutdown_handle.is_triggered());

    // Boot #2: reloads the exact same sealed keys & SQLite DB -> pinned keys & prior tokens still valid!
    let bundle2 = BrokerKeyBundle::load_or_create_sealed(&key_path, pass, FAST_ARGON2)?;
    let mut broker2 = BrokerServer::builder()
        .with_config(&loaded_cfg)
        .with_key_bundle(bundle2)
        .with_argon2_params(FAST_ARGON2)
        .start()?;
    assert_eq!(broker2.node_verifying_key(), node_vk_1);
    assert_eq!(broker2.authority_verifying_key(), auth_vk_1);
    sess1
        .token
        .verify(&broker2.authority_verifying_key(), t0 + 30)?;

    let c2 = BrokerClient::builder()
        .connect_to(broker2.local_addr())
        .expect_server_key(node_vk_1)
        .connect()?;
    assert_eq!(c2.server_info()?.node_verifying_key, node_vk_1);
    drop(c2);
    broker2.shutdown();
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn live_mode3_remote_blind_registration_passkey_and_signed_roster_rpcs() -> Result<(), BrokerError>
{
    use cantus_clef::{
        GroupRecord, PasskeyAssertion, PasskeyCredentialRecord, PasswordPolicy, RosterEventKind,
        SignedRosterEvent, build_passkey_transcript, prepare_blind_registration,
        unwrap_umk_with_passkey_prf, verify_roster_chain, wrap_umk_with_passkey_prf,
    };
    use cantus_core::GroupId;

    let mut broker = BrokerServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_in_memory()
        .with_argon2_params(FAST_ARGON2)
        .start()?;
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_766_000_000_000;
    broker.clef().bootstrap_default_workspace(t0)?;

    let client = BrokerClient::builder()
        .connect_to(broker.local_addr())
        .expect_server_key(broker.node_verifying_key())
        .connect()?;
    let info = client.server_info()?;

    // 1. Client prepares 100% blind registration locally and submits over encrypted TCP!
    let username = Username::parse("remote_bob")?;
    let mut profile = UserProfile::new(&username);
    profile.set_attribute("email", AttributeValue::Text("bob@remote.local".to_owned()));
    let (payload, registered) = prepare_blind_registration(
        &RegisterUserRequest {
            opus_id: opus,
            octave_id: octave,
            username,
            password: "Remote!Password99#Valid".to_owned(),
            profile,
        },
        &PasswordPolicy::standard(),
        FAST_ARGON2,
        t0,
    )?;
    client.register_blind_user(&payload)?;

    // 2. Authenticate Bob first, then register a Passkey with WebAuthn PRF vault unlock over TCP
    //    and perform passwordless login!
    let bob_ch = client.begin_password_login(opus, &Username::parse("remote_bob")?, t0 + 5)?;
    let (bob_proof, _) = prove_password_login(&bob_ch, b"Remote!Password99#Valid", None)?;
    let bob_sess = client.finish_password_login(&bob_proof, t0 + 8)?;

    let pk_kp = SigningKeyPair::generate()?;
    let prf_output = random_array::<32>()?;
    let prf_wrapped = wrap_umk_with_passkey_prf(
        opus,
        octave,
        registered.user_id,
        &registered.master_key,
        &prf_output,
    )?;
    let cred_id = b"passkey-bob-001".to_vec();
    client.register_passkey(
        &bob_sess.token,
        &PasskeyCredentialRecord {
            credential_id: cred_id.clone(),
            user_id: registered.user_id,
            rp_id: "cantus.home".to_owned(),
            public_key: pk_kp.verifying_key(),
            sign_count: 1,
            prf_wrapped_umk: Some(prf_wrapped),
            created_at_ms: t0 + 10,
        },
        t0 + 10,
    )?;

    let pk_ch = client.begin_passkey_login(&cred_id, t0 + 20)?;
    let client_nonce = random_array::<32>()?;
    let transcript = build_passkey_transcript("cantus.home", &pk_ch, &client_nonce, 2)?;
    let sig = pk_kp.sign(&transcript)?;
    let pk_sess = client.finish_passkey_login(
        &PasskeyAssertion {
            credential_id: cred_id,
            challenge_id: pk_ch.challenge_id,
            client_nonce,
            sign_count: 2,
            signature: sig,
        },
        t0 + 30,
    )?;
    pk_sess
        .token
        .verify(&info.authority_verifying_key, t0 + 35)?;
    let enc_umk = pk_sess
        .encrypted_umk
        .ok_or_else(|| BrokerError::Protocol("missing prf_wrapped_umk".to_owned()))?;
    let unlocked =
        unwrap_umk_with_passkey_prf(opus, octave, registered.user_id, &enc_umk, &prf_output)?;
    assert_eq!(
        unlocked.derive_app_key(opus, octave, "notes")?.key_id(),
        registered
            .master_key
            .derive_app_key(opus, octave, "notes")?
            .key_id()
    );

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
    client.commit_group_create(&group_rec, &[registered.user_id], &ev1)?;

    // Forged event signed by a rogue key must be rejected by the broker!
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
    assert!(
        client
            .commit_roster_update(group_id, 2, &[], &forged)
            .is_err()
    );

    // Client pulls full roster over TCP and verifies Ed25519 + BLAKE3 chain offline!
    let fetched = client.list_group_roster(group_id)?;
    assert_eq!(fetched.len(), 1);
    let _ = verify_roster_chain(&fetched, &registered.signing_keypair.verifying_key())?;

    drop(client);
    broker.shutdown();
    Ok(())
}

#[test]
fn live_watch_octave_wakes_immediately_on_op_push_presence_and_times_out_cleanly()
-> Result<(), BrokerError> {
    use std::thread;
    use std::time::{Duration, Instant};

    let mut broker = BrokerServer::builder()
        .bind("127.0.0.1:0")
        .with_argon2_params(FAST_ARGON2)
        .start()?;
    let addr = broker.local_addr();
    let node_vk = broker.node_verifying_key();
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_766_800_000_000;
    let key = EpochKey::generate(1)?;

    // 1. Watching with no incoming activity returns `timed_out: true`.
    let watcher_client = BrokerClient::builder()
        .connect_to(addr)
        .expect_server_key(node_vk)
        .connect()?;
    let idle = watcher_client.watch_octave(opus, octave, 0, 0, Duration::from_millis(60))?;
    assert!(idle.timed_out);
    assert!(!idle.has_new_ops);

    // 2. Start blocking `watch_octave` on a background thread, then push an encrypted op from Peer A.
    let started = Instant::now();
    let watcher_handle = thread::spawn(move || {
        watcher_client.watch_octave(opus, octave, 0, 0, Duration::from_secs(5))
    });

    thread::sleep(Duration::from_millis(40));
    let pusher_client = BrokerClient::builder()
        .connect_to(addr)
        .expect_server_key(node_vk)
        .connect()?;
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
    let _ = eng_a.sync_with(&pusher_client, "broker", &key, t0 + 20)?;

    let wake_ev = watcher_handle
        .join()
        .map_err(|_| BrokerError::Io("watcher thread panicked".to_owned()))??;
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
            user_id: cantus_core::UserId::from_bytes([0x11; 16]),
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
    broker.shutdown();
    Ok(())
}

#[test]
fn live_broker_watcher_delivers_non_blocking_push_events_and_stops_cleanly()
-> Result<(), BrokerError> {
    use std::sync::mpsc;

    let mut broker = BrokerServer::builder()
        .bind("127.0.0.1:0")
        .with_argon2_params(FAST_ARGON2)
        .start()?;
    let addr = broker.local_addr();
    let node_vk = broker.node_verifying_key();
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_766_900_000_000;
    let key = EpochKey::generate(1)?;

    // Spawn a non-blocking background push watcher on its own encrypted TCP connection.
    let watcher_client = BrokerClient::builder()
        .connect_to(addr)
        .expect_server_key(node_vk)
        .connect()?;
    let (ev_tx, ev_rx) = mpsc::channel();
    let mut watcher =
        watcher_client.spawn_watcher(opus, octave, 0, Duration::from_millis(40), move |ev| {
            let _ = ev_tx.send(ev);
        });

    // Push two encrypted ops from a peer and confirm non-blocking callback delivery.
    let pusher = BrokerClient::builder()
        .connect_to(addr)
        .expect_server_key(node_vk)
        .connect()?;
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
    let _ = eng.sync_with(&pusher, "broker", &key, t0 + 20)?;

    let ev1 = ev_rx
        .recv_timeout(Duration::from_secs(3))
        .map_err(|_| BrokerError::Io("watcher did not receive first push event".to_owned()))?;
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
    let _ = eng.sync_with(&pusher, "broker", &key, t0 + 40)?;

    let ev2 = ev_rx
        .recv_timeout(Duration::from_secs(3))
        .map_err(|_| BrokerError::Io("watcher did not receive second push event".to_owned()))?;
    assert!(ev2.has_new_ops);
    assert!(ev2.latest_op_seq > ev1.latest_op_seq);

    watcher.stop();
    drop(pusher);
    broker.shutdown();
    Ok(())
}

#[test]
fn broker_client_requires_pinned_key_by_default_and_passkey_rpc_enforces_auth_and_uniqueness()
-> Result<(), BrokerError> {
    use cantus_clef::{PasskeyCredentialRecord, PasswordPolicy, prepare_blind_registration};

    let mut broker = BrokerServer::builder()
        .bind("127.0.0.1:0")
        .with_sqlite_in_memory()
        .with_argon2_params(FAST_ARGON2)
        .start()?;
    let opus = OpusId::DEFAULT;
    let t0: u64 = 1_767_200_000_000;
    broker.clef().bootstrap_default_workspace(t0)?;

    // 1. Unpinned FermataChannel connect MUST fail closed!
    let unpinned = BrokerClient::builder()
        .connect_to(broker.local_addr())
        .connect();
    assert!(matches!(unpinned, Err(BrokerError::Config(_))));

    // Explicit TOFU opt-in connects and exposes the server's verifying key for pinning.
    let tofu_client = BrokerClient::builder()
        .connect_to(broker.local_addr())
        .allow_unpinned_tofu(true)
        .connect()?;
    assert_eq!(
        tofu_client.server_verifying_key(),
        Some(broker.node_verifying_key())
    );
    drop(tofu_client);

    // 2. Register two users over pinned connection and prove Bob cannot attach/overwrite Alice's passkey!
    let client = BrokerClient::builder()
        .connect_to(broker.local_addr())
        .expect_server_key(broker.node_verifying_key())
        .connect()?;

    let alice_name = Username::parse("pin_alice")?;
    let bob_name = Username::parse("pin_bob")?;
    let (alice_payload, reg_a) = prepare_blind_registration(
        &RegisterUserRequest::new(alice_name.clone(), "Pinned!Alice99#Ok"),
        &PasswordPolicy::standard(),
        FAST_ARGON2,
        t0,
    )?;
    let (bob_payload, reg_b) = prepare_blind_registration(
        &RegisterUserRequest::new(bob_name.clone(), "Pinned!Bob88#Ok"),
        &PasswordPolicy::standard(),
        FAST_ARGON2,
        t0 + 1,
    )?;
    client.register_blind_user(&alice_payload)?;
    client.register_blind_user(&bob_payload)?;

    let ch_a = client.begin_password_login(opus, &alice_name, t0 + 10)?;
    let (alice_proof, _) = prove_password_login(&ch_a, b"Pinned!Alice99#Ok", None)?;
    let sess_a = client.finish_password_login(&alice_proof, t0 + 15)?;

    let ch_b = client.begin_password_login(opus, &bob_name, t0 + 20)?;
    let (bob_proof, _) = prove_password_login(&ch_b, b"Pinned!Bob88#Ok", None)?;
    let sess_b = client.finish_password_login(&bob_proof, t0 + 25)?;

    let alice_passkey = PasskeyCredentialRecord {
        credential_id: b"alice-unique-cred".to_vec(),
        user_id: reg_a.user_id,
        rp_id: "cantus.local".to_owned(),
        public_key: SigningKeyPair::generate()?.verifying_key(),
        sign_count: 1,
        prf_wrapped_umk: None,
        created_at_ms: t0 + 30,
    };

    // Bob's valid session token CANNOT register a passkey on Alice's user_id!
    assert!(
        client
            .register_passkey(&sess_b.token, &alice_passkey, t0 + 30)
            .is_err()
    );

    // Alice registers cleanly with her own token, then a duplicate credential_id fails!
    client.register_passkey(&sess_a.token, &alice_passkey, t0 + 35)?;
    assert!(
        client
            .register_passkey(&sess_a.token, &alice_passkey, t0 + 40)
            .is_err()
    );

    // Even Bob registering a passkey on his own account with Alice's credential_id is rejected!
    let hijack = PasskeyCredentialRecord {
        user_id: reg_b.user_id,
        ..alice_passkey
    };
    assert!(
        client
            .register_passkey(&sess_b.token, &hijack, t0 + 45)
            .is_err()
    );

    drop(client);
    broker.shutdown();
    Ok(())
}
