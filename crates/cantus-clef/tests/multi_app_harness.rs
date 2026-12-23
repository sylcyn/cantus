//! Milestone 2 verification harness: two independent apps ("todo" and "contacts") sharing one
//! zero-knowledge `Clef` account offline via `LocalIdentityBroker`, plus TOTP MFA, Passkey PRF,
//! Admin-signed Group Epoch rotation, Octave Admin Escrow, Personal Recovery Kits, and SQLite.

use cantus_clef::{
    AttributeValue, ClefError, ClefService, ClefStore, CreateGroupRequest, LocalIdentityBroker,
    LoginProof, MemoryClefStore, OctaveId, OpaqueLoginFinish, OpusId, PasskeyAssertion,
    PasskeyCredentialRecord, PasswordPolicy, PendingPasswordLogin, RegisterUserRequest,
    RosterEventKind, TotpConfig, UserId, UserProfile, Username, build_passkey_transcript,
    replay_and_verify_roster, unwrap_epoch_key_grant, unwrap_umk_with_passkey_prf,
    wrap_umk_with_passkey_prf,
};
use cantus_fermata::{
    Argon2Params, EnvelopeContext, EpochKey, FermataError, HybridKeyPair, PaddingProfile,
    RecoveryKit, SigningKeyPair, VaultEnvelope, VaultRecipient, random_array,
};
use cantus_tonic::RecordId;

const FAST_ARGON2: Argon2Params = Argon2Params {
    memory_kib: 1_024,
    iterations: 1,
    lanes: 1,
};

fn build_service<S: ClefStore>(store: S) -> Result<ClefService<S>, ClefError> {
    let authority = SigningKeyPair::generate()?;
    let totp_seal_key = EpochKey::generate(1)?;
    let svc = ClefService::new(store, authority, totp_seal_key)
        .with_password_policy(PasswordPolicy::enterprise())
        .with_argon2_params(FAST_ARGON2);
    svc.bootstrap_default_workspace(1_765_800_000_000)?;
    Ok(svc)
}

/// Runs the full multi-app To-do + Contacts + TOTP + Passkey + Escrow + Recovery scenario
/// against any `ClefStore` adapter (`MemoryClefStore` or `SqliteClefStore`).
#[allow(clippy::too_many_lines)]
fn run_full_multi_app_scenario<S: ClefStore>(store: S) -> Result<(), ClefError> {
    let svc = build_service(store)?;
    let now_ms: u64 = 1_765_800_000_000;

    // 1. Register Alice with custom optional attributes (email is optional, not hardcoded)
    let alice_name = Username::parse("alice")?;
    let mut alice_profile = UserProfile::new(&alice_name);
    alice_profile.set_attribute("email", AttributeValue::Text("alice@sylva.home".to_owned()));
    alice_profile.set_attribute("role_label", AttributeValue::Text("Founder".to_owned()));

    // Weak password must be rejected by enterprise policy
    assert!(matches!(
        svc.register_user(
            &RegisterUserRequest {
                opus_id: OpusId::DEFAULT,
                octave_id: OctaveId::DEFAULT,
                username: alice_name.clone(),
                password: "alice123".to_owned(),
                profile: alice_profile.clone(),
            },
            now_ms,
        ),
        Err(ClefError::PasswordPolicyViolation(_))
    ));

    let alice_pw = "Sovereign-Piano-42!";
    let alice = svc.register_user(
        &RegisterUserRequest {
            opus_id: OpusId::DEFAULT,
            octave_id: OctaveId::DEFAULT,
            username: alice_name.clone(),
            password: alice_pw.to_owned(),
            profile: alice_profile.clone(),
        },
        now_ms,
    )?;

    // Verify stored profile decrypts identically on client and server DB never holds plaintext email
    let decrypted_profile = svc.decrypt_user_profile(alice.user_id, &alice.master_key)?;
    assert_eq!(decrypted_profile, alice_profile);
    let stored_user = svc
        .store()
        .get_user(alice.user_id)?
        .ok_or(ClefError::NotFound)?;
    assert!(
        !stored_user
            .encrypted_profile
            .windows(b"alice@sylva.home".len())
            .any(|w| w == b"alice@sylva.home")
    );

    // 2. Enroll & confirm TOTP MFA on Alice's account
    let totp_secret = svc.enroll_totp(alice.user_id)?;
    let enroll_code = totp_secret.generate_code(now_ms / 1_000, TotpConfig::default());
    svc.confirm_totp(alice.user_id, enroll_code, now_ms / 1_000)?;

    // 3. Zero-knowledge OPAQUE password login (password never sent to ClefService)
    let login_time_ms = now_ms + 30_000; // Next 30s TOTP step
    let (pending1, ke1_1) = PendingPasswordLogin::start(alice_pw.as_bytes())?;
    let ch1 = svc.begin_login(OpusId::DEFAULT, &alice_name, &ke1_1, login_time_ms)?;
    let (proof_no_totp, _kek1) = pending1.finish_with_floor(&ch1, None, FAST_ARGON2)?;
    assert_eq!(
        svc.finish_password_login(&proof_no_totp, login_time_ms),
        Err(ClefError::TotpRequired)
    );

    // Replay of consumed challenge must fail
    assert_eq!(
        svc.finish_password_login(&proof_no_totp, login_time_ms),
        Err(ClefError::AuthenticationFailed)
    );

    // Fresh challenge with valid TOTP code succeeds and releases encrypted UMK
    let (pending2, ke1_2) = PendingPasswordLogin::start(alice_pw.as_bytes())?;
    let ch2 = svc.begin_login(OpusId::DEFAULT, &alice_name, &ke1_2, login_time_ms)?;
    let login_totp = totp_secret.generate_code(login_time_ms / 1_000, TotpConfig::default());
    let (proof_ok, vault_kek) = pending2.finish_with_floor(&ch2, Some(login_totp), FAST_ARGON2)?;
    let session = svc.finish_password_login(&proof_ok, login_time_ms)?;
    let unlocked_umk = ClefService::<S>::unwrap_session_master_key(&session, &vault_kek)?;

    // 4. Mode 2 Multi-App Sharing: unlock LocalIdentityBroker ONCE, serve BOTH "todo" and "contacts" offline
    let mut broker = LocalIdentityBroker::new(svc.authority_verifying_key());
    broker.unlock(session.token, unlocked_umk, login_time_ms)?;

    let todo_grant = broker.request_app_session("todo", login_time_ms + 5_000)?;
    let contacts_grant = broker.request_app_session("contacts", login_time_ms + 5_000)?;

    // Both independent apps verify the exact same identity offline
    todo_grant
        .token
        .verify(&broker.authority_verifying_key(), login_time_ms + 5_000)?;
    contacts_grant
        .token
        .verify(&broker.authority_verifying_key(), login_time_ms + 5_000)?;
    assert_eq!(todo_grant.token.claims.user_id, alice.user_id);
    assert_eq!(contacts_grant.token.claims.user_id, alice.user_id);

    // Cross-app HKDF key isolation: To-do app CANNOT decrypt Contacts records!
    let contact_ctx = EnvelopeContext {
        opus_id: OpusId::DEFAULT,
        octave_id: OctaveId::DEFAULT,
        record_id: RecordId::from_bytes([0x55; 16]),
        version: 1,
    };
    let sealed_contact = VaultEnvelope::seal_for_app(
        &contact_ctx,
        b"Jane Doe: 555-0199",
        &contacts_grant.app_key,
        PaddingProfile::Bucket4K,
    )?;
    assert_eq!(
        VaultEnvelope::open_with_app(&contact_ctx, &sealed_contact, &contacts_grant.app_key)?,
        b"Jane Doe: 555-0199"
    );
    assert_eq!(
        VaultEnvelope::open_with_app(&contact_ctx, &sealed_contact, &todo_grant.app_key),
        Err(FermataError::RecipientNotFound)
    );

    // 5. Passkey + PRF passwordless login unlocks the exact same UserMasterKey
    let passkey_kp = SigningKeyPair::generate()?;
    let prf_output = random_array::<32>()?;
    let prf_wrapped = wrap_umk_with_passkey_prf(
        OpusId::DEFAULT,
        OctaveId::DEFAULT,
        alice.user_id,
        &alice.master_key,
        &prf_output,
    )?;
    let cred_id = b"passkey-cred-01".to_vec();
    svc.register_passkey(&PasskeyCredentialRecord {
        credential_id: cred_id.clone(),
        user_id: alice.user_id,
        rp_id: "cantus.local".to_owned(),
        public_key: passkey_kp.verifying_key(),
        sign_count: 1,
        prf_wrapped_umk: Some(prf_wrapped),
        created_at_ms: login_time_ms,
    })?;

    let pk_ch = svc.begin_passkey_login(&cred_id, login_time_ms + 1_000)?;
    let pk_nonce = random_array::<32>()?;
    let pk_transcript = build_passkey_transcript("cantus.local", &pk_ch, &pk_nonce, 2)?;
    let pk_sig = passkey_kp.sign(&pk_transcript)?;
    let pk_session = svc.finish_passkey_login(
        &PasskeyAssertion {
            credential_id: cred_id,
            challenge_id: pk_ch.challenge_id,
            client_nonce: pk_nonce,
            sign_count: 2,
            signature: pk_sig,
        },
        login_time_ms + 1_000,
    )?;
    let prf_blob = pk_session
        .encrypted_umk
        .as_deref()
        .ok_or(ClefError::PasskeyInvalid)?;
    let pk_umk = unwrap_umk_with_passkey_prf(
        OpusId::DEFAULT,
        OctaveId::DEFAULT,
        alice.user_id,
        prf_blob,
        &prf_output,
    )?;
    assert_eq!(
        pk_umk
            .derive_app_key(OpusId::DEFAULT, OctaveId::DEFAULT, "contacts")?
            .key_id(),
        contacts_grant.app_key.key_id()
    );

    // 6. Multi-Octave Enterprise Company Setup + Octave Admin Escrow + Signed Group Epoch Rotation
    let company_opus = svc.create_opus(b"encrypted-acme-meta".to_vec(), login_time_ms)?;
    let escrow_admin_kp = HybridKeyPair::generate()?;
    let seattle_octave = svc.create_octave(
        company_opus.opus_id,
        Some(escrow_admin_kp.public_key().clone()),
        b"encrypted-seattle-meta".to_vec(),
        login_time_ms,
    )?;

    let bob_name = Username::parse("bob")?;
    let bob = svc.register_user(
        &RegisterUserRequest {
            opus_id: company_opus.opus_id,
            octave_id: seattle_octave.octave_id,
            username: bob_name.clone(),
            password: "Violin-Sonata-99!".to_owned(),
            profile: UserProfile::new(&bob_name),
        },
        login_time_ms,
    )?;

    let carol_name = Username::parse("carol")?;
    let carol = svc.register_user(
        &RegisterUserRequest {
            opus_id: company_opus.opus_id,
            octave_id: seattle_octave.octave_id,
            username: carol_name.clone(),
            password: "Cello-Cadence-88!".to_owned(),
            profile: UserProfile::new(&carol_name),
        },
        login_time_ms,
    )?;

    // Bob creates Engineering group (epoch 1) and adds Carol
    let eng = svc.create_group(
        &CreateGroupRequest {
            opus_id: company_opus.opus_id,
            octave_id: seattle_octave.octave_id,
            admin_user_id: bob.user_id,
            admin_signing_keypair: &bob.signing_keypair,
            initial_members: &[bob.user_id],
            encrypted_metadata: b"encrypted-eng-name".to_vec(),
        },
        login_time_ms,
    )?;
    let _added = svc.add_group_member(
        eng.group.group_id,
        bob.user_id,
        &bob.signing_keypair,
        carol.user_id,
        &eng.epoch_key,
        login_time_ms + 10,
    )?;

    // Revoke Carol -> rotates to epoch 2, wrapping ONLY for Bob + Seattle Octave Admin Escrow
    let rotated = svc.revoke_group_member_and_rotate(
        eng.group.group_id,
        bob.user_id,
        &bob.signing_keypair,
        carol.user_id,
        login_time_ms + 20,
    )?;
    assert_eq!(rotated.new_epoch_key.epoch(), 2);

    // Verify entire hash-chained roster passes Admin Ed25519 signature verification
    let chain = svc.verify_group_roster(eng.group.group_id)?;
    assert_eq!(chain.len(), 3);

    // Company Escrow Admin can recover epoch 2 key from the signed event (while cloud host remains blind)
    let RosterEventKind::MemberRevokedAndRotated { grants, .. } = &chain[2].kind else {
        return Err(ClefError::RosterChainInvalid);
    };
    assert!(!grants.iter().any(|g| g.recipient_user_id == carol.user_id));
    let escrow_grant = grants
        .iter()
        .find(|g| g.recipient_user_id == UserId::from_bytes([0u8; 16]))
        .ok_or(ClefError::EscrowNotEnabled)?;
    let escrowed_epoch2 = unwrap_epoch_key_grant(
        company_opus.opus_id,
        seattle_octave.octave_id,
        eng.group.group_id,
        escrow_grant,
        &escrow_admin_kp,
    )?;

    let doc_ctx = EnvelopeContext {
        opus_id: company_opus.opus_id,
        octave_id: seattle_octave.octave_id,
        record_id: RecordId::from_bytes([0xee; 16]),
        version: 2,
    };
    let sealed_doc = VaultEnvelope::seal(
        &doc_ctx,
        b"post-revocation roadmap",
        &[VaultRecipient::Epoch(&rotated.new_epoch_key)],
        PaddingProfile::Bucket256,
    )?;
    assert_eq!(
        VaultEnvelope::open_with_epoch(&doc_ctx, &sealed_doc, &escrowed_epoch2)?,
        b"post-revocation roadmap"
    );
    // Carol's old epoch 1 key cannot decrypt epoch 2 writes
    assert_eq!(
        VaultEnvelope::open_with_epoch(&doc_ctx, &sealed_doc, &eng.epoch_key),
        Err(FermataError::RecipientNotFound)
    );

    // 7. Offline Account Recovery with Personal Recovery Kit
    let printable_kit = alice.recovery_kit.to_printable();
    let parsed_kit = RecoveryKit::from_printable(&printable_kit)?;
    let new_pw = "Recovered-Symphony-77!";
    let recovered_umk =
        svc.recover_account_with_kit(alice.user_id, &parsed_kit, new_pw, Some(&alice_name))?;
    assert_eq!(
        recovered_umk
            .derive_app_key(OpusId::DEFAULT, OctaveId::DEFAULT, "contacts")?
            .key_id(),
        contacts_grant.app_key.key_id()
    );

    // Login with the new password succeeds (next TOTP step)
    let recovery_login_ms = login_time_ms + 60_000;
    let (pending3, ke1_3) = PendingPasswordLogin::start(new_pw.as_bytes())?;
    let ch3 = svc.begin_login(OpusId::DEFAULT, &alice_name, &ke1_3, recovery_login_ms)?;
    let totp3 = totp_secret.generate_code(recovery_login_ms / 1_000, TotpConfig::default());
    let (proof3, kek3) = pending3.finish_with_floor(&ch3, Some(totp3), FAST_ARGON2)?;
    let session3 = svc.finish_password_login(&proof3, recovery_login_ms)?;
    let umk3 = ClefService::<S>::unwrap_session_master_key(&session3, &kek3)?;
    assert_eq!(
        umk3.derive_app_key(OpusId::DEFAULT, OctaveId::DEFAULT, "contacts")?
            .key_id(),
        contacts_grant.app_key.key_id()
    );

    broker.lock();
    assert!(!broker.is_unlocked());
    assert!(matches!(
        broker.request_app_session("todo", recovery_login_ms),
        Err(ClefError::Unauthorized)
    ));

    Ok(())
}

#[test]
fn multi_app_harness_over_memory_store() -> Result<(), ClefError> {
    run_full_multi_app_scenario(MemoryClefStore::new())
}

#[cfg(feature = "sqlite")]
#[test]
fn multi_app_harness_over_sqlite_store() -> Result<(), ClefError> {
    let store = cantus_clef::SqliteClefStore::open_in_memory()?;
    run_full_multi_app_scenario(store)
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_persistent_file_migrations_are_idempotent() -> Result<(), ClefError> {
    let suffix = random_array::<8>()?;
    let mut hex = String::with_capacity(16);
    for b in suffix {
        use core::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let db_path = std::env::temp_dir().join(format!("cantus_clef_test_{hex}.sqlite"));

    {
        let store = cantus_clef::SqliteClefStore::open_file(&db_path)?;
        let svc = build_service(store)?;
        assert_eq!(svc.store().list_opuses()?.len(), 1);
        assert_eq!(svc.store().list_octaves(OpusId::DEFAULT)?.len(), 1);
    }

    // Re-opening the same SQLite file verifies migration checksums and preserves existing Opus/Octave
    {
        let reopened = cantus_clef::SqliteClefStore::open_file(&db_path)?;
        assert_eq!(reopened.list_opuses()?.len(), 1);
        assert_eq!(reopened.list_octaves(OpusId::DEFAULT)?.len(), 1);
    }

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("sqlite-shm"));
    Ok(())
}

#[test]
fn clef_pure_rust_migrations_render_both_sqlite_and_postgres() -> Result<(), ClefError> {
    let sqlite_sql =
        cantus_clef::adapters::migrations::preview_full_sql(cantus_tonic::SqlDialect::Sqlite)?;
    let pg_sql =
        cantus_clef::adapters::migrations::preview_full_sql(cantus_tonic::SqlDialect::Postgres)?;

    assert!(sqlite_sql.contains("CREATE TABLE IF NOT EXISTS clef_users"));
    assert!(sqlite_sql.contains("disabled INTEGER NOT NULL DEFAULT 0"));
    assert!(pg_sql.contains("CREATE TABLE IF NOT EXISTS clef_users"));
    assert!(pg_sql.contains("user_id BYTEA PRIMARY KEY NOT NULL"));
    assert!(pg_sql.contains("disabled BOOLEAN NOT NULL DEFAULT FALSE"));
    assert!(pg_sql.contains("created_at_ms BIGINT NOT NULL"));
    assert!(!sqlite_sql.contains("ALTER TABLE"));
    assert!(sqlite_sql.contains("opaque_record BLOB NOT NULL"));
    assert!(!sqlite_sql.contains("auth_verifying_key"));
    assert!(sqlite_sql.contains("idx_clef_opaque_challenges_pair"));
    assert!(pg_sql.contains("idx_clef_opaque_challenges_pair"));
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn shared_sqlite_db_coexists_with_app_migrations_and_supports_rollback() -> Result<(), ClefError> {
    use cantus_tonic::{MigrationBuilder, MigrationSpec};

    fn todo_up(m: &mut MigrationBuilder) {
        // Downstream app even uses a generic `users` table name with zero collision against `clef_users`!
        m.create_table("users", |t| {
            t.blob("id").primary_key();
            t.text("nickname").not_null();
        });
        m.create_table("todo_items", |t| {
            t.blob("item_id").primary_key();
            t.text("title").not_null();
            t.bool("done").not_null().default_bool(false);
        });
    }

    fn todo_down(m: &mut MigrationBuilder) {
        m.drop_table("todo_items");
        m.drop_table("users");
    }

    const APP_TODO_SPECS: &[MigrationSpec] = &[MigrationSpec {
        version: 1,
        name: "m0001_todo_init",
        up: todo_up,
        down: Some(todo_down),
    }];
    const TAMPERED_SPECS: &[MigrationSpec] = &[MigrationSpec {
        version: 1,
        name: "m0001_todo_init",
        up: |m| {
            m.create_table("users", |t| {
                t.blob("id").primary_key();
            });
        },
        down: Some(todo_down),
    }];

    let store = cantus_clef::SqliteClefStore::open_in_memory()?;
    // Both `cantus-clef` v1 and `app-todo` v1 coexist cleanly in `_cantus_migrations(component, version)`
    store.apply_component_migrations("app-todo", APP_TODO_SPECS)?;

    // Checksum tampering on an already-applied migration must be rejected immediately
    assert!(matches!(
        store.apply_component_migrations("app-todo", TAMPERED_SPECS),
        Err(ClefError::MigrationFailed(_))
    ));

    // Rebuild Clef's baseline without rolling back the application's tables.
    let rolled = store.rollback_last_component_migration(
        cantus_clef::adapters::migrations::MIGRATION_COMPONENT,
        cantus_clef::adapters::migrations::MIGRATIONS,
    )?;
    assert_eq!(rolled, Some(1));
    assert_eq!(
        store.inspect_component_migrations("app-todo", APP_TODO_SPECS)?[0].status,
        cantus_tonic::MigrationStatus::Applied
    );
    store.apply_component_migrations(
        cantus_clef::adapters::migrations::MIGRATION_COMPONENT,
        cantus_clef::adapters::migrations::MIGRATIONS,
    )?;

    // Verify Clef still operates normally after down -> up cycle
    let svc = build_service(store)?;
    assert_eq!(svc.store().list_opuses()?.len(), 1);
    Ok(())
}

#[test]
fn clef_schema_snapshot_describes_all_tables_and_indexes() -> Result<(), ClefError> {
    let snap = cantus_clef::adapters::migrations::schema_snapshot()?;
    assert_eq!(snap.tables().len(), 15);
    assert_eq!(snap.indexes().len(), 9);
    assert!(snap.tables().contains_key("clef_opuses"));
    assert!(snap.tables().contains_key("clef_octaves"));
    assert!(snap.tables().contains_key("clef_users"));
    assert!(snap.tables().contains_key("clef_totp_recovery_codes"));
    assert!(snap.tables().contains_key("clef_opaque_challenges"));
    assert!(snap.tables().contains_key("clef_roster_events"));
    assert!(snap.tables().contains_key("clef_recovery"));
    assert!(snap.tables().contains_key("clef_recovery_receipts"));
    assert!(snap.tables().contains_key("clef_security_events"));

    let summary = snap.to_string();
    assert!(summary.contains("TABLE clef_users"));
    assert!(summary.contains("INDEX idx_clef_octaves_opus ON clef_octaves (opus_id)"));
    assert!(summary.contains(
        "INDEX idx_clef_opaque_challenges_pair ON clef_opaque_challenges (user_id, client_tag_hash, expires_at_ms)"
    ));
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn inspect_migrations_and_shared_connection_work_end_to_end() -> Result<(), ClefError> {
    use cantus_tonic::{MigrationBuilder, MigrationSpec, MigrationStatus, RecordFilter};

    fn notes_up(m: &mut MigrationBuilder) {
        m.create_table("app_notes", |t| {
            t.blob("note_id").primary_key();
            t.text("body").not_null();
            t.int64("trashed_at_ms").nullable();
        });
    }

    const NOTES_SPECS: &[MigrationSpec] = &[MigrationSpec {
        version: 1,
        name: "m0001_notes",
        up: notes_up,
        down: None,
    }];
    const DRIFTED_SPECS: &[MigrationSpec] = &[MigrationSpec {
        version: 1,
        name: "m0001_notes",
        up: |m| {
            m.create_table("app_notes", |t| {
                t.blob("note_id").primary_key();
            });
        },
        down: None,
    }];

    // 1. Create a SQLite store and inspect both Clef (Applied) and app-notes (Pending)
    let primary_store = cantus_clef::SqliteClefStore::open_in_memory()?;
    let clef_reports = primary_store.inspect_migrations()?;
    assert_eq!(clef_reports.len(), 1);
    assert_eq!(clef_reports[0].status, MigrationStatus::Applied);
    assert_eq!(
        clef_reports[0].to_string(),
        "[APPLIED] cantus-clef v1 (m0001_init)"
    );

    let pending_notes = primary_store.inspect_component_migrations("app-notes", NOTES_SPECS)?;
    assert_eq!(pending_notes[0].status, MigrationStatus::Pending);

    // 2. Share the exact same Arc<Mutex<Connection>> across Clef and an app component
    let shared_conn = primary_store.shared_connection();
    let second_clef_handle = cantus_clef::SqliteClefStore::from_shared(shared_conn.clone())?;
    second_clef_handle.apply_component_migrations("app-notes", NOTES_SPECS)?;

    let applied_notes =
        second_clef_handle.inspect_component_migrations("app-notes", NOTES_SPECS)?;
    assert_eq!(applied_notes[0].status, MigrationStatus::Applied);

    let drifted_notes =
        second_clef_handle.inspect_component_migrations("app-notes", DRIFTED_SPECS)?;
    assert_eq!(drifted_notes[0].status, MigrationStatus::ChecksumMismatch);

    // 3. Verify RecordFilter global soft-delete SQL predicates work directly on the shared DB
    let active_pred = RecordFilter::default().sql_predicate("trashed_at_ms")?;
    let trashed_pred = RecordFilter::Trashed.sql_predicate("trashed_at_ms")?;
    {
        let conn = shared_conn
            .lock()
            .map_err(|_| ClefError::Storage("lock poisoned".to_owned()))?;
        conn.execute(
            "INSERT INTO app_notes (note_id, body, trashed_at_ms) VALUES (X'01', 'active note', NULL)",
            [],
        )
        .map_err(|e| ClefError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO app_notes (note_id, body, trashed_at_ms) VALUES (X'02', 'deleted note', 1765800000000)",
            [],
        )
        .map_err(|e| ClefError::Storage(e.to_string()))?;

        let active_count: i64 = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM app_notes WHERE {active_pred}"),
                [],
                |row| row.get(0),
            )
            .map_err(|e| ClefError::Storage(e.to_string()))?;
        let trashed_count: i64 = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM app_notes WHERE {trashed_pred}"),
                [],
                |row| row.get(0),
            )
            .map_err(|e| ClefError::Storage(e.to_string()))?;
        assert_eq!(active_count, 1);
        assert_eq!(trashed_count, 1);
    }

    // Clef still works cleanly on the exact same shared handle
    let svc = build_service(second_clef_handle)?;
    assert_eq!(svc.store().list_opuses()?.len(), 1);
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn run_day2_lifecycle_suite<S: ClefStore>(svc: &ClefService<S>) -> Result<(), ClefError> {
    let t0 = 1_767_000_000_000_u64;

    // 1. Fluent PasswordPolicy + fluent RegisterUserRequest!
    let custom_policy = PasswordPolicy::standard()
        .min_length(14)
        .require_symbol(true)
        .forbid_substring("cantus");
    assert!(custom_policy.validate("cantus!Strong99", None).is_err());
    assert!(custom_policy.validate("Sovereign!Vault99", None).is_ok());

    let username = Username::parse("lifecycle_user")?;
    let req = RegisterUserRequest::new(username.clone(), "Initial!Pass99#Ok")
        .with_email("old@home.local")
        .with_attr("role", AttributeValue::Text("owner".to_owned()));
    let reg = svc.register_user(&req, t0)?;

    // 2. Update encrypted profile & verify decryption reflects updated email.
    let updated_profile = UserProfile::new(&username).with_email("new@home.local");
    svc.update_user_profile(reg.user_id, &reg.master_key, &updated_profile)?;
    let decrypted = svc.decrypt_user_profile(reg.user_id, &reg.master_key)?;
    assert_eq!(
        decrypted.attributes.get("email"),
        Some(&AttributeValue::Text("new@home.local".to_owned()))
    );

    // 3. Change password -> old password fails, new password unwraps identical UMK!
    assert!(matches!(
        svc.change_password(
            reg.user_id,
            "Wrong!Current99#",
            "Rotated!Pass88#Ok",
            Some(&username)
        ),
        Err(ClefError::AuthenticationFailed)
    ));
    let umk_after_pw = svc.change_password(
        reg.user_id,
        "Initial!Pass99#Ok",
        "Rotated!Pass88#Ok",
        Some(&username),
    )?;
    assert_eq!(
        umk_after_pw
            .derive_app_key(OpusId::DEFAULT, OctaveId::DEFAULT, "notes")?
            .key_id(),
        reg.master_key
            .derive_app_key(OpusId::DEFAULT, OctaveId::DEFAULT, "notes")?
            .key_id()
    );

    // 4. Rotate Personal Recovery Kit -> old kit fails, new kit recovers identical UMK!
    let new_kit = svc.rotate_recovery_kit(reg.user_id, &reg.master_key)?;
    assert!(
        svc.recover_account_with_kit(
            reg.user_id,
            &reg.recovery_kit,
            "Another!Pass77#Ok",
            Some(&username)
        )
        .is_err()
    );
    let recovered_umk =
        svc.recover_account_with_kit(reg.user_id, &new_kit, "Final!Pass77#Ok", Some(&username))?;
    assert_eq!(
        recovered_umk
            .derive_app_key(OpusId::DEFAULT, OctaveId::DEFAULT, "notes")?
            .key_id(),
        reg.master_key
            .derive_app_key(OpusId::DEFAULT, OctaveId::DEFAULT, "notes")?
            .key_id()
    );

    // 5. Enroll & confirm TOTP with 28-char hyphenated recovery codes!
    let totp_secret = svc.enroll_totp(reg.user_id)?;
    let live_code = totp_secret.generate_code(t0 / 1_000, cantus_clef::TotpConfig::default());
    let recovery_codes: Vec<String> = svc
        .confirm_totp_with_recovery_codes(reg.user_id, live_code, t0 / 1_000, 4)?
        .iter()
        .map(|rc| String::from_utf8_lossy(rc.as_slice()).into_owned())
        .collect();
    assert_eq!(recovery_codes.len(), 4);
    assert_eq!(svc.remaining_totp_recovery_codes(reg.user_id)?, 4);
    for rc in &recovery_codes {
        assert_eq!(rc.len(), 34);
        assert_eq!(rc.split('-').count(), 7);
    }

    // Login using a lowercase/space-formatted hyphenated recovery code (no authenticator needed!).
    let (pending1, ke1_1) = PendingPasswordLogin::start(b"Final!Pass77#Ok")?;
    let ch1 = svc.begin_login(OpusId::DEFAULT, &username, &ke1_1, t0 + 1_000)?;
    let (proof1, _) = pending1.finish_with_floor(&ch1, None, FAST_ARGON2)?;
    let messy_rc = recovery_codes[0].to_lowercase().replace('-', " ");
    let sess1 = svc.finish_password_login(&proof1.with_recovery_code(messy_rc), t0 + 1_100)?;
    assert_eq!(svc.remaining_totp_recovery_codes(reg.user_id)?, 3);

    // Replaying the exact same burned single-use recovery code MUST fail!
    let (pending2, ke1_2) = PendingPasswordLogin::start(b"Final!Pass77#Ok")?;
    let ch2 = svc.begin_login(OpusId::DEFAULT, &username, &ke1_2, t0 + 2_000)?;
    let (proof2, _) = pending2.finish_with_floor(&ch2, None, FAST_ARGON2)?;
    assert_eq!(
        svc.finish_password_login(&proof2.with_recovery_code(&recovery_codes[0]), t0 + 2_100),
        Err(ClefError::InvalidTotpCode)
    );

    // 6. Stateless session revocation & account disable/re-enable!
    svc.verify_session_token(&sess1.token, t0 + 1_200)?;
    svc.revoke_user_sessions(reg.user_id, t0 + 3_000)?;
    assert_eq!(
        svc.verify_session_token(&sess1.token, t0 + 3_100),
        Err(ClefError::Unauthorized)
    );

    // Disable TOTP, re-login cleanly -> fresh token passes verify_session_token!
    assert!(svc.disable_totp(reg.user_id)?);
    assert_eq!(svc.remaining_totp_recovery_codes(reg.user_id)?, 0);
    let (pending3, ke1_3) = PendingPasswordLogin::start(b"Final!Pass77#Ok")?;
    let ch3 = svc.begin_login(OpusId::DEFAULT, &username, &ke1_3, t0 + 3_200)?;
    let (proof3, _) = pending3.finish_with_floor(&ch3, None, FAST_ARGON2)?;
    let sess3 = svc.finish_password_login(&proof3, t0 + 3_300)?;
    svc.verify_session_token(&sess3.token, t0 + 3_400)?;

    // Disable user -> blocks verify_session_token and login; re-enable restores access.
    svc.set_user_disabled(reg.user_id, true)?;
    assert_eq!(
        svc.verify_session_token(&sess3.token, t0 + 3_500),
        Err(ClefError::Unauthorized)
    );
    svc.set_user_disabled(reg.user_id, false)?;
    svc.verify_session_token(&sess3.token, t0 + 3_600)?;

    // 7. Passkey list + remove!
    let pk_kp = SigningKeyPair::generate()?;
    svc.register_passkey(&PasskeyCredentialRecord {
        credential_id: b"pk-remove-me".to_vec(),
        user_id: reg.user_id,
        rp_id: "cantus.local".to_owned(),
        public_key: pk_kp.verifying_key(),
        sign_count: 1,
        prf_wrapped_umk: None,
        created_at_ms: t0,
    })?;
    assert_eq!(svc.list_passkeys(reg.user_id)?.len(), 1);
    assert!(svc.remove_passkey(reg.user_id, b"pk-remove-me")?);
    assert_eq!(svc.list_passkeys(reg.user_id)?.len(), 0);
    Ok(())
}

#[test]
fn day2_lifecycle_and_recovery_codes_memory_and_sqlite() -> Result<(), ClefError> {
    let mem_svc = build_service(MemoryClefStore::new())?;
    run_day2_lifecycle_suite(&mem_svc)?;

    #[cfg(feature = "sqlite")]
    {
        let sql_svc = build_service(cantus_clef::SqliteClefStore::open_in_memory()?)?;
        run_day2_lifecycle_suite(&sql_svc)?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn run_security_hardening_suite<S: cantus_clef::ClefStore>(
    svc: &ClefService<S>,
) -> Result<(), ClefError> {
    let t0: u64 = 1_767_100_000_000;
    svc.bootstrap_default_workspace(t0)?;

    let alice_name = Username::parse("hardened_alice")?;
    let bob_name = Username::parse("hardened_bob")?;
    let alice = svc.register_user(
        &RegisterUserRequest::new(alice_name.clone(), "Hardened!Alice99#Ok"),
        t0,
    )?;
    let bob = svc.register_user(
        &RegisterUserRequest::new(bob_name.clone(), "Hardened!Bob88#Ok"),
        t0 + 10,
    )?;

    // 1. Fake-KE2 anti-enumeration: unknown AND disabled users return structurally valid
    //    fake KE2 responses on Step 1 and fail uniformly during client verification / Step 2!
    let ghost = Username::parse("no_such_user")?;
    let (ghost_pending, ghost_ke1) = PendingPasswordLogin::start(b"Any!Password99#Ok")?;
    let ghost_ch = svc.begin_login(OpusId::DEFAULT, &ghost, &ghost_ke1, t0 + 20)?;
    assert_eq!(
        ghost_pending
            .finish_with_floor(&ghost_ch, None, FAST_ARGON2)
            .err(),
        Some(ClefError::AuthenticationFailed)
    );
    // Submitting a forged KE3 for a fake challenge fails uniformly without DB persistence.
    assert_eq!(
        svc.finish_password_login(
            &LoginProof {
                challenge_id: ghost_ch.challenge_id,
                ke3: OpaqueLoginFinish {
                    client_mac: [0x11; 32],
                },
                totp_code: None,
                totp_recovery_code: None,
            },
            t0 + 21,
        ),
        Err(ClefError::AuthenticationFailed)
    );

    svc.set_user_disabled(bob.user_id, true)?;
    let (dis_pending, dis_ke1) = PendingPasswordLogin::start(b"Hardened!Bob88#Ok")?;
    let dis_ch = svc.begin_login(OpusId::DEFAULT, &bob_name, &dis_ke1, t0 + 25)?;
    assert_eq!(
        dis_pending
            .finish_with_floor(&dis_ch, None, FAST_ARGON2)
            .err(),
        Some(ClefError::AuthenticationFailed)
    );
    svc.set_user_disabled(bob.user_id, false)?;

    // 2. Authenticated passkey registration enforces ownership AND rejects duplicate credential_id!
    //    Default `finish()` enforces `Argon2Params::MIN_PRODUCTION` and rejects downgraded FAST_ARGON2!
    let (pending_floor, ke1_floor) = PendingPasswordLogin::start(b"Hardened!Alice99#Ok")?;
    let ch_floor = svc.begin_login(OpusId::DEFAULT, &alice_name, &ke1_floor, t0 + 28)?;
    assert_eq!(
        pending_floor.finish(&ch_floor, None).err(),
        Some(ClefError::Fermata(
            cantus_fermata::FermataError::PasswordKdfFailed
        ))
    );
    let (pending_a, ke1_a) = PendingPasswordLogin::start(b"Hardened!Alice99#Ok")?;
    let ch_a = svc.begin_login(OpusId::DEFAULT, &alice_name, &ke1_a, t0 + 30)?;
    let (proof_a, _) = pending_a.finish_with_floor(&ch_a, None, FAST_ARGON2)?;
    let sess_a = svc.finish_password_login(&proof_a, t0 + 40)?;

    let pk_kp = SigningKeyPair::generate()?;
    let alice_pk = PasskeyCredentialRecord {
        credential_id: b"shared-cred-id".to_vec(),
        user_id: alice.user_id,
        rp_id: "cantus.local".to_owned(),
        public_key: pk_kp.verifying_key(),
        sign_count: 1,
        prf_wrapped_umk: None,
        created_at_ms: t0 + 45,
    };
    svc.register_passkey_authenticated(&sess_a.token, &alice_pk, t0 + 45)?;

    // Duplicate credential_id MUST fail with AlreadyExists (cannot overwrite existing passkey!).
    assert_eq!(
        svc.register_passkey_authenticated(&sess_a.token, &alice_pk, t0 + 50),
        Err(ClefError::AlreadyExists)
    );

    // Alice's session token CANNOT register a passkey onto Bob's account!
    let forged_bob_pk = PasskeyCredentialRecord {
        credential_id: b"forged-bob-cred".to_vec(),
        user_id: bob.user_id,
        rp_id: "cantus.local".to_owned(),
        public_key: pk_kp.verifying_key(),
        sign_count: 1,
        prf_wrapped_umk: None,
        created_at_ms: t0 + 55,
    };
    assert_eq!(
        svc.register_passkey_authenticated(&sess_a.token, &forged_bob_pk, t0 + 55),
        Err(ClefError::Unauthorized)
    );

    // 3. Per-account rate limiting blocks brute force after 5 failed OPAQUE KE3 attempts,
    //    then clears after the lockout window and resets on successful authentication.
    for i in 0..5u64 {
        let (pending_bad, ke1_bad) = PendingPasswordLogin::start(b"Wrong!Pass99#Bad")?;
        let ch = svc.begin_login(OpusId::DEFAULT, &bob_name, &ke1_bad, t0 + 1_000 + i * 100)?;
        // Honest client detects wrong password locally during KE2 envelope/MAC verification.
        assert_eq!(
            pending_bad.finish_with_floor(&ch, None, FAST_ARGON2).err(),
            Some(ClefError::AuthenticationFailed)
        );
        // Active attacker sending forged KE3 is rejected and increments the server rate limiter.
        let forged_proof = LoginProof {
            challenge_id: ch.challenge_id,
            ke3: OpaqueLoginFinish {
                client_mac: [0xaa; 32],
            },
            totp_code: None,
            totp_recovery_code: None,
        };
        assert_eq!(
            svc.finish_password_login(&forged_proof, t0 + 1_050 + i * 100),
            Err(ClefError::AuthenticationFailed)
        );
    }
    let (_pending_rl, ke1_rl) = PendingPasswordLogin::start(b"Hardened!Bob88#Ok")?;
    assert_eq!(
        svc.begin_login(OpusId::DEFAULT, &bob_name, &ke1_rl, t0 + 2_000),
        Err(ClefError::RateLimited)
    );

    // After the 60s lockout window elapses, Bob can log in normally again.
    let (pending_ok, ke1_ok) = PendingPasswordLogin::start(b"Hardened!Bob88#Ok")?;
    let ch_ok = svc.begin_login(OpusId::DEFAULT, &bob_name, &ke1_ok, t0 + 100_000)?;
    let (proof_ok, _) = pending_ok.finish_with_floor(&ch_ok, None, FAST_ARGON2)?;
    let sess_ok = svc.finish_password_login(&proof_ok, t0 + 100_010)?;
    svc.verify_session_token(&sess_ok.token, t0 + 100_020)?;

    // 4. Authoritative client-side roster replay verifies pinned admin key & min_seq anti-rollback.
    let grp = svc.create_group(
        &CreateGroupRequest {
            opus_id: OpusId::DEFAULT,
            octave_id: OctaveId::DEFAULT,
            admin_user_id: alice.user_id,
            admin_signing_keypair: &alice.signing_keypair,
            initial_members: &[alice.user_id],
            encrypted_metadata: b"hardened-group".to_vec(),
        },
        t0 + 100_030,
    )?;
    let _added = svc.add_group_member(
        grp.group.group_id,
        alice.user_id,
        &alice.signing_keypair,
        bob.user_id,
        &grp.epoch_key,
        t0 + 100_040,
    )?;
    let events = svc.verify_group_roster(grp.group.group_id)?;
    let verified = replay_and_verify_roster(&events, &alice.signing_keypair.verifying_key(), 2)?;
    assert_eq!(verified.current_epoch, 1);
    assert_eq!(verified.head_seq, 2);
    assert!(verified.members.contains(&alice.user_id));
    assert!(verified.members.contains(&bob.user_id));
    // Swapping pinned admin key MUST fail!
    assert_eq!(
        replay_and_verify_roster(&events, &bob.signing_keypair.verifying_key(), 1),
        Err(ClefError::RosterChainInvalid)
    );
    // Tail-truncation rollback (min_seq = 3 when server only sent 2 events) MUST fail!
    assert_eq!(
        replay_and_verify_roster(&events, &alice.signing_keypair.verifying_key(), 3),
        Err(ClefError::RosterChainInvalid)
    );
    Ok(())
}

#[test]
fn clef_security_hardening_memory_and_sqlite() -> Result<(), ClefError> {
    let mem_svc = build_service(MemoryClefStore::new())?;
    run_security_hardening_suite(&mem_svc)?;

    #[cfg(feature = "sqlite")]
    {
        let sql_svc = build_service(cantus_clef::SqliteClefStore::open_in_memory()?)?;
        run_security_hardening_suite(&sql_svc)?;
    }
    Ok(())
}

#[cfg(feature = "sqlite")]
#[allow(clippy::too_many_lines)]
#[test]
fn clef_round3_sealed_challenges_caps_audience_and_peer_throttling() -> Result<(), ClefError> {
    let store = cantus_clef::SqliteClefStore::open_in_memory()?;
    let shared_conn = store.shared_connection();
    {
        let conn = shared_conn
            .lock()
            .map_err(|_| ClefError::Storage("lock poisoned".to_owned()))?;
        let secure_delete: i64 = conn
            .query_row("PRAGMA secure_delete;", [], |r| r.get(0))
            .map_err(|e| ClefError::Storage(e.to_string()))?;
        assert_eq!(secure_delete, 1);
    }
    let auth_kp = SigningKeyPair::generate()?;
    let totp_seal = EpochKey::generate(1)?;
    let svc = ClefService::new(store, auth_kp, totp_seal)
        .with_argon2_params(FAST_ARGON2)
        .with_token_audience("cantus-echo");
    let t0: u64 = 1_767_200_000_000;
    svc.bootstrap_default_workspace(t0)?;

    let uname = Username::parse("sealed_alice")?;
    let _alice = svc.register_user(
        &RegisterUserRequest::new(uname.clone(), "Sealed!Alice99#Ok"),
        t0,
    )?;

    // 1. Persisted SQLite challenge rows MUST be 105-byte sealed ciphertext, NOT plaintext!
    let (_p0, ke1_0) = PendingPasswordLogin::start(b"Sealed!Alice99#Ok")?;
    let ch0 = svc.begin_login(OpusId::DEFAULT, &uname, &ke1_0, t0 + 100)?;
    {
        let conn = shared_conn
            .lock()
            .map_err(|_| ClefError::Storage("lock poisoned".to_owned()))?;
        let blob: Vec<u8> = conn
            .query_row(
                "SELECT opaque_state FROM clef_opaque_challenges WHERE challenge_id = ?1",
                [ch0.challenge_id.as_slice()],
                |r| r.get(0),
            )
            .map_err(|e| ClefError::Storage(e.to_string()))?;
        assert_eq!(blob.len(), 105, "sealed OPAQUE state must be 105 bytes");
        // Tampering with the sealed ciphertext must reject login.
        let mut tampered = blob;
        tampered[40] ^= 0xff;
        conn.execute(
            "UPDATE clef_opaque_challenges SET opaque_state = ?1 WHERE challenge_id = ?2",
            rusqlite::params![tampered.as_slice(), ch0.challenge_id.as_slice()],
        )
        .map_err(|e| ClefError::Storage(e.to_string()))?;
    }
    let bad_proof = LoginProof {
        challenge_id: ch0.challenge_id,
        ke3: OpaqueLoginFinish {
            client_mac: [0x00; 32],
        },
        totp_code: None,
        totp_recovery_code: None,
    };
    assert_eq!(
        svc.finish_password_login(&bad_proof, t0 + 110),
        Err(ClefError::AuthenticationFailed)
    );

    // 2. Per-user challenge cap (16) AND expired challenge purge on insert!
    for i in 0..24u64 {
        let (_p, ke1) = PendingPasswordLogin::start(b"Sealed!Alice99#Ok")?;
        let _ = svc.begin_login(OpusId::DEFAULT, &uname, &ke1, t0 + 1_000 + i * 10)?;
    }
    {
        let conn = shared_conn
            .lock()
            .map_err(|_| ClefError::Storage("lock poisoned".to_owned()))?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM clef_opaque_challenges", [], |r| {
                r.get(0)
            })
            .map_err(|e| ClefError::Storage(e.to_string()))?;
        assert_eq!(count, 16, "per-user OPAQUE challenges must be capped at 16");
    }
    // Advancing time beyond TTL (2 minutes) and inserting 1 new challenge purges all 16 expired rows.
    let (_p_fresh, ke1_fresh) = PendingPasswordLogin::start(b"Sealed!Alice99#Ok")?;
    let _ch_fresh = svc.begin_login(OpusId::DEFAULT, &uname, &ke1_fresh, t0 + 300_000)?;
    {
        let conn = shared_conn
            .lock()
            .map_err(|_| ClefError::Storage("lock poisoned".to_owned()))?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM clef_opaque_challenges", [], |r| {
                r.get(0)
            })
            .map_err(|e| ClefError::Storage(e.to_string()))?;
        assert_eq!(count, 1, "expired challenges must be purged on insert");
    }

    // 3. Peer-scoped rate limiting: attacker IP gets locked out while legitimate IP succeeds!
    let lookup_hash = uname.lookup_hash(OpusId::DEFAULT);
    let attacker_ip = b"198.51.100.66";
    let legit_ip = b"198.51.100.77";
    for i in 0..5u64 {
        let (_p, ke1) = PendingPasswordLogin::start(b"Wrong!Pass99#Bad")?;
        let ch = svc.begin_login_by_lookup_hash_for_client(
            OpusId::DEFAULT,
            &lookup_hash,
            &ke1,
            Some(attacker_ip),
            t0 + 400_000 + i * 100,
        )?;
        let forged = LoginProof {
            challenge_id: ch.challenge_id,
            ke3: OpaqueLoginFinish {
                client_mac: [0x55; 32],
            },
            totp_code: None,
            totp_recovery_code: None,
        };
        assert_eq!(
            svc.finish_password_login_for_client(
                &forged,
                Some(attacker_ip),
                t0 + 400_050 + i * 100
            ),
            Err(ClefError::AuthenticationFailed)
        );
    }
    let (_p_att, ke1_att) = PendingPasswordLogin::start(b"Sealed!Alice99#Ok")?;
    assert_eq!(
        svc.begin_login_by_lookup_hash_for_client(
            OpusId::DEFAULT,
            &lookup_hash,
            &ke1_att,
            Some(attacker_ip),
            t0 + 401_000,
        ),
        Err(ClefError::RateLimited)
    );
    // Legitimate peer logs in cleanly and receives an audience-bound V2 token!
    let (p_legit, ke1_legit) = PendingPasswordLogin::start(b"Sealed!Alice99#Ok")?;
    let ch_legit = svc.begin_login_by_lookup_hash_for_client(
        OpusId::DEFAULT,
        &lookup_hash,
        &ke1_legit,
        Some(legit_ip),
        t0 + 401_000,
    )?;
    let (proof_legit, _) = p_legit.finish_with_floor(&ch_legit, None, FAST_ARGON2)?;
    let sess = svc.finish_password_login_for_client(&proof_legit, Some(legit_ip), t0 + 401_050)?;
    assert_eq!(sess.token.claims.audience.as_deref(), Some("cantus-echo"));
    svc.verify_session_token(&sess.token, t0 + 401_100)?;
    assert_eq!(
        sess.token
            .verify_audience(&svc.authority_verifying_key(), "other-app", t0 + 401_100),
        Err(ClefError::Unauthorized)
    );
    Ok(())
}

fn forged_proof(challenge_id: [u8; 16]) -> LoginProof {
    LoginProof {
        challenge_id,
        ke3: OpaqueLoginFinish {
            client_mac: [0x5a; 32],
        },
        totp_code: None,
        totp_recovery_code: None,
    }
}

fn client_ip(n: u64) -> Vec<u8> {
    format!("203.0.113.{n}").into_bytes()
}

/// One wrong-password attempt against `lookup_hash` from `ip`; returns the begin error if the
/// begin itself was refused.
fn failed_login_attempt<S: ClefStore>(
    svc: &ClefService<S>,
    lookup_hash: &[u8; 32],
    ip: &[u8],
    now_ms: u64,
) -> Result<(), ClefError> {
    let (_p, ke1) = PendingPasswordLogin::start(b"Wrong!Guess99#Bad")?;
    let ch = svc.begin_login_by_lookup_hash_for_client(
        OpusId::DEFAULT,
        lookup_hash,
        &ke1,
        Some(ip),
        now_ms,
    )?;
    assert_eq!(
        svc.finish_password_login_for_client(&forged_proof(ch.challenge_id), Some(ip), now_ms + 1),
        Err(ClefError::AuthenticationFailed)
    );
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn run_login_abuse_suite<S: ClefStore>(svc: &ClefService<S>) -> Result<(), ClefError> {
    let t0: u64 = 1_768_000_000_000;
    let password = "Abuse!Victim99#Ok";
    let victim_name = Username::parse("abuse_victim")?;
    let victim = svc.register_user(&RegisterUserRequest::new(victim_name.clone(), password), t0)?;
    let victim_hash = victim_name.lookup_hash(OpusId::DEFAULT);
    let victim_ip = b"198.51.100.7";

    // 1. Challenge eviction isolation: another client flooding begins for the victim's lookup
    //    hash must not evict the victim's in-flight challenge.
    let (pending, ke1) = PendingPasswordLogin::start(password.as_bytes())?;
    let victim_ch = svc.begin_login_by_lookup_hash_for_client(
        OpusId::DEFAULT,
        &victim_hash,
        &ke1,
        Some(victim_ip),
        t0 + 10,
    )?;
    let flood_ip = client_ip(200);
    for i in 0..24u64 {
        let (_p, flood_ke1) = PendingPasswordLogin::start(b"irrelevant")?;
        svc.begin_login_by_lookup_hash_for_client(
            OpusId::DEFAULT,
            &victim_hash,
            &flood_ke1,
            Some(&flood_ip),
            t0 + 20 + i,
        )?;
    }
    let (proof, _) = pending.finish_with_floor(&victim_ch, None, FAST_ARGON2)?;
    let sess = svc.finish_password_login_for_client(&proof, Some(victim_ip), t0 + 100)?;
    assert_eq!(sess.token.claims.user_id, victim.user_id);

    // 2. Same for Passkey challenges, with the client tag threaded through.
    let passkey_kp = SigningKeyPair::generate()?;
    let cred_id = b"abuse-passkey-01".to_vec();
    svc.register_passkey(&PasskeyCredentialRecord {
        credential_id: cred_id.clone(),
        user_id: victim.user_id,
        rp_id: "cantus.local".to_owned(),
        public_key: passkey_kp.verifying_key(),
        sign_count: 1,
        prf_wrapped_umk: None,
        created_at_ms: t0,
    })?;
    let pk_ch = svc.begin_passkey_login_for_client(&cred_id, Some(victim_ip), t0 + 200)?;
    for i in 0..24u64 {
        svc.begin_passkey_login_for_client(&cred_id, Some(&flood_ip), t0 + 210 + i)?;
    }
    let nonce = random_array::<32>()?;
    let transcript = build_passkey_transcript("cantus.local", &pk_ch, &nonce, 2)?;
    let pk_sess = svc.finish_passkey_login_for_client(
        &PasskeyAssertion {
            credential_id: cred_id.clone(),
            challenge_id: pk_ch.challenge_id,
            client_nonce: nonce,
            sign_count: 2,
            signature: passkey_kp.sign(&transcript)?,
        },
        Some(victim_ip),
        t0 + 300,
    )?;
    assert_eq!(pk_sess.token.claims.user_id, victim.user_id);

    // 3. Begin budget: the flooding client (48 begins so far) runs out of begins within the
    //    window; other clients are unaffected.
    let mut refused_at = None;
    for i in 0..32u64 {
        let (_p, flood_ke1) = PendingPasswordLogin::start(b"irrelevant")?;
        if let Err(e) = svc.begin_login_by_lookup_hash_for_client(
            OpusId::DEFAULT,
            &victim_hash,
            &flood_ke1,
            Some(&flood_ip),
            t0 + 400 + i,
        ) {
            assert_eq!(e, ClefError::RateLimited);
            refused_at = Some(48 + i);
            break;
        }
    }
    assert_eq!(refused_at, Some(60), "begin budget is 60 per client window");
    assert_eq!(
        svc.begin_passkey_login_for_client(&cred_id, Some(&flood_ip), t0 + 500),
        Err(ClefError::RateLimited)
    );
    let (_p, ok_ke1) = PendingPasswordLogin::start(password.as_bytes())?;
    svc.begin_login_by_lookup_hash_for_client(
        OpusId::DEFAULT,
        &victim_hash,
        &ok_ke1,
        Some(victim_ip),
        t0 + 500,
    )?;

    // 4. Passkey failures are scoped per client: an abusive client locks only itself out.
    let pk_attacker_ip = client_ip(201);
    for i in 0..5u64 {
        let ch = svc.begin_passkey_login_for_client(
            &cred_id,
            Some(&pk_attacker_ip),
            t0 + 1_000 + i * 10,
        )?;
        assert_eq!(
            svc.finish_passkey_login_for_client(
                &PasskeyAssertion {
                    credential_id: cred_id.clone(),
                    challenge_id: ch.challenge_id,
                    client_nonce: [0u8; 32],
                    sign_count: 9,
                    signature: passkey_kp.sign(b"not the transcript")?,
                },
                Some(&pk_attacker_ip),
                t0 + 1_005 + i * 10,
            ),
            Err(ClefError::PasskeyInvalid)
        );
    }
    assert_eq!(
        svc.begin_passkey_login_for_client(&cred_id, Some(&pk_attacker_ip), t0 + 2_000),
        Err(ClefError::RateLimited)
    );
    svc.begin_passkey_login_for_client(&cred_id, Some(victim_ip), t0 + 2_000)?;

    // 5. Unknown accounts are rate limited exactly like real ones from the same client.
    let ghost_hash = Username::parse("abuse_ghost")?.lookup_hash(OpusId::DEFAULT);
    for (hash, ip) in [
        (&victim_hash, client_ip(202)),
        (&ghost_hash, client_ip(203)),
    ] {
        for i in 0..5u64 {
            failed_login_attempt(svc, hash, &ip, t0 + 3_000 + i * 10)?;
        }
        assert_eq!(
            failed_login_attempt(svc, hash, &ip, t0 + 3_100),
            Err(ClefError::RateLimited)
        );
    }

    // 6. Aggregate per-account ceiling: an attacker rotating client tags (one guess each, so no
    //    per-(user, client) bucket ever locks) is still capped at 50 failures per window.
    let target_name = Username::parse("abuse_target")?;
    svc.register_user(&RegisterUserRequest::new(target_name.clone(), password), t0)?;
    let target_hash = target_name.lookup_hash(OpusId::DEFAULT);
    let t1 = t0 + 10_000;
    for n in 0..50u64 {
        failed_login_attempt(svc, &target_hash, &client_ip(1_000 + n), t1 + n * 10)?;
    }
    assert_eq!(
        failed_login_attempt(svc, &target_hash, &client_ip(2_000), t1 + 1_000),
        Err(ClefError::RateLimited)
    );
    // The aggregate lockout is short (5 windows), after which the owner can log in again.
    let (pending, ke1) = PendingPasswordLogin::start(password.as_bytes())?;
    let ch = svc.begin_login_by_lookup_hash_for_client(
        OpusId::DEFAULT,
        &target_hash,
        &ke1,
        Some(victim_ip),
        t1 + 301_000,
    )?;
    let (proof, _) = pending.finish_with_floor(&ch, None, FAST_ARGON2)?;
    svc.finish_password_login_for_client(&proof, Some(victim_ip), t1 + 301_010)?;

    // 7. Fake logins report a stable, keyed choice among the Opus's Octaves (not always the
    //    first one).
    let opus = svc.create_opus(Vec::new(), t0)?;
    let mut octaves = Vec::new();
    for _ in 0..8 {
        octaves.push(
            svc.create_octave(opus.opus_id, None, Vec::new(), t0)?
                .octave_id,
        );
    }
    let mut seen = Vec::new();
    for n in 0..32u8 {
        let hash = [n; 32];
        let (_p, ke1) = PendingPasswordLogin::start(b"irrelevant")?;
        let first = svc.begin_login_by_lookup_hash(opus.opus_id, &hash, &ke1, t1 + 400_000)?;
        let again = svc.begin_login_by_lookup_hash(opus.opus_id, &hash, &ke1, t1 + 400_001)?;
        assert_eq!(first.octave_id, again.octave_id);
        assert_eq!(first.user_id, again.user_id);
        assert!(octaves.contains(&first.octave_id));
        if !seen.contains(&first.octave_id) {
            seen.push(first.octave_id);
        }
    }
    assert!(seen.len() > 1, "fake Octave must vary with the lookup hash");
    Ok(())
}

#[test]
fn clef_login_abuse_limits_memory_and_sqlite() -> Result<(), ClefError> {
    let mem_svc = build_service(MemoryClefStore::new())?;
    run_login_abuse_suite(&mem_svc)?;

    #[cfg(feature = "sqlite")]
    {
        let sql_svc = build_service(cantus_clef::SqliteClefStore::open_in_memory()?)?;
        run_login_abuse_suite(&sql_svc)?;
    }
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn clef_sqlite_challenge_tables_work_matched_and_bounded() -> Result<(), ClefError> {
    let store = cantus_clef::SqliteClefStore::open_in_memory()?;
    let shared_conn = store.shared_connection();
    {
        let conn = shared_conn
            .lock()
            .map_err(|_| ClefError::Storage("lock poisoned".to_owned()))?;
        let secure_delete: i64 = conn
            .query_row("PRAGMA secure_delete;", [], |r| r.get(0))
            .map_err(|e| ClefError::Storage(e.to_string()))?;
        assert_eq!(secure_delete, 1);
    }
    let svc = build_service(store)?;
    let t0: u64 = 1_768_100_000_000;
    let count = |table: &str| -> Result<i64, ClefError> {
        let conn = shared_conn
            .lock()
            .map_err(|_| ClefError::Storage("lock poisoned".to_owned()))?;
        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .map_err(|e| ClefError::Storage(e.to_string()))
    };

    // A fake login (unknown account) stores a sealed challenge row just like a real one, and
    // that challenge can never be finished.
    let ghost_hash = Username::parse("bounded_ghost")?.lookup_hash(OpusId::DEFAULT);
    let (_p, ke1) = PendingPasswordLogin::start(b"irrelevant")?;
    let fake = svc.begin_login_by_lookup_hash(OpusId::DEFAULT, &ghost_hash, &ke1, t0)?;
    assert_eq!(count("clef_opaque_challenges")?, 1);
    assert_eq!(
        svc.finish_password_login(&forged_proof(fake.challenge_id), t0 + 1),
        Err(ClefError::AuthenticationFailed)
    );

    // Passkey challenges are purged on insert once expired.
    let user = svc.register_user(
        &RegisterUserRequest::new(Username::parse("bounded_user")?, "Bounded!User99#Ok"),
        t0,
    )?;
    let cred_id = b"bounded-passkey".to_vec();
    svc.register_passkey(&PasskeyCredentialRecord {
        credential_id: cred_id.clone(),
        user_id: user.user_id,
        rp_id: "cantus.local".to_owned(),
        public_key: SigningKeyPair::generate()?.verifying_key(),
        sign_count: 1,
        prf_wrapped_umk: None,
        created_at_ms: t0,
    })?;
    for i in 0..4u64 {
        svc.begin_passkey_login(&cred_id, t0 + i)?;
    }
    assert_eq!(count("clef_login_challenges")?, 4);
    svc.begin_passkey_login(&cred_id, t0 + 300_000)?;
    assert_eq!(count("clef_login_challenges")?, 1);

    // Global cap: the table is filled by one (untagged) flood. That tag is refused more
    // challenges, while a different client still gets one by displacing the flood's oldest row.
    {
        let conn = shared_conn
            .lock()
            .map_err(|_| ClefError::Storage("lock poisoned".to_owned()))?;
        conn.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 16384)
             INSERT INTO clef_opaque_challenges
                 (challenge_id, user_id, opus_id, octave_id, opaque_state, session_generation,
                  expires_at_ms)
             SELECT randomblob(16), randomblob(16), zeroblob(16), zeroblob(16), zeroblob(105), 0, ?1
             FROM n",
            rusqlite::params![i64::try_from(t0 + 900_000).unwrap_or(i64::MAX)],
        )
        .map_err(|e| ClefError::Storage(e.to_string()))?;
    }
    let (_p, ke1) = PendingPasswordLogin::start(b"irrelevant")?;
    assert_eq!(
        svc.begin_login_by_lookup_hash(OpusId::DEFAULT, &ghost_hash, &ke1, t0 + 400_000),
        Err(ClefError::RateLimited)
    );
    assert_eq!(count("clef_opaque_challenges")?, 16_384);
    let (_p, ke1) = PendingPasswordLogin::start(b"irrelevant")?;
    let other_client = svc.begin_login_by_lookup_hash_for_client(
        OpusId::DEFAULT,
        &ghost_hash,
        &ke1,
        Some(b"198.51.100.7"),
        t0 + 400_000,
    )?;
    assert_eq!(count("clef_opaque_challenges")?, 16_384);
    assert_eq!(
        svc.finish_password_login(&forged_proof(other_client.challenge_id), t0 + 400_001),
        Err(ClefError::AuthenticationFailed)
    );
    Ok(())
}

fn run_workspace_integrity_suite<S: ClefStore>(svc: &ClefService<S>) -> Result<(), ClefError> {
    let t0: u64 = 1_771_000_000_000;
    let escrow = HybridKeyPair::generate()?;
    let victim_opus = svc.create_opus(b"victim".to_vec(), t0)?;
    let victim_octave = svc.create_octave(
        victim_opus.opus_id,
        Some(escrow.public_key().clone()),
        b"victim-octave".to_vec(),
        t0,
    )?;
    let other_opus = svc.create_opus(Vec::new(), t0)?;

    // An existing Octave is never rewritten through another Opus, by upsert or by create.
    let hijack = cantus_clef::OctaveRecord {
        octave_id: victim_octave.octave_id,
        opus_id: other_opus.opus_id,
        escrow_public_key: None,
        encrypted_metadata: Vec::new(),
        created_at_ms: t0 + 1,
    };
    assert_eq!(
        svc.store().save_octave(&hijack),
        Err(ClefError::AlreadyExists)
    );
    assert_eq!(
        svc.store().create_octave(&hijack),
        Err(ClefError::AlreadyExists)
    );
    assert_eq!(
        svc.store().create_opus(&victim_opus),
        Err(ClefError::AlreadyExists)
    );

    // A founding registration aimed at the victim's Octave under a fresh Opus is refused and
    // persists nothing; begin neither needs nor creates workspace rows.
    let fresh_opus = OpusId::from_bytes(random_array::<16>()?);
    let req = RegisterUserRequest::new(Username::parse("founder")?, "Wsp!Create99#Okay")
        .in_opus(fresh_opus)
        .in_octave(victim_octave.octave_id);
    let (client, start) =
        cantus_clef::OpaqueRegistrationClient::start(&req, &PasswordPolicy::enterprise())?;
    let resp = svc.begin_blind_registration_unscoped(&start)?;
    let (payload, _) = client.finish_with_floor(&resp, FAST_ARGON2, t0)?;
    assert_eq!(
        svc.commit_founding_registration(&payload, t0),
        Err(ClefError::NotFound)
    );
    assert!(svc.store().get_opus(fresh_opus)?.is_none());
    let stored = svc
        .store()
        .get_octave(victim_octave.octave_id)?
        .ok_or(ClefError::NotFound)?;
    assert_eq!(stored.opus_id, victim_opus.opus_id);
    assert_eq!(stored.escrow_public_key, victim_octave.escrow_public_key);
    assert_eq!(stored.encrypted_metadata, b"victim-octave".to_vec());

    // The same registration into brand-new ids creates Opus, Octave and user together.
    let fresh_octave = OctaveId::from_bytes(random_array::<16>()?);
    let req = RegisterUserRequest::new(Username::parse("founder")?, "Wsp!Create99#Okay")
        .in_opus(fresh_opus)
        .in_octave(fresh_octave);
    let (client, start) =
        cantus_clef::OpaqueRegistrationClient::start(&req, &PasswordPolicy::enterprise())?;
    assert_eq!(
        svc.begin_blind_registration(&start).err(),
        Some(ClefError::NotFound)
    );
    let resp = svc.begin_blind_registration_unscoped(&start)?;
    assert!(svc.store().get_opus(fresh_opus)?.is_none());
    let (payload, _) = client.finish_with_floor(&resp, FAST_ARGON2, t0)?;
    svc.commit_founding_registration(&payload, t0)?;
    assert!(svc.store().get_opus(fresh_opus)?.is_some());
    assert!(svc.store().get_user(payload.user.user_id)?.is_some());

    // Begin does not reveal that a username is taken; only the commit fails.
    let taken = RegisterUserRequest::new(Username::parse("founder")?, "Another!Pass99#Ok")
        .in_opus(fresh_opus)
        .in_octave(fresh_octave);
    let (client, start) =
        cantus_clef::OpaqueRegistrationClient::start(&taken, &PasswordPolicy::enterprise())?;
    let resp = svc.begin_blind_registration(&start)?;
    let (payload, _) = client.finish_with_floor(&resp, FAST_ARGON2, t0)?;
    assert_eq!(
        svc.commit_blind_registration(&payload),
        Err(ClefError::AlreadyExists)
    );
    Ok(())
}

#[test]
fn workspace_rows_are_create_only_and_begin_registration_hides_usernames() -> Result<(), ClefError>
{
    run_workspace_integrity_suite(&build_service(MemoryClefStore::new())?)?;
    #[cfg(feature = "sqlite")]
    run_workspace_integrity_suite(&build_service(
        cantus_clef::SqliteClefStore::open_in_memory()?,
    )?)?;
    Ok(())
}

fn run_totp_atomicity_suite<S: ClefStore>(svc: &ClefService<S>) -> Result<(), ClefError> {
    let t0: u64 = 1_772_000_000_000;
    let user = svc.register_user(
        &RegisterUserRequest::new(Username::parse("totp_atomic")?, "Totp!Atomic99#Ok"),
        t0,
    )?;
    let secret = svc.enroll_totp(user.user_id)?;
    svc.confirm_totp(
        user.user_id,
        secret.generate_code(t0 / 1_000, TotpConfig::default()),
        t0 / 1_000,
    )?;
    let enabled = svc
        .store()
        .get_totp_credential(user.user_id)?
        .ok_or(ClefError::NotFound)?;

    // A pending enrollment can never replace an enabled factor, whatever the caller read before.
    let mut pending = enabled.clone();
    pending.enabled = false;
    pending.last_used_step = None;
    let revision = svc
        .store()
        .get_user(user.user_id)?
        .ok_or(ClefError::NotFound)?
        .revision;
    assert_eq!(
        svc.store().enroll_totp_credential(&pending, revision),
        Err(ClefError::AlreadyExists)
    );
    assert_eq!(
        svc.enroll_totp(user.user_id).err(),
        Some(ClefError::AlreadyExists)
    );
    assert_eq!(
        svc.store().get_totp_credential(user.user_id)?,
        Some(enabled.clone())
    );

    // The used step only moves forward: a second writer of the same step is refused.
    let step = enabled.last_used_step.ok_or(ClefError::NotFound)? + 5;
    svc.store().update_totp_last_step(user.user_id, step)?;
    assert_eq!(
        svc.store().update_totp_last_step(user.user_id, step),
        Err(ClefError::TotpReplayDetected)
    );
    assert_eq!(
        svc.store().update_totp_last_step(user.user_id, step - 1),
        Err(ClefError::TotpReplayDetected)
    );
    Ok(())
}

#[test]
fn totp_enrollment_and_step_updates_are_atomic() -> Result<(), ClefError> {
    run_totp_atomicity_suite(&build_service(MemoryClefStore::new())?)?;
    #[cfg(feature = "sqlite")]
    run_totp_atomicity_suite(&build_service(
        cantus_clef::SqliteClefStore::open_in_memory()?,
    )?)?;
    Ok(())
}

/// One password login from `ip` offering `code` as the TOTP code. The outer error is a failure
/// before the second factor is checked; the inner result is the login outcome.
fn totp_login_attempt<S: ClefStore>(
    svc: &ClefService<S>,
    lookup_hash: &[u8; 32],
    password: &str,
    ip: &[u8],
    code: u32,
    now_ms: u64,
) -> Result<Result<(), ClefError>, ClefError> {
    let (pending, ke1) = PendingPasswordLogin::start(password.as_bytes())?;
    let ch = svc.begin_login_by_lookup_hash_for_client(
        OpusId::DEFAULT,
        lookup_hash,
        &ke1,
        Some(ip),
        now_ms,
    )?;
    let (proof, _) = pending.finish_with_floor(&ch, Some(code), FAST_ARGON2)?;
    Ok(svc
        .finish_password_login_for_client(&proof, Some(ip), now_ms + 1)
        .map(|_| ()))
}

#[test]
fn second_factor_failures_lock_the_account_with_escalation_across_client_tags()
-> Result<(), ClefError> {
    const MINUTE_MS: u64 = 60_000;
    let svc = build_service(MemoryClefStore::new())?;
    let t0: u64 = 1_773_000_000_000;
    let password = "Totp!Brute99#Ok";
    let name = Username::parse("totp_brute")?;
    let user = svc.register_user(&RegisterUserRequest::new(name.clone(), password), t0)?;
    let secret = svc.enroll_totp(user.user_id)?;
    let config = TotpConfig::default();
    svc.confirm_totp(
        user.user_id,
        secret.generate_code(t0 / 1_000, config),
        t0 / 1_000,
    )?;
    let lookup_hash = name.lookup_hash(OpusId::DEFAULT);
    let right_code = |now_ms: u64| secret.generate_code(now_ms / 1_000, config);
    // A code that no time step around `now_ms` produces.
    let wrong_code = |now_ms: u64| {
        let near: Vec<u32> = (0..9u64)
            .map(|i| secret.generate_code(now_ms / 1_000 + i * 30 - 120, config))
            .collect();
        (0..10u32)
            .find(|c| !near.contains(c))
            .ok_or(ClefError::NotFound)
    };
    let attempt = |n: u64, code: u32, now_ms: u64| {
        totp_login_attempt(&svc, &lookup_hash, password, &client_ip(n), code, now_ms)
    };

    // Five wrong codes, each from a different client, lock the second-factor step...
    let t1 = t0 + MINUTE_MS;
    for n in 1..=5 {
        assert_eq!(
            attempt(n, wrong_code(t1)?, t1)?,
            Err(ClefError::InvalidTotpCode)
        );
    }
    // ...for every client, even with the right code, and for longer than 5 minutes.
    assert_eq!(attempt(6, right_code(t1), t1)?, Err(ClefError::RateLimited));
    let t2 = t1 + 6 * MINUTE_MS;
    assert_eq!(attempt(7, right_code(t2), t2)?, Err(ClefError::RateLimited));

    // Once the lockout ends, a single further failure from yet another client locks again, for
    // twice as long.
    let t3 = t1 + 16 * MINUTE_MS;
    assert_eq!(
        attempt(8, wrong_code(t3)?, t3)?,
        Err(ClefError::InvalidTotpCode)
    );
    let t4 = t3 + 29 * MINUTE_MS;
    assert_eq!(attempt(9, right_code(t4), t4)?, Err(ClefError::RateLimited));

    // After that lockout the owner logs in normally.
    let t5 = t3 + 31 * MINUTE_MS;
    assert_eq!(attempt(10, right_code(t5), t5)?, Ok(()));
    Ok(())
}

#[test]
fn unknown_passkey_credential_gets_an_indistinguishable_challenge() -> Result<(), ClefError> {
    let svc = build_service(MemoryClefStore::new())?;
    let t0: u64 = 1_773_000_000_000;
    let first =
        svc.begin_passkey_login_for_client(b"no-such-credential", Some(b"192.0.2.1"), t0)?;
    let second =
        svc.begin_passkey_login_for_client(b"no-such-credential", Some(b"192.0.2.1"), t0 + 1)?;
    assert_eq!(first.user_id, second.user_id);
    assert_eq!(first.opus_id, OpusId::DEFAULT);
    assert_ne!(first.challenge_id, second.challenge_id);
    let other = svc.begin_passkey_login(b"another-missing-credential", t0)?;
    assert_ne!(other.user_id, first.user_id);

    // The fake challenge can never be finished.
    let kp = SigningKeyPair::generate()?;
    let transcript = build_passkey_transcript("cantus.local", &first, &[7u8; 32], 2)?;
    assert_eq!(
        svc.finish_passkey_login(
            &PasskeyAssertion {
                challenge_id: first.challenge_id,
                credential_id: b"no-such-credential".to_vec(),
                client_nonce: [7u8; 32],
                sign_count: 2,
                signature: kp.sign(&transcript)?,
            },
            t0 + 2,
        )
        .err(),
        Some(ClefError::PasskeyInvalid)
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn fake_login_reports_argon2_params_of_stored_credentials() -> Result<(), ClefError> {
    let stored_params = FAST_ARGON2;
    let new_default = Argon2Params {
        memory_kib: 2_048,
        iterations: 1,
        lanes: 1,
    };
    let t0: u64 = 1_774_000_000_000;
    let registrar = build_service(cantus_clef::SqliteClefStore::open_in_memory()?)?;
    registrar.register_user(
        &RegisterUserRequest::new(Username::parse("argon_real")?, "Argon!Real99#Ok"),
        t0,
    )?;

    // The same database served after the operator raised the default parameters.
    let svc = ClefService::new(
        cantus_clef::SqliteClefStore::from_shared(registrar.store().shared_connection())?,
        SigningKeyPair::generate()?,
        EpochKey::generate(1)?,
    )
    .with_argon2_params(new_default);
    let (_p, ke1) = PendingPasswordLogin::start(b"irrelevant")?;
    let real_hash = Username::parse("argon_real")?.lookup_hash(OpusId::DEFAULT);
    let real = svc.begin_login_by_lookup_hash(OpusId::DEFAULT, &real_hash, &ke1, t0)?;
    assert_eq!(real.ke2.argon2_params, stored_params);
    for name in ["argon_ghost_a", "argon_ghost_b", "argon_ghost_c"] {
        let ghost_hash = Username::parse(name)?.lookup_hash(OpusId::DEFAULT);
        let fake = svc.begin_login_by_lookup_hash(OpusId::DEFAULT, &ghost_hash, &ke1, t0)?;
        assert_eq!(fake.ke2.argon2_params, stored_params);
    }
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_database_file_is_created_owner_only() -> Result<(), ClefError> {
    let path = std::env::temp_dir().join(format!(
        "cantus_clef_owner_only_{}_{}.db",
        std::process::id(),
        u64::from_be_bytes(random_array::<8>()?)
    ));
    let _ = std::fs::remove_file(&path);
    drop(cantus_clef::SqliteClefStore::open_file(&path)?);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path)
            .map_err(|e| ClefError::Storage(e.to_string()))?
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o077,
            0,
            "database file mode {mode:o} is not owner-only"
        );
    }
    #[cfg(windows)]
    {
        let sddl = cantus_tonic::os_security::windows::read_file_dacl_sddl(&path)
            .map_err(|e| ClefError::Storage(e.to_string()))?;
        assert!(sddl.contains("D:P"), "expected protected DACL: {sddl}");
        assert!(
            !sddl.contains(";WD)") && !sddl.contains(";AU)") && !sddl.contains(";BU)"),
            "unexpected non-owner ACE: {sddl}"
        );
    }
    let _ = std::fs::remove_file(&path);
    Ok(())
}

#[test]
fn group_rosters_only_admit_users_of_the_groups_own_octave() -> Result<(), ClefError> {
    use cantus_clef::{GroupId, GroupRecord, SignedRosterEvent, WrappedEpochGrant};
    use cantus_fermata::KeyId;

    let svc = build_service(MemoryClefStore::new())?;
    let now_ms: u64 = 1_765_800_000_000;
    let other_opus = svc.create_opus(b"other".to_vec(), now_ms)?.opus_id;
    let other_octave = svc
        .create_octave(other_opus, None, b"other".to_vec(), now_ms)?
        .octave_id;
    let register = |name: &str, opus_id, octave_id| {
        let username = Username::parse(name)?;
        svc.register_user(
            &RegisterUserRequest {
                opus_id,
                octave_id,
                username: username.clone(),
                password: "Sovereign-Piano-42!".to_owned(),
                profile: UserProfile::new(&username),
            },
            now_ms,
        )
    };
    let alice = register("alice", OpusId::DEFAULT, OctaveId::DEFAULT)?;
    let carol = register("carol", OpusId::DEFAULT, OctaveId::DEFAULT)?;
    let victim = register("victim", other_opus, other_octave)?;

    let create = |members: &[UserId]| -> Result<(), ClefError> {
        let group_id = GroupId::from_bytes(random_array::<16>()?);
        let group = GroupRecord {
            group_id,
            opus_id: OpusId::DEFAULT,
            octave_id: OctaveId::DEFAULT,
            admin_verifying_key: alice.signing_keypair.verifying_key(),
            current_epoch: 1,
            encrypted_metadata: Vec::new(),
            created_at_ms: now_ms,
        };
        let grants = members
            .iter()
            .map(|user_id| WrappedEpochGrant {
                recipient_user_id: *user_id,
                epoch_key_id: KeyId::from_bytes([7; 16]),
                epoch: 1,
                fermata_envelope: vec![1, 2, 3],
            })
            .collect();
        let event = SignedRosterEvent::create_signed(
            group_id,
            OpusId::DEFAULT,
            OctaveId::DEFAULT,
            1,
            [0u8; 32],
            alice.user_id,
            now_ms,
            RosterEventKind::GroupCreated {
                initial_epoch: 1,
                grants,
            },
            &alice.signing_keypair,
        )?;
        svc.commit_signed_group_create(&group, &event)
    };

    create(&[alice.user_id, carol.user_id])?;
    // Another tenant's user and a user that does not exist get the same refusal.
    assert!(matches!(
        create(&[alice.user_id, victim.user_id]),
        Err(ClefError::RosterChainInvalid)
    ));
    assert!(matches!(
        create(&[UserId::from_bytes([9; 16])]),
        Err(ClefError::RosterChainInvalid)
    ));
    assert_eq!(svc.store().list_user_groups(victim.user_id)?.len(), 0);
    Ok(())
}

fn run_passkey_sign_count_only_rises<S: ClefStore>(svc: &ClefService<S>) -> Result<(), ClefError> {
    let t0: u64 = 1_774_000_000_000;
    let name = Username::parse("sign_count_user")?;
    let user = svc.register_user(&RegisterUserRequest::new(name, "Counter!Pass99#Ok"), t0)?;
    let cred_id = b"pk-sign-count".to_vec();
    svc.register_passkey(&PasskeyCredentialRecord {
        credential_id: cred_id.clone(),
        user_id: user.user_id,
        rp_id: "cantus.local".to_owned(),
        public_key: SigningKeyPair::generate()?.verifying_key(),
        sign_count: 1,
        prf_wrapped_umk: None,
        created_at_ms: t0,
    })?;
    let stored = |svc: &ClefService<S>| -> Result<u32, ClefError> {
        Ok(svc
            .store()
            .get_passkey(&cred_id)?
            .ok_or(ClefError::NotFound)?
            .sign_count)
    };

    // Two logins validated against count 1 finish out of order: 10 first, then 6.
    assert!(svc.store().update_passkey_sign_count(&cred_id, 10)?);
    assert!(!svc.store().update_passkey_sign_count(&cred_id, 6)?);
    assert!(!svc.store().update_passkey_sign_count(&cred_id, 10)?);
    assert_eq!(stored(svc)?, 10);
    assert!(svc.store().update_passkey_sign_count(&cred_id, 11)?);
    assert_eq!(stored(svc)?, 11);
    assert!(matches!(
        svc.store().update_passkey_sign_count(b"pk-missing", 5),
        Err(ClefError::NotFound)
    ));
    Ok(())
}

#[test]
fn passkey_sign_count_never_moves_backwards_memory_and_sqlite() -> Result<(), ClefError> {
    run_passkey_sign_count_only_rises(&build_service(MemoryClefStore::new())?)?;
    #[cfg(feature = "sqlite")]
    run_passkey_sign_count_only_rises(&build_service(
        cantus_clef::SqliteClefStore::open_in_memory()?,
    )?)?;
    Ok(())
}
