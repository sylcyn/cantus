//! Milestone 3 verification suite: 5-device offline collision simulation over a 100% blind relay,
//! collaborative Text CRDT, live ephemeral cursor presence, chunked encrypted attachments,
//! two-stage Trash/Shred lifecycle, and shared SQLite coexistence with `cantus-clef`.

use cantus_cadence::{
    BlindRelayHub, CadenceEngine, CadenceError, CadenceStore, ConflictPolicy, DeviceId,
    EncryptedBlobChunk, FieldValue, MemoryCadenceStore, OctaveId, OpusId, PresenceUpdate,
    RecordFilter, RecordId, SyncTransport,
};
use cantus_fermata::EpochKey;
use cantus_tonic::UserId;

fn make_device_id(n: u8) -> DeviceId {
    DeviceId::from_bytes([n; 16])
}

fn sync_all<S: CadenceStore, T: SyncTransport>(
    engines: &mut [CadenceEngine<S>],
    relay: &T,
    epoch_key: &EpochKey,
    now_ms: u64,
) -> Result<(), CadenceError> {
    // Two rounds ensure every pushed op from later devices is pulled by earlier devices.
    for _round in 0..2 {
        for engine in engines.iter_mut() {
            let cursor_key = format!("relay-{}", engine.device_id());
            let _ = engine.sync_with(relay, &cursor_key, epoch_key, now_ms)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn five_device_offline_collision_simulation_converges_over_blind_relay() -> Result<(), CadenceError>
{
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let epoch_key = EpochKey::generate(1)?;
    let relay = BlindRelayHub::new();
    let t0: u64 = 1_765_800_000_000;

    let mut devices: Vec<CadenceEngine<MemoryCadenceStore>> = (1..=5_u8)
        .map(|i| {
            CadenceEngine::new(
                MemoryCadenceStore::new(),
                opus,
                octave,
                make_device_id(i),
                t0,
            )
        })
        .collect();

    // ------------------------------------------------------------------
    // 1. Different-field offline edits on the same Contact auto-merge cleanly
    // ------------------------------------------------------------------
    let contact_id = RecordId::from_bytes([0x10; 16]);
    devices[0].set_field(
        contact_id,
        "contacts",
        "phone",
        FieldValue::Text("555-0199".to_owned()),
        ConflictPolicy::LastWriteWins,
        &epoch_key,
        t0 + 100,
    )?;
    devices[1].set_field(
        contact_id,
        "contacts",
        "email",
        FieldValue::Text("jane@acme.org".to_owned()),
        ConflictPolicy::LastWriteWins,
        &epoch_key,
        t0 + 105,
    )?;
    devices[2].set_field(
        contact_id,
        "contacts",
        "company",
        FieldValue::Text("Acme Robotics".to_owned()),
        ConflictPolicy::LastWriteWins,
        &epoch_key,
        t0 + 110,
    )?;

    // ------------------------------------------------------------------
    // 2. Same-field collisions: LWW default vs. PreserveConflicts opt-in
    // ------------------------------------------------------------------
    let task_id = RecordId::from_bytes([0x20; 16]);
    // LWW scalar field (`due_day`): device 2 writes later -> wins deterministically
    devices[0].set_field(
        task_id,
        "tasks",
        "due_day",
        FieldValue::Int64(20_261_220),
        ConflictPolicy::LastWriteWins,
        &epoch_key,
        t0 + 200,
    )?;
    devices[1].set_field(
        task_id,
        "tasks",
        "due_day",
        FieldValue::Int64(20_261_225),
        ConflictPolicy::LastWriteWins,
        &epoch_key,
        t0 + 250,
    )?;

    // Opt-in PreserveConflicts field (`budget_cents`): retains competing value until resolved
    devices[2].set_field(
        task_id,
        "tasks",
        "budget_cents",
        FieldValue::Int64(150_000),
        ConflictPolicy::PreserveConflicts,
        &epoch_key,
        t0 + 300,
    )?;
    devices[3].set_field(
        task_id,
        "tasks",
        "budget_cents",
        FieldValue::Int64(175_000),
        ConflictPolicy::PreserveConflicts,
        &epoch_key,
        t0 + 310,
    )?;

    // ------------------------------------------------------------------
    // 3. Collaborative Text CRDT: initial doc synced, then 3 devices edit offline
    // ------------------------------------------------------------------
    let doc_id = RecordId::from_bytes([0x30; 16]);
    devices[0].insert_text(
        doc_id,
        "notes",
        "body",
        0,
        "Meeting notes:",
        &epoch_key,
        t0 + 400,
    )?;
    sync_all(&mut devices, &relay, &epoch_key, t0 + 450)?;

    // Concurrent offline edits on the exact same paragraph
    devices[1].insert_text(
        doc_id,
        "notes",
        "body",
        14,
        " [Alice]",
        &epoch_key,
        t0 + 500,
    )?;
    devices[2].insert_text(doc_id, "notes", "body", 14, " [Bob]", &epoch_key, t0 + 520)?;
    devices[3].insert_text(doc_id, "notes", "body", 0, "Q4 ", &epoch_key, t0 + 530)?;

    // ------------------------------------------------------------------
    // 4. Two-stage Deletion: Soft-Delete (Trash) preserves concurrent offline edits!
    // ------------------------------------------------------------------
    let draft_id = RecordId::from_bytes([0x40; 16]);
    devices[0].insert_text(
        draft_id,
        "notes",
        "body",
        0,
        "Family budget",
        &epoch_key,
        t0 + 600,
    )?;
    sync_all(&mut devices, &relay, &epoch_key, t0 + 620)?;

    // Husband edits offline while wife accidentally soft-deletes to Trash
    devices[0].insert_text(
        draft_id,
        "notes",
        "body",
        13,
        " + vacation",
        &epoch_key,
        t0 + 700,
    )?;
    devices[1].soft_delete(draft_id, "notes", &epoch_key, t0 + 710)?;

    // ------------------------------------------------------------------
    // 5. Hard-Shred: permanent tombstone drops late offline edits forever!
    // ------------------------------------------------------------------
    let secret_id = RecordId::from_bytes([0x50; 16]);
    devices[0].set_field(
        secret_id,
        "vault",
        "pin",
        FieldValue::Text("9876".to_owned()),
        ConflictPolicy::LastWriteWins,
        &epoch_key,
        t0 + 800,
    )?;
    sync_all(&mut devices, &relay, &epoch_key, t0 + 820)?;

    // Device 3 shreds permanently; Device 4 (offline) submits a late edit afterward
    devices[2].shred_record(secret_id, "vault", &epoch_key, t0 + 900)?;
    devices[3].set_field(
        secret_id,
        "vault",
        "pin",
        FieldValue::Text("late-offline-edit".to_owned()),
        ConflictPolicy::LastWriteWins,
        &epoch_key,
        t0 + 950,
    )?;

    // Sync all 5 devices through the 100% blind relay
    sync_all(&mut devices, &relay, &epoch_key, t0 + 1_000)?;

    // Verify ALL 5 devices converged bit-for-bit on Contact, Task, Doc, Trash, and Shred!
    let expected_contact = devices[0]
        .get_record(contact_id, &epoch_key)?
        .ok_or(CadenceError::NotFound)?;
    assert_eq!(
        expected_contact.fields["phone"].value,
        FieldValue::Text("555-0199".to_owned())
    );
    assert_eq!(
        expected_contact.fields["email"].value,
        FieldValue::Text("jane@acme.org".to_owned())
    );
    assert_eq!(
        expected_contact.fields["company"].value,
        FieldValue::Text("Acme Robotics".to_owned())
    );

    let expected_task = devices[0]
        .get_record(task_id, &epoch_key)?
        .ok_or(CadenceError::NotFound)?;
    assert_eq!(
        expected_task.fields["due_day"].value,
        FieldValue::Int64(20_261_225)
    );
    assert_eq!(
        expected_task.fields["budget_cents"].value,
        FieldValue::Int64(175_000)
    );
    assert_eq!(expected_task.fields["budget_cents"].conflicts.len(), 1);
    assert_eq!(
        expected_task.fields["budget_cents"].conflicts[0].value,
        FieldValue::Int64(150_000)
    );

    // Device 5 explicitly resolves the budget conflict -> propagates cleanly to all 5
    devices[4].resolve_field_conflict(
        task_id,
        "tasks",
        "budget_cents",
        FieldValue::Int64(165_000),
        &epoch_key,
        t0 + 1_100,
    )?;
    sync_all(&mut devices, &relay, &epoch_key, t0 + 1_150)?;

    let expected_doc = devices[0]
        .get_record(doc_id, &epoch_key)?
        .ok_or(CadenceError::NotFound)?;
    let FieldValue::CollaborativeText(ref expected_crdt) = expected_doc.fields["body"].value else {
        return Err(CadenceError::FieldTypeMismatch);
    };
    assert_eq!(
        expected_crdt.render_string(),
        "Q4 Meeting notes: [Bob] [Alice]"
    );

    // Soft-deleted draft is hidden from Active, visible in Trashed, AND preserved husband's edits!
    let active_notes = devices[0].query_records(Some("notes"), RecordFilter::Active, &epoch_key)?;
    assert!(!active_notes.iter().any(|r| r.record_id == draft_id));
    let trashed_notes =
        devices[0].query_records(Some("notes"), RecordFilter::Trashed, &epoch_key)?;
    let trashed_draft = trashed_notes
        .iter()
        .find(|r| r.record_id == draft_id)
        .ok_or(CadenceError::NotFound)?;
    let FieldValue::CollaborativeText(ref trashed_body) = trashed_draft.fields["body"].value else {
        return Err(CadenceError::FieldTypeMismatch);
    };
    assert_eq!(trashed_body.render_string(), "Family budget + vacation");

    // Wife restores from Trash -> returns to Active across all 5 devices with edits intact!
    devices[1].restore_from_trash(draft_id, "notes", &epoch_key, t0 + 1_200)?;
    sync_all(&mut devices, &relay, &epoch_key, t0 + 1_250)?;

    for dev in &devices {
        assert_eq!(
            dev.get_record(contact_id, &epoch_key)?,
            Some(expected_contact.clone())
        );

        let task = dev
            .get_record(task_id, &epoch_key)?
            .ok_or(CadenceError::NotFound)?;
        assert_eq!(
            task.fields["budget_cents"].value,
            FieldValue::Int64(165_000)
        );
        assert_eq!(task.fields["budget_cents"].conflicts.len(), 0);

        let doc = dev
            .get_record(doc_id, &epoch_key)?
            .ok_or(CadenceError::NotFound)?;
        let FieldValue::CollaborativeText(ref crdt) = doc.fields["body"].value else {
            return Err(CadenceError::FieldTypeMismatch);
        };
        assert_eq!(crdt.render_string(), "Q4 Meeting notes: [Bob] [Alice]");

        // Restored draft is Active everywhere with husband's offline edit preserved
        let restored = dev
            .get_record(draft_id, &epoch_key)?
            .ok_or(CadenceError::NotFound)?;
        assert!(!restored.is_trashed());
        let FieldValue::CollaborativeText(ref restored_crdt) = restored.fields["body"].value else {
            return Err(CadenceError::FieldTypeMismatch);
        };
        assert_eq!(restored_crdt.render_string(), "Family budget + vacation");

        // Shredded record is permanently wiped everywhere (late edit from Device 4 dropped!)
        let shredded = dev
            .get_record(secret_id, &epoch_key)?
            .ok_or(CadenceError::NotFound)?;
        assert!(shredded.is_shredded());
        assert!(shredded.fields.is_empty());
        assert_eq!(
            dev.query_records(Some("vault"), RecordFilter::All, &epoch_key)?
                .len(),
            0
        );
    }

    // Hostile Cloud Blindness Check: zero plaintext strings anywhere in the blind relay!
    let raw_blobs = relay.raw_durable_payloads(opus, octave)?;
    assert_ne!(raw_blobs.len(), 0);
    let forbidden: &[&[u8]] = &[
        b"555-0199",
        b"jane@acme.org",
        b"Acme Robotics",
        b"Meeting notes",
        b"Family budget",
        b"9876",
        b"contacts",
    ];
    for blob in &raw_blobs {
        for needle in forbidden {
            assert!(
                !blob.windows(needle.len()).any(|w| w == *needle),
                "blind relay leaked plaintext substring!"
            );
        }
    }

    Ok(())
}

#[test]
fn ephemeral_live_cursor_presence_tracks_edits_expires_and_never_persists()
-> Result<(), CadenceError> {
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let epoch_key = EpochKey::generate(1)?;
    let relay = BlindRelayHub::new();
    let t0: u64 = 1_765_800_000_000;

    let dev_alice = make_device_id(1);
    let dev_bob = make_device_id(2);
    let user_bob = UserId::from_bytes([0xb0; 16]);
    relay.register_presence_peer(opus, octave, dev_alice)?;
    relay.register_presence_peer(opus, octave, dev_bob)?;

    let mut alice = CadenceEngine::new(MemoryCadenceStore::new(), opus, octave, dev_alice, t0)
        .with_presence_ttl_ms(10_000);
    let mut bob = CadenceEngine::new(MemoryCadenceStore::new(), opus, octave, dev_bob, t0)
        .with_presence_ttl_ms(10_000);

    let doc_id = RecordId::from_bytes([0x77; 16]);
    alice.insert_text(
        doc_id,
        "notes",
        "body",
        0,
        "Hello world",
        &epoch_key,
        t0 + 10,
    )?;
    alice.sync_with(&relay, "alice", &epoch_key, t0 + 20)?;
    bob.sync_with(&relay, "bob", &epoch_key, t0 + 30)?;

    let alice_ops_before_presence = alice.store().count_ops(opus, octave)?;
    let relay_ops_before_presence = relay.raw_durable_payloads(opus, octave)?.len();

    // Bob places his cursor right before "world" (pos 6) and broadcasts encrypted presence
    let bob_doc = bob
        .get_record(doc_id, &epoch_key)?
        .ok_or(CadenceError::NotFound)?;
    let FieldValue::CollaborativeText(ref bob_crdt) = bob_doc.fields["body"].value else {
        return Err(CadenceError::FieldTypeMismatch);
    };
    let bob_anchor = bob_crdt.anchor_for_visible_pos(6);

    bob.publish_presence(
        &relay,
        &PresenceUpdate {
            opus_id: opus,
            octave_id: octave,
            user_id: user_bob,
            device_id: dev_bob,
            record_id: doc_id,
            field_name: "body".to_owned(),
            cursor_anchor: bob_anchor,
            selection_end: None,
            typing: true,
            updated_at_ms: t0 + 100,
        },
        &epoch_key,
    )?;

    // Alice receives Bob's live cursor over EphemeralPresence (zero rows added to durable ops!)
    let received = alice.poll_presence(&relay, &epoch_key, t0 + 120)?;
    assert_eq!(received, 1);
    assert_eq!(
        alice.store().count_ops(opus, octave)?,
        alice_ops_before_presence
    );
    assert_eq!(
        relay.raw_durable_payloads(opus, octave)?.len(),
        relay_ops_before_presence
    );

    // Alice types "dear " before Bob's anchor (at position 0 -> "dear Hello world"):
    // Bob's anchored cursor shifts cleanly from 6 to 11 right before "world"!
    alice.insert_text(doc_id, "notes", "body", 0, "dear ", &epoch_key, t0 + 130)?;
    let alice_doc = alice
        .get_record(doc_id, &epoch_key)?
        .ok_or(CadenceError::NotFound)?;
    let FieldValue::CollaborativeText(ref alice_crdt) = alice_doc.fields["body"].value else {
        return Err(CadenceError::FieldTypeMismatch);
    };
    let cursors = alice.active_cursors(doc_id, t0 + 150);
    assert_eq!(cursors.len(), 1);
    assert_eq!(alice_crdt.render_string(), "dear Hello world");
    assert_eq!(alice_crdt.resolve_anchor(cursors[0].cursor_anchor), 11);

    // After 10s silence TTL, stale cursor automatically expires
    assert_eq!(alice.active_cursors(doc_id, t0 + 10_200).len(), 0);
    Ok(())
}

#[test]
fn chunked_encrypted_attachments_lazy_fetch_and_reject_tampering() -> Result<(), CadenceError> {
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let epoch_key = EpochKey::generate(1)?;
    let relay = BlindRelayHub::new();
    let t0: u64 = 1_765_800_000_000;

    let dev1 = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        make_device_id(1),
        t0,
    );
    let dev2 = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        make_device_id(2),
        t0,
    );

    // 10 KiB attachment split across 3 encrypted 4 KiB chunks
    let original: Vec<u8> = (0..10_240_usize)
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let manifest = dev1.store_attachment(&original, &epoch_key, 4_096)?;
    assert_eq!(manifest.chunk_hashes.len(), 3);

    // Manifest encodes cleanly so it can travel inside a normal Cadence field
    let manifest_bytes = manifest.to_canonical_bytes()?;
    let decoded_manifest = cantus_cadence::BlobManifest::from_canonical_bytes(&manifest_bytes)?;
    assert_eq!(decoded_manifest, manifest);

    // Upload encrypted chunks to blind relay
    assert_eq!(dev1.push_attachment_chunks(&relay, &manifest)?, 3);

    // Device 2 lazily fetches chunks from relay, reassembles identically, and caches them locally
    let loaded = dev2.load_attachment(Some(&relay), &decoded_manifest, &epoch_key)?;
    assert_eq!(loaded, original);

    // Subsequent offline load on Device 2 succeeds with `None` transport (served from local cache)
    let offline_loaded =
        dev2.load_attachment::<BlindRelayHub>(None, &decoded_manifest, &epoch_key)?;
    assert_eq!(offline_loaded, original);

    // Malicious relay tampers with 1 byte of chunk #2 -> Device 3 detects BLAKE3 mismatch immediately
    let dev3 = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        make_device_id(3),
        t0,
    );
    let target_hash = manifest.chunk_hashes[1];
    let mut bad_chunk: EncryptedBlobChunk = relay
        .fetch_blob_chunk(opus, octave, &target_hash)?
        .ok_or(CadenceError::MissingBlobChunk(target_hash))?;
    let last = bad_chunk.fermata_envelope.len() - 1;
    bad_chunk.fermata_envelope[last] ^= 0x01;
    relay.replace_blob_chunk_for_test(opus, octave, target_hash, bad_chunk)?;

    assert_eq!(
        dev3.load_attachment(Some(&relay), &decoded_manifest, &epoch_key),
        Err(CadenceError::BlobIntegrityFailed)
    );
    Ok(())
}

#[test]
fn cadence_pure_rust_migrations_render_sqlite_and_postgres_and_snapshot() -> Result<(), CadenceError>
{
    let sqlite_sql =
        cantus_cadence::adapters::migrations::preview_full_sql(cantus_tonic::SqlDialect::Sqlite)?;
    let pg_sql =
        cantus_cadence::adapters::migrations::preview_full_sql(cantus_tonic::SqlDialect::Postgres)?;
    let snap = cantus_cadence::adapters::migrations::schema_snapshot()?;

    assert!(sqlite_sql.contains("CREATE TABLE IF NOT EXISTS cadence_ops"));
    assert!(sqlite_sql.contains("CREATE TABLE IF NOT EXISTS cadence_quarantined_ops"));
    assert!(sqlite_sql.contains("CREATE TABLE IF NOT EXISTS cadence_pending_purges"));
    assert!(pg_sql.contains("op_id BYTEA PRIMARY KEY NOT NULL"));
    assert!(pg_sql.contains("shredded BOOLEAN NOT NULL DEFAULT FALSE"));
    assert_eq!(snap.tables().len(), 6);
    assert_eq!(snap.indexes().len(), 3);
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn shared_sqlite_connection_coexists_with_clef_and_supports_rollback() -> Result<(), CadenceError> {
    use cantus_clef::{ClefService, ClefStore, SqliteClefStore};
    use cantus_fermata::SigningKeyPair;
    use cantus_tonic::MigrationStatus;

    // 1. Open ONE SQLite database via SqliteClefStore and attach SqliteCadenceStore via from_shared()
    let clef_store =
        SqliteClefStore::open_in_memory().map_err(|e| CadenceError::Storage(e.to_string()))?;
    let shared_conn = clef_store.shared_connection();
    let cadence_store = cantus_cadence::SqliteCadenceStore::from_shared(shared_conn)?;

    // Both components independently track v1 as [APPLIED] in `_cantus_migrations(component, version)`
    let clef_status = clef_store
        .inspect_migrations()
        .map_err(|e| CadenceError::Storage(e.to_string()))?;
    let cadence_status = cadence_store.inspect_migrations()?;
    assert_eq!(clef_status[0].status, MigrationStatus::Applied);
    assert_eq!(cadence_status[0].status, MigrationStatus::Applied);

    // 2. Run real Clef bootstrap + real Cadence encrypted writes + RecordFilter SQL queries on the SAME DB
    let clef_svc = ClefService::new(
        clef_store,
        SigningKeyPair::generate()?,
        EpochKey::generate(1)?,
    );
    clef_svc
        .bootstrap_default_workspace(1_765_800_000_000)
        .map_err(|e| CadenceError::Storage(e.to_string()))?;
    assert_eq!(
        clef_svc
            .store()
            .list_opuses()
            .map_err(|e| CadenceError::Storage(e.to_string()))?
            .len(),
        1
    );

    let epoch_key = EpochKey::generate(1)?;
    let mut engine = CadenceEngine::new(
        cadence_store,
        OpusId::DEFAULT,
        OctaveId::DEFAULT,
        make_device_id(1),
        1_765_800_000_000,
    );
    let rec_active = RecordId::from_bytes([0xa1; 16]);
    let rec_trashed = RecordId::from_bytes([0xa2; 16]);

    engine.set_field(
        rec_active,
        "todos",
        "title",
        FieldValue::Text("Ship Milestone 3".to_owned()),
        ConflictPolicy::LastWriteWins,
        &epoch_key,
        1_765_800_001_000,
    )?;
    engine.set_field(
        rec_trashed,
        "todos",
        "title",
        FieldValue::Text("Old task".to_owned()),
        ConflictPolicy::LastWriteWins,
        &epoch_key,
        1_765_800_002_000,
    )?;
    engine.soft_delete(rec_trashed, "todos", &epoch_key, 1_765_800_003_000)?;

    let active = engine.query_records(Some("todos"), RecordFilter::Active, &epoch_key)?;
    let trashed = engine.query_records(Some("todos"), RecordFilter::Trashed, &epoch_key)?;
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].record_id, rec_active);
    assert_eq!(trashed.len(), 1);
    assert_eq!(trashed[0].record_id, rec_trashed);

    // 3. Roll back cadence v3, v2 & v1 cleanly without disturbing clef_* tables in the same DB!
    let rolled_v3 = engine.store().rollback_last_migration()?;
    assert_eq!(rolled_v3, Some(3));
    let rolled_v2 = engine.store().rollback_last_migration()?;
    assert_eq!(rolled_v2, Some(2));
    let rolled_v1 = engine.store().rollback_last_migration()?;
    assert_eq!(rolled_v1, Some(1));
    assert_eq!(
        clef_svc
            .store()
            .list_opuses()
            .map_err(|e| CadenceError::Storage(e.to_string()))?
            .len(),
        1
    );
    Ok(())
}
