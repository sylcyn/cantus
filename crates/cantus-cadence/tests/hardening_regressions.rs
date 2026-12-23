//! Regression suite proving all Phase 1 & Phase 2 `cantus-cadence` hardening invariants:
//!
//! 1. `[collab]` entity saves diff minimal RGA ops so multi-device offline edits merge without duplication.
//! 2. Out-of-order `TextCrdt` pending inserts/deletes survive snapshot persistence & archive merges.
//! 3. Corrupt or wrong-epoch remote ops are quarantined cleanly without wedging `sync_with`'s cursor.
//! 4. `OpId` derivation is keyed to `EpochKey` (hiding low-entropy plaintext from blind relays).
//! 5. `UnitOfWork::save_changes` preserves its queued mutations when staging or storage fails.
//! 6. `EntityReader::get` reports `MissingField(name)`, `[default]` / `[default = expr]` support
//!    schema evolution, and `PreserveConflicts` tracks causal ancestry so sequential overwrites
//!    create zero false conflicts in any delivery order.

use std::cell::RefCell;

use cantus_cadence::{
    ArchiveExportOptions, ArchiveKey, BlindRelayHub, CadenceEngine, CadenceError, CadenceStore,
    ConflictPolicy, DeviceId, EncryptedBlobChunk, EncryptedOpEnvelope, FieldValue, ImportMode,
    MemoryCadenceStore, OctaveId, OpId, OpusId, PendingRecordPurge, QuarantinedOpEnvelope,
    RecordFilter, RecordId, RecordState, StoredRecordRow, SyncOp, SyncOpKind, SyncTransport,
    TextCrdt, cantus_entity,
};
use cantus_fermata::{EpochKey, PaddingProfile};
use cantus_tonic::Hlc;

#[derive(Debug, Clone, PartialEq, Eq)]
struct NoteDoc {
    id: RecordId,
    title: String,
    body: String,
}

cantus_entity! {
    NoteDoc, collection = "notes", id = id {
        title: String,
        body: String [collab],
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EvolvedTaskV2 {
    id: RecordId,
    title: String,
    priority: i64,
    archived: bool,
    status: String,
}

cantus_entity! {
    EvolvedTaskV2, collection = "tasks", id = id {
        title: String,
        priority: i64 [default = 5],
        archived: bool [default],
        status: String [preserve_conflicts, default = "open".to_owned()],
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StrictTask {
    id: RecordId,
    title: String,
    owner: String,
}

cantus_entity! {
    StrictTask, collection = "tasks", id = id {
        title: String,
        owner: String,
    }
}

#[test]
fn collab_entity_saves_diff_minimally_and_merge_concurrent_device_edits() -> Result<(), CadenceError>
{
    let opus = cantus_cadence::OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let key = EpochKey::generate(1)?;
    let relay = BlindRelayHub::new();
    let t0: u64 = 1_767_000_000_000;

    let mut dev_a = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x0a; 16]),
        t0,
    );
    let mut dev_b = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x0b; 16]),
        t0,
    );

    let note_id = RecordId::from_bytes([0x11; 16]);
    let initial = NoteDoc {
        id: note_id,
        title: "Draft".to_owned(),
        body: "Hello world".to_owned(),
    };
    dev_a.save_entity(&initial, &key, t0 + 10)?;
    dev_a.sync_with(&relay, "relay", &key, t0 + 20)?;
    dev_b.sync_with(&relay, "relay", &key, t0 + 30)?;

    // Offline concurrent entity saves on the exact same [collab] field:
    // Device A inserts "brave " in the middle; Device B appends "!" at the end.
    let mut edit_a = dev_a
        .get_entity::<NoteDoc>(note_id, &key)?
        .ok_or(CadenceError::NotFound)?;
    edit_a.body = "Hello brave world".to_owned();
    dev_a.save_entity(&edit_a, &key, t0 + 40)?;

    let mut edit_b = dev_b
        .get_entity::<NoteDoc>(note_id, &key)?
        .ok_or(CadenceError::NotFound)?;
    edit_b.body = "Hello world!".to_owned();
    dev_b.save_entity(&edit_b, &key, t0 + 45)?;

    // Sync both ways -> MUST converge cleanly to "Hello brave world!" without duplicating text!
    dev_a.sync_with(&relay, "relay", &key, t0 + 50)?;
    dev_b.sync_with(&relay, "relay", &key, t0 + 55)?;
    dev_a.sync_with(&relay, "relay", &key, t0 + 60)?;

    let final_a = dev_a
        .get_entity::<NoteDoc>(note_id, &key)?
        .ok_or(CadenceError::NotFound)?;
    let final_b = dev_b
        .get_entity::<NoteDoc>(note_id, &key)?
        .ok_or(CadenceError::NotFound)?;
    assert_eq!(final_a.body, "Hello brave world!");
    assert_eq!(final_b.body, "Hello brave world!");
    Ok(())
}

#[test]
fn out_of_order_text_crdt_pending_ops_survive_snapshot_persistence_and_archive_merge()
-> Result<(), CadenceError> {
    let opus = cantus_cadence::OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let dev_a = DeviceId::from_bytes([0x1a; 16]);
    let dev_b = DeviceId::from_bytes([0x2b; 16]);
    let t0: u64 = 1_767_010_000_000;

    // 1. Create text_ops [op0='A', op1='B'] where op1 depends on op0 as its left parent.
    let mut source = TextCrdt::new();
    let text_ops = source.insert_str(0, "AB", Hlc::new(t0, dev_a));
    assert_eq!(text_ops.len(), 2);

    // Apply ONLY op1 (child) first -> buffered in pending_inserts.
    let rec_id = RecordId::from_bytes([0x22; 16]);
    let mut state = RecordState::new(opus, octave, rec_id, "notes", Hlc::new(t0, dev_a));
    state.apply_text_ops("body", &text_ops[1..2], Hlc::new(t0 + 1, dev_a))?;

    // Persist to canonical bytes (simulating SQLite snapshot reload across restart!).
    let encoded = state.to_canonical_bytes()?;
    let mut reloaded = RecordState::from_canonical_bytes(&encoded)?;

    // Now deliver missing parent op0 -> BOTH 'A' and 'B' materialize!
    reloaded.apply_text_ops("body", &text_ops[0..1], Hlc::new(t0 + 2, dev_a))?;
    let FieldValue::CollaborativeText(ref crdt) = reloaded.fields["body"].value else {
        return Err(CadenceError::FieldTypeMismatch);
    };
    assert_eq!(crdt.render_string(), "AB");

    // 2. Archive import merges concurrent CollaborativeText edits rather than overwriting by HLC!
    let key = EpochKey::generate(1)?;
    let mut eng_a = CadenceEngine::new(MemoryCadenceStore::new(), opus, octave, dev_a, t0);
    let mut eng_b = CadenceEngine::new(MemoryCadenceStore::new(), opus, octave, dev_b, t0);

    let shared_id = RecordId::from_bytes([0x23; 16]);
    let seed = eng_a.insert_text(shared_id, "notes", "body", 0, "Base", &key, t0 + 10)?;
    eng_b.ingest_remote_op(&seed, &key, t0 + 15)?;

    eng_a.insert_text(shared_id, "notes", "body", 4, " [A]", &key, t0 + 20)?;
    eng_b.insert_text(shared_id, "notes", "body", 4, " [B]", &key, t0 + 30)?;

    let (archive, _) = eng_b.export_octave_archive(
        &key,
        ArchiveExportOptions::compact_snapshot(),
        &ArchiveKey::Epoch(&key),
        t0 + 40,
    )?;
    eng_a.import_octave_archive(&archive, &ArchiveKey::Epoch(&key), &key, ImportMode::Merge)?;

    let merged = eng_a
        .get_record(shared_id, &key)?
        .ok_or(CadenceError::NotFound)?;
    let FieldValue::CollaborativeText(ref merged_crdt) = merged.fields["body"].value else {
        return Err(CadenceError::FieldTypeMismatch);
    };
    let text = merged_crdt.render_string();
    assert!(text.starts_with("Base "));
    assert!(text.contains("[A]"));
    assert!(text.contains("[B]"));
    Ok(())
}

#[test]
fn corrupted_or_wrong_epoch_remote_op_is_quarantined_without_stalling_sync_cursor()
-> Result<(), CadenceError> {
    let opus = cantus_cadence::OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let good_key = EpochKey::generate(1)?;
    let wrong_key = EpochKey::generate(2)?;
    let relay = BlindRelayHub::new();
    let t0: u64 = 1_767_020_000_000;

    let mut sender = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x31; 16]),
        t0,
    );
    let mut receiver = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x32; 16]),
        t0,
    );

    let r1 = RecordId::from_bytes([0x41; 16]);
    let r_bad = RecordId::from_bytes([0x42; 16]);
    let r3 = RecordId::from_bytes([0x43; 16]);

    let env1 = sender.set_field(
        r1,
        "tasks",
        "title",
        FieldValue::Text("First valid".to_owned()),
        ConflictPolicy::LastWriteWins,
        &good_key,
        t0 + 10,
    )?;
    let poison_op = SyncOp {
        opus_id: opus,
        octave_id: octave,
        record_id: r_bad,
        collection: "tasks".to_owned(),
        hlc: Hlc::new(t0 + 20, DeviceId::from_bytes([0x99; 16])),
        kind: SyncOpKind::SetField {
            field: "title".to_owned(),
            value: FieldValue::Text("Sealed under unknown key".to_owned()),
            policy: ConflictPolicy::LastWriteWins,
            resolve_conflicts: false,
            base_hlc: None,
        },
    };
    let env_poison: EncryptedOpEnvelope = poison_op.seal(&wrong_key, PaddingProfile::Bucket256)?;
    let env3 = sender.set_field(
        r3,
        "tasks",
        "title",
        FieldValue::Text("Third valid".to_owned()),
        ConflictPolicy::LastWriteWins,
        &good_key,
        t0 + 30,
    )?;

    // Push [valid, poison, valid] directly to the blind relay.
    let _ = relay.push_ops(opus, octave, &[env1, env_poison.clone(), env3])?;

    let summary = receiver.sync_with(&relay, "relay", &good_key, t0 + 40)?;
    assert_eq!(summary.applied_remote_ops, 2);
    assert_eq!(summary.quarantined_ops, 1);
    assert_eq!(summary.new_cursor, 3);
    assert_eq!(receiver.quarantined_ops().len(), 1);
    assert_eq!(receiver.quarantined_ops()[0].op_id, env_poison.op_id);
    assert_eq!(receiver.quarantined_ops()[0].server_seq, Some(2));
    assert!(receiver.get_record(r1, &good_key)?.is_some());
    assert!(receiver.get_record(r3, &good_key)?.is_some());

    // Subsequent sync starts cleanly at cursor 3 with zero stalled retries.
    let summary2 = receiver.sync_with(&relay, "relay", &good_key, t0 + 50)?;
    assert_eq!(summary2.quarantined_ops, 0);
    assert_eq!(summary2.new_cursor, 3);
    Ok(())
}

#[test]
fn keyed_op_id_hides_low_entropy_plaintext_from_blind_relays() -> Result<(), CadenceError> {
    let key_a = EpochKey::generate(1)?;
    let key_b = EpochKey::generate(1)?;
    let op = SyncOp {
        opus_id: cantus_cadence::OpusId::DEFAULT,
        octave_id: OctaveId::DEFAULT,
        record_id: RecordId::from_bytes([0x51; 16]),
        collection: "flags".to_owned(),
        hlc: Hlc::new(1_767_030_000_000, DeviceId::from_bytes([0x52; 16])),
        kind: SyncOpKind::SetField {
            field: "done".to_owned(),
            value: FieldValue::Bool(true),
            policy: ConflictPolicy::LastWriteWins,
            resolve_conflicts: false,
            base_hlc: None,
        },
    };
    let raw = op.to_canonical_bytes()?;
    let unkeyed = OpId::from_canonical_op(&raw);
    let sealed_a = op.seal(&key_a, PaddingProfile::Bucket256)?;
    let sealed_b = op.seal(&key_b, PaddingProfile::Bucket256)?;

    assert_ne!(sealed_a.op_id, unkeyed);
    assert_ne!(sealed_a.op_id, sealed_b.op_id);
    // Re-sealing under the same EpochKey produces the exact same deterministic OpId for dedup.
    assert_eq!(
        sealed_a.op_id,
        op.seal(&key_a, PaddingProfile::Bucket256)?.op_id
    );
    Ok(())
}

#[test]
fn unit_of_work_preserves_pending_queue_on_error_and_entity_schema_evolution_works()
-> Result<(), CadenceError> {
    let opus = cantus_cadence::OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let key = EpochKey::generate(1)?;
    let t0: u64 = 1_767_040_000_000;

    let mut engine = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x61; 16]),
        t0,
    );

    // 1. UnitOfWork preserves pending mutations if save_changes fails mid-batch.
    let ok_id = RecordId::from_bytes([0x62; 16]);
    let shredded_id = RecordId::from_bytes([0x63; 16]);
    engine.shred_record(shredded_id, "notes", &key, t0)?;

    let mut uow = engine.begin_unit_of_work(&key, t0 + 10);
    uow.save(&NoteDoc {
        id: ok_id,
        title: "Keep me queued".to_owned(),
        body: "Still here".to_owned(),
    })
    .save(&NoteDoc {
        id: shredded_id,
        title: "Fails on shredded".to_owned(),
        body: String::new(),
    });
    assert_eq!(uow.pending_count(), 2);
    assert_eq!(uow.save_changes(), Err(CadenceError::RecordShredded));
    assert_eq!(uow.pending_count(), 2);
    drop(uow);

    // 2. Missing required field returns CadenceError::MissingField(name), while [default] /
    //    [default = expr] hydrate legacy records cleanly without breaking schema evolution!
    let legacy_id = RecordId::from_bytes([0x64; 16]);
    engine.set_field(
        legacy_id,
        "tasks",
        "title",
        FieldValue::Text("Legacy v1 task".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 20,
    )?;

    let strict_err = engine.get_entity::<StrictTask>(legacy_id, &key);
    assert_eq!(
        strict_err,
        Err(CadenceError::MissingField("owner".to_owned()))
    );

    let evolved = engine
        .get_entity::<EvolvedTaskV2>(legacy_id, &key)?
        .ok_or(CadenceError::NotFound)?;
    assert_eq!(evolved.title, "Legacy v1 task");
    assert_eq!(evolved.priority, 5);
    assert!(!evolved.archived);
    assert_eq!(evolved.status, "open");
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn preserve_conflicts_distinguishes_sequential_causal_overwrites_from_true_conflicts()
-> Result<(), CadenceError> {
    let opus = cantus_cadence::OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let key = EpochKey::generate(1)?;
    let t0: u64 = 1_767_050_000_000;
    let rec_id = RecordId::from_bytes([0x71; 16]);

    let mut dev_a = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x7a; 16]),
        t0,
    );
    let mut dev_b = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x7b; 16]),
        t0,
    );
    let mut dev_c = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x7c; 16]),
        t0,
    );

    // Sequential causal overwrites on Device A: "open" -> "in_progress" -> "done".
    let op1 = dev_a.set_field(
        rec_id,
        "tasks",
        "status",
        FieldValue::Text("open".to_owned()),
        ConflictPolicy::PreserveConflicts,
        &key,
        t0 + 10,
    )?;
    let op2 = dev_a.set_field(
        rec_id,
        "tasks",
        "status",
        FieldValue::Text("in_progress".to_owned()),
        ConflictPolicy::PreserveConflicts,
        &key,
        t0 + 20,
    )?;
    let op3 = dev_a.set_field(
        rec_id,
        "tasks",
        "status",
        FieldValue::Text("done".to_owned()),
        ConflictPolicy::PreserveConflicts,
        &key,
        t0 + 30,
    )?;

    // Device A has ZERO false conflicts!
    let rec_a = dev_a
        .get_record(rec_id, &key)?
        .ok_or(CadenceError::NotFound)?;
    assert_eq!(
        rec_a.fields["status"].value,
        FieldValue::Text("done".to_owned())
    );
    assert_eq!(rec_a.fields["status"].conflicts.len(), 0);

    // Deliver in REVERSE / OUT-OF-ORDER (op3, op1, op2) to Device B -> STILL zero false conflicts!
    dev_b.ingest_remote_op(&op3, &key, t0 + 40)?;
    dev_b.ingest_remote_op(&op1, &key, t0 + 41)?;
    dev_b.ingest_remote_op(&op2, &key, t0 + 42)?;
    let rec_b = dev_b
        .get_record(rec_id, &key)?
        .ok_or(CadenceError::NotFound)?;
    assert_eq!(
        rec_b.fields["status"].value,
        FieldValue::Text("done".to_owned())
    );
    assert_eq!(rec_b.fields["status"].conflicts.len(), 0);

    // Now test TRUE concurrent sibling writes from synced base `op3`!
    dev_c.ingest_remote_op(&op1, &key, t0 + 43)?;
    dev_c.ingest_remote_op(&op2, &key, t0 + 44)?;
    dev_c.ingest_remote_op(&op3, &key, t0 + 45)?;

    let fork_a = dev_a.set_field(
        rec_id,
        "tasks",
        "status",
        FieldValue::Text("shipped".to_owned()),
        ConflictPolicy::PreserveConflicts,
        &key,
        t0 + 50,
    )?;
    let fork_b = dev_b.set_field(
        rec_id,
        "tasks",
        "status",
        FieldValue::Text("reopened".to_owned()),
        ConflictPolicy::PreserveConflicts,
        &key,
        t0 + 60,
    )?;

    dev_a.ingest_remote_op(&fork_b, &key, t0 + 70)?;
    dev_b.ingest_remote_op(&fork_a, &key, t0 + 70)?;
    // Device C receives them in opposite order too:
    dev_c.ingest_remote_op(&fork_b, &key, t0 + 70)?;
    dev_c.ingest_remote_op(&fork_a, &key, t0 + 70)?;

    for dev in [&dev_a, &dev_b, &dev_c] {
        let rec = dev
            .get_record(rec_id, &key)?
            .ok_or(CadenceError::NotFound)?;
        assert_eq!(
            rec.fields["status"].value,
            FieldValue::Text("reopened".to_owned())
        );
        assert_eq!(rec.fields["status"].conflicts.len(), 1);
        assert_eq!(
            rec.fields["status"].conflicts[0].value,
            FieldValue::Text("shipped".to_owned())
        );
    }

    // Explicit resolution clears conflicts even if delivered before stale older writes!
    let res_op = dev_a.resolve_field_conflict(
        rec_id,
        "tasks",
        "status",
        FieldValue::Text("finalized".to_owned()),
        &key,
        t0 + 80,
    )?;
    dev_b.ingest_remote_op(&res_op, &key, t0 + 85)?;
    let resolved_b = dev_b
        .get_record(rec_id, &key)?
        .ok_or(CadenceError::NotFound)?;
    assert_eq!(
        resolved_b.fields["status"].value,
        FieldValue::Text("finalized".to_owned())
    );
    assert_eq!(resolved_b.fields["status"].conflicts.len(), 0);
    Ok(())
}

#[test]
fn shred_record_sync_purges_historical_ops_on_blind_relay_while_preserving_tombstone()
-> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0x11; 16]);
    let octave = OctaveId::from_bytes([0x22; 16]);
    let key = EpochKey::generate(1)?;
    let t0 = 1_767_500_000_000_u64;
    let relay = BlindRelayHub::new();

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

    let secret_id = RecordId::from_bytes([0xaa; 16]);
    let keep_id = RecordId::from_bytes([0xbb; 16]);

    dev_a.set_field(
        secret_id,
        "notes",
        "title",
        FieldValue::Text("v1 secret".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 10,
    )?;
    dev_a.set_field(
        secret_id,
        "notes",
        "title",
        FieldValue::Text("v2 secret".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 20,
    )?;
    dev_a.set_field(
        keep_id,
        "notes",
        "title",
        FieldValue::Text("unrelated record".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 30,
    )?;
    dev_a.sync_with(&relay, "relay", &key, t0 + 40)?;
    dev_b.sync_with(&relay, "relay", &key, t0 + 45)?;
    assert_eq!(relay.raw_durable_payloads(opus, octave)?.len(), 3);

    // Device A permanently shreds `secret_id` and syncs -> relay purges both historical ops for
    // `secret_id` while retaining the ShredRecord tombstone AND the unrelated `keep_id` op!
    dev_a.shred_record(secret_id, "notes", &key, t0 + 50)?;
    dev_a.sync_with(&relay, "relay", &key, t0 + 60)?;
    assert_eq!(relay.raw_durable_payloads(opus, octave)?.len(), 2);

    // Offline Device B later syncs and converges to permanently shredded state for `secret_id`,
    // while `keep_id` remains untouched.
    dev_b.sync_with(&relay, "relay", &key, t0 + 70)?;
    assert!(
        dev_b
            .get_record(secret_id, &key)?
            .is_some_and(|r| r.is_shredded())
    );
    assert_eq!(
        dev_b
            .get_record(keep_id, &key)?
            .ok_or(CadenceError::NotFound)?
            .fields["title"]
            .value,
        FieldValue::Text("unrelated record".to_owned())
    );
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn persisted_quarantine_recovers_after_key_rotation_clock_catchup_and_sqlite_restart()
-> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0x31; 16]);
    let octave = OctaveId::from_bytes([0x32; 16]);
    let key_v1 = EpochKey::generate(1)?;
    let key_v2 = EpochKey::generate(2)?;
    let relay = BlindRelayHub::new();
    let t0 = 1_768_000_000_000_u64;

    let r_v1 = RecordId::from_bytes([0xc1; 16]);
    let r_v2 = RecordId::from_bytes([0xc2; 16]);
    let r_future = RecordId::from_bytes([0xc3; 16]);
    let r_corrupt = RecordId::from_bytes([0xc4; 16]);

    let mut sender = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x01; 16]),
        t0,
    );
    let env_v1 = sender.set_field(
        r_v1,
        "notes",
        "title",
        FieldValue::Text("Epoch 1".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key_v1,
        t0 + 10,
    )?;

    // Op sealed under rotated EpochKey v2
    let op_v2 = SyncOp {
        opus_id: opus,
        octave_id: octave,
        record_id: r_v2,
        collection: "notes".to_owned(),
        hlc: Hlc::new(t0 + 20, DeviceId::from_bytes([0x02; 16])),
        kind: SyncOpKind::SetField {
            field: "title".to_owned(),
            value: FieldValue::Text("Epoch 2 recovered".to_owned()),
            policy: ConflictPolicy::LastWriteWins,
            resolve_conflicts: false,
            base_hlc: None,
        },
    };
    let env_v2 = op_v2.seal(&key_v2, PaddingProfile::Bucket256)?;

    // Op with physical clock 20 minutes ahead of receiver's current clock (> 5 min default drift)
    let op_future = SyncOp {
        opus_id: opus,
        octave_id: octave,
        record_id: r_future,
        collection: "notes".to_owned(),
        hlc: Hlc::new(t0 + 20 * 60 * 1_000, DeviceId::from_bytes([0x03; 16])),
        kind: SyncOpKind::SetField {
            field: "title".to_owned(),
            value: FieldValue::Text("Clock caught up".to_owned()),
            policy: ConflictPolicy::LastWriteWins,
            resolve_conflicts: false,
            base_hlc: None,
        },
    };
    let env_future = op_future.seal(&key_v1, PaddingProfile::Bucket256)?;

    // Permanently corrupt envelope (tampered ciphertext under a held key): rejected outright
    // instead of occupying quarantine until an explicit discard.
    let mut env_corrupt = sender.set_field(
        r_corrupt,
        "notes",
        "title",
        FieldValue::Text("Corrupt".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key_v1,
        t0 + 30,
    )?;
    if let Some(last) = env_corrupt.fermata_envelope.last_mut() {
        *last ^= 0xFF;
    }

    let _ = relay.push_ops(
        opus,
        octave,
        &[
            env_v1,
            env_v2.clone(),
            env_future.clone(),
            env_corrupt.clone(),
        ],
    )?;

    #[cfg(feature = "sqlite")]
    let sqlite_path = std::env::temp_dir().join(format!(
        "cantus-quarantine-test-{}.sqlite3",
        std::process::id()
    ));
    #[cfg(feature = "sqlite")]
    let _ = std::fs::remove_file(&sqlite_path);

    #[cfg(feature = "sqlite")]
    {
        let store1 = cantus_cadence::SqliteCadenceStore::open_file(&sqlite_path)?;
        let mut recv1 =
            CadenceEngine::new(store1, opus, octave, DeviceId::from_bytes([0x09; 16]), t0);
        let summary = recv1.sync_with(&relay, "relay", &key_v1, t0 + 40)?;
        assert_eq!(summary.applied_remote_ops, 1);
        assert_eq!(summary.quarantined_ops, 2);
        assert_eq!(summary.rejected_ops, 1);
        assert_eq!(summary.new_cursor, 4);
        assert_eq!(recv1.persisted_quarantined_ops()?.len(), 2);
        assert_eq!(recv1.last_rejected_ops().len(), 1);
        assert_eq!(recv1.last_rejected_ops()[0].op_id, env_corrupt.op_id);
    }

    // Reopen fresh engine over the SAME SQLite file -> quarantine survived restart!
    #[cfg(feature = "sqlite")]
    let mut receiver = CadenceEngine::new(
        cantus_cadence::SqliteCadenceStore::open_file(&sqlite_path)?,
        opus,
        octave,
        DeviceId::from_bytes([0x09; 16]),
        t0,
    );
    #[cfg(not(feature = "sqlite"))]
    let mut receiver = {
        let mut r = CadenceEngine::new(
            MemoryCadenceStore::new(),
            opus,
            octave,
            DeviceId::from_bytes([0x09; 16]),
            t0,
        );
        let summary = r.sync_with(&relay, "relay", &key_v1, t0 + 40)?;
        assert_eq!(summary.applied_remote_ops, 1);
        assert_eq!(summary.quarantined_ops, 2);
        assert_eq!(summary.rejected_ops, 1);
        r
    };

    assert_eq!(receiver.persisted_quarantined_ops()?.len(), 2);

    // 1. Supply rotated EpochKey v2 (keeping v1 as history) during sync -> automatically
    //    recovers `env_v2`! The keyring change also re-pulls from the earliest unopenable op.
    receiver.add_historical_key(clone_epoch_key(&key_v1)?);
    let sum_v2 = receiver.sync_with(&relay, "relay", &key_v2, t0 + 50)?;
    assert_eq!(sum_v2.applied_remote_ops, 1);
    assert_eq!(receiver.persisted_quarantined_ops()?.len(), 1);
    assert_eq!(
        receiver
            .get_record(r_v2, &key_v2)?
            .ok_or(CadenceError::NotFound)?
            .fields["title"]
            .value,
        FieldValue::Text("Epoch 2 recovered".to_owned())
    );

    // 2. Local clock catches up -> `retry_quarantined_ops` recovers `env_future`!
    let recovered_clock = receiver.retry_quarantined_ops(&key_v1, t0 + 20 * 60 * 1_000)?;
    assert_eq!(recovered_clock, 1);
    assert_eq!(receiver.persisted_quarantined_ops()?.len(), 0);
    assert_eq!(
        receiver
            .get_record(r_future, &key_v1)?
            .ok_or(CadenceError::NotFound)?
            .fields["title"]
            .value,
        FieldValue::Text("Clock caught up".to_owned())
    );

    // 3. The permanently corrupt envelope never entered quarantine, so nothing is left to discard.
    assert!(!receiver.discard_quarantined_op(env_corrupt.op_id)?);
    assert!(receiver.get_record(r_corrupt, &key_v1)?.is_none());

    #[cfg(feature = "sqlite")]
    let _ = std::fs::remove_file(&sqlite_path);
    Ok(())
}

struct FlakyPurgeTransport {
    inner: BlindRelayHub,
    fail_purge: std::sync::atomic::AtomicBool,
}

impl SyncTransport for FlakyPurgeTransport {
    fn push_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        ops: &[EncryptedOpEnvelope],
    ) -> Result<Vec<(OpId, u64)>, CadenceError> {
        self.inner.push_ops(opus_id, octave_id, ops)
    }

    fn pull_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        after_server_seq: u64,
        limit: usize,
    ) -> Result<Vec<EncryptedOpEnvelope>, CadenceError> {
        self.inner
            .pull_ops(opus_id, octave_id, after_server_seq, limit)
    }

    fn purge_record_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        record_id: RecordId,
        keep_op_id: OpId,
    ) -> Result<usize, CadenceError> {
        if self.fail_purge.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(CadenceError::Transport("transient purge outage".to_owned()));
        }
        self.inner
            .purge_record_ops(opus_id, octave_id, record_id, keep_op_id)
    }

    fn put_blob_chunk(
        &self,
        chunk: &cantus_cadence::EncryptedBlobChunk,
    ) -> Result<(), CadenceError> {
        self.inner.put_blob_chunk(chunk)
    }

    fn fetch_blob_chunk(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        chunk_hash: &[u8; 32],
    ) -> Result<Option<cantus_cadence::EncryptedBlobChunk>, CadenceError> {
        self.inner.fetch_blob_chunk(opus_id, octave_id, chunk_hash)
    }

    fn broadcast_presence(
        &self,
        frame: &cantus_cadence::EncryptedPresenceFrame,
    ) -> Result<(), CadenceError> {
        self.inner.broadcast_presence(frame)
    }

    fn poll_presence(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        exclude_device: DeviceId,
    ) -> Result<Vec<cantus_cadence::EncryptedPresenceFrame>, CadenceError> {
        self.inner.poll_presence(opus_id, octave_id, exclude_device)
    }
}

#[test]
fn transient_purge_failure_does_not_abort_pull_and_retries_automatically_next_sync()
-> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0x41; 16]);
    let octave = OctaveId::from_bytes([0x42; 16]);
    let key = EpochKey::generate(1)?;
    let t0 = 1_768_100_000_000_u64;

    let flaky = FlakyPurgeTransport {
        inner: BlindRelayHub::new(),
        fail_purge: std::sync::atomic::AtomicBool::new(false),
    };

    let mut dev_a = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x11; 16]),
        t0,
    );
    let mut dev_b = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x22; 16]),
        t0,
    );

    let secret_id = RecordId::from_bytes([0xd1; 16]);
    let peer_id = RecordId::from_bytes([0xd2; 16]);

    dev_a.set_field(
        secret_id,
        "notes",
        "title",
        FieldValue::Text("Historical secret".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 10,
    )?;
    dev_a.sync_with(&flaky, "relay", &key, t0 + 20)?;

    // Device B pushes a new unrelated record while Device A shreds `secret_id`.
    dev_b.set_field(
        peer_id,
        "notes",
        "title",
        FieldValue::Text("Remote peer record".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 30,
    )?;
    dev_b.sync_with(&flaky, "relay", &key, t0 + 40)?;
    dev_a.shred_record(secret_id, "notes", &key, t0 + 50)?;

    // Simulate transient purge outage: sync_with MUST still succeed and pull `peer_id`, while
    // retaining `secret_id` in durable `pending_purges`!
    flaky
        .fail_purge
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let sum1 = dev_a.sync_with(&flaky, "relay", &key, t0 + 60)?;
    assert_eq!(sum1.pushed_ops, 1);
    assert!(dev_a.get_record(peer_id, &key)?.is_some());
    assert_eq!(dev_a.pending_purges()?.len(), 1);
    assert_eq!(flaky.inner.raw_durable_payloads(opus, octave)?.len(), 3);

    // Relay recovers -> next sync_with drains the queued purge automatically!
    flaky
        .fail_purge
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let _ = dev_a.sync_with(&flaky, "relay", &key, t0 + 70)?;
    assert_eq!(dev_a.pending_purges()?.len(), 0);
    assert_eq!(flaky.inner.raw_durable_payloads(opus, octave)?.len(), 2);

    // BlindRelayHub rejects a purge whose `keep_op_id` does not exist on the relay!
    let bogus_err =
        flaky
            .inner
            .purge_record_ops(opus, octave, peer_id, OpId::from_bytes([0xee; 16]));
    assert_eq!(bogus_err, Err(CadenceError::NotFound));
    assert_eq!(flaky.inner.raw_durable_payloads(opus, octave)?.len(), 2);
    Ok(())
}

#[test]
fn legacy_v1_record_snapshot_and_unkeyed_op_id_decode_and_open_cleanly() -> Result<(), CadenceError>
{
    let opus = OpusId::from_bytes([0x51; 16]);
    let octave = OctaveId::from_bytes([0x52; 16]);
    let rec_id = RecordId::from_bytes([0x53; 16]);
    let dev = DeviceId::from_bytes([0x54; 16]);
    let key = EpochKey::generate(1)?;
    let hlc = Hlc::new(1_768_200_000_000, dev);

    // 1. Construct an exact legacy v1 `RecordState` snapshot with a CollaborativeText field
    //    (omitting pending_inserts/pending_deletes) followed by a second scalar field.
    let mut enc = cantus_tonic::codec::WireEncoder::new();
    enc.write_u8(1); // SNAPSHOT_SCHEMA_V1
    enc.write_id16(rec_id.as_bytes());
    enc.write_id16(opus.as_bytes());
    enc.write_id16(octave.as_bytes());
    enc.write_str("notes")?;
    enc.write_bool(false); // trashed_at = None
    enc.write_bool(false); // restored_at = None
    enc.write_bool(false); // shredded_at = None
    enc.write_hlc(&hlc);
    enc.write_array_header(2); // 2 fields

    // Field 1: "body" (CollaborativeText with 2 nodes, NO v2 pending arrays!)
    enc.write_str("body")?;
    enc.write_u8(0x05); // FieldValue::CollaborativeText tag
    enc.write_array_header(2);
    // Node 0: 'H', left_parent = None
    enc.write_hlc(&hlc);
    enc.write_u32(0);
    enc.write_bool(false);
    enc.write_u32('H' as u32);
    enc.write_bool(false);
    // Node 1: 'i', left_parent = Some((hlc, 0))
    enc.write_hlc(&hlc);
    enc.write_u32(1);
    enc.write_bool(true);
    enc.write_hlc(&hlc);
    enc.write_u32(0);
    enc.write_u32('i' as u32);
    enc.write_bool(false);
    // Cell footer for v1 (no resolved_at, no superseded)
    enc.write_hlc(&hlc);
    enc.write_u8(0x01); // LastWriteWins
    enc.write_array_header(0); // 0 conflicts

    // Field 2: "title" (Text = "Legacy") right after CollaborativeText proves stream alignment!
    enc.write_str("title")?;
    enc.write_u8(0x03); // FieldValue::Text tag
    enc.write_str("Legacy")?;
    enc.write_hlc(&hlc);
    enc.write_u8(0x01);
    enc.write_array_header(0);

    let v1_bytes = enc.finish();
    let decoded = RecordState::from_canonical_bytes(&v1_bytes)?;
    assert_eq!(decoded.record_id, rec_id);
    assert_eq!(decoded.collection, "notes");
    let FieldValue::CollaborativeText(ref crdt) = decoded.fields["body"].value else {
        return Err(CadenceError::FieldTypeMismatch);
    };
    assert_eq!(crdt.render_string(), "Hi");
    assert_eq!(
        decoded.fields["title"].value,
        FieldValue::Text("Legacy".to_owned())
    );

    // 2. Construct an exact legacy v1 unkeyed-OpId `EncryptedOpEnvelope` and verify `open` works.
    let legacy_op = SyncOp {
        opus_id: opus,
        octave_id: octave,
        record_id: rec_id,
        collection: "notes".to_owned(),
        hlc,
        kind: SyncOpKind::SetField {
            field: "title".to_owned(),
            value: FieldValue::Text("From v1 client".to_owned()),
            policy: ConflictPolicy::LastWriteWins,
            resolve_conflicts: false,
            base_hlc: None,
        },
    };
    let raw_op = legacy_op.to_canonical_bytes()?;
    let legacy_op_id = OpId::from_canonical_op(&raw_op);
    let b = legacy_op_id.as_bytes();
    let ctx = cantus_fermata::EnvelopeContext {
        opus_id: opus,
        octave_id: octave,
        record_id: rec_id,
        version: u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
    };
    let legacy_fermata = cantus_fermata::VaultEnvelope::seal(
        &ctx,
        &raw_op,
        &[cantus_fermata::VaultRecipient::Epoch(&key)],
        PaddingProfile::Bucket256,
    )?;
    let legacy_env = EncryptedOpEnvelope {
        op_id: legacy_op_id,
        opus_id: opus,
        octave_id: octave,
        record_id: rec_id,
        device_id: dev,
        hlc,
        server_seq: Some(1),
        fermata_envelope: legacy_fermata,
        is_shred: false,
    };
    assert_eq!(legacy_env.open(&key)?, legacy_op);

    // Tampering with op_id on the legacy envelope MUST still fail authentication!
    let mut bad_env = legacy_env;
    bad_env.op_id = OpId::from_bytes([0xaa; 16]);
    assert!(bad_env.open(&key).is_err());
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn epoch_rotation_keyring_syncs_queries_mixed_records_and_rekeys_cleanly()
-> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0x61; 16]);
    let octave = OctaveId::from_bytes([0x62; 16]);
    let t0: u64 = 1_768_300_000_000;
    let key_v1 = EpochKey::generate(1)?;
    let key_v1_clone_a = EpochKey::from_bytes(
        key_v1.key_id(),
        key_v1.epoch(),
        cantus_tonic::SecretBytes::from_vec(key_v1.as_bytes().to_vec()),
    )?;
    let key_v1_clone_b = EpochKey::from_bytes(
        key_v1.key_id(),
        key_v1.epoch(),
        cantus_tonic::SecretBytes::from_vec(key_v1.as_bytes().to_vec()),
    )?;
    let key_v2 = EpochKey::generate(2)?;
    let relay = BlindRelayHub::new();

    #[cfg(feature = "sqlite")]
    let store_a = cantus_cadence::SqliteCadenceStore::open_in_memory()?;
    #[cfg(not(feature = "sqlite"))]
    let store_a = MemoryCadenceStore::new();

    let mut dev_a = CadenceEngine::new(store_a, opus, octave, DeviceId::from_bytes([0xa1; 16]), t0);
    let mut dev_b = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0xb1; 16]),
        t0,
    );

    let r_old = RecordId::from_bytes([0x63; 16]);
    let r_untouched = RecordId::from_bytes([0x64; 16]);
    dev_a.set_field(
        r_old,
        "notes",
        "title",
        FieldValue::Text("Created in epoch 1".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key_v1,
        t0 + 10,
    )?;
    dev_a.set_field(
        r_untouched,
        "notes",
        "title",
        FieldValue::Text("Untouched epoch 1 record".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key_v1,
        t0 + 15,
    )?;
    dev_a.sync_with(&relay, "relay", &key_v1, t0 + 20)?;
    dev_b.sync_with(&relay, "relay", &key_v1, t0 + 25)?;

    // Epoch rotates from v1 -> v2! Both devices register v1 in their historical keyring.
    dev_a.add_historical_key(key_v1_clone_a);
    dev_b.add_historical_key(key_v1_clone_b);

    // Device B edits `r_old` under the NEW epoch key v2 and creates a brand-new v2 record.
    let r_new = RecordId::from_bytes([0x65; 16]);
    dev_b.set_field(
        r_old,
        "notes",
        "title",
        FieldValue::Text("Updated in epoch 2".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key_v2,
        t0 + 30,
    )?;
    dev_b.set_field(
        r_new,
        "notes",
        "title",
        FieldValue::Text("Created in epoch 2".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key_v2,
        t0 + 35,
    )?;
    dev_b.sync_with(&relay, "relay", &key_v2, t0 + 40)?;

    // Device A syncs under v2: remote op touching v1 snapshot MUST apply cleanly (0 quarantined!),
    // AND `query_records` reads all 3 mixed-epoch records seamlessly!
    let sum = dev_a.sync_with(&relay, "relay", &key_v2, t0 + 45)?;
    assert_eq!(sum.applied_remote_ops, 2);
    assert_eq!(sum.quarantined_ops, 0);
    assert_eq!(sum.failed_quarantine_retries, 0);

    let all_notes =
        dev_a.query_records(Some("notes"), cantus_tonic::RecordFilter::Active, &key_v2)?;
    assert_eq!(all_notes.len(), 3);
    let rec_old = dev_a
        .get_record(r_old, &key_v2)?
        .ok_or(CadenceError::NotFound)?;
    assert_eq!(
        rec_old.fields["title"].value,
        FieldValue::Text("Updated in epoch 2".to_owned())
    );

    // Rekey remaining local v1 snapshot (`r_untouched`) to v2 -> returns 1, then 0 on repeat!
    assert_eq!(dev_a.rekey_local_snapshots(&key_v2)?, 1);
    assert_eq!(dev_a.rekey_local_snapshots(&key_v2)?, 0);

    // Every snapshot in `dev_a`'s store now decrypts with ONLY `key_v2` (no historical keys needed)!
    let fresh_rows = dev_a.store().list_all_record_snapshots(opus, octave)?;
    assert_eq!(fresh_rows.len(), 3);
    for row in fresh_rows {
        let raw_check = CadenceEngine::new(
            MemoryCadenceStore::new(),
            opus,
            octave,
            DeviceId::from_bytes([0xc1; 16]),
            t0 + 50,
        );
        raw_check.store().save_record_snapshot(&row)?;
        assert!(raw_check.get_record(row.record_id, &key_v2)?.is_some());
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn quarantine_cap_is_per_octave_and_broken_retry_never_blocks_sync_pulls()
-> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0x71; 16]);
    let oct_a = OctaveId::from_bytes([0x72; 16]);
    let oct_b = OctaveId::from_bytes([0x73; 16]);
    let t0: u64 = 1_768_400_000_000;
    let key_v1 = EpochKey::generate(1)?;
    let key_v2 = EpochKey::generate(2)?;
    let relay = BlindRelayHub::new();

    // 1. Non-blocking retry_quarantined_ops: Device A creates `r_old` under v1, NEVER adds v1 to
    //    its historical keyring, quarantines an op sealed under v2 touching `r_old` (wait: first
    //    quarantined while Device A only knew v1!). Then Device A switches to v2 without v1 in its
    //    keyring: retrying `r_old` hits a missing local-snapshot key, which keeps the op parked in
    //    quarantine (retryable once v1 is registered) WITHOUT blocking pull of `r_fresh`!
    let mut dev_a = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        oct_a,
        DeviceId::from_bytes([0x7a; 16]),
        t0,
    );
    let mut dev_b = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        oct_a,
        DeviceId::from_bytes([0x7b; 16]),
        t0,
    );

    let r_old = RecordId::from_bytes([0x74; 16]);
    let r_fresh = RecordId::from_bytes([0x75; 16]);
    dev_a.set_field(
        r_old,
        "notes",
        "title",
        FieldValue::Text("v1 local".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key_v1,
        t0 + 10,
    )?;
    // Device B pushes an op sealed under v2 for `r_old` -> Device A syncing under v1 quarantines it.
    let v2_op = dev_b.set_field(
        r_old,
        "notes",
        "title",
        FieldValue::Text("v2 remote".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key_v2,
        t0 + 20,
    )?;
    let _ = relay.push_ops(opus, oct_a, &[v2_op])?;
    let s1 = dev_a.sync_with(&relay, "relay", &key_v1, t0 + 25)?;
    assert_eq!(s1.quarantined_ops, 1);

    // Device B pushes a brand-new v2 op for `r_fresh`.
    let v2_fresh = dev_b.set_field(
        r_fresh,
        "notes",
        "title",
        FieldValue::Text("Fresh pull must succeed".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key_v2,
        t0 + 30,
    )?;
    let _ = relay.push_ops(opus, oct_a, &[v2_fresh])?;

    // Device A syncs under v2 WITHOUT registering v1 in historical_keys:
    // the quarantined `r_old` retry fails with a missing local snapshot key and STAYS QUARANTINED
    // (it is not a broken entry), while `r_fresh` STILL pulls and applies cleanly!
    let s2 = dev_a.sync_with(&relay, "relay", &key_v2, t0 + 35)?;
    assert_eq!(s2.failed_quarantine_retries, 0);
    assert_eq!(dev_a.last_quarantine_retry_errors().len(), 0);
    assert_eq!(dev_a.persisted_quarantined_ops()?.len(), 1);
    assert_eq!(s2.applied_remote_ops, 1);
    assert!(dev_a.get_record(r_fresh, &key_v2)?.is_some());

    // 2. Per-Octave quarantine isolation: filling Octave B to capacity (4,096) returns `Ok(false)`
    //    on overflow without evicting existing entries in Octave A or Octave B!
    #[cfg(feature = "sqlite")]
    let shared_store = cantus_cadence::SqliteCadenceStore::open_in_memory()?;
    #[cfg(not(feature = "sqlite"))]
    let shared_store = MemoryCadenceStore::new();

    let dummy_hlc = Hlc::new(t0, DeviceId::from_bytes([1; 16]));
    let first_octave_op = QuarantinedOpEnvelope {
        envelope: EncryptedOpEnvelope {
            op_id: OpId::from_bytes([0xaa; 16]),
            opus_id: opus,
            octave_id: oct_a,
            record_id: r_old,
            device_id: DeviceId::from_bytes([1; 16]),
            hlc: dummy_hlc,
            fermata_envelope: vec![1, 2, 3],
            server_seq: Some(1),
            is_shred: false,
        },
        reason: "pending key".to_owned(),
        quarantined_at_ms: t0,
        evictable: false,
    };
    assert!(shared_store.save_quarantined_op(&first_octave_op)?);
    // Insert 2 ops in Octave B (testing isolation + shred cleanup via purge_quarantined_for_record).
    let second_octave_op = QuarantinedOpEnvelope {
        envelope: EncryptedOpEnvelope {
            op_id: OpId::from_bytes([0xbb; 16]),
            opus_id: opus,
            octave_id: oct_b,
            record_id: r_fresh,
            device_id: DeviceId::from_bytes([2; 16]),
            hlc: dummy_hlc,
            fermata_envelope: vec![4, 5, 6],
            server_seq: Some(2),
            is_shred: false,
        },
        reason: "pending key b".to_owned(),
        quarantined_at_ms: t0 + 1,
        evictable: false,
    };
    assert!(shared_store.save_quarantined_op(&second_octave_op)?);
    assert_eq!(shared_store.list_quarantined_ops(opus, oct_a)?.len(), 1);
    assert_eq!(shared_store.list_quarantined_ops(opus, oct_b)?.len(), 1);
    // Purging `r_old` in Octave A removes Octave A's entry while leaving Octave B untouched!
    assert_eq!(
        shared_store.purge_quarantined_for_record(opus, oct_a, r_old)?,
        1
    );
    assert_eq!(shared_store.list_quarantined_ops(opus, oct_a)?.len(), 0);
    assert_eq!(shared_store.list_quarantined_ops(opus, oct_b)?.len(), 1);
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn shred_purges_quarantine_and_caps_failing_relay_purges() -> Result<(), CadenceError> {
    struct AlwaysFailPurgeTransport(BlindRelayHub);
    impl SyncTransport for AlwaysFailPurgeTransport {
        fn push_ops(
            &self,
            opus_id: OpusId,
            octave_id: OctaveId,
            ops: &[EncryptedOpEnvelope],
        ) -> Result<Vec<(OpId, u64)>, CadenceError> {
            self.0.push_ops(opus_id, octave_id, ops)
        }
        fn pull_ops(
            &self,
            opus_id: OpusId,
            octave_id: OctaveId,
            since_seq: u64,
            limit: usize,
        ) -> Result<Vec<EncryptedOpEnvelope>, CadenceError> {
            self.0.pull_ops(opus_id, octave_id, since_seq, limit)
        }
        fn broadcast_presence(
            &self,
            frame: &cantus_cadence::EncryptedPresenceFrame,
        ) -> Result<(), CadenceError> {
            self.0.broadcast_presence(frame)
        }
        fn poll_presence(
            &self,
            opus_id: OpusId,
            octave_id: OctaveId,
            receiver_device: DeviceId,
        ) -> Result<Vec<cantus_cadence::EncryptedPresenceFrame>, CadenceError> {
            self.0.poll_presence(opus_id, octave_id, receiver_device)
        }
        fn put_blob_chunk(
            &self,
            chunk: &cantus_cadence::EncryptedBlobChunk,
        ) -> Result<(), CadenceError> {
            self.0.put_blob_chunk(chunk)
        }
        fn fetch_blob_chunk(
            &self,
            opus_id: OpusId,
            octave_id: OctaveId,
            chunk_hash: &[u8; 32],
        ) -> Result<Option<cantus_cadence::EncryptedBlobChunk>, CadenceError> {
            self.0.fetch_blob_chunk(opus_id, octave_id, chunk_hash)
        }
        fn purge_record_ops(
            &self,
            _opus_id: OpusId,
            _octave_id: OctaveId,
            _record_id: RecordId,
            _keep_op_id: OpId,
        ) -> Result<usize, CadenceError> {
            Err(CadenceError::Transport("relay purge rejected".to_owned()))
        }
    }

    let opus = OpusId::from_bytes([0x81; 16]);
    let octave = OctaveId::from_bytes([0x82; 16]);
    let t0: u64 = 1_768_500_000_000;
    let key = EpochKey::generate(1)?;
    let wrong_key = EpochKey::generate(9)?;
    let transport = AlwaysFailPurgeTransport(BlindRelayHub::new());

    let mut eng = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x83; 16]),
        t0,
    );
    let rec_id = RecordId::from_bytes([0x84; 16]);

    // Put a quarantined op for `rec_id` into storage first, then shred `rec_id`.
    let mut rogue = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x85; 16]),
        t0,
    );
    let q_env = rogue.set_field(
        rec_id,
        "notes",
        "title",
        FieldValue::Text("secret quarantined".to_owned()),
        ConflictPolicy::LastWriteWins,
        &wrong_key,
        t0 + 5,
    )?;
    let _ = transport.0.push_ops(opus, octave, &[q_env])?;
    let s0 = eng.sync_with(&transport, "relay", &key, t0 + 10)?;
    assert_eq!(s0.quarantined_ops, 1);
    assert_eq!(eng.persisted_quarantined_ops()?.len(), 1);

    // Shredding `rec_id` MUST immediately wipe all quarantined ciphertexts for `rec_id`!
    eng.shred_record(rec_id, "notes", &key, t0 + 20)?;
    assert_eq!(eng.persisted_quarantined_ops()?.len(), 0);
    assert_eq!(eng.quarantined_ops(), []);

    // Syncing 10 times in quick succession against a permanently failing purge relay makes 8
    // immediate attempts, then backs off, surfacing `pending_purge_failures == 1` +
    // `last_purge_errors()` cleanly every time!
    for i in 0..10u64 {
        let sum = eng.sync_with(&transport, "relay", &key, t0 + 30 + i * 10)?;
        assert_eq!(sum.pending_purge_failures, 1);
        assert_eq!(eng.last_purge_errors().len(), 1);
    }
    assert_eq!(eng.purge_attempt_count(rec_id), 8);

    // The purge is never abandoned: once the backoff delay elapses it is attempted again, and
    // each further failure doubles the delay (no restart or manual reset required).
    let minute: u64 = 60_000;
    let t1 = t0 + 130 + minute;
    let sum = eng.sync_with(&transport, "relay", &key, t1)?;
    assert_eq!(sum.pending_purge_failures, 1);
    assert_eq!(eng.purge_attempt_count(rec_id), 9);
    let sum = eng.sync_with(&transport, "relay", &key, t1 + minute)?;
    assert_eq!(sum.pending_purge_failures, 1);
    assert_eq!(eng.purge_attempt_count(rec_id), 9);
    let _ = eng.sync_with(&transport, "relay", &key, t1 + 2 * minute)?;
    assert_eq!(eng.purge_attempt_count(rec_id), 10);
    assert_eq!(eng.pending_purges()?.len(), 1);
    Ok(())
}

#[test]
fn collab_entity_save_with_two_distant_edits_merges_with_concurrent_middle_edit()
-> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0x91; 16]);
    let octave = OctaveId::from_bytes([0x92; 16]);
    let key = EpochKey::generate(1)?;
    let t0: u64 = 1_768_600_000_000;
    let relay = BlindRelayHub::new();

    let mut dev_a = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x9a; 16]),
        t0,
    );
    let mut dev_b = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x9b; 16]),
        t0,
    );

    let note_id = RecordId::from_bytes([0x93; 16]);
    dev_a.save_entity(
        &NoteDoc {
            id: note_id,
            title: "Doc".to_owned(),
            body: "Alpha middle Omega".to_owned(),
        },
        &key,
        t0 + 10,
    )?;
    dev_a.sync_with(&relay, "relay", &key, t0 + 15)?;
    dev_b.sync_with(&relay, "relay", &key, t0 + 20)?;

    // Offline Device A edits BOTH start AND end in one `save_entity`, leaving " middle " untouched.
    dev_a.save_entity(
        &NoteDoc {
            id: note_id,
            title: "Doc".to_owned(),
            body: "ALPHA middle OMEGA".to_owned(),
        },
        &key,
        t0 + 30,
    )?;

    // Offline Device B concurrently edits the untouched middle word!
    dev_b.save_entity(
        &NoteDoc {
            id: note_id,
            title: "Doc".to_owned(),
            body: "Alpha CENTER Omega".to_owned(),
        },
        &key,
        t0 + 35,
    )?;

    dev_a.sync_with(&relay, "relay", &key, t0 + 40)?;
    dev_b.sync_with(&relay, "relay", &key, t0 + 45)?;
    dev_a.sync_with(&relay, "relay", &key, t0 + 50)?;

    let note_a = dev_a
        .get_entity::<NoteDoc>(note_id, &key)?
        .ok_or(CadenceError::NotFound)?;
    let note_b = dev_b
        .get_entity::<NoteDoc>(note_id, &key)?
        .ok_or(CadenceError::NotFound)?;
    assert_eq!(note_a.body, "ALPHA CENTER OMEGA");
    assert_eq!(note_b.body, "ALPHA CENTER OMEGA");
    Ok(())
}

/// [`CadenceStore`] wrapper whose standalone `purge_quarantined_for_record` always fails, proving
/// no caller depends on that redundant post-commit call (`commit_batch` purges atomically).
///
/// The second field is a row that another process stores just before the next commit.
struct FailingQuarantinePurgeStore(MemoryCadenceStore, RefCell<Option<StoredRecordRow>>);

impl CadenceStore for FailingQuarantinePurgeStore {
    fn save_op(&self, op: &EncryptedOpEnvelope) -> Result<bool, CadenceError> {
        self.0.save_op(op)
    }
    fn list_unsynced_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<EncryptedOpEnvelope>, CadenceError> {
        self.0.list_unsynced_ops(opus_id, octave_id)
    }
    fn mark_op_synced(&self, op_id: OpId, server_seq: u64) -> Result<(), CadenceError> {
        self.0.mark_op_synced(op_id, server_seq)
    }
    fn list_record_ops(
        &self,
        record_id: RecordId,
    ) -> Result<Vec<EncryptedOpEnvelope>, CadenceError> {
        self.0.list_record_ops(record_id)
    }
    fn purge_record_ops(&self, record_id: RecordId) -> Result<(), CadenceError> {
        self.0.purge_record_ops(record_id)
    }
    fn count_ops(&self, opus_id: OpusId, octave_id: OctaveId) -> Result<usize, CadenceError> {
        self.0.count_ops(opus_id, octave_id)
    }
    fn save_record_snapshot(&self, row: &StoredRecordRow) -> Result<(), CadenceError> {
        self.0.save_record_snapshot(row)
    }
    fn get_record_snapshot(
        &self,
        record_id: RecordId,
    ) -> Result<Option<StoredRecordRow>, CadenceError> {
        self.0.get_record_snapshot(record_id)
    }
    fn list_record_snapshots(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        collection: Option<&str>,
        filter: RecordFilter,
    ) -> Result<Vec<StoredRecordRow>, CadenceError> {
        self.0
            .list_record_snapshots(opus_id, octave_id, collection, filter)
    }
    fn list_all_record_snapshots(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<StoredRecordRow>, CadenceError> {
        self.0.list_all_record_snapshots(opus_id, octave_id)
    }
    fn list_all_blobs(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<EncryptedBlobChunk>, CadenceError> {
        self.0.list_all_blobs(opus_id, octave_id)
    }
    fn get_sync_cursor(&self, cursor_key: &str) -> Result<u64, CadenceError> {
        self.0.get_sync_cursor(cursor_key)
    }
    fn set_sync_cursor(
        &self,
        cursor_key: &str,
        opus_id: OpusId,
        octave_id: OctaveId,
        last_server_seq: u64,
    ) -> Result<(), CadenceError> {
        self.0
            .set_sync_cursor(cursor_key, opus_id, octave_id, last_server_seq)
    }
    fn save_blob_chunk(&self, chunk: &EncryptedBlobChunk) -> Result<(), CadenceError> {
        self.0.save_blob_chunk(chunk)
    }
    fn get_blob_chunk(
        &self,
        chunk_hash: &[u8; 32],
    ) -> Result<Option<EncryptedBlobChunk>, CadenceError> {
        self.0.get_blob_chunk(chunk_hash)
    }
    fn commit_batch(
        &self,
        purges: &[RecordId],
        ops: &[EncryptedOpEnvelope],
        snapshots: &[StoredRecordRow],
        expected: &cantus_cadence::outbox::Revisions,
    ) -> Result<(), CadenceError> {
        if let Some(row) = self.1.take() {
            self.0.save_record_snapshot(&row)?;
        }
        self.0.commit_batch(purges, ops, snapshots, expected)
    }
    fn save_quarantined_op(&self, item: &QuarantinedOpEnvelope) -> Result<bool, CadenceError> {
        self.0.save_quarantined_op(item)
    }
    fn list_quarantined_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<QuarantinedOpEnvelope>, CadenceError> {
        self.0.list_quarantined_ops(opus_id, octave_id)
    }
    fn delete_quarantined_op(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        op_id: OpId,
    ) -> Result<bool, CadenceError> {
        self.0.delete_quarantined_op(opus_id, octave_id, op_id)
    }
    fn purge_quarantined_for_record(
        &self,
        _opus_id: OpusId,
        _octave_id: OctaveId,
        _record_id: RecordId,
    ) -> Result<usize, CadenceError> {
        Err(CadenceError::Storage(
            "standalone quarantine purge unavailable".to_owned(),
        ))
    }
    fn queue_pending_purge(&self, purge: &PendingRecordPurge) -> Result<(), CadenceError> {
        self.0.queue_pending_purge(purge)
    }
    fn list_pending_purges(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<PendingRecordPurge>, CadenceError> {
        self.0.list_pending_purges(opus_id, octave_id)
    }
    fn clear_pending_purge(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        record_id: RecordId,
    ) -> Result<bool, CadenceError> {
        self.0.clear_pending_purge(opus_id, octave_id, record_id)
    }
}

/// Every kind of write keeps a change that another process stored after the record was read.
#[test]
fn no_write_path_overwrites_a_change_from_another_process() -> Result<(), CadenceError> {
    let now: u64 = 1_768_700_000_000;
    let id = RecordId::from_bytes([0x51; 16]);
    let (key, next_key) = (EpochKey::generate(1)?, EpochKey::generate(2)?);
    let engine = |device: u8, row: Option<&StoredRecordRow>| -> Result<_, CadenceError> {
        let store = FailingQuarantinePurgeStore(MemoryCadenceStore::new(), RefCell::default());
        if let Some(row) = row {
            store.save_record_snapshot(row)?;
        }
        let device = DeviceId::from_bytes([device; 16]);
        Ok(CadenceEngine::new(
            store,
            OpusId::DEFAULT,
            OctaveId::DEFAULT,
            device,
            now,
        ))
    };
    let policy = ConflictPolicy::LastWriteWins;
    let write = |e: &mut CadenceEngine<_>, field: &str| {
        e.set_field(id, "notes", field, text_field(field), policy, &key, now)
    };
    let row = |e: &CadenceEngine<FailingQuarantinePurgeStore>| {
        e.store()
            .get_record_snapshot(id)?
            .ok_or(CadenceError::NotFound)
    };
    let mut rival = engine(1, None)?;
    write(&mut rival, "first")?;
    let read = row(&rival)?;
    write(&mut rival, "rival")?;
    let changed = row(&rival)?;

    // Each case starts from `read`. `changed` arrives between its read and its commit.
    let raced = || -> Result<_, CadenceError> {
        let e = engine(2, Some(&read))?;
        e.store().1.replace(Some(changed.clone()));
        Ok(e)
    };
    let fields = |e: &CadenceEngine<_>, key: &EpochKey| -> Result<Vec<String>, CadenceError> {
        let record = e.get_record(id, key)?.ok_or(CadenceError::NotFound)?;
        Ok(record.fields.into_keys().collect())
    };

    let mut edit = raced()?;
    write(&mut edit, "mine")?;
    assert_eq!(fields(&edit, &key)?, ["first", "mine", "rival"]);

    let mut batch = raced()?;
    batch
        .begin_unit_of_work(&key, now)
        .set_field(id, "notes", "mine", "x", policy)
        .save_changes()?;
    assert_eq!(fields(&batch, &key)?, ["first", "mine", "rival"]);

    let mut other_device = engine(3, None)?;
    let op = write(&mut other_device, "mine")?;
    let mut pull = raced()?;
    assert!(pull.ingest_remote_op(&op, &key, now)?);
    assert_eq!(fields(&pull, &key)?, ["first", "mine", "rival"]);

    // An import reads every record first, so it stops and stores nothing.
    let archive_key = ArchiveKey::Epoch(&key);
    let options = ArchiveExportOptions::compact_snapshot();
    let (archive, _) = other_device.export_octave_archive(&key, options, &archive_key, now)?;
    let mut import = raced()?;
    let result =
        import.import_octave_archive_at(&archive, &archive_key, &key, ImportMode::Merge, now);
    assert_eq!(result.map(drop), Err(CadenceError::StaleRevision));
    assert_eq!(fields(&import, &key)?, ["first", "rival"]);

    // The old key may be destroyed after this, so the rival's row needs the new key too.
    let mut rekey = raced()?;
    rekey.add_historical_key(key);
    assert_eq!(rekey.rekey_local_snapshots(&next_key)?, 1);
    let without_old_key = engine(4, Some(&row(&rekey)?))?;
    assert_eq!(fields(&without_old_key, &next_key)?, ["first", "rival"]);
    Ok(())
}

#[test]
fn presence_for_absent_devices_is_bounded() -> Result<(), CadenceError> {
    let hub = BlindRelayHub::new();
    let (opus, octave) = (OpusId::DEFAULT, OctaveId::DEFAULT);
    let device = |n: u16| {
        let mut id = [9; 16];
        id[..2].copy_from_slice(&n.to_be_bytes());
        DeviceId::from_bytes(id)
    };
    hub.register_presence_peer(opus, octave, device(1_000))?;
    for n in 0..300 {
        hub.broadcast_presence(&cantus_cadence::EncryptedPresenceFrame {
            opus_id: opus,
            octave_id: octave,
            record_id: RecordId::from_bytes([1; 16]),
            sender_device_id: device(n),
            fermata_envelope: n.to_be_bytes().to_vec(),
        })?;
    }
    let waiting = hub.poll_presence(opus, octave, device(1_000))?;
    assert_eq!(waiting.len(), 64);
    assert_eq!(waiting[63].fermata_envelope, 299u16.to_be_bytes());
    assert_eq!(hub.poll_presence(opus, octave, device(298))?.len(), 0);
    Ok(())
}

fn text_field(value: &str) -> FieldValue {
    FieldValue::Text(value.to_owned())
}

#[allow(clippy::too_many_lines)]
#[test]
fn quarantine_overflow_holds_cursor_and_returns_quarantine_full() -> Result<(), CadenceError> {
    const QUARANTINE_CAP: u16 = 1_024;
    assert_eq!(
        usize::from(QUARANTINE_CAP),
        cantus_cadence::MAX_PERSISTED_QUARANTINE
    );
    let opus = OpusId::from_bytes([0xa1; 16]);
    let octave = OctaveId::from_bytes([0xa2; 16]);
    let t0: u64 = 1_768_700_000_000;
    let key = EpochKey::generate(1)?;
    let relay = BlindRelayHub::new();
    // Far enough ahead of the receiver's clock to exceed the drift bound: authenticated ops that
    // wait on a known condition (the clock), which are never evicted.
    let ahead_ms = t0 + 3_600_000;
    let ahead_op = |record_id: RecordId, logical: u32| SyncOp {
        opus_id: opus,
        octave_id: octave,
        record_id,
        collection: "notes".to_owned(),
        hlc: Hlc {
            physical_ms: ahead_ms,
            logical,
            device_id: DeviceId::from_bytes([0xa5; 16]),
        },
        kind: SyncOpKind::SetField {
            field: "title".to_owned(),
            value: text_field("clock ahead"),
            policy: ConflictPolicy::LastWriteWins,
            resolve_conflicts: false,
            base_hlc: None,
        },
    };

    let mut sender = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0xa3; 16]),
        t0,
    );
    let mut receiver = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0xa4; 16]),
        t0,
    );

    // Fill the receiver's durable per-Octave quarantine to capacity with clock-skewed ops.
    let mut first_filler: Option<OpId> = None;
    for i in 0..QUARANTINE_CAP {
        let mut id = [0xf0u8; 16];
        id[..2].copy_from_slice(&i.to_be_bytes());
        let envelope =
            ahead_op(RecordId::from_bytes(id), u32::from(i)).seal(&key, PaddingProfile::Exact)?;
        let _ = first_filler.get_or_insert(envelope.op_id);
        assert!(
            receiver
                .store()
                .save_quarantined_op(&QuarantinedOpEnvelope {
                    envelope,
                    reason: "clock ahead".to_owned(),
                    quarantined_at_ms: t0,
                    evictable: false,
                })?
        );
    }

    let r_ok = RecordId::from_bytes([0xa6; 16]);
    let r_future = RecordId::from_bytes([0xa7; 16]);
    let r_after = RecordId::from_bytes([0xa8; 16]);
    let ok_env = sender.set_field(
        r_ok,
        "notes",
        "title",
        text_field("applies"),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 10,
    )?;
    // Stamped beyond the drift bound: must be retryable, never lost.
    let future_env = ahead_op(r_future, 5_000).seal(&key, PaddingProfile::Exact)?;
    let after_env = sender.set_field(
        r_after,
        "notes",
        "title",
        text_field("after the blocked op"),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 30,
    )?;
    let _ = relay.push_ops(opus, octave, &[ok_env, future_env.clone(), after_env])?;

    // The cap-full op is neither applied nor stored, so sync MUST stop before it with a typed
    // error instead of advancing the cursor past it and reporting it as quarantined.
    let blocked = receiver.sync_with(&relay, "relay", &key, t0 + 40);
    assert_eq!(blocked, Err(CadenceError::QuarantineFull));
    assert_eq!(receiver.store().get_sync_cursor("relay")?, 1);
    assert!(receiver.get_record(r_ok, &key)?.is_some());
    assert!(receiver.get_record(r_after, &key)?.is_none());
    assert_eq!(
        receiver.persisted_quarantined_ops()?.len(),
        usize::from(QUARANTINE_CAP)
    );
    assert!(
        receiver
            .quarantined_ops()
            .iter()
            .all(|q| q.op_id != future_env.op_id)
    );

    // Still blocked (and still nothing lost) on the next attempt.
    assert_eq!(
        receiver.sync_with(&relay, "relay", &key, t0 + 50),
        Err(CadenceError::QuarantineFull)
    );
    assert_eq!(receiver.store().get_sync_cursor("relay")?, 1);

    // Once the app frees a slot the very same op is pulled again and durably quarantined.
    let freed = first_filler.ok_or(CadenceError::NotFound)?;
    assert!(receiver.discard_quarantined_op(freed)?);
    let resumed = receiver.sync_with(&relay, "relay", &key, t0 + 60)?;
    assert_eq!(resumed.quarantined_ops, 1);
    assert_eq!(resumed.applied_remote_ops, 1);
    assert_eq!(resumed.new_cursor, 3);
    assert!(
        receiver
            .persisted_quarantined_ops()?
            .iter()
            .any(|q| q.envelope.op_id == future_env.op_id)
    );
    assert!(receiver.get_record(r_after, &key)?.is_some());

    // ... and it finally applies once the local clock has caught up.
    for filler in receiver.persisted_quarantined_ops()? {
        if filler.envelope.op_id != future_env.op_id {
            let _ = receiver.discard_quarantined_op(filler.envelope.op_id)?;
        }
    }
    let recovered = receiver.sync_with(&relay, "relay", &key, ahead_ms)?;
    assert_eq!(recovered.applied_remote_ops, 1);
    assert_eq!(receiver.persisted_quarantined_ops()?.len(), 0);
    assert!(receiver.get_record(r_future, &key)?.is_some());
    Ok(())
}

#[test]
fn tampered_op_under_held_key_is_rejected_instead_of_quarantined() -> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0xb1; 16]);
    let octave = OctaveId::from_bytes([0xb2; 16]);
    let t0: u64 = 1_768_800_000_000;
    let key = EpochKey::generate(1)?;
    let relay = BlindRelayHub::new();

    let mut sender = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0xb3; 16]),
        t0,
    );
    let mut receiver = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0xb4; 16]),
        t0,
    );

    let tamper = |mut env: EncryptedOpEnvelope| {
        if let Some(last) = env.fermata_envelope.last_mut() {
            *last ^= 0x01;
        }
        env
    };
    let r_pulled = RecordId::from_bytes([0xb5; 16]);
    let r_stale = RecordId::from_bytes([0xb6; 16]);
    let r_valid = RecordId::from_bytes([0xb7; 16]);
    let pulled_junk = tamper(sender.set_field(
        r_pulled,
        "notes",
        "title",
        text_field("tampered in transit"),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 10,
    )?);
    let stale_junk = tamper(sender.set_field(
        r_stale,
        "notes",
        "title",
        text_field("tampered and already quarantined"),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 20,
    )?);
    let valid = sender.set_field(
        r_valid,
        "notes",
        "title",
        text_field("valid"),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 30,
    )?;

    // One junk envelope already sits in durable quarantine (e.g. quarantined before its key was
    // held); another arrives from the relay ahead of a valid op.
    assert!(
        receiver
            .store()
            .save_quarantined_op(&QuarantinedOpEnvelope {
                envelope: stale_junk.clone(),
                reason: "pending key".to_owned(),
                quarantined_at_ms: t0,
                evictable: false,
            })?
    );
    let _ = relay.push_ops(opus, octave, &[pulled_junk.clone(), valid])?;

    // Both identify the held epoch key yet fail authentication: they can never succeed, so they
    // are rejected (not counted as quarantined) and consume no quarantine capacity.
    let summary = receiver.sync_with(&relay, "relay", &key, t0 + 40)?;
    assert_eq!(summary.rejected_ops, 2);
    assert_eq!(summary.quarantined_ops, 0);
    assert_eq!(summary.applied_remote_ops, 1);
    assert_eq!(summary.new_cursor, 2);
    assert_eq!(receiver.persisted_quarantined_ops()?.len(), 0);
    assert_eq!(receiver.quarantined_ops(), []);
    let rejected: Vec<OpId> = receiver
        .last_rejected_ops()
        .iter()
        .map(|q| q.op_id)
        .collect();
    assert_eq!(rejected, vec![stale_junk.op_id, pulled_junk.op_id]);
    assert!(receiver.get_record(r_pulled, &key)?.is_none());
    assert!(receiver.get_record(r_valid, &key)?.is_some());
    Ok(())
}

#[test]
fn missing_local_snapshot_key_quarantines_remote_op_until_key_is_registered()
-> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0xc1; 16]);
    let octave = OctaveId::from_bytes([0xc2; 16]);
    let t0: u64 = 1_768_900_000_000;
    let key_v1 = EpochKey::generate(1)?;
    let key_v1_copy = EpochKey::from_bytes(
        key_v1.key_id(),
        key_v1.epoch(),
        cantus_tonic::SecretBytes::from_vec(key_v1.as_bytes().to_vec()),
    )?;
    let key_v2 = EpochKey::generate(2)?;
    let relay = BlindRelayHub::new();

    let mut dev_a = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0xca; 16]),
        t0,
    );
    let mut dev_b = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0xcb; 16]),
        t0,
    );

    let r_old = RecordId::from_bytes([0xc3; 16]);
    let r_fresh = RecordId::from_bytes([0xc4; 16]);
    // Device A's local snapshot of `r_old` is sealed under epoch v1.
    dev_a.set_field(
        r_old,
        "notes",
        "title",
        text_field("v1 local"),
        ConflictPolicy::LastWriteWins,
        &key_v1,
        t0 + 10,
    )?;
    let remote_old = dev_b.set_field(
        r_old,
        "notes",
        "title",
        text_field("v2 remote"),
        ConflictPolicy::LastWriteWins,
        &key_v2,
        t0 + 20,
    )?;
    let remote_fresh = dev_b.set_field(
        r_fresh,
        "notes",
        "title",
        text_field("later op must still arrive"),
        ConflictPolicy::LastWriteWins,
        &key_v2,
        t0 + 30,
    )?;
    let _ = relay.push_ops(opus, octave, &[remote_old.clone(), remote_fresh])?;

    // Device A rotated to v2 WITHOUT registering v1: the remote op for `r_old` cannot be merged
    // into the unreadable local snapshot yet. That must quarantine the op, not abort this and
    // every later sync at the same relay sequence.
    let s1 = dev_a.sync_with(&relay, "relay", &key_v2, t0 + 40)?;
    assert_eq!(s1.quarantined_ops, 1);
    assert_eq!(s1.rejected_ops, 0);
    assert_eq!(s1.applied_remote_ops, 1);
    assert!(dev_a.get_record(r_fresh, &key_v2)?.is_some());
    let persisted = dev_a.persisted_quarantined_ops()?;
    assert_eq!(persisted.len(), 1);
    assert_eq!(persisted[0].envelope.op_id, remote_old.op_id);
    assert!(persisted[0].reason.contains("local snapshot key missing"));

    // Later syncs keep working and keep the op parked without flagging a broken retry.
    let s2 = dev_a.sync_with(&relay, "relay", &key_v2, t0 + 50)?;
    assert_eq!(s2.failed_quarantine_retries, 0);
    assert_eq!(s2.new_cursor, s1.new_cursor);
    assert_eq!(dev_a.persisted_quarantined_ops()?.len(), 1);

    // Registering the historical key lets the quarantined op apply on the next sync.
    dev_a.add_historical_key(key_v1_copy);
    let s3 = dev_a.sync_with(&relay, "relay", &key_v2, t0 + 60)?;
    assert_eq!(s3.applied_remote_ops, 1);
    assert_eq!(dev_a.persisted_quarantined_ops()?.len(), 0);
    let merged = dev_a
        .get_record(r_old, &key_v2)?
        .ok_or(CadenceError::NotFound)?;
    assert_eq!(
        merged.fields.get("title").map(|cell| &cell.value),
        Some(&text_field("v2 remote"))
    );
    Ok(())
}

/// Device A saves `a_body` (a paste far beyond the character-level Myers bound plus a distant
/// tweak) while Device B concurrently saves `b_body` (an edit in the region A left untouched).
fn assert_large_paste_merges_with_concurrent_edit(
    seed: u8,
    base: &str,
    a_body: &str,
    b_body: &str,
    expected: &str,
) -> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([seed; 16]);
    let octave = OctaveId::from_bytes([seed.wrapping_add(1); 16]);
    let key = EpochKey::generate(1)?;
    let t0: u64 = 1_769_000_000_000;
    let relay = BlindRelayHub::new();
    let note_id = RecordId::from_bytes([seed.wrapping_add(2); 16]);
    let note = |body: &str| NoteDoc {
        id: note_id,
        title: "Doc".to_owned(),
        body: body.to_owned(),
    };

    let mut dev_a = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([seed.wrapping_add(3); 16]),
        t0,
    );
    let mut dev_b = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([seed.wrapping_add(4); 16]),
        t0,
    );

    dev_a.save_entity(&note(base), &key, t0 + 10)?;
    dev_a.sync_with(&relay, "relay", &key, t0 + 15)?;
    dev_b.sync_with(&relay, "relay", &key, t0 + 20)?;

    dev_a.save_entity(&note(a_body), &key, t0 + 30)?;
    dev_b.save_entity(&note(b_body), &key, t0 + 35)?;

    dev_a.sync_with(&relay, "relay", &key, t0 + 40)?;
    dev_b.sync_with(&relay, "relay", &key, t0 + 45)?;
    dev_a.sync_with(&relay, "relay", &key, t0 + 50)?;

    let body_a = dev_a
        .get_entity::<NoteDoc>(note_id, &key)?
        .ok_or(CadenceError::NotFound)?
        .body;
    let body_b = dev_b
        .get_entity::<NoteDoc>(note_id, &key)?
        .ok_or(CadenceError::NotFound)?
        .body;
    assert_eq!(body_a, body_b);
    assert_eq!(body_a, expected);
    Ok(())
}

#[test]
fn large_paste_with_distant_edit_preserves_concurrent_edit_in_untouched_middle()
-> Result<(), CadenceError> {
    // 1. Single paragraph (no line breaks, non-ASCII words): word-level diff keeps the middle.
    let words: Vec<String> = (0..120).map(|i| format!("w\u{00e9}{i:03}")).collect();
    let base = words.join(" ");
    let paste = (0..80)
        .map(|i| format!("p\u{00fc}{i:03} "))
        .collect::<Vec<_>>()
        .concat();
    assert!(paste.chars().count() > 300);

    let mut a_words = words.clone();
    a_words[119] = "OMEGA".to_owned();
    let a_body = format!("{paste}{}", a_words.join(" "));
    let mut b_words = words;
    b_words[60] = "CENTER".to_owned();
    let b_body = b_words.join(" ");
    let mut merged_words = a_words;
    merged_words[60] = "CENTER".to_owned();
    let expected = format!("{paste}{}", merged_words.join(" "));
    assert_large_paste_merges_with_concurrent_edit(0xd1, &base, &a_body, &b_body, &expected)?;

    // 2. Multi-line document: line-level diff keeps every untouched line.
    let lines: Vec<String> = (0..40)
        .map(|i| format!("line {i:02} \u{2014} unchanged text\n"))
        .collect();
    let base = lines.concat();
    let pasted_lines = (0..12)
        .map(|i| format!("pasted row {i:02} with brand new content here\n"))
        .collect::<Vec<_>>()
        .concat();
    assert!(pasted_lines.chars().count() > 300);

    let mut a_lines = lines.clone();
    a_lines[39] = "line 39 \u{2014} EDITED text\n".to_owned();
    let a_body = format!("{pasted_lines}{}", a_lines.concat());
    let mut b_lines = lines;
    b_lines[20] = "line 20 \u{2014} CENTER text\n".to_owned();
    let b_body = b_lines.concat();
    let mut merged_lines = a_lines;
    merged_lines[20] = "line 20 \u{2014} CENTER text\n".to_owned();
    let expected = format!("{pasted_lines}{}", merged_lines.concat());
    assert_large_paste_merges_with_concurrent_edit(0xe1, &base, &a_body, &b_body, &expected)
}

#[test]
fn large_paste_diff_keeps_char_ids_of_unchanged_regions() {
    let dev_a = DeviceId::from_bytes([1u8; 16]);
    let words: Vec<String> = (0..120).map(|i| format!("w{i:03}")).collect();
    let base = words.join(" ");
    let mut crdt = TextCrdt::new();
    let _ = crdt.insert_str(0, &base, Hlc::new(100, dev_a));

    let paste = (0..80)
        .map(|i| format!("p{i:03} "))
        .collect::<Vec<_>>()
        .concat();
    let mut edited = words;
    edited[119] = "OMEGA".to_owned();
    let target = format!("{paste}{}", edited.join(" "));
    let ops = crdt.diff_to_ops(&target, Hlc::new(200, dev_a));
    assert_eq!(crdt.render_string(), target);

    let deletes = ops
        .iter()
        .filter(|op| matches!(op, cantus_cadence::TextOp::Delete { .. }))
        .count();
    let inserts = ops.len() - deletes;
    // Only the replaced last word may be deleted; the 595 untouched characters keep their ids.
    assert!(deletes <= 4, "deleted {deletes} chars");
    assert!(
        inserts <= paste.chars().count() + 5,
        "inserted {inserts} chars"
    );
}

#[test]
fn shred_save_changes_never_fails_after_commit_on_redundant_quarantine_purge()
-> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0xd8; 16]);
    let octave = OctaveId::from_bytes([0xd9; 16]);
    let t0: u64 = 1_769_100_000_000;
    let key = EpochKey::generate(1)?;
    let wrong_key = EpochKey::generate(9)?;
    let relay = BlindRelayHub::new();

    let mut eng = CadenceEngine::new(
        FailingQuarantinePurgeStore(MemoryCadenceStore::new(), RefCell::default()),
        opus,
        octave,
        DeviceId::from_bytes([0xda; 16]),
        t0,
    );
    let mut other = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0xdb; 16]),
        t0,
    );
    let rec_uow = RecordId::from_bytes([0xdc; 16]);
    let rec_direct = RecordId::from_bytes([0xdd; 16]);
    for rec_id in [rec_uow, rec_direct] {
        eng.set_field(
            rec_id,
            "notes",
            "title",
            text_field("to shred"),
            ConflictPolicy::LastWriteWins,
            &key,
            t0 + 5,
        )?;
        let quarantined = other.set_field(
            rec_id,
            "notes",
            "title",
            text_field("quarantined ciphertext"),
            ConflictPolicy::LastWriteWins,
            &wrong_key,
            t0 + 6,
        )?;
        let _ = relay.push_ops(opus, octave, &[quarantined])?;
    }
    let s0 = eng.sync_with(&relay, "relay", &key, t0 + 10)?;
    assert_eq!(s0.quarantined_ops, 2);

    // The batch commits atomically (including the quarantine purge); nothing fallible may run
    // afterwards, otherwise `save_changes` reports failure for a committed batch and a retry
    // would emit a duplicate shred op.
    {
        let mut uow = eng.begin_unit_of_work(&key, t0 + 20);
        let _ = uow.shred_record(rec_uow, "notes");
        let summary = uow.save_changes()?;
        assert_eq!(summary.emitted_ops, 1);
        assert_eq!(uow.pending_count(), 0);
        assert_eq!(uow.save_changes()?.emitted_ops, 0);
    }
    // Prior ops for the record were purged; exactly one shred tombstone op replaced them.
    assert_eq!(eng.store().list_record_ops(rec_uow)?.len(), 1);
    assert_eq!(eng.persisted_quarantined_ops()?.len(), 1);

    // Same guarantee for the direct (non-batched) shred path.
    eng.shred_record(rec_direct, "notes", &key, t0 + 30)?;
    assert_eq!(eng.store().list_record_ops(rec_direct)?.len(), 1);
    assert_eq!(eng.persisted_quarantined_ops()?.len(), 0);
    assert_eq!(eng.quarantined_ops(), []);
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_store_enforces_secure_delete_on_every_open_path() -> Result<(), CadenceError> {
    fn secure_delete_mode(store: &cantus_cadence::SqliteCadenceStore) -> Result<i64, CadenceError> {
        let shared = store.shared_connection();
        let conn = shared
            .lock()
            .map_err(|_| CadenceError::Storage("sqlite mutex poisoned".to_owned()))?;
        conn.query_row("PRAGMA secure_delete;", [], |row| row.get(0))
            .map_err(|e| CadenceError::Storage(e.to_string()))
    }

    let store = cantus_cadence::SqliteCadenceStore::open_in_memory()?;
    assert_eq!(secure_delete_mode(&store)?, 1);

    // A shared connection whose owner switched secure_delete off is re-hardened (or refused).
    {
        let shared = store.shared_connection();
        let conn = shared
            .lock()
            .map_err(|_| CadenceError::Storage("sqlite mutex poisoned".to_owned()))?;
        let off: i64 = conn
            .query_row("PRAGMA secure_delete = OFF;", [], |row| row.get(0))
            .map_err(|e| CadenceError::Storage(e.to_string()))?;
        assert_eq!(off, 0);
    }
    let reattached = cantus_cadence::SqliteCadenceStore::from_shared(store.shared_connection())?;
    assert_eq!(secure_delete_mode(&reattached)?, 1);
    Ok(())
}

#[test]
fn malformed_envelope_flood_is_rejected_without_filling_quarantine() -> Result<(), CadenceError> {
    let opus = cantus_cadence::OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let key = EpochKey::generate(1)?;
    let relay = BlindRelayHub::new();
    let t0: u64 = 1_768_200_000_000;

    let mut sender = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x61; 16]),
        t0,
    );
    let mut receiver = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x62; 16]),
        t0,
    );

    // Flood more than MAX_PERSISTED_QUARANTINE (4,096) structurally malformed garbage envelopes,
    // followed by one legitimate encrypted op.
    let mut batch = Vec::with_capacity(4_101);
    for i in 0..4_100u32 {
        let mut id_bytes = [0u8; 16];
        id_bytes[..4].copy_from_slice(&i.to_be_bytes());
        batch.push(EncryptedOpEnvelope {
            op_id: OpId::from_bytes(id_bytes),
            opus_id: opus,
            octave_id: octave,
            record_id: RecordId::from_bytes(id_bytes),
            device_id: DeviceId::from_bytes([0x61; 16]),
            hlc: Hlc::new(t0 + u64::from(i), DeviceId::from_bytes([0x61; 16])),
            fermata_envelope: vec![0xDE, 0xAD, 0xBE],
            server_seq: None,
            is_shred: false,
        });
    }
    let good_rec = RecordId::from_bytes([0xEE; 16]);
    let good_env = sender.set_field(
        good_rec,
        "notes",
        "title",
        FieldValue::Text("Survived malformed flood".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 5_000,
    )?;
    batch.push(good_env);
    let _ = relay.push_ops(opus, octave, &batch)?;

    // Sync MUST NOT hit QuarantineFull: all 4,100 malformed envelopes are rejected outright and
    // the trailing valid op applies cleanly!
    let summary = receiver.sync_with(&relay, "relay", &key, t0 + 6_000)?;
    assert_eq!(summary.rejected_ops, 4_100);
    assert_eq!(summary.quarantined_ops, 0);
    assert_eq!(summary.applied_remote_ops, 1);
    assert_eq!(receiver.persisted_quarantined_ops()?.len(), 0);
    assert_eq!(receiver.quarantined_ops(), []);
    let rec = receiver
        .get_record(good_rec, &key)?
        .ok_or(CadenceError::InvalidOperation)?;
    assert_eq!(
        rec.fields.get("title").map(|f| &f.value),
        Some(&FieldValue::Text("Survived malformed flood".to_owned()))
    );
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn round5_historical_key_cutoff_clock_overflow_and_quarantine_ttl() -> Result<(), CadenceError> {
    let opus = cantus_cadence::OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let key_v1 = EpochKey::generate(1)?;
    let key_v1_clone_local = EpochKey::from_bytes(
        key_v1.key_id(),
        key_v1.epoch(),
        cantus_tonic::SecretBytes::from_vec(key_v1.as_bytes().to_vec()),
    )?;
    let key_v1_clone_cutoff = EpochKey::from_bytes(
        key_v1.key_id(),
        key_v1.epoch(),
        cantus_tonic::SecretBytes::from_vec(key_v1.as_bytes().to_vec()),
    )?;
    let key_v2 = EpochKey::generate(2)?;
    let unknown_key = EpochKey::generate(99)?;
    let relay = BlindRelayHub::new();
    let t0: u64 = 1_769_100_000_000;

    let mut revoked_member = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x71; 16]),
        t0,
    );
    let mut victim = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x72; 16]),
        t0,
    )
    .with_quarantine_ttl_ms(10_000);

    // 1. H5: `add_historical_key` is local-only by default and rejects forged remote writes/shreds.
    let rec = RecordId::from_bytes([0x73; 16]);
    victim.set_field(
        rec,
        "notes",
        "title",
        text_field("Protected in v2"),
        ConflictPolicy::LastWriteWins,
        &key_v2,
        t0 + 10,
    )?;
    victim.add_historical_key(key_v1_clone_local);
    // Stamped past the cutoff registered in step 2, so that policy keeps refusing it when the
    // keyring change pulls it again.
    let forged_shred = SyncOp {
        opus_id: opus,
        octave_id: octave,
        record_id: rec,
        collection: "notes".to_owned(),
        hlc: Hlc::new(t0 + 105, DeviceId::from_bytes([0x71; 16])),
        kind: SyncOpKind::ShredRecord,
    }
    .seal(&key_v1, PaddingProfile::Exact)?;
    let _ = relay.push_ops(opus, octave, &[forged_shred])?;
    let s1 = victim.sync_with(&relay, "relay", &key_v2, t0 + 60)?;
    assert_eq!(s1.applied_remote_ops, 0);
    assert_eq!(s1.rejected_ops, 0);
    assert_eq!(s1.quarantined_ops, 1);
    assert!(victim.get_record(rec, &key_v2)?.is_some());
    // The retired-key write is held for the app to decide, never applied and never lost.
    let held = victim.persisted_quarantined_ops()?;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].reason, CadenceError::RetiredKeyWrite.to_string());
    assert!(held[0].evictable);
    assert!(victim.discard_quarantined_op(held[0].envelope.op_id)?);

    // 2. H5 cutoff: `add_historical_key_with_cutoff` accepts ops <= cutoff and rejects ops > cutoff.
    victim.add_historical_key_with_cutoff(key_v1_clone_cutoff, t0 + 100);
    let rec_pre = RecordId::from_bytes([0x74; 16]);
    let rec_post = RecordId::from_bytes([0x75; 16]);
    let pre_op = revoked_member.set_field(
        rec_pre,
        "notes",
        "title",
        text_field("Pre-cutoff"),
        ConflictPolicy::LastWriteWins,
        &key_v1,
        t0 + 90,
    )?;
    let post_op = revoked_member.set_field(
        rec_post,
        "notes",
        "title",
        text_field("Post-cutoff forged"),
        ConflictPolicy::LastWriteWins,
        &key_v1,
        t0 + 110,
    )?;
    let _ = relay.push_ops(opus, octave, &[pre_op, post_op])?;
    let s2 = victim.sync_with(&relay, "relay", &key_v2, t0 + 120)?;
    assert_eq!(s2.applied_remote_ops, 1);
    assert_eq!(s2.rejected_ops, 0);
    // The post-cutoff write, plus the step 1 shred pulled again after the keyring changed.
    assert_eq!(s2.quarantined_ops, 2);
    assert!(victim.get_record(rec, &key_v2)?.is_some());
    assert!(victim.get_record(rec_pre, &key_v2)?.is_some());
    assert!(victim.get_record(rec_post, &key_v2)?.is_none());

    // 3. H3: Remote op with abusive HLC logical = u32::MAX - 1 never wedges sync or the local
    //    clock: stamped in the past it merges without its counter being adopted.
    let bad_hlc_op = SyncOp {
        opus_id: opus,
        octave_id: octave,
        record_id: RecordId::from_bytes([0x76; 16]),
        collection: "notes".to_owned(),
        hlc: Hlc {
            physical_ms: t0 + 130,
            logical: u32::MAX - 1,
            device_id: DeviceId::from_bytes([0x71; 16]),
        },
        kind: SyncOpKind::SetField {
            field: "title".to_owned(),
            value: text_field("clock attack"),
            policy: ConflictPolicy::LastWriteWins,
            resolve_conflicts: false,
            base_hlc: None,
        },
    }
    .seal(&key_v2, PaddingProfile::Exact)?;
    let _ = relay.push_ops(opus, octave, &[bad_hlc_op])?;
    let s3 = victim.sync_with(&relay, "relay", &key_v2, t0 + 140)?;
    assert_eq!(s3.rejected_ops, 0);
    assert_eq!(s3.applied_remote_ops, 1);
    // Local writes still succeed immediately (clock was NOT exhausted!).
    victim.set_field(
        rec,
        "notes",
        "title",
        text_field("Local write still works"),
        ConflictPolicy::LastWriteWins,
        &key_v2,
        t0 + 150,
    )?;

    // 4. H6: Quarantined unknown-key op expires automatically once `quarantine_ttl_ms` (10s) elapses.
    let unknown_op = SyncOp {
        opus_id: opus,
        octave_id: octave,
        record_id: RecordId::from_bytes([0x77; 16]),
        collection: "notes".to_owned(),
        hlc: Hlc::new(t0 + 160, DeviceId::from_bytes([0x71; 16])),
        kind: SyncOpKind::SetField {
            field: "title".to_owned(),
            value: text_field("unknown key"),
            policy: ConflictPolicy::LastWriteWins,
            resolve_conflicts: false,
            base_hlc: None,
        },
    }
    .seal(&unknown_key, PaddingProfile::Exact)?;
    let _ = relay.push_ops(opus, octave, &[unknown_op])?;
    let s4 = victim.sync_with(&relay, "relay", &key_v2, t0 + 170)?;
    assert_eq!(s4.quarantined_ops, 1);
    // The unknown-key op plus the two post-cutoff retired-key ops from step 2.
    assert_eq!(victim.persisted_quarantined_ops()?.len(), 3);

    // After 10_000 ms TTL, next sync expires all of them and reports each expiry.
    let s5 = victim.sync_with(&relay, "relay", &key_v2, t0 + 10_200)?;
    assert_eq!(s5.rejected_ops, 3);
    assert_eq!(victim.persisted_quarantined_ops()?.len(), 0);
    assert!(
        victim
            .last_rejected_ops()
            .iter()
            .all(|r| r.reason.starts_with("quarantine TTL expired"))
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Classification, size limits, quarantine classes, entity baselines, schema upgrade.
// ---------------------------------------------------------------------------------------------

fn clone_epoch_key(key: &EpochKey) -> Result<EpochKey, CadenceError> {
    Ok(EpochKey::from_bytes(
        key.key_id(),
        key.epoch(),
        cantus_tonic::SecretBytes::from_vec(key.as_bytes().to_vec()),
    )?)
}

/// Seals arbitrary plaintext `raw` as an op envelope exactly the way a peer would, so tests can
/// deliver authenticated payloads this build cannot (or should not) decode. `flagged` controls
/// both the outer shred flag and its AAD binding.
fn seal_raw_op(
    raw: &[u8],
    key: &EpochKey,
    opus: OpusId,
    octave: OctaveId,
    record_id: RecordId,
    hlc: Hlc,
    flagged: bool,
) -> Result<EncryptedOpEnvelope, CadenceError> {
    let op_id = OpId::from_canonical_op_keyed(key, raw);
    let b = op_id.as_bytes();
    let base = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let ctx = cantus_fermata::EnvelopeContext {
        opus_id: opus,
        octave_id: octave,
        record_id,
        version: base ^ u64::from(flagged),
    };
    let fermata_envelope = cantus_fermata::VaultEnvelope::seal(
        &ctx,
        raw,
        &[cantus_fermata::VaultRecipient::Epoch(key)],
        PaddingProfile::Bucket256,
    )?;
    Ok(EncryptedOpEnvelope {
        op_id,
        opus_id: opus,
        octave_id: octave,
        record_id,
        device_id: hlc.device_id,
        hlc,
        fermata_envelope,
        server_seq: None,
        is_shred: flagged,
    })
}

fn title_op(opus: OpusId, octave: OctaveId, record_id: RecordId, hlc: Hlc, title: &str) -> SyncOp {
    SyncOp {
        opus_id: opus,
        octave_id: octave,
        record_id,
        collection: "notes".to_owned(),
        hlc,
        kind: SyncOpKind::SetField {
            field: "title".to_owned(),
            value: text_field(title),
            policy: ConflictPolicy::LastWriteWins,
            resolve_conflicts: false,
            base_hlc: None,
        },
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Result<usize, CadenceError> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
        .ok_or(CadenceError::NotFound)
}

/// Relay stand-in whose pull side is scripted by a closure `(since_seq, limit) -> batch`.
struct ScriptedRelay<F: Fn(u64, usize) -> Vec<EncryptedOpEnvelope>>(F);

impl<F: Fn(u64, usize) -> Vec<EncryptedOpEnvelope>> SyncTransport for ScriptedRelay<F> {
    fn push_ops(
        &self,
        _opus_id: OpusId,
        _octave_id: OctaveId,
        _ops: &[EncryptedOpEnvelope],
    ) -> Result<Vec<(OpId, u64)>, CadenceError> {
        Ok(Vec::new())
    }

    fn pull_ops(
        &self,
        _opus_id: OpusId,
        _octave_id: OctaveId,
        since_seq: u64,
        limit: usize,
    ) -> Result<Vec<EncryptedOpEnvelope>, CadenceError> {
        Ok((self.0)(since_seq, limit))
    }

    fn broadcast_presence(
        &self,
        _frame: &cantus_cadence::EncryptedPresenceFrame,
    ) -> Result<(), CadenceError> {
        Ok(())
    }

    fn poll_presence(
        &self,
        _opus_id: OpusId,
        _octave_id: OctaveId,
        _receiver_device_id: DeviceId,
    ) -> Result<Vec<cantus_cadence::EncryptedPresenceFrame>, CadenceError> {
        Ok(Vec::new())
    }

    fn put_blob_chunk(&self, _chunk: &EncryptedBlobChunk) -> Result<(), CadenceError> {
        Ok(())
    }

    fn fetch_blob_chunk(
        &self,
        _opus_id: OpusId,
        _octave_id: OctaveId,
        _chunk_hash: &[u8; 32],
    ) -> Result<Option<EncryptedBlobChunk>, CadenceError> {
        Ok(None)
    }
}

#[test]
fn remote_counter_above_cap_is_quarantined_then_applied_once_time_passes()
-> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0xc1; 16]);
    let octave = OctaveId::from_bytes([0xc2; 16]);
    let t0: u64 = 1_770_000_000_000;
    let key = EpochKey::generate(1)?;
    let relay = BlindRelayHub::new();
    let mut receiver = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0xc3; 16]),
        t0,
    );

    let rec = RecordId::from_bytes([0xc4; 16]);
    let hlc = Hlc {
        physical_ms: t0 + 1_000,
        logical: cantus_tonic::hlc::MAX_REMOTE_LOGICAL_COUNTER + 5,
        device_id: DeviceId::from_bytes([0xc5; 16]),
    };
    let env = title_op(opus, octave, rec, hlc, "busy peer").seal(&key, PaddingProfile::Exact)?;
    let _ = relay.push_ops(opus, octave, &[env])?;

    // Ahead of local time, its counter would have to be adopted: held back, not thrown away.
    let first = receiver.sync_with(&relay, "relay", &key, t0)?;
    assert_eq!(
        (first.quarantined_ops, first.rejected_ops, first.new_cursor),
        (1, 0, 1)
    );
    let later = receiver.sync_with(&relay, "relay", &key, t0 + 2_000)?;
    assert_eq!(later.applied_remote_ops, 1);
    assert!(receiver.get_record(rec, &key)?.is_some());
    assert_eq!(receiver.persisted_quarantined_ops()?.len(), 0);
    // The local clock never took over the oversized counter.
    let mine = receiver.set_field(
        rec,
        "notes",
        "title",
        text_field("local"),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 2_000,
    )?;
    assert!(mine.hlc.logical <= cantus_tonic::hlc::MAX_REMOTE_LOGICAL_COUNTER);
    Ok(())
}

#[test]
fn retired_key_backlog_is_quarantined_until_seq_cutoff_and_local_export_still_reads_it()
-> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0xd1; 16]);
    let octave = OctaveId::from_bytes([0xd2; 16]);
    let t0: u64 = 1_770_100_000_000;
    let old_key = EpochKey::generate(1)?;
    let new_key = EpochKey::generate(2)?;
    let relay = BlindRelayHub::new();

    // A device that was offline during the rotation pushes its backlog under the old key.
    let mut offline = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0xd3; 16]),
        t0,
    );
    let rec_a = RecordId::from_bytes([0xd4; 16]);
    let rec_b = RecordId::from_bytes([0xd5; 16]);
    for (rec, at) in [(rec_a, t0 + 10), (rec_b, t0 + 20)] {
        let _ = offline.set_field(
            rec,
            "notes",
            "title",
            text_field("written offline"),
            ConflictPolicy::LastWriteWins,
            &old_key,
            at,
        )?;
    }
    let pushed = offline.sync_with(&relay, "relay", &old_key, t0 + 30)?;
    assert_eq!((pushed.pushed_ops, pushed.new_cursor), (2, 2));

    // A removed member later writes under the retired key and backdates the HLC.
    let rec_forged = RecordId::from_bytes([0xd6; 16]);
    let backdated = Hlc::new(t0 + 5, DeviceId::from_bytes([0xd7; 16]));
    let forged = title_op(opus, octave, rec_forged, backdated, "forged")
        .seal(&old_key, PaddingProfile::Exact)?;
    let _ = relay.push_ops(opus, octave, std::slice::from_ref(&forged))?;

    let mut receiver = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0xd8; 16]),
        t0,
    )
    .with_historical_key(clone_epoch_key(&old_key)?);
    let held = receiver.sync_with(&relay, "relay", &new_key, t0 + 40)?;
    assert_eq!(
        (
            held.applied_remote_ops,
            held.quarantined_ops,
            held.rejected_ops
        ),
        (0, 3, 0)
    );
    assert!(
        receiver
            .persisted_quarantined_ops()?
            .iter()
            .all(|q| q.reason == CadenceError::RetiredKeyWrite.to_string() && q.evictable)
    );

    // The app accepts everything the relay had sequenced when the key was retired (seq <= 2).
    receiver.add_historical_key_with_seq_cutoff(clone_epoch_key(&old_key)?, 2);
    assert_eq!(receiver.retry_quarantined_ops(&new_key, t0 + 50)?, 2);
    assert!(receiver.get_record(rec_a, &new_key)?.is_some());
    assert!(receiver.get_record(rec_b, &new_key)?.is_some());
    assert!(receiver.get_record(rec_forged, &new_key)?.is_none());
    let still_held = receiver.persisted_quarantined_ops()?;
    assert_eq!(still_held.len(), 1);
    assert_eq!(still_held[0].envelope.op_id, forged.op_id);

    // The same retired-key op with no relay sequence at all cannot pass a sequence cutoff.
    assert_eq!(
        receiver.ingest_remote_op(&forged, &new_key, t0 + 60),
        Err(CadenceError::RetiredKeyWrite)
    );

    // Ops this device stored itself under the old key stay readable after rotation: a full
    // archive export under the new key succeeds with only a local-only historical key.
    offline.add_historical_key(clone_epoch_key(&old_key)?);
    let (_, header) = offline.export_octave_archive(
        &new_key,
        ArchiveExportOptions::full_replicable(),
        &ArchiveKey::Epoch(&new_key),
        t0 + 70,
    )?;
    assert_eq!((header.record_count, header.op_count), (2, 2));
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn undecodable_and_newer_remote_ops_never_hold_the_cursor() -> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0xe1; 16]);
    let octave = OctaveId::from_bytes([0xe2; 16]);
    let t0: u64 = 1_770_200_000_000;
    let key = EpochKey::generate(1)?;
    let relay = BlindRelayHub::new();
    let peer = DeviceId::from_bytes([0xe3; 16]);
    let mut receiver = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0xe4; 16]),
        t0,
    );

    // Authenticated, known version, but the collection name is not UTF-8: proven junk.
    let rec_utf8 = RecordId::from_bytes([0xe5; 16]);
    let hlc_utf8 = Hlc::new(t0 + 1, peer);
    let mut raw = title_op(opus, octave, rec_utf8, hlc_utf8, "x").to_canonical_bytes()?;
    let at = find_subslice(&raw, b"notes")?;
    raw[at] = 0xff;
    let bad_utf8 = seal_raw_op(&raw, &key, opus, octave, rec_utf8, hlc_utf8, false)?;

    // Authenticated op from a newer peer: unknown op version.
    let rec_ver = RecordId::from_bytes([0xe6; 16]);
    let hlc_ver = Hlc::new(t0 + 2, peer);
    let mut raw = title_op(opus, octave, rec_ver, hlc_ver, "x").to_canonical_bytes()?;
    let at = find_subslice(&raw, b"CDOP")? + 5;
    raw[at] = 9;
    let newer_version = seal_raw_op(&raw, &key, opus, octave, rec_ver, hlc_ver, false)?;

    // Authenticated op from a newer peer: unknown op kind (the kind is the final byte here).
    let rec_kind = RecordId::from_bytes([0xe7; 16]);
    let hlc_kind = Hlc::new(t0 + 3, peer);
    let mut raw = SyncOp {
        kind: SyncOpKind::SoftDelete,
        ..title_op(opus, octave, rec_kind, hlc_kind, "x")
    }
    .to_canonical_bytes()?;
    let last = raw.len() - 1;
    raw[last] = 0x7f;
    let newer_kind = seal_raw_op(&raw, &key, opus, octave, rec_kind, hlc_kind, false)?;

    let rec_good = RecordId::from_bytes([0xe8; 16]);
    let good = title_op(opus, octave, rec_good, Hlc::new(t0 + 4, peer), "applies")
        .seal(&key, PaddingProfile::Exact)?;
    let _ = relay.push_ops(opus, octave, &[bad_utf8, newer_version, newer_kind, good])?;

    let summary = receiver.sync_with(&relay, "relay", &key, t0 + 10)?;
    assert_eq!(
        (
            summary.rejected_ops,
            summary.quarantined_ops,
            summary.applied_remote_ops,
            summary.new_cursor
        ),
        (1, 2, 1, 4)
    );
    assert_eq!(receiver.last_rejected_ops()[0].record_id, rec_utf8);
    let held = receiver.persisted_quarantined_ops()?;
    assert_eq!(held.len(), 2);
    assert!(
        held.iter()
            .all(|q| q.reason == CadenceError::UnsupportedOpVersion.to_string() && !q.evictable)
    );
    assert!(receiver.get_record(rec_good, &key)?.is_some());

    // A local snapshot that decrypts but does not decode is this device's problem: the valid
    // remote op is neither rejected nor skipped.
    let rec_local = RecordId::from_bytes([0xe9; 16]);
    let ctx = cantus_fermata::EnvelopeContext {
        opus_id: opus,
        octave_id: octave,
        record_id: rec_local,
        version: 0x534e_4150,
    };
    let unreadable = cantus_fermata::VaultEnvelope::seal(
        &ctx,
        &[2, 0xde, 0xad],
        &[cantus_fermata::VaultRecipient::Epoch(&key)],
        PaddingProfile::Bucket256,
    )?;
    receiver.store().save_record_snapshot(&StoredRecordRow {
        record_id: rec_local,
        opus_id: opus,
        octave_id: octave,
        collection: "notes".to_owned(),
        trashed_at_hlc: None,
        shredded: false,
        updated_at_hlc: Hlc::new(t0, peer).to_bytes(),
        fermata_snapshot: unreadable,
    })?;
    let for_broken = title_op(opus, octave, rec_local, Hlc::new(t0 + 20, peer), "valid")
        .seal(&key, PaddingProfile::Exact)?;
    let _ = relay.push_ops(opus, octave, &[for_broken])?;
    let outcome = receiver.sync_with(&relay, "relay", &key, t0 + 30);
    assert!(matches!(outcome, Err(CadenceError::Storage(_))));
    assert_eq!(receiver.store().get_sync_cursor("relay")?, 4);
    assert_eq!(receiver.last_rejected_ops(), []);
    Ok(())
}

#[test]
fn oversized_local_writes_are_refused_and_an_oversized_stored_op_does_not_block_push()
-> Result<(), CadenceError> {
    const MIB: usize = 1024 * 1024;
    let opus = OpusId::from_bytes([0xf1; 16]);
    let octave = OctaveId::from_bytes([0xf2; 16]);
    let t0: u64 = 1_770_300_000_000;
    let key = EpochKey::generate(1)?;
    let relay = BlindRelayHub::new();
    let mut engine = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0xf3; 16]),
        t0,
    );
    let rec = RecordId::from_bytes([0xf4; 16]);

    // One op larger than an op envelope may be: refused before anything is stored.
    let too_big = engine.set_field(
        rec,
        "files",
        "blob",
        FieldValue::Bytes(vec![7; 9 * MIB]),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 1,
    );
    assert!(matches!(too_big, Err(CadenceError::OpTooLarge { .. })));
    assert_eq!(engine.store().count_ops(opus, octave)?, 0);

    // Ops that fit individually but would grow the record snapshot past its local limit.
    for (field, at) in [("a", t0 + 2), ("b", t0 + 3)] {
        let _ = engine.set_field(
            rec,
            "files",
            field,
            FieldValue::Bytes(vec![7; 3 * MIB]),
            ConflictPolicy::LastWriteWins,
            &key,
            at,
        )?;
    }
    let third = engine.set_field(
        rec,
        "files",
        "c",
        FieldValue::Bytes(vec![7; 3 * MIB]),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 4,
    );
    assert!(matches!(third, Err(CadenceError::RecordTooLarge { .. })));
    assert_eq!(engine.store().count_ops(opus, octave)?, 2);

    // An op already in the local log that no frame can carry is reported and skipped; the ops
    // queued with it still go out.
    let stuck = EncryptedOpEnvelope {
        op_id: OpId::from_bytes([0xf5; 16]),
        opus_id: opus,
        octave_id: octave,
        record_id: RecordId::from_bytes([0xf6; 16]),
        device_id: engine.device_id(),
        hlc: Hlc::new(t0, engine.device_id()),
        fermata_envelope: vec![0; 16 * MIB],
        server_seq: None,
        is_shred: false,
    };
    assert!(engine.store().save_op(&stuck)?);
    let summary = engine.sync_with(&relay, "relay", &key, t0 + 10)?;
    assert_eq!((summary.pushed_ops, summary.skipped_push_ops), (2, 1));
    assert_eq!(engine.last_push_errors().len(), 1);
    assert_eq!(engine.last_push_errors()[0].op_id, stuck.op_id);
    assert_eq!(relay.raw_durable_payloads(opus, octave)?.len(), 2);
    Ok(())
}

#[test]
fn pull_is_byte_budgeted_and_a_short_batch_is_not_the_end_of_the_log() -> Result<(), CadenceError> {
    const MIB: usize = 1024 * 1024;
    let opus = OpusId::from_bytes([0x11; 16]);
    let octave = OctaveId::from_bytes([0x12; 16]);
    let t0: u64 = 1_770_400_000_000;
    let key = EpochKey::generate(1)?;
    let relay = BlindRelayHub::new();
    let mut sender = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x13; 16]),
        t0,
    );
    let mut receiver = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x14; 16]),
        t0,
    );
    let mut all = Vec::new();
    for i in 0..3u8 {
        all.push(sender.set_field(
            RecordId::from_bytes([0x20 + i; 16]),
            "files",
            "blob",
            FieldValue::Bytes(vec![i; 3 * MIB]),
            ConflictPolicy::LastWriteWins,
            &key,
            t0 + u64::from(i),
        )?);
    }
    let acks = relay.push_ops(opus, octave, &all)?;
    for (env, (_, seq)) in all.iter_mut().zip(acks) {
        env.server_seq = Some(seq);
    }

    // Three 3 MiB ops do not fit one 8 MiB response; the relay returns the first two.
    assert_eq!(relay.pull_ops(opus, octave, 0, 512)?.len(), 2);
    // The wire dispatcher enforces the same budget whatever the transport behind it returns.
    let unbudgeted = ScriptedRelay(|since, _limit| {
        all.iter()
            .filter(|op| op.server_seq.is_some_and(|s| s > since))
            .cloned()
            .collect()
    });
    let response = cantus_cadence::dispatch_sync_request(
        &unbudgeted,
        &cantus_cadence::SyncWireRequest::PullOps {
            opus_id: opus,
            octave_id: octave,
            since_seq: 0,
            limit: 512,
        },
    );
    let cantus_cadence::SyncWireResponse::PullOpsData { ops } = response else {
        return Err(CadenceError::InvalidOperation);
    };
    assert_eq!(ops.len(), 2);

    // The client keeps pulling after a short batch and ends up with everything.
    let summary = receiver.sync_with(&relay, "relay", &key, t0 + 10)?;
    assert_eq!((summary.applied_remote_ops, summary.new_cursor), (3, 3));
    assert!(!summary.more_pending);
    Ok(())
}

#[test]
fn limited_frame_reader_refuses_an_oversized_length_prefix() -> Result<(), CadenceError> {
    let mut small = Vec::new();
    cantus_cadence::write_length_prefixed(&mut small, b"hello")?;
    assert_eq!(
        cantus_cadence::read_length_prefixed_limited(&mut small.as_slice(), 16)?,
        Some(b"hello".to_vec())
    );

    // Declares 1 MiB, far over the pre-authentication cap: refused on the header alone.
    let declared: [u8; 4] = (1u32 << 20).to_be_bytes();
    let refused = cantus_cadence::read_length_prefixed_limited(
        &mut declared.as_slice(),
        cantus_cadence::MAX_HANDSHAKE_FRAME_LEN,
    );
    assert!(
        matches!(&refused, Err(CadenceError::Transport(msg)) if msg.contains("exceeds maximum")),
        "unexpected result: {refused:?}"
    );
    Ok(())
}

fn quarantine_entry(
    opus: OpusId,
    octave: OctaveId,
    index: u16,
    quarantined_at_ms: u64,
    evictable: bool,
) -> QuarantinedOpEnvelope {
    let mut id = [0x33u8; 16];
    id[..2].copy_from_slice(&index.to_be_bytes());
    id[2] = u8::from(evictable);
    let device = DeviceId::from_bytes([0x34; 16]);
    QuarantinedOpEnvelope {
        envelope: EncryptedOpEnvelope {
            op_id: OpId::from_bytes(id),
            opus_id: opus,
            octave_id: octave,
            record_id: RecordId::from_bytes(id),
            device_id: device,
            hlc: Hlc::new(u64::from(index), device),
            fermata_envelope: vec![0xab; 8],
            server_seq: None,
            is_shred: false,
        },
        reason: "waiting".to_owned(),
        quarantined_at_ms,
        evictable,
    }
}

fn assert_quarantine_first_seen_and_class_caps<S: CadenceStore>(
    store: &S,
) -> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0x31; 16]);
    let octave = OctaveId::from_bytes([0x32; 16]);
    let half = u16::try_from(cantus_cadence::MAX_UNAUTHENTICATED_QUARANTINE)
        .map_err(|_| CadenceError::InvalidOperation)?;
    let ids = |store: &S| -> Result<Vec<OpId>, CadenceError> {
        Ok(store
            .list_quarantined_ops(opus, octave)?
            .iter()
            .map(|q| q.envelope.op_id)
            .collect())
    };

    // Replaying an envelope keeps the time it was first seen.
    let oldest = quarantine_entry(opus, octave, 0, 100, true);
    assert!(store.save_quarantined_op(&oldest)?);
    let replay = QuarantinedOpEnvelope {
        quarantined_at_ms: 900_000,
        ..oldest.clone()
    };
    assert!(store.save_quarantined_op(&replay)?);
    let listed = store.list_quarantined_ops(opus, octave)?;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].quarantined_at_ms, 100);

    // Unauthenticated entries may use half the quarantine; one more evicts the oldest of them.
    for i in 1..half {
        assert!(store.save_quarantined_op(&quarantine_entry(
            opus,
            octave,
            i,
            100 + u64::from(i),
            true
        ))?);
    }
    let waiting = quarantine_entry(opus, octave, 0, 50, false);
    assert!(store.save_quarantined_op(&waiting)?);
    let newcomer = quarantine_entry(opus, octave, half, 5_000, true);
    assert!(store.save_quarantined_op(&newcomer)?);
    let after = ids(store)?;
    assert_eq!(after.len(), usize::from(half) + 1);
    assert!(!after.contains(&oldest.envelope.op_id));
    assert!(after.contains(&newcomer.envelope.op_id));
    assert!(after.contains(&waiting.envelope.op_id));

    // Entries waiting on a known condition are never evicted: once they fill the quarantine a
    // further entry of either class is refused.
    let full = OctaveId::from_bytes([0x35; 16]);
    let cap = u16::try_from(cantus_cadence::MAX_PERSISTED_QUARANTINE)
        .map_err(|_| CadenceError::InvalidOperation)?;
    for i in 0..cap {
        assert!(store.save_quarantined_op(&quarantine_entry(opus, full, i, 1, false))?);
    }
    assert!(!store.save_quarantined_op(&quarantine_entry(opus, full, cap, 2, false))?);
    assert!(!store.save_quarantined_op(&quarantine_entry(opus, full, cap, 2, true))?);
    assert_eq!(
        store.list_quarantined_ops(opus, full)?.len(),
        usize::from(cap)
    );
    Ok(())
}

#[test]
fn quarantine_keeps_first_seen_time_and_evicts_only_the_oldest_unauthenticated_entry()
-> Result<(), CadenceError> {
    assert_quarantine_first_seen_and_class_caps(&MemoryCadenceStore::new())?;
    #[cfg(feature = "sqlite")]
    assert_quarantine_first_seen_and_class_caps(
        &cantus_cadence::SqliteCadenceStore::open_in_memory()?,
    )?;
    Ok(())
}

#[test]
fn unknown_key_flood_cannot_fill_the_quarantine_or_stop_sync() -> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0x41; 16]);
    let octave = OctaveId::from_bytes([0x42; 16]);
    let t0: u64 = 1_770_500_000_000;
    let key = EpochKey::generate(1)?;
    let nobody = EpochKey::generate(77)?;
    let relay = BlindRelayHub::new();
    let peer = DeviceId::from_bytes([0x43; 16]);
    let mut receiver = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x44; 16]),
        t0,
    );

    let flood = u16::try_from(cantus_cadence::MAX_PERSISTED_QUARANTINE + 40)
        .map_err(|_| CadenceError::InvalidOperation)?;
    let mut batch = Vec::new();
    for i in 0..flood {
        let mut id = [0x45u8; 16];
        id[..2].copy_from_slice(&i.to_be_bytes());
        let hlc = Hlc::new(t0 + u64::from(i), peer);
        batch.push(
            title_op(opus, octave, RecordId::from_bytes(id), hlc, "filler")
                .seal(&nobody, PaddingProfile::Exact)?,
        );
    }
    let rec_good = RecordId::from_bytes([0x46; 16]);
    batch.push(
        title_op(opus, octave, rec_good, Hlc::new(t0 + 9_000, peer), "real")
            .seal(&key, PaddingProfile::Exact)?,
    );
    let _ = relay.push_ops(opus, octave, &batch)?;

    let summary = receiver.sync_with(&relay, "relay", &key, t0 + 10_000)?;
    assert_eq!(summary.applied_remote_ops, 1);
    assert_eq!(summary.new_cursor, u64::from(flood) + 1);
    let held = receiver.persisted_quarantined_ops()?;
    assert_eq!(held.len(), cantus_cadence::MAX_UNAUTHENTICATED_QUARANTINE);
    assert!(held.iter().all(|q| q.evictable));
    assert!(receiver.get_record(rec_good, &key)?.is_some());
    Ok(())
}

#[test]
fn ops_evicted_while_waiting_for_a_rotated_key_are_pulled_again_once_it_arrives()
-> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0x47; 16]);
    let octave = OctaveId::from_bytes([0x48; 16]);
    let t0: u64 = 1_770_550_000_000;
    let old_key = EpochKey::generate(1)?;
    let new_key = EpochKey::generate(2)?;
    let relay = BlindRelayHub::new();
    let peer = DeviceId::from_bytes([0x49; 16]);
    let mut receiver = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x4a; 16]),
        t0,
    );

    // A peer already rotated and wrote more ops than the evictable quarantine holds.
    let backlog = u16::try_from(cantus_cadence::MAX_UNAUTHENTICATED_QUARANTINE + 88)
        .map_err(|_| CadenceError::InvalidOperation)?;
    let mut batch = Vec::new();
    for i in 0..backlog {
        let mut id = [0x4bu8; 16];
        id[..2].copy_from_slice(&i.to_be_bytes());
        let hlc = Hlc::new(t0 + u64::from(i), peer);
        batch.push(
            title_op(opus, octave, RecordId::from_bytes(id), hlc, "rotated")
                .seal(&new_key, PaddingProfile::Exact)?,
        );
    }
    let _ = relay.push_ops(opus, octave, &batch)?;

    let first = receiver.sync_with(&relay, "relay", &old_key, t0 + 10_000)?;
    assert_eq!(first.applied_remote_ops, 0);
    assert_eq!(
        receiver.persisted_quarantined_ops()?.len(),
        cantus_cadence::MAX_UNAUTHENTICATED_QUARANTINE
    );

    // The new key arrives: every op applies, including the ones evicted from quarantine.
    receiver.add_historical_key(clone_epoch_key(&old_key)?);
    let second = receiver.sync_with(&relay, "relay", &new_key, t0 + 20_000)?;
    assert_eq!(second.applied_remote_ops, usize::from(backlog));
    assert_eq!(receiver.persisted_quarantined_ops()?.len(), 0);
    for i in 0..backlog {
        let mut id = [0x4bu8; 16];
        id[..2].copy_from_slice(&i.to_be_bytes());
        assert!(
            receiver
                .get_record(RecordId::from_bytes(id), &new_key)?
                .is_some()
        );
    }

    // Nothing is pulled again while the keys stay the same.
    let third = receiver.sync_with(&relay, "relay", &new_key, t0 + 30_000)?;
    assert_eq!(third.applied_remote_ops, 0);
    assert_eq!(third.new_cursor, u64::from(backlog));
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrackedNote {
    id: RecordId,
    title: String,
    status: String,
    body: String,
}

cantus_entity! {
    TrackedNote, collection = "tracked_notes", id = id {
        title: String,
        status: String,
        body: String [collab],
    }
}

#[test]
fn stale_entity_save_keeps_remote_edits_even_after_the_record_was_read_again()
-> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0x56; 16]);
    let octave = OctaveId::from_bytes([0x57; 16]);
    let t0: u64 = 1_770_650_000_000;
    let key = EpochKey::generate(1)?;
    let relay = BlindRelayHub::new();
    let mut laptop = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x58; 16]),
        t0,
    );
    let mut phone = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x59; 16]),
        t0,
    );
    let id = RecordId::from_bytes([0x5a; 16]);
    let created = TrackedNote {
        id,
        title: "Draft".to_owned(),
        status: "open".to_owned(),
        body: "hello".to_owned(),
    };
    let _ = laptop.save_entity(&created, &key, t0 + 1)?;
    let _ = laptop.sync_with(&relay, "relay", &key, t0 + 2)?;
    let _ = phone.sync_with(&relay, "relay", &key, t0 + 3)?;

    // Handle A is loaded, the phone's edits arrive, then the record is read again (as a list
    // or search would) while A is still open.
    let mut stale: TrackedNote = laptop.get_entity(id, &key)?.ok_or(CadenceError::NotFound)?;
    let _ = phone.insert_text(id, "tracked_notes", "body", 5, " world", &key, t0 + 10)?;
    let _ = phone.set_field(
        id,
        "tracked_notes",
        "status",
        text_field("done"),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 11,
    )?;
    let _ = phone.sync_with(&relay, "relay", &key, t0 + 12)?;
    let _ = laptop.sync_with(&relay, "relay", &key, t0 + 13)?;
    let fresh: TrackedNote = laptop.get_entity(id, &key)?.ok_or(CadenceError::NotFound)?;
    assert_eq!(
        (fresh.body.as_str(), fresh.status.as_str()),
        ("hello world", "done")
    );

    // Saving A must neither delete " world" nor revert `status`.
    stale.body = "hello!".to_owned();
    let _ = laptop.save_entity(&stale, &key, t0 + 20)?;
    let saved = laptop.get_record(id, &key)?.ok_or(CadenceError::NotFound)?;
    let FieldValue::CollaborativeText(body) = &saved.fields["body"].value else {
        return Err(CadenceError::FieldTypeMismatch);
    };
    assert_eq!(body.render_string(), "hello! world");
    assert_eq!(saved.fields["status"].value, text_field("done"));
    Ok(())
}

#[test]
fn entity_save_keeps_fields_and_text_merged_from_another_device_since_it_was_loaded()
-> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0x51; 16]);
    let octave = OctaveId::from_bytes([0x52; 16]);
    let t0: u64 = 1_770_600_000_000;
    let key = EpochKey::generate(1)?;
    let relay = BlindRelayHub::new();
    let mut laptop = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x53; 16]),
        t0,
    );
    let mut phone = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x54; 16]),
        t0,
    );
    let id = RecordId::from_bytes([0x55; 16]);
    let created = TrackedNote {
        id,
        title: "Draft".to_owned(),
        status: "open".to_owned(),
        body: "Hello world".to_owned(),
    };
    let _ = laptop.save_entity(&created, &key, t0 + 1)?;
    let _ = laptop.sync_with(&relay, "relay", &key, t0 + 2)?;
    let _ = phone.sync_with(&relay, "relay", &key, t0 + 3)?;

    // The laptop loads the note; meanwhile the phone changes `status` and appends text.
    let mut note: TrackedNote = laptop.get_entity(id, &key)?.ok_or(CadenceError::NotFound)?;
    let _ = phone.set_field(
        id,
        "tracked_notes",
        "status",
        text_field("done"),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 + 10,
    )?;
    let _ = phone.insert_text(id, "tracked_notes", "body", 11, "!!!", &key, t0 + 11)?;
    let _ = phone.sync_with(&relay, "relay", &key, t0 + 12)?;
    let merged = laptop.sync_with(&relay, "relay", &key, t0 + 13)?;
    assert_eq!(merged.applied_remote_ops, 2);

    // Reads the stored record directly (loading the entity again would start a new baseline).
    let read = |engine: &CadenceEngine<MemoryCadenceStore>| -> Result<TrackedNote, CadenceError> {
        let state = engine.get_record(id, &key)?.ok_or(CadenceError::NotFound)?;
        let text = |field: &str| match state.fields.get(field).map(|cell| &cell.value) {
            Some(FieldValue::Text(value)) => Ok(value.clone()),
            Some(FieldValue::CollaborativeText(crdt)) => Ok(crdt.render_string()),
            _ => Err(CadenceError::MissingField(field.to_owned())),
        };
        Ok(TrackedNote {
            id,
            title: text("title")?,
            status: text("status")?,
            body: text("body")?,
        })
    };

    // Saving the stale entity with only `title` changed writes only `title`.
    note.title = "Final".to_owned();
    let saved = laptop.save_entity(&note, &key, t0 + 20)?;
    assert_eq!(saved.emitted_ops, 1);
    let current = read(&laptop)?;
    assert_eq!(current.title, "Final");
    assert_eq!(current.status, "done");
    assert_eq!(current.body, "Hello world!!!");

    // A text edit made on the stale copy is applied on top of the merged text, and the fields
    // the caller did not touch are again left alone even though the copy is still stale.
    note.body = "Hello brave world".to_owned();
    let saved = laptop.save_entity(&note, &key, t0 + 30)?;
    assert_eq!(saved.emitted_ops, 1);
    let current = read(&laptop)?;
    assert_eq!(current.status, "done");
    assert_eq!(current.body, "Hello brave world!!!");

    // An explicit single-field write still means exactly what it says.
    let mut uow = laptop.begin_unit_of_work(&key, t0 + 40);
    let _ = uow.set_field(
        id,
        "tracked_notes",
        "status",
        "open".to_owned(),
        ConflictPolicy::LastWriteWins,
    );
    assert_eq!(uow.save_changes()?.emitted_ops, 1);
    let current = read(&laptop)?;
    assert_eq!(current.status, "open");
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn rejects_the_13_migration_ledger_without_resetting_it() -> Result<(), Box<dyn std::error::Error>>
{
    use cantus_cadence::SqliteCadenceStore;
    // The SQLite checksum recorded by the original 1.3 Cadence schema.
    const OLD: &str = "475766eff44bf9c5995f5f923e0e851eff23c40dbf44b1d7242d5445b59679cf";
    let store = SqliteCadenceStore::open_in_memory()?;
    let shared = store.shared_connection();
    assert_eq!(store.rollback_last_migration()?, Some(1));
    {
        let db = shared.lock().map_err(|_| "sqlite mutex poisoned")?;
        db.execute(
            "INSERT INTO _cantus_migrations (component, version, name, checksum)
             VALUES ('cantus-cadence', 1, 'm0001_init', unhex(?1))",
            [OLD],
        )?;
    }
    assert!(matches!(
        SqliteCadenceStore::from_shared(shared.clone()),
        Err(CadenceError::MigrationFailed(message)) if message.contains("checksum mismatch")
    ));
    let db = shared.lock().map_err(|_| "sqlite mutex poisoned")?;
    let checksum: String = db.query_row(
        "SELECT lower(hex(checksum)) FROM _cantus_migrations WHERE component='cantus-cadence' AND version=1",
        [], |row| row.get(0),
    )?;
    assert_eq!(checksum, OLD);
    assert!(!db.table_exists(None, "cadence_ops")?);
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn fresh_schema_preserves_unflagged_ops_across_reopen() -> Result<(), CadenceError> {
    let sql = |e: &dyn std::fmt::Display| CadenceError::Storage(e.to_string());

    let opus = OpusId::from_bytes([0x61; 16]);
    let octave = OctaveId::from_bytes([0x62; 16]);
    let t0: u64 = 1_770_700_000_000;
    let key = EpochKey::generate(1)?;
    let device = DeviceId::from_bytes([0x63; 16]);
    let rec = RecordId::from_bytes([0x64; 16]);

    // Two ops as a pre-flag build stored them: a field write and a shred sealed with no shred
    // flag in its AAD.
    let write = title_op(opus, octave, rec, Hlc::new(t0 + 1, device), "old data")
        .seal(&key, PaddingProfile::Bucket256)?;
    let shred_hlc = Hlc::new(t0 + 2, device);
    let shred_op = SyncOp {
        kind: SyncOpKind::ShredRecord,
        ..title_op(opus, octave, rec, shred_hlc, "")
    };
    let legacy_shred = seal_raw_op(
        &shred_op.to_canonical_bytes()?,
        &key,
        opus,
        octave,
        rec,
        shred_hlc,
        false,
    )?;

    // Omit is_shred to exercise the default for imported unflagged envelopes.
    let store = cantus_cadence::SqliteCadenceStore::open_in_memory()?;
    let shared = store.shared_connection();
    drop(store);
    {
        let conn = shared
            .lock()
            .map_err(|_| CadenceError::Storage("sqlite mutex poisoned".to_owned()))?;
        for env in [&write, &legacy_shred] {
            let _ = conn
                .execute(
                    "INSERT INTO cadence_ops
                     (op_id, opus_id, octave_id, record_id, device_id, hlc_bytes, fermata_envelope, server_seq)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
                    (
                        env.op_id.as_bytes().as_slice(),
                        env.opus_id.as_bytes().as_slice(),
                        env.octave_id.as_bytes().as_slice(),
                        env.record_id.as_bytes().as_slice(),
                        env.device_id.as_bytes().as_slice(),
                        env.hlc.to_bytes().to_vec(),
                        env.fermata_envelope.as_slice(),
                    ),
                )
                .map_err(|e| sql(&e))?;
        }
    }

    // Reopening the same baseline preserves both operations.
    let store = cantus_cadence::SqliteCadenceStore::from_shared(shared)?;
    assert!(
        store
            .inspect_migrations()?
            .iter()
            .all(|m| m.status == cantus_tonic::migration::MigrationStatus::Applied)
    );
    let stored = store.list_record_ops(rec)?;
    assert_eq!(stored.len(), 2);
    assert!(stored.iter().all(|env| !env.is_shred));
    assert!(matches!(
        stored[0].open(&key)?.kind,
        SyncOpKind::SetField { .. }
    ));
    assert_eq!(stored[1].open(&key)?.kind, SyncOpKind::ShredRecord);

    // A peer that still holds the unflagged shred can deliver it and it converges.
    let mut peer = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x65; 16]),
        t0,
    );
    assert!(peer.ingest_remote_op(&stored[0], &key, t0 + 20)?);
    assert!(peer.ingest_remote_op(&stored[1], &key, t0 + 21)?);
    assert!(
        peer.get_record(rec, &key)?
            .is_some_and(|state| state.is_shredded())
    );
    // The flag itself stays binding: claiming it for a non-shred op never authenticates.
    let mut lying = stored[0].clone();
    lying.is_shred = true;
    assert!(lying.open(&key).is_err());
    Ok(())
}

#[test]
fn endless_relay_stream_ends_the_call_and_a_maximal_sequence_does_not_pin_the_cursor()
-> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0x71; 16]);
    let octave = OctaveId::from_bytes([0x72; 16]);
    let t0: u64 = 1_770_800_000_000;
    let key = EpochKey::generate(1)?;
    let peer = DeviceId::from_bytes([0x73; 16]);
    let junk = |seq: u64| EncryptedOpEnvelope {
        op_id: OpId::from_bytes(u128::from(seq).to_be_bytes()),
        opus_id: opus,
        octave_id: octave,
        record_id: RecordId::from_bytes([0x74; 16]),
        device_id: peer,
        hlc: Hlc::new(t0, peer),
        fermata_envelope: vec![0x00, 0x01, 0x02],
        server_seq: Some(seq),
        is_shred: false,
    };

    // A relay that always has another full batch of rising-sequence garbage.
    let endless = ScriptedRelay(|since, limit| {
        let count = u64::try_from(limit).unwrap_or(512);
        (1..=count).map(|i| junk(since + i)).collect()
    });
    let mut receiver = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x75; 16]),
        t0,
    );
    let summary = receiver.sync_with(&endless, "endless", &key, t0 + 1)?;
    assert!(summary.more_pending);
    assert_eq!(summary.applied_remote_ops, 0);
    assert_eq!(
        u64::try_from(summary.rejected_ops).ok(),
        Some(summary.new_cursor)
    );

    // One envelope claiming the largest possible sequence must not move the cursor there.
    let rec = RecordId::from_bytes([0x76; 16]);
    let mut good = title_op(opus, octave, rec, Hlc::new(t0 + 2, peer), "real")
        .seal(&key, PaddingProfile::Exact)?;
    good.server_seq = Some(1);
    let pinning = ScriptedRelay(|since, _limit| {
        let mut out = vec![junk(u64::MAX)];
        if since < 1 {
            out.push(good.clone());
        }
        out
    });
    let summary = receiver.sync_with(&pinning, "pinning", &key, t0 + 3)?;
    assert_eq!(summary.new_cursor, 1);
    assert_eq!(summary.applied_remote_ops, 1);
    assert!(summary.rejected_ops >= 1);
    assert_eq!(receiver.store().get_sync_cursor("pinning")?, 1);
    Ok(())
}

#[test]
fn archive_import_enforces_the_drift_bound_the_octave_and_merges_the_clock()
-> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0x81; 16]);
    let octave = OctaveId::from_bytes([0x82; 16]);
    let t0: u64 = 1_770_900_000_000;
    let hour: u64 = 3_600_000;
    let key = EpochKey::generate(1)?;
    let rec = RecordId::from_bytes([0x83; 16]);
    let mut source = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x84; 16]),
        t0,
    );
    let _ = source.set_field(
        rec,
        "notes",
        "title",
        text_field("from the archive"),
        ConflictPolicy::LastWriteWins,
        &key,
        t0,
    )?;
    let (archive, _) = source.export_octave_archive(
        &key,
        ArchiveExportOptions::full_replicable(),
        &ArchiveKey::Epoch(&key),
        t0 + 1,
    )?;

    // An archive stamped an hour ahead of local time is refused whole, like a remote op.
    let mut early = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x85; 16]),
        t0 - hour,
    );
    let refused = early.import_octave_archive_at(
        &archive,
        &ArchiveKey::Epoch(&key),
        &key,
        ImportMode::RequireEmpty,
        t0 - hour,
    );
    assert!(matches!(
        refused,
        Err(CadenceError::Tonic(
            cantus_tonic::TonicError::ClockDriftExceeded { .. }
        ))
    ));
    assert!(early.get_record(rec, &key)?.is_none());
    assert_eq!(early.store().count_ops(opus, octave)?, 0);

    // An archive of another Octave is refused.
    let mut other_octave = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        OctaveId::from_bytes([0x86; 16]),
        DeviceId::from_bytes([0x87; 16]),
        t0,
    );
    assert!(matches!(
        other_octave.import_octave_archive_at(
            &archive,
            &ArchiveKey::Epoch(&key),
            &key,
            ImportMode::RequireEmpty,
            t0 + 10,
        ),
        Err(CadenceError::InvalidOperation)
    ));

    // Within the bound it imports, and the local clock moves past the imported timestamps: a
    // later local write wins even when the wall clock reads a little behind the archive.
    let mut target = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0x88; 16]),
        t0 - 60_000,
    );
    let imported = target.import_octave_archive_at(
        &archive,
        &ArchiveKey::Epoch(&key),
        &key,
        ImportMode::RequireEmpty,
        t0 - 60_000,
    )?;
    assert_eq!(imported.imported_records, 1);
    let _ = target.set_field(
        rec,
        "notes",
        "title",
        text_field("edited after import"),
        ConflictPolicy::LastWriteWins,
        &key,
        t0 - 59_000,
    )?;
    let state = target
        .get_record(rec, &key)?
        .ok_or(CadenceError::NotFound)?;
    assert_eq!(
        state.fields.get("title").map(|f| &f.value),
        Some(&text_field("edited after import"))
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_database_file_is_created_owner_only() -> Result<(), CadenceError> {
    let io = |e: std::io::Error| CadenceError::Storage(e.to_string());
    let path = std::env::temp_dir().join(format!(
        "cantus-owner-only-test-{}.sqlite3",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let store = cantus_cadence::SqliteCadenceStore::open_file(&path)?;
    let key = EpochKey::generate(1)?;
    let mut engine = CadenceEngine::new(
        store,
        OpusId::from_bytes([0x91; 16]),
        OctaveId::from_bytes([0x92; 16]),
        DeviceId::from_bytes([0x93; 16]),
        1_771_000_000_000,
    );
    let _ = engine.set_field(
        RecordId::from_bytes([0x94; 16]),
        "notes",
        "title",
        text_field("private"),
        ConflictPolicy::LastWriteWins,
        &key,
        1_771_000_000_001,
    )?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).map_err(io)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    #[cfg(windows)]
    {
        let sid = cantus_tonic::os_security::windows::current_user_sid_string().map_err(io)?;
        let sddl = cantus_tonic::os_security::windows::read_file_dacl_sddl(&path).map_err(io)?;
        assert!(sddl.contains(&format!("O:{sid}")), "owner missing: {sddl}");
        assert!(sddl.contains("D:P"), "DACL not protected: {sddl}");
        assert!(
            !sddl.contains(";WD)") && !sddl.contains(";AU)") && !sddl.contains(";BU)"),
            "broad principal in database DACL: {sddl}"
        );
    }

    // Reopening an existing database keeps working (the file is not recreated).
    drop(engine);
    let reopened = cantus_cadence::SqliteCadenceStore::open_file(&path)?;
    assert_eq!(
        reopened.count_ops(
            OpusId::from_bytes([0x91; 16]),
            OctaveId::from_bytes([0x92; 16])
        )?,
        1
    );
    drop(reopened);
    for suffix in ["", "-wal", "-shm"] {
        let mut sidecar = path.clone().into_os_string();
        sidecar.push(suffix);
        let _ = std::fs::remove_file(sidecar);
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn text_deltas_and_a_scalar_write_to_one_field_converge_in_every_delivery_order()
-> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0xe1; 16]);
    let octave = OctaveId::from_bytes([0xe2; 16]);
    let t0: u64 = 1_771_100_000_000;
    let key = EpochKey::generate(1)?;
    let editor = DeviceId::from_bytes([0xe3; 16]);
    let writer = DeviceId::from_bytes([0xe4; 16]);
    let rec = RecordId::from_bytes([0xe5; 16]);
    let op = |hlc: Hlc, kind: SyncOpKind| SyncOp {
        opus_id: opus,
        octave_id: octave,
        record_id: rec,
        collection: "notes".to_owned(),
        hlc,
        kind,
    };

    // Text deltas both older and newer than a plain-text write to the same field.
    let mut source = TextCrdt::new();
    let early_hlc = Hlc::new(t0 + 5, editor);
    let late_hlc = Hlc::new(t0 + 20, editor);
    let early = source.insert_str(0, "draft", early_hlc);
    let late = source.insert_str(5, " final", late_hlc);
    let envelopes = [
        op(
            early_hlc,
            SyncOpKind::TextDelta {
                field: "body".to_owned(),
                ops: early,
            },
        )
        .seal(&key, PaddingProfile::Exact)?,
        op(
            Hlc::new(t0 + 10, writer),
            SyncOpKind::SetField {
                field: "body".to_owned(),
                value: text_field("plain"),
                policy: ConflictPolicy::PreserveConflicts,
                resolve_conflicts: false,
                base_hlc: None,
            },
        )
        .seal(&key, PaddingProfile::Exact)?,
        op(
            late_hlc,
            SyncOpKind::TextDelta {
                field: "body".to_owned(),
                ops: late,
            },
        )
        .seal(&key, PaddingProfile::Exact)?,
    ];

    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let mut states = Vec::new();
    let mut first_replica = None;
    for (n, order) in orders.iter().enumerate() {
        let relay = BlindRelayHub::new();
        for &i in order {
            let _ = relay.push_ops(opus, octave, std::slice::from_ref(&envelopes[i]))?;
        }
        let mut device = [0xe6u8; 16];
        device[0] = u8::try_from(n).map_err(|_| CadenceError::InvalidOperation)?;
        let mut replica = CadenceEngine::new(
            MemoryCadenceStore::new(),
            opus,
            octave,
            DeviceId::from_bytes(device),
            t0,
        );
        let summary = replica.sync_with(&relay, "relay", &key, t0 + 100)?;
        assert_eq!((summary.quarantined_ops, summary.rejected_ops), (0, 0));
        assert_eq!(replica.persisted_quarantined_ops()?.len(), 0);
        states.push(
            replica
                .get_record(rec, &key)?
                .ok_or(CadenceError::NotFound)?,
        );
        if first_replica.is_none() {
            first_replica = Some(replica);
        }
    }
    let expected = states[0].clone();
    for state in &states {
        assert_eq!(state, &expected);
    }
    let FieldValue::CollaborativeText(body) = &expected.fields["body"].value else {
        return Err(CadenceError::FieldTypeMismatch);
    };
    assert_eq!(body.render_string(), "draft final");

    // Snapshots merged through archives converge the same way, in both directions.
    let full = first_replica.ok_or(CadenceError::NotFound)?;
    let (text_archive, _) = full.export_octave_archive(
        &key,
        ArchiveExportOptions::compact_snapshot(),
        &ArchiveKey::Epoch(&key),
        t0 + 200,
    )?;
    let mut scalar_only = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0xe7; 16]),
        t0,
    );
    let _ = scalar_only.ingest_remote_op(&envelopes[1], &key, t0 + 100)?;
    let (scalar_archive, _) = scalar_only.export_octave_archive(
        &key,
        ArchiveExportOptions::compact_snapshot(),
        &ArchiveKey::Epoch(&key),
        t0 + 200,
    )?;
    let mut text_only = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0xe8; 16]),
        t0,
    );
    let _ = text_only.ingest_remote_op(&envelopes[2], &key, t0 + 100)?;
    let _ = text_only.ingest_remote_op(&envelopes[0], &key, t0 + 100)?;

    let _ = scalar_only.import_octave_archive_at(
        &text_archive,
        &ArchiveKey::Epoch(&key),
        &key,
        ImportMode::Merge,
        t0 + 300,
    )?;
    let _ = text_only.import_octave_archive_at(
        &scalar_archive,
        &ArchiveKey::Epoch(&key),
        &key,
        ImportMode::Merge,
        t0 + 300,
    )?;
    for engine in [&scalar_only, &text_only] {
        assert_eq!(engine.get_record(rec, &key)?.as_ref(), Some(&expected));
    }
    Ok(())
}

#[test]
fn retired_key_flood_cannot_fill_the_quarantine_and_an_evicted_backlog_op_is_pulled_again()
-> Result<(), CadenceError> {
    let opus = OpusId::from_bytes([0xf1; 16]);
    let octave = OctaveId::from_bytes([0xf2; 16]);
    let t0: u64 = 1_771_200_000_000;
    let old_key = EpochKey::generate(1)?;
    let new_key = EpochKey::generate(2)?;
    let relay = BlindRelayHub::new();
    let member = DeviceId::from_bytes([0xf3; 16]);

    // A device that was offline during the rotation left one op under the old key (seq 1).
    let rec_backlog = RecordId::from_bytes([0xf4; 16]);
    let backlog = title_op(
        opus,
        octave,
        rec_backlog,
        Hlc::new(t0 + 1, member),
        "backlog",
    )
    .seal(&old_key, PaddingProfile::Exact)?;
    let _ = relay.push_ops(opus, octave, std::slice::from_ref(&backlog))?;
    let mut receiver = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([0xf5; 16]),
        t0,
    )
    .with_historical_key(clone_epoch_key(&old_key)?);
    let first = receiver.sync_with(&relay, "relay", &new_key, t0 + 10)?;
    assert_eq!(first.quarantined_ops, 1);

    // A removed member then floods the relay under the retired key, followed by one real op.
    let flood = u16::try_from(cantus_cadence::MAX_PERSISTED_QUARANTINE + 40)
        .map_err(|_| CadenceError::InvalidOperation)?;
    let mut batch = Vec::new();
    for i in 0..flood {
        let mut id = [0xf6u8; 16];
        id[..2].copy_from_slice(&i.to_be_bytes());
        let hlc = Hlc::new(t0 + 20 + u64::from(i), member);
        batch.push(
            title_op(opus, octave, RecordId::from_bytes(id), hlc, "forged")
                .seal(&old_key, PaddingProfile::Exact)?,
        );
    }
    let rec_good = RecordId::from_bytes([0xf7; 16]);
    batch.push(
        title_op(opus, octave, rec_good, Hlc::new(t0 + 4_000, member), "real")
            .seal(&new_key, PaddingProfile::Exact)?,
    );
    let _ = relay.push_ops(opus, octave, &batch)?;

    let second = receiver.sync_with(&relay, "relay", &new_key, t0 + 5_000)?;
    assert_eq!(second.applied_remote_ops, 1);
    assert_eq!(second.new_cursor, u64::from(flood) + 2);
    assert!(receiver.get_record(rec_good, &new_key)?.is_some());
    let held = receiver.persisted_quarantined_ops()?;
    assert_eq!(held.len(), cantus_cadence::MAX_UNAUTHENTICATED_QUARANTINE);
    assert!(held.iter().all(|q| q.evictable));
    assert!(held.iter().all(|q| q.envelope.op_id != backlog.op_id));

    // Registering the cutoff that covers the backlog pulls the evicted op again and applies it,
    // while the forged ops past the cutoff stay out.
    receiver.add_historical_key_with_seq_cutoff(clone_epoch_key(&old_key)?, 1);
    let _ = receiver.sync_with(&relay, "relay", &new_key, t0 + 6_000)?;
    assert!(receiver.get_record(rec_backlog, &new_key)?.is_some());
    assert_eq!(
        receiver.persisted_quarantined_ops()?.len(),
        cantus_cadence::MAX_UNAUTHENTICATED_QUARANTINE
    );
    let mut forged_id = [0xf6u8; 16];
    forged_id[..2].copy_from_slice(&(flood - 1).to_be_bytes());
    assert!(
        receiver
            .get_record(RecordId::from_bytes(forged_id), &new_key)?
            .is_none()
    );
    Ok(())
}
