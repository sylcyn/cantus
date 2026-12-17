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

use cantus_cadence::{
    ArchiveExportOptions, ArchiveKey, BlindRelayHub, CadenceEngine, CadenceError, ConflictPolicy,
    DeviceId, EncryptedOpEnvelope, FieldValue, ImportMode, MemoryCadenceStore, OctaveId, OpId,
    OpusId, RecordId, RecordState, SyncOp, SyncOpKind, SyncTransport, TextCrdt, cantus_entity,
};
use cantus_core::Hlc;
use cantus_fermata::{EpochKey, PaddingProfile};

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

    // Permanently corrupt envelope (tampered ciphertext) to test explicit discard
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
        assert_eq!(summary.quarantined_ops, 3);
        assert_eq!(summary.new_cursor, 4);
        assert_eq!(recv1.persisted_quarantined_ops()?.len(), 3);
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
        assert_eq!(summary.quarantined_ops, 3);
        r
    };

    assert_eq!(receiver.persisted_quarantined_ops()?.len(), 3);

    // 1. Supply rotated EpochKey v2 during sync -> automatically recovers `env_v2`!
    let sum_v2 = receiver.sync_with(&relay, "relay", &key_v2, t0 + 50)?;
    assert_eq!(sum_v2.applied_remote_ops, 1);
    assert_eq!(receiver.persisted_quarantined_ops()?.len(), 2);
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
    assert_eq!(receiver.persisted_quarantined_ops()?.len(), 1);
    assert_eq!(
        receiver
            .get_record(r_future, &key_v1)?
            .ok_or(CadenceError::NotFound)?
            .fields["title"]
            .value,
        FieldValue::Text("Clock caught up".to_owned())
    );

    // 3. Explicitly discard the permanently corrupt envelope.
    assert!(receiver.discard_quarantined_op(env_corrupt.op_id)?);
    assert_eq!(receiver.persisted_quarantined_ops()?.len(), 0);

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
    let mut enc = cantus_core::codec::WireEncoder::new();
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
    };
    assert_eq!(legacy_env.open(&key)?, legacy_op);

    // Tampering with op_id on the legacy envelope MUST still fail authentication!
    let mut bad_env = legacy_env;
    bad_env.op_id = OpId::from_bytes([0xaa; 16]);
    assert!(bad_env.open(&key).is_err());
    Ok(())
}
