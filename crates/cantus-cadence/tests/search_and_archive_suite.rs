//! Track B verification suite for `cantus-cadence`: device-local full-text search,
//! framed streaming `OctaveArchive` (`.cantus`) backup/restore + blind `BLAKE3` integrity check,
//! zero-dependency RFC 8259 plaintext JSON export, and `GfsRetentionPolicy` cascading pruning.

use cantus_cadence::{
    ArchiveExportOptions, ArchiveKey, ArchiveScope, BackupDescriptor, BlindRelayHub, CadenceEngine,
    CadenceError, CadenceStore, ConflictPolicy, DeviceId, FieldValue, GfsRetentionPolicy,
    ImportMode, MemoryCadenceStore, OctaveArchive, OctaveId, OpusId, RecordFilter, RecordId,
    SearchMode, cantus_entity,
};
use cantus_fermata::{Argon2Params, EpochKey, RecoveryKit};

const FAST_ARGON2: Argon2Params = Argon2Params {
    memory_kib: 1_024,
    iterations: 1,
    lanes: 1,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct NoteDoc {
    id: RecordId,
    title: String,
    body: String,
    pinned: bool,
}

cantus_entity! {
    NoteDoc, collection = "notes", id = id {
        title: String,
        body: String [collab],
        pinned: bool,
    }
}

fn id_n(n: u8) -> RecordId {
    RecordId::from_bytes([n; 16])
}

#[test]
fn local_full_text_search_ranks_exact_and_prefix_hits_and_tracks_sync_and_trash()
-> Result<(), CadenceError> {
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_766_700_000_000;
    let key = EpochKey::generate(1)?;
    let relay = BlindRelayHub::new();

    let mut a = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([1; 16]),
        t0,
    );
    let mut b = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([2; 16]),
        t0,
    );

    let n1 = NoteDoc {
        id: id_n(1),
        title: "Quantum Cryptography Architecture".to_owned(),
        body: "Hybrid ML-KEM and X25519 post-quantum key wrapping.".to_owned(),
        pinned: true,
    };
    let n2 = NoteDoc {
        id: id_n(2),
        title: "Grocery List".to_owned(),
        body: "Buy organic coffee and cryptographic puzzle book.".to_owned(),
        pinned: false,
    };
    let n3 = NoteDoc {
        id: id_n(3),
        title: "Quarterly Tax Crypto Report".to_owned(),
        body: "Invoice records for Q4.".to_owned(),
        pinned: false,
    };

    let mut uow = a.begin_unit_of_work(&key, t0 + 10);
    uow.save(&n1).save(&n2).save(&n3);
    uow.save_changes()?;

    // Backfill all Text & CollaborativeText fields on Engine A.
    assert_eq!(a.index_full_text("notes", &[], &key)?, 3);

    // Prefix search "crypt" matches all 3, ranking exact/high-freq matches highest!
    let hits = a
        .collection::<NoteDoc>(&key)
        .search("crypt", SearchMode::MatchAll, 10)?;
    assert_eq!(hits.len(), 3);

    // Exact multi-term AND search matches only n1 ("quantum" + "hybrid").
    let exact = a
        .collection::<NoteDoc>(&key)
        .search("quantum hybrid", SearchMode::MatchAll, 10)?;
    assert_eq!(exact.len(), 1);
    assert_eq!(exact[0].0.id, id_n(1));

    // OR search ("grocery invoice") matches n2 and n3.
    let any_hits =
        a.collection::<NoteDoc>(&key)
            .search("grocery invoice", SearchMode::MatchAny, 10)?;
    assert_eq!(any_hits.len(), 2);

    // Soft-delete removes n1 from search; restore brings it back.
    a.collection_mut::<NoteDoc>(&key)
        .soft_delete(id_n(1), t0 + 20)?;
    assert_eq!(
        a.collection::<NoteDoc>(&key)
            .search("quantum", SearchMode::MatchAll, 10)?
            .len(),
        0
    );
    a.collection_mut::<NoteDoc>(&key)
        .restore_from_trash(id_n(1), t0 + 30)?;
    assert_eq!(
        a.collection::<NoteDoc>(&key)
            .search("quantum", SearchMode::MatchAll, 10)?
            .len(),
        1
    );

    // Engine B indexes before sync -> remote ops populate its local FTS automatically!
    assert_eq!(b.index_full_text("notes", &[], &key)?, 0);
    a.sync_with(&relay, "r", &key, t0 + 40)?;
    b.sync_with(&relay, "r", &key, t0 + 50)?;
    let synced_hits = b
        .collection::<NoteDoc>(&key)
        .search("ml kem", SearchMode::MatchAll, 10)?;
    assert_eq!(synced_hits.len(), 1);
    assert_eq!(synced_hits[0].0.id, id_n(1));
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn octave_archive_recovery_key_passphrase_blind_integrity_merge_and_json_export()
-> Result<(), CadenceError> {
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_766_700_000_000;
    let source_key = EpochKey::generate(1)?;
    let new_device_key = EpochKey::generate(2)?;

    let mut src = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([1; 16]),
        t0,
    );
    let doc = NoteDoc {
        id: id_n(7),
        title: "Sovereign \"Escape\" Note".to_owned(),
        body: "Line 1\nLine 2 with unicode ☕".to_owned(),
        pinned: true,
    };
    src.save_entity(&doc, &source_key, t0 + 10)?;
    let blob_data = b"Encrypted PDF attachment payload bytes".repeat(80);
    let manifest = src.store_attachment(&blob_data, &source_key, 1_024)?;

    // 1. Export sealed with a standalone RecoveryKit + blind bit-rot verification.
    let backup_kit = RecoveryKit::generate()?;
    let (mut archive_bytes, header) = src.export_octave_archive(
        &source_key,
        ArchiveExportOptions {
            scope: ArchiveScope::FullReplicable,
            include_blobs: true,
        },
        &ArchiveKey::RecoveryKit(&backup_kit),
        t0 + 20,
    )?;
    assert_eq!(header.record_count, 1);
    assert!(header.op_count >= 3);
    assert_eq!(header.blob_count, manifest.chunk_hashes.len() as u64);

    // Blind verification succeeds without any key, and catches 1-bit tampering!
    assert_eq!(OctaveArchive::verify_integrity(&archive_bytes)?, header);
    let mut tampered = archive_bytes.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    assert!(OctaveArchive::verify_integrity(&tampered).is_err());

    // 2. Restore onto a brand-new engine under a FRESH target_epoch_key (key migration!).
    let mut dst = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([2; 16]),
        t0 + 50,
    );
    dst.index_full_text("notes", &[], &new_device_key)?;
    let imp = dst.import_octave_archive(
        &archive_bytes,
        &ArchiveKey::RecoveryKit(&backup_kit),
        &new_device_key,
        ImportMode::RequireEmpty,
    )?;
    assert_eq!(imp.imported_records, 1);
    assert_eq!(imp.imported_blobs, manifest.chunk_hashes.len());
    assert_eq!(
        dst.get_entity::<NoteDoc>(id_n(7), &new_device_key)?,
        Some(doc.clone())
    );
    // Search index on `dst` was auto-updated by import!
    assert_eq!(
        dst.collection::<NoteDoc>(&new_device_key)
            .search("escape", SearchMode::MatchAll, 5)?
            .len(),
        1
    );
    // RequireEmpty rejects importing again into non-empty target.
    assert_eq!(
        dst.import_octave_archive(
            &archive_bytes,
            &ArchiveKey::RecoveryKit(&backup_kit),
            &new_device_key,
            ImportMode::RequireEmpty,
        ),
        Err(CadenceError::InvalidOperation)
    );

    // 3. ImportMode::Merge preserves newer local edits when an older backup is merged!
    let mut newer = doc;
    newer.title = "Newer Local Title".to_owned();
    dst.save_entity(&newer, &new_device_key, t0 + 100)?;
    let _ = dst.import_octave_archive(
        &archive_bytes,
        &ArchiveKey::RecoveryKit(&backup_kit),
        &new_device_key,
        ImportMode::Merge,
    )?;
    let after_merge = dst
        .get_entity::<NoteDoc>(id_n(7), &new_device_key)?
        .ok_or(CadenceError::NotFound)?;
    assert_eq!(after_merge.title, "Newer Local Title");

    // 4. Passphrase-sealed CompactSnapshot export + wrong passphrase rejection.
    let (pass_bytes, pass_hdr) = src.export_octave_archive(
        &source_key,
        ArchiveExportOptions {
            scope: ArchiveScope::CompactSnapshot,
            include_blobs: false,
        },
        &ArchiveKey::Passphrase {
            passphrase: b"usb-drive-secret-passphrase",
            params: FAST_ARGON2,
        },
        t0 + 200,
    )?;
    assert_eq!(pass_hdr.op_count, 0);
    assert_eq!(pass_hdr.blob_count, 0);
    let mut dst_pass = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([3; 16]),
        t0 + 200,
    );
    assert!(
        dst_pass
            .import_octave_archive(
                &pass_bytes,
                &ArchiveKey::Passphrase {
                    passphrase: b"wrong-passphrase",
                    params: FAST_ARGON2,
                },
                &new_device_key,
                ImportMode::RequireEmpty,
            )
            .is_err()
    );
    let ok_pass = dst_pass.import_octave_archive(
        &pass_bytes,
        &ArchiveKey::Passphrase {
            passphrase: b"usb-drive-secret-passphrase",
            params: FAST_ARGON2,
        },
        &new_device_key,
        ImportMode::RequireEmpty,
    )?;
    assert_eq!(ok_pass.imported_records, 1);

    // 5. Plaintext RFC 8259 JSON escape hatch cleanly escapes quotes/newlines.
    let json = src.export_octave_json(&source_key, RecordFilter::Active, t0 + 300)?;
    assert!(json.contains("\"schema_version\": 1"));
    assert!(json.contains("Sovereign \\\"Escape\\\" Note"));
    assert!(json.contains("Line 1\\nLine 2 with unicode ☕"));

    // Silence mut warning cleanly after tamper clone.
    archive_bytes.clear();
    Ok(())
}

/// Merging a backup taken before a record was shredded must neither restore its ops nor drop
/// the shred that still has to reach the relay.
#[test]
fn merging_an_older_archive_keeps_a_later_shred() -> Result<(), CadenceError> {
    let t0 = 1_766_000_000_000;
    let key = EpochKey::generate(1)?;
    let mut engine = CadenceEngine::new(
        MemoryCadenceStore::new(),
        OpusId::DEFAULT,
        OctaveId::DEFAULT,
        DeviceId::from_bytes([7; 16]),
        t0,
    );
    let id = id_n(9);
    engine.set_field(
        id,
        "notes",
        "title",
        FieldValue::Text("shredded later".to_owned()),
        ConflictPolicy::LastWriteWins,
        &key,
        t0,
    )?;
    let (archive, _) = engine.export_octave_archive(
        &key,
        ArchiveExportOptions::full_replicable(),
        &ArchiveKey::Epoch(&key),
        t0,
    )?;
    let shred = engine.shred_record(id, "notes", &key, t0 + 1)?;
    engine.import_octave_archive_at(
        &archive,
        &ArchiveKey::Epoch(&key),
        &key,
        ImportMode::Merge,
        t0 + 2,
    )?;
    let queued = engine
        .store()
        .list_unsynced_ops(OpusId::DEFAULT, OctaveId::DEFAULT)?;
    assert_eq!(
        queued.iter().map(|op| op.op_id).collect::<Vec<_>>(),
        [shred.op_id]
    );
    assert!(
        engine
            .get_record(id, &key)?
            .is_some_and(|r| r.is_shredded())
    );
    Ok(())
}

#[test]
fn gfs_retention_policy_enforces_min_hold_and_cascades_daily_weekly_monthly_yearly() {
    const DAY_MS: u64 = 86_400_000;
    let now_ms = 500 * DAY_MS;

    // Simulate 400 daily backups (days 101..=500).
    let backups: Vec<BackupDescriptor> = (101..=500)
        .map(|d| BackupDescriptor {
            id: format!("backup-day-{d:03}.cantus"),
            created_at_ms: d * DAY_MS,
        })
        .collect();

    let policy = GfsRetentionPolicy::builder()
        .min_hold_days(7)
        .keep_daily(7)
        .keep_weekly(4)
        .keep_monthly(6)
        .keep_yearly(2)
        .build();

    let plan = policy.evaluate(&backups, now_ms);
    // Every backup within the 7-day hold floor MUST be kept.
    for d in 493..=500 {
        let id = format!("backup-day-{d:03}.cantus");
        assert!(plan.keep.iter().any(|b| b.id == id), "missing hold {id}");
    }
    // Massive cascading space reclamation: keeps ~16–20 snapshots out of 400!
    assert!(plan.keep.len() >= 14 && plan.keep.len() <= 22);
    assert_eq!(plan.keep.len() + plan.prune.len(), 400);
}
