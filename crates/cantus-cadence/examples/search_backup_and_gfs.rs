//! Minimal one-shot example: Device-local full-text search, Signal-style Recovery-Key encrypted
//! `.cantus` `OctaveArchive` backup/restore with blind `BLAKE3` bit-rot verification, open RFC 8259
//! plaintext JSON export, and cascading `GfsRetentionPolicy`.
//!
//! Run with:
//! `cargo run -p cantus-cadence --example search_backup_and_gfs`

use cantus_cadence::{
    ArchiveExportOptions, ArchiveKey, ArchiveScope, BackupDescriptor, CadenceEngine, CadenceError,
    DeviceId, GfsRetentionPolicy, ImportMode, MemoryCadenceStore, OctaveArchive, OctaveId, OpusId,
    RecordFilter, RecordId, SearchMode, cantus_entity,
};
use cantus_fermata::{EpochKey, RecoveryKit};

#[derive(Debug, Clone)]
struct KnowledgeNote {
    id: RecordId,
    title: String,
    body: String,
}

cantus_entity! {
    KnowledgeNote, collection = "notes", id = id {
        title: String,
        body: String [collab],
    }
}

fn main() -> Result<(), CadenceError> {
    const DAY_MS: u64 = 86_400_000;
    let t0 = 200 * DAY_MS;
    let source_key = EpochKey::generate(1)?;

    let mut engine = CadenceEngine::new(
        MemoryCadenceStore::new(),
        OpusId::DEFAULT,
        OctaveId::DEFAULT,
        DeviceId::from_bytes([1; 16]),
        t0,
    );
    engine.index_full_text("notes", &[], &source_key)?;

    let mut uow = engine.begin_unit_of_work(&source_key, t0 + 10);
    uow.save(&KnowledgeNote {
        id: RecordId::from_bytes([1; 16]),
        title: "Sovereign Backup Runbook".to_owned(),
        body: "Store the checksummed recovery key offline in a fireproof safe.".to_owned(),
    })
    .save(&KnowledgeNote {
        id: RecordId::from_bytes([2; 16]),
        title: "Home Network Inventory".to_owned(),
        body: "NAS drive runs nightly blind BLAKE3 integrity scrubs.".to_owned(),
    });
    uow.save_changes()?;

    // 1. Instant client-side prefix full-text search.
    let hits = engine.collection::<KnowledgeNote>(&source_key).search(
        "sovereign recov",
        SearchMode::MatchAll,
        5,
    )?;
    println!(
        "Full-text search hit: {:?} (score={})",
        hits[0].0.title, hits[0].1.score
    );

    // 2. Seal framed `.cantus` archive under an independent Signal-style RecoveryKit.
    let backup_kit = RecoveryKit::generate()?;
    let (archive, header) = engine.export_octave_archive(
        &source_key,
        ArchiveExportOptions {
            scope: ArchiveScope::FullReplicable,
            include_blobs: true,
        },
        &ArchiveKey::RecoveryKit(&backup_kit),
        t0 + 20,
    )?;
    let verified = OctaveArchive::verify_integrity(&archive)?;
    println!(
        "Exported {} bytes ({} records, {} ops); blind BLAKE3 scrub verified.",
        archive.len(),
        verified.record_count,
        header.op_count
    );

    // 3. Restore into a fresh engine under a brand-new key (zero-downtime key migration).
    let fresh_key = EpochKey::generate(2)?;
    let mut restored = CadenceEngine::new(
        MemoryCadenceStore::new(),
        OpusId::DEFAULT,
        OctaveId::DEFAULT,
        DeviceId::from_bytes([2; 16]),
        t0 + 30,
    );
    let summary = restored.import_octave_archive(
        &archive,
        &ArchiveKey::RecoveryKit(&backup_kit),
        &fresh_key,
        ImportMode::RequireEmpty,
    )?;
    println!(
        "Restored {} records onto fresh engine under rotated key.",
        summary.imported_records
    );

    // 4. Open RFC 8259 JSON escape hatch + GFS cascading backup retention plan.
    let json = restored.export_octave_json(&fresh_key, RecordFilter::Active, t0 + 40)?;
    println!("Plaintext JSON escape hatch: {} bytes.", json.len());

    let snapshots: Vec<BackupDescriptor> = (1..=180)
        .map(|d| BackupDescriptor {
            id: format!("octave-day-{d:03}.cantus"),
            created_at_ms: d * DAY_MS,
        })
        .collect();
    let plan = GfsRetentionPolicy::builder()
        .min_hold_days(7)
        .keep_daily(7)
        .keep_weekly(4)
        .keep_monthly(6)
        .keep_yearly(1)
        .build()
        .evaluate(&snapshots, 180 * DAY_MS);
    println!(
        "GFS retention over 180 daily archives -> keep {}, prune {}.",
        plan.keep.len(),
        plan.prune.len()
    );
    Ok(())
}
