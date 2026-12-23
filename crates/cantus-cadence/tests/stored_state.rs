//! Local edits against what the database already holds: later timestamps, other processes and
//! permanent deletion.
#![cfg(feature = "sqlite")]

use std::path::{Path, PathBuf};

use cantus_cadence::{
    BlindRelayHub, CadenceEngine, CadenceError, CadenceStore, ConflictPolicy, DeviceId,
    EncryptedBlobChunk, FieldValue, OctaveId, OpusId, QuarantinedOpEnvelope, RecordFilter,
    RecordId, SqliteCadenceStore, SyncTransport, cantus_entity,
};
use cantus_fermata::{EpochKey, PaddingProfile};

type Engine = CadenceEngine<SqliteCadenceStore>;
const NOW: u64 = 1_767_000_000_000;
const DAY: u64 = 86_400_000;
const REC: RecordId = RecordId::from_bytes([7; 16]);

struct Item {
    id: RecordId,
    name: String,
    body: String,
}
cantus_entity! {
    Item, collection = "items", id = id {
        name: String,
        body: String [collab],
    }
}

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
impl Dir {
    fn new(name: &str) -> Result<Self, CadenceError> {
        let path = std::env::temp_dir().join(format!("cadence-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).map_err(|e| CadenceError::Storage(e.to_string()))?;
        Ok(Self(path))
    }
    fn db(&self) -> PathBuf {
        self.0.join("db.sqlite")
    }
}

fn open(path: &Path, device: u8, now: u64) -> Result<Engine, CadenceError> {
    Ok(CadenceEngine::new(
        SqliteCadenceStore::open_file(path)?,
        OpusId::DEFAULT,
        OctaveId::DEFAULT,
        DeviceId::from_bytes([device; 16]),
        now,
    ))
}

fn set(
    e: &mut Engine,
    field: &str,
    text: &str,
    key: &EpochKey,
    now: u64,
) -> Result<(), CadenceError> {
    let value = FieldValue::Text(text.into());
    e.set_field(
        REC,
        "items",
        field,
        value,
        ConflictPolicy::LastWriteWins,
        key,
        now,
    )
    .map(drop)
}

fn text(e: &Engine, field: &str, key: &EpochKey) -> Result<String, CadenceError> {
    match e
        .get_record(REC, key)?
        .and_then(|r| r.fields.get(field).map(|c| c.value.clone()))
    {
        Some(FieldValue::Text(t)) => Ok(t),
        Some(FieldValue::CollaborativeText(t)) => Ok(t.render_string()),
        _ => Err(CadenceError::NotFound),
    }
}

#[test]
fn an_edit_after_a_restart_beats_a_stored_value_from_a_fast_clock() -> Result<(), CadenceError> {
    let dir = Dir::new("clock")?;
    let key = EpochKey::generate(1)?;
    let mut fast = open(&dir.db(), 1, NOW + DAY)?;
    set(&mut fast, "name", "old", &key, NOW + DAY)?;
    fast.insert_text(REC, "items", "body", 0, "ac", &key, NOW + DAY)?;
    drop(fast);

    // The clock was corrected before the next start.
    let mut e = open(&dir.db(), 1, NOW)?;
    set(&mut e, "name", "new", &key, NOW)?;
    assert_eq!(text(&e, "name", &key)?, "new");
    e.insert_text(REC, "items", "body", 1, "b", &key, NOW)?;
    assert_eq!(text(&e, "body", &key)?, "abc");
    let mut item: Item = e.get_entity(REC, &key)?.ok_or(CadenceError::NotFound)?;
    item.name = "newer".into();
    item.body = "abcd".into();
    e.save_entity(&item, &key, NOW)?;
    assert_eq!(text(&e, "name", &key)?, "newer");
    assert_eq!(text(&e, "body", &key)?, "abcd");

    let trashed = |e: &Engine| {
        e.query_records(None, RecordFilter::Trashed, &key)
            .map(|r| r.len())
    };
    e.soft_delete(REC, "items", &key, NOW)?;
    assert_eq!(trashed(&e)?, 1);
    drop(e);
    let mut e = open(&dir.db(), 1, NOW)?;
    e.begin_unit_of_work(&key, NOW)
        .restore_from_trash(REC, "items")
        .save_changes()?;
    assert_eq!(trashed(&e)?, 0);

    // One record from the future must not date every other edit there too, or peers would hold
    // those back until their clocks catch up.
    let other = RecordId::from_bytes([8; 16]);
    let env = e.soft_delete(other, "items", &key, NOW)?;
    assert!(env.hlc.physical_ms < NOW + DAY);
    Ok(())
}

/// Repeats an edit that lost a race, as an app would.
fn retry(mut edit: impl FnMut() -> Result<(), CadenceError>) -> Result<(), CadenceError> {
    loop {
        match edit() {
            Err(CadenceError::StaleRevision) => {}
            done => return done,
        }
    }
}

#[test]
fn two_processes_editing_one_record_keep_every_edit() -> Result<(), CadenceError> {
    let dir = Dir::new("race")?;
    let key = EpochKey::generate(1)?;
    drop(open(&dir.db(), 1, NOW)?);
    let start = std::sync::Barrier::new(3);
    let edit = |device: u8| -> Result<(), CadenceError> {
        let mut e = open(&dir.db(), device, NOW)?;
        start.wait();
        for n in 0..40u64 {
            let field = format!("f{device}-{n}");
            retry(|| {
                if device == 3 {
                    e.begin_unit_of_work(&key, NOW + n)
                        .set_field(
                            REC,
                            "items",
                            &field,
                            field.clone(),
                            ConflictPolicy::LastWriteWins,
                        )
                        .save_changes()
                        .map(drop)
                } else {
                    set(&mut e, &field, &field, &key, NOW + n)
                }
            })?;
        }
        Ok(())
    };
    std::thread::scope(|s| {
        let workers: Vec<_> = (1..=3u8).map(|d| s.spawn(move || edit(d))).collect();
        workers.into_iter().try_for_each(|w| {
            w.join()
                .unwrap_or_else(|_| Err(CadenceError::Storage("worker panicked".into())))
        })
    })?;
    let e = open(&dir.db(), 9, NOW)?;
    let record = e.get_record(REC, &key)?.ok_or(CadenceError::NotFound)?;
    assert_eq!(record.fields.len(), 120);
    Ok(())
}

#[test]
fn an_edit_in_progress_cannot_bring_back_a_shredded_record() -> Result<(), CadenceError> {
    let key = EpochKey::generate(1)?;
    for round in 0..5 {
        let dir = Dir::new(&format!("shred{round}"))?;
        let mut a = open(&dir.db(), 1, NOW)?;
        set(&mut a, "name", "secret", &key, NOW)?;
        let start = std::sync::Barrier::new(2);
        let outcome = std::thread::scope(|s| {
            let editor = s.spawn(|| {
                start.wait();
                (0..5_000u64)
                    .find_map(|n| retry(|| set(&mut a, "name", "again", &key, NOW + n)).err())
            });
            let shredder = s.spawn(|| -> Result<(), CadenceError> {
                let mut b = open(&dir.db(), 2, NOW)?;
                start.wait();
                std::thread::sleep(std::time::Duration::from_millis(10));
                retry(|| b.shred_record(REC, "items", &key, NOW + 1).map(drop))
            });
            shredder
                .join()
                .unwrap_or_else(|_| Err(CadenceError::Storage("worker panicked".into())))?;
            editor
                .join()
                .map_err(|_| CadenceError::Storage("worker panicked".into()))
        })?;
        assert_eq!(outcome, Some(CadenceError::RecordShredded));
        let e = open(&dir.db(), 9, NOW)?;
        let row = e.store().get_record_snapshot(REC)?;
        assert!(row.is_some_and(|r| r.shredded));
        assert_eq!(e.store().list_record_ops(REC)?.len(), 1);
    }
    Ok(())
}

#[test]
fn nothing_can_be_written_to_a_shredded_record() -> Result<(), CadenceError> {
    let dir = Dir::new("shredded")?;
    let key = EpochKey::generate(1)?;
    let mut e = open(&dir.db(), 1, NOW)?;
    set(&mut e, "name", "x", &key, NOW)?;
    e.shred_record(REC, "items", &key, NOW)?;
    let shredded = Err(CadenceError::RecordShredded);
    assert_eq!(set(&mut e, "name", "secret", &key, NOW), shredded);
    assert_eq!(
        e.insert_text(REC, "items", "body", 0, "s", &key, NOW)
            .map(drop),
        shredded
    );
    assert_eq!(
        e.delete_text(REC, "items", "body", 0, 1, &key, NOW)
            .map(drop),
        shredded
    );
    assert_eq!(e.soft_delete(REC, "items", &key, NOW).map(drop), shredded);
    assert_eq!(
        e.restore_from_trash(REC, "items", &key, NOW).map(drop),
        shredded
    );
    let batch = e
        .begin_unit_of_work(&key, NOW)
        .soft_delete(REC, "items")
        .save_changes();
    assert_eq!(batch.map(drop), shredded);
    assert_eq!(e.store().list_record_ops(REC)?.len(), 1);
    e.shred_record(REC, "items", &key, NOW)?;
    Ok(())
}

#[test]
fn shredding_clears_the_old_ciphertext_from_every_database_file() -> Result<(), CadenceError> {
    let dir = Dir::new("wal")?;
    let key = EpochKey::generate(1)?;
    let mut e = open(&dir.db(), 1, NOW)?;
    set(&mut e, "name", "secret", &key, NOW)?;
    let row = e
        .store()
        .get_record_snapshot(REC)?
        .ok_or(CadenceError::NotFound)?;
    let ops = e.store().list_record_ops(REC)?;
    let needles = [
        &row.fermata_snapshot[row.fermata_snapshot.len() - 32..],
        &ops[0].fermata_envelope[ops[0].fermata_envelope.len() - 32..],
    ];
    let found = || -> Result<bool, CadenceError> {
        let mut hit = false;
        for file in std::fs::read_dir(&dir.0).map_err(|e| CadenceError::Storage(e.to_string()))? {
            let path = file
                .map_err(|e| CadenceError::Storage(e.to_string()))?
                .path();
            // The shared-memory index holds no content and stays locked on Windows.
            if path.extension().is_some_and(|x| x == "sqlite-shm") {
                continue;
            }
            let bytes = std::fs::read(path).map_err(|e| CadenceError::Storage(e.to_string()))?;
            hit |= needles.iter().any(|n| bytes.windows(32).any(|w| w == *n));
        }
        Ok(hit)
    };
    assert!(found()?);
    // Another program that is reading delays the clean-up, and doesn't make the shred wait.
    let reader = SqliteCadenceStore::open_file(dir.db())?.shared_connection();
    let reader = reader
        .lock()
        .map_err(|_| CadenceError::Storage("lock".into()))?;
    let sql = |text: &str| {
        reader
            .execute_batch(text)
            .map_err(|e| CadenceError::Storage(e.to_string()))
    };
    sql("BEGIN; SELECT * FROM cadence_records;")?;
    let start = std::time::Instant::now();
    e.shred_record(REC, "items", &key, NOW)?;
    assert!(start.elapsed() < std::time::Duration::from_secs(3));
    assert!(found()?);
    sql("COMMIT;")?;
    // The next write finishes it, on any record.
    let (id, value) = (RecordId::from_bytes([8; 16]), FieldValue::Bool(true));
    let policy = ConflictPolicy::LastWriteWins;
    e.set_field(id, "items", "done", value, policy, &key, NOW)?;
    assert!(!found()?);
    Ok(())
}

#[test]
fn one_bad_chunk_from_a_relay_does_not_break_an_attachment() -> Result<(), CadenceError> {
    let dir = Dir::new("blob")?;
    let key = EpochKey::generate(1)?;
    let hub = BlindRelayHub::new();
    let (opus, octave) = (OpusId::DEFAULT, OctaveId::DEFAULT);
    let sender = open(&dir.0.join("a.sqlite"), 1, NOW)?;
    let mut manifest = sender.store_attachment(b"photo", &key, 1024)?;
    let hash = manifest.chunk_hashes[0];
    let bad = EncryptedBlobChunk {
        chunk_hash: hash,
        opus_id: opus,
        octave_id: octave,
        fermata_envelope: vec![0; 64],
    };
    // A peer cannot take the place of a chunk that isn't uploaded yet.
    assert!(hub.put_blob_chunk(&bad).is_err());
    sender.push_attachment_chunks(&hub, &manifest)?;
    let good = hub
        .fetch_blob_chunk(opus, octave, &hash)?
        .ok_or(CadenceError::NotFound)?;

    let reader = open(&dir.0.join("b.sqlite"), 2, NOW)?;
    hub.replace_blob_chunk_for_test(opus, octave, hash, bad)?;
    assert!(reader.load_attachment(Some(&hub), &manifest, &key).is_err());
    hub.replace_blob_chunk_for_test(opus, octave, hash, good)?;
    assert_eq!(
        reader.load_attachment(Some(&hub), &manifest, &key)?,
        b"photo"
    );

    // A manifest is written by another device. Its length must not size an allocation.
    manifest.total_len = 1 << 62;
    assert_eq!(
        reader.load_attachment(Some(&hub), &manifest, &key),
        Err(CadenceError::BlobIntegrityFailed)
    );
    Ok(())
}

#[test]
fn a_genuine_held_op_replaces_junk_that_copied_its_id() -> Result<(), CadenceError> {
    use cantus_cadence::{MemoryCadenceStore, SyncOp, SyncOpKind};
    let key = EpochKey::generate(1)?;
    let genuine = SyncOp {
        opus_id: OpusId::DEFAULT,
        octave_id: OctaveId::DEFAULT,
        record_id: REC,
        collection: "items".into(),
        hlc: cantus_tonic::Hlc::new(NOW, DeviceId::from_bytes([1; 16])),
        kind: SyncOpKind::SoftDelete,
    }
    .seal(&key, PaddingProfile::Bucket256)?;
    let held = |junk: bool| {
        let mut envelope = genuine.clone();
        if junk {
            envelope.fermata_envelope = vec![0; 64];
        }
        QuarantinedOpEnvelope {
            envelope,
            reason: String::new(),
            quarantined_at_ms: NOW,
            evictable: junk,
        }
    };
    let dir = Dir::new("quarantine")?;
    let sqlite = SqliteCadenceStore::open_file(dir.db())?;
    let memory = MemoryCadenceStore::default();
    let check = |store: &dyn CadenceStore| -> Result<(), CadenceError> {
        // The last junk copy must not push the genuine one out again.
        for junk in [true, false, true] {
            assert!(store.save_quarantined_op(&held(junk))?);
        }
        let all = store.list_quarantined_ops(OpusId::DEFAULT, OctaveId::DEFAULT)?;
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].envelope, genuine);
        assert!(!all[0].evictable);
        Ok(())
    };
    check(&sqlite)?;
    check(&memory)
}

/// A shred wins whatever its date, so it must not wait on other devices for a stored future time.
#[test]
fn a_shred_after_a_clock_error_reaches_other_devices_at_once() -> Result<(), CadenceError> {
    let dir = Dir::new("shred-date")?;
    let key = EpochKey::generate(1)?;
    let hub = BlindRelayHub::new();
    let mut b = open(&dir.0.join("b.sqlite"), 2, NOW)?;
    for case in 0..4u8 {
        let (in_batch, restart) = (case & 1 == 1, case & 2 == 2);
        let path = dir.0.join(format!("a{case}.sqlite"));
        let id = RecordId::from_bytes([case; 16]);
        let edit = |e: &mut Engine, now: u64| {
            let (value, policy) = (FieldValue::Bool(true), ConflictPolicy::LastWriteWins);
            e.set_field(id, "items", "done", value, policy, &key, now)
        };
        let mut a = open(&path, 1, NOW)?;
        edit(&mut a, NOW)?;
        a.sync_with(&hub, "hub", &key, NOW)?;
        b.sync_with(&hub, "hub", &key, NOW)?;
        assert!(b.get_record(id, &key)?.is_some_and(|r| !r.is_shredded()));
        edit(&mut a, NOW + 30 * DAY)?;
        if restart {
            drop(a);
            a = open(&path, 1, NOW)?;
        }
        if in_batch {
            a.begin_unit_of_work(&key, NOW)
                .shred_record(id, "items")
                .save_changes()?;
        } else {
            a.shred_record(id, "items", &key, NOW)?;
        }
        a.sync_with(&hub, "hub", &key, NOW)?;
        b.sync_with(&hub, "hub", &key, NOW)?;
        assert!(b.get_record(id, &key)?.is_some_and(|r| r.is_shredded()));
    }
    Ok(())
}

#[test]
fn only_a_record_still_in_the_trash_is_shredded_from_it() -> Result<(), CadenceError> {
    let dir = Dir::new("trash")?;
    let key = EpochKey::generate(1)?;
    let mut mine = open(&dir.db(), 1, NOW)?;
    let mut other = open(&dir.db(), 2, NOW)?;
    set(&mut mine, "name", "kept", &key, NOW)?;
    mine.soft_delete(REC, "items", &key, NOW)?;
    let mut batch = mine.begin_unit_of_work(&key, NOW);
    batch.shred_trashed_record(REC, "items", None);
    other.restore_from_trash(REC, "items", &key, NOW)?;
    assert_eq!(batch.save_changes()?.affected_records, 0);
    assert_eq!(text(&other, "name", &key)?, "kept");
    // It went back to the trash after the cutoff that listed it.
    mine.soft_delete(REC, "items", &key, NOW + DAY)?;
    let mut batch = mine.begin_unit_of_work(&key, NOW + DAY);
    batch.shred_trashed_record(REC, "items", Some(NOW));
    assert_eq!(batch.save_changes()?.affected_records, 0);
    assert_eq!(mine.empty_trash(None, None, &key, NOW)?, 1);
    assert_eq!(mine.empty_trash(None, None, &key, NOW)?, 0);
    Ok(())
}
