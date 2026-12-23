use super::*;
use crate::{Cantus, Credentials, DeviceId, Session, cantus_entity};

#[derive(Debug, PartialEq, Eq)]
struct Row {
    id: RecordId,
    priority: i64,
    done: bool,
}
cantus_entity! {Row,collection="rows",id=id {priority:i64,done:bool}}
fn row(n: u32) -> Row {
    Row {
        id: RecordId::from_bytes(u128::from(n).to_be_bytes()),
        priority: i64::from(n % 100),
        done: false,
    }
}
fn credentials() -> Result<Credentials, Error> {
    Credentials::new("local", "Synthetic!Tasks57")
}
fn config() -> crate::Config {
    Cantus::local("org.example.watch").device(DeviceId::from_bytes([1; 16]))
}

#[test]
#[ignore = "release-mode watch benchmark with 100k encrypted records"]
fn refresh_measurements() -> Result<(), Error> {
    use std::time::Instant;
    let (mut app, _kit) = config().create(credentials()?)?;
    let mut s = app.login(credentials()?)?;
    let mut previous = 0;
    for count in [1000_u32, 10_000, 100_000] {
        for n in previous + 1..=count {
            s.save(&row(n))?;
        }
        previous = count;
        let plan = s
            .query::<Row>()
            .where_eq("done", false)
            .order_by_desc("priority")
            .take(20)
            .into_watch_plan()?;
        let (initial, mut watch) = s.subscribe(plan)?;
        drop(initial);
        let mut times = vec![];
        for i in 0..21 {
            let mut first = row(1);
            first.priority = 1000 + i;
            s.save(&first)?;
            let start = Instant::now();
            let delta = s.poll(&mut watch)?;
            let elapsed = start.elapsed().as_micros();
            assert!(matches!(delta, Some(WatchUpdate::Delta { .. })));
            if i > 0 {
                times.push(elapsed);
            }
        }
        times.sort_unstable();
        let watches = s.watches.borrow();
        let state = &watches[0];
        assert_eq!(state.scanned, count as usize);
        println!(
            "rows={count} scanned={} p50_us={} p95_us={} retained_revision_bytes={} entry_bytes={} handle_bytes={}",
            state.scanned,
            times[9],
            times[18],
            state.page.capacity() * size_of::<Revision>(),
            size_of::<Entry>(),
            size_of::<Watch<Row>>()
        );
        watch.close();
    }
    Ok(())
}

use crate::{ConflictPolicy, FieldValue, Metric, OctaveId, OpusId, SyncAttempt};
use cantus_cadence::{
    ArchiveExportOptions, ArchiveKey, ArchiveScope, BlindRelayHub, CadenceEngine, CadenceError,
    EncryptedBlobChunk, EncryptedOpEnvelope, EncryptedPresenceFrame, ImportMode,
    MemoryCadenceStore, OpId, SyncTransport,
};

fn open<'s, 'a>(s: &'s Session<'a>) -> crate::Query<'s, 'a, Row> {
    s.query::<Row>()
        .where_eq("done", false)
        .order_by_desc("priority")
        .take(2)
}

#[derive(Default)]
struct View {
    generation: u64,
    rows: Vec<Row>,
}
impl View {
    fn apply(&mut self, update: WatchUpdate<Row>) {
        match update {
            WatchUpdate::Reset { generation, rows } => {
                self.generation = generation;
                self.rows = rows;
            }
            WatchUpdate::Delta {
                from,
                to,
                removed_ids,
                upserts,
                ordered_ids,
            } => {
                assert_eq!(self.generation, from);
                self.rows.retain(|r| {
                    !removed_ids.contains(&r.id) && !upserts.iter().any(|n| n.id == r.id)
                });
                self.rows.extend(upserts);
                self.rows
                    .sort_by_key(|r| ordered_ids.iter().position(|id| *id == r.id));
                assert_eq!(
                    self.rows.iter().map(|r| r.id).collect::<Vec<_>>(),
                    ordered_ids
                );
                self.generation = to;
            }
        }
    }
    fn check(&mut self, s: &mut Session<'_>, w: &mut Watch<Row>) -> Result<(), Error> {
        self.apply(s.poll(w)?.ok_or(Error::InvalidWatch)?);
        assert_eq!(self.rows, open(s).to_vec()?);
        assert!(s.poll(w)?.is_none());
        Ok(())
    }
}

#[test]
fn window_and_lifecycle() -> Result<(), Error> {
    let time = Rc::new(std::cell::Cell::new(1_800_000_000_000));
    let clock = time.clone();
    let cfg = config().with_clock(move || clock.get());
    let (mut app, _kit) = cfg.create(credentials()?)?;
    let mut s = app.login(credentials()?)?;
    for n in [101, 1, 2] {
        s.save(&row(n))?;
    }
    let (initial, mut w) = s.subscribe(open(&s).into_watch_plan()?)?;
    let mut view = View::default();
    view.apply(initial);
    assert_eq!(view.rows, vec![row(2), row(1)]);
    assert_eq!(view.rows, open(&s).to_vec()?);
    let mut r = row(101);
    for priority in 3..8 {
        r.priority = priority;
        s.save(&r)?;
    }
    view.check(&mut s, &mut w)?;
    assert_eq!(view.generation, 1);
    r.done = true;
    s.save(&r)?;
    view.check(&mut s, &mut w)?;
    s.soft_delete::<Row>(row(2).id)?;
    view.check(&mut s, &mut w)?;
    s.restore::<Row>(row(2).id)?;
    view.check(&mut s, &mut w)?;
    s.set_field(
        row(1).id,
        "rows",
        "priority",
        FieldValue::Int64(55),
        ConflictPolicy::LastWriteWins,
    )?;
    view.check(&mut s, &mut w)?;
    s.lock();
    let mut next = app.login(credentials()?)?;
    assert!(matches!(next.poll(&mut w), Err(Error::InvalidWatch)));
    for n in [0, 257] {
        let plan = next.query::<Row>().take(n).into_watch_plan()?;
        assert!(matches!(next.subscribe(plan), Err(Error::WatchLimit)));
    }
    let mut handles = vec![];
    for _ in 0..MAX_WATCHES {
        handles.push(next.subscribe(open(&next).into_watch_plan()?)?.1);
    }
    assert!(matches!(
        next.subscribe(open(&next).into_watch_plan()?),
        Err(Error::WatchLimit)
    ));
    handles.pop();
    let (_, mut handle) = next.subscribe(open(&next).into_watch_plan()?)?;
    handle.close();
    assert!(matches!(next.poll(&mut handle), Err(Error::InvalidWatch)));
    time.set(next.expires_at_ms());
    assert!(matches!(next.poll(&mut handles[0]), Err(Error::Expired)));
    assert!(handles[0].token.is_none());
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn external_changes_need_explicit_refresh() -> Result<(), Error> {
    let path = std::env::temp_dir().join(format!("{}.db", crate::new_record_id()?));
    {
        let cfg = config().sqlite(&path);
        let (mut app, _kit) = cfg.create(credentials()?)?;
        let mut s = app.login(credentials()?)?;
        let (_, mut w) = s.subscribe(open(&s).into_watch_plan()?)?;
        cfg.open()?.login(credentials()?)?.save(&row(1))?;
        assert!(s.poll(&mut w)?.is_none());
        assert!(matches!(s.refresh(&mut w)?,WatchUpdate::Reset{rows,..} if rows==vec![row(1)]));
    }
    std::fs::remove_file(path)?;
    Ok(())
}

struct FailedPull;
impl SyncTransport for FailedPull {
    fn push_ops(
        &self,
        _: OpusId,
        _: OctaveId,
        ops: &[EncryptedOpEnvelope],
    ) -> Result<Vec<(OpId, u64)>, CadenceError> {
        BlindRelayHub::new().push_ops(OpusId::DEFAULT, OctaveId::DEFAULT, ops)
    }
    fn purge_record_ops(
        &self,
        _: OpusId,
        _: OctaveId,
        _: RecordId,
        _: OpId,
    ) -> Result<usize, CadenceError> {
        Err(CadenceError::Transport("private".into()))
    }
    fn pull_ops(
        &self,
        _: OpusId,
        _: OctaveId,
        _: u64,
        _: usize,
    ) -> Result<Vec<EncryptedOpEnvelope>, CadenceError> {
        Err(CadenceError::Transport("private".into()))
    }
    fn broadcast_presence(&self, _: &EncryptedPresenceFrame) -> Result<(), CadenceError> {
        Err(CadenceError::InvalidOperation)
    }
    fn poll_presence(
        &self,
        _: OpusId,
        _: OctaveId,
        _: DeviceId,
    ) -> Result<Vec<EncryptedPresenceFrame>, CadenceError> {
        Err(CadenceError::InvalidOperation)
    }
    fn put_blob_chunk(&self, _: &EncryptedBlobChunk) -> Result<(), CadenceError> {
        Err(CadenceError::InvalidOperation)
    }
    fn fetch_blob_chunk(
        &self,
        _: OpusId,
        _: OctaveId,
        _: &[u8; 32],
    ) -> Result<Option<EncryptedBlobChunk>, CadenceError> {
        Err(CadenceError::InvalidOperation)
    }
}

#[test]
fn replica_reorder_import_and_shred() -> Result<(), Error> {
    let now = 1_800_000_000_000;
    let cfg = config().with_clock(move || now);
    let (mut app, _kit) = cfg.create(credentials()?)?;
    let mut s = app.login(credentials()?)?;
    assert_eq!(s.status()?.last_sync, Metric::Disabled);
    s.save(&row(1))?;
    s.save(&row(2))?;
    let (initial, mut w) = s.subscribe(open(&s).into_watch_plan()?)?;
    let mut view = View::default();
    view.apply(initial);
    let mut peer = CadenceEngine::new(
        MemoryCadenceStore::new(),
        OpusId::DEFAULT,
        OctaveId::DEFAULT,
        DeviceId::from_bytes([4; 16]),
        now,
    );
    let relay = BlindRelayHub::new();
    let mut changed = row(1);
    changed.priority = 9;
    peer.save_entity(&changed, &s.grant.key, now + 1)?;
    peer.sync_with(&relay, "peer", &s.grant.key, now + 2)?;
    let summary = read_engine!(s, engine, engine.generation());
    assert!(summary > 0);
    let sync = write_memory(&s, |engine| {
        engine.sync_with(&relay, "test", &s.grant.key, now + 3)
    })?;
    view.check(&mut s, &mut w)?;
    assert_eq!(view.rows[0], changed);
    assert_eq!(
        s.status()?.last_sync,
        Metric::Value(SyncAttempt::Completed(sync))
    );
    assert!(
        write_memory(&s, |engine| engine.sync_with(
            &FailedPull,
            "test",
            &s.grant.key,
            now + 4
        ))
        .is_err()
    );
    let status = s.status()?;
    assert_eq!(status.last_sync, Metric::Value(SyncAttempt::Failed));
    assert_eq!(status.pending_local, Metric::Unavailable);
    assert!(!format!("{status:?}").contains("private"));
    let kit = cantus_fermata::RecoveryKit::generate()?;
    let backup = ArchiveKey::RecoveryKit(&kit);
    peer.save_entity(&row(23), &s.grant.key, now + 5)?;
    let (bytes, _) = peer.export_octave_archive(
        &s.grant.key,
        ArchiveExportOptions {
            scope: ArchiveScope::FullReplicable,
            include_blobs: false,
        },
        &backup,
        now + 6,
    )?;
    write_memory(&s, |engine| {
        engine.import_octave_archive_at(&bytes, &backup, &s.grant.key, ImportMode::Merge, now + 7)
    })?;
    view.check(&mut s, &mut w)?;
    write_memory(&s, |engine| {
        engine.shred_record(row(23).id, "rows", &s.grant.key, now + 8)
    })?;
    view.check(&mut s, &mut w)?;
    assert_eq!(s.status()?.pending_purges, Metric::Value(0));
    assert!(
        write_memory(&s, |engine| engine.sync_with(
            &FailedPull,
            "test",
            &s.grant.key,
            now + 9
        ))
        .is_err()
    );
    assert_eq!(s.status()?.pending_purges, Metric::Value(1));
    Ok(())
}

fn write_memory<R>(
    s: &Session<'_>,
    f: impl FnOnce(&mut CadenceEngine<MemoryCadenceStore>) -> R,
) -> R {
    match &s.records {
        crate::data::Records::Memory(e) => f(&mut e.borrow_mut()),
        #[cfg(feature = "sqlite")]
        crate::data::Records::Sqlite(_) => unreachable!(),
    }
}

#[test]
fn quarantine_retry_and_declarative_plans() -> Result<(), Error> {
    let now = 1_800_000_000_000;
    let (mut app, _kit) = config().with_clock(move || now).create(credentials()?)?;
    let mut s = app.login(credentials()?)?;
    let (_, mut watch) = s.subscribe(open(&s).into_watch_plan()?)?;
    let future = now + 3_600_000;
    let relay = BlindRelayHub::new();
    let mut peer = CadenceEngine::new(
        MemoryCadenceStore::new(),
        OpusId::DEFAULT,
        OctaveId::DEFAULT,
        DeviceId::from_bytes([4; 16]),
        future,
    );
    assert!(matches!(
        peer.query("rows", &s.grant.key)
            .where_fn(|_| true)
            .into_watch_plan(),
        Err(CadenceError::UnsupportedWatchPredicate)
    ));
    assert!(matches!(
        peer.collection::<Row>(&s.grant.key)
            .query()
            .where_entity(|_| true)
            .into_watch_plan(),
        Err(CadenceError::UnsupportedWatchPredicate)
    ));
    let plan = peer
        .collection::<Row>(&s.grant.key)
        .query()
        .where_eq("done", false)
        .order_by_desc("priority")
        .take(2)
        .into_watch_plan()?;
    peer.save_entity(&row(5), &s.grant.key, future)?;
    assert_eq!(plan.execute(&peer, &s.grant.key, |_| true)?.0.len(), 1);
    peer.sync_with(&relay, "peer", &s.grant.key, future + 1)?;
    let sync = write_memory(&s, |e| e.sync_with(&relay, "peer", &s.grant.key, now))?;
    assert!(sync.quarantined_ops > 0);
    assert_eq!(s.status()?.quarantine, Metric::Value(sync.quarantined_ops));
    assert!(s.poll(&mut watch)?.is_none());
    write_memory(&s, |e| e.retry_quarantined_ops(&s.grant.key, future + 2))?;
    assert_eq!(s.status()?.quarantine, Metric::Value(0));
    assert_eq!(
        s.status()?.last_sync,
        Metric::Value(SyncAttempt::Completed(sync))
    );
    View::default().check(&mut s, &mut watch)?;
    Ok(())
}
