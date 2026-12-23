use super::*;
use crate::{Cantus, Config, DeviceId, OctaveId, OpusId, cantus_entity};
use cantus_cadence::CadenceStore;
use cantus_fermata::SigningKeyPair;
use cantus_score::{AuditSink, ScoreError, SignedAuditEntry};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
};

type Test = Result<(), Box<dyn std::error::Error>>;
const NOW: u64 = 1_800_000_000_000;
const A: RecordId = RecordId::from_bytes([1; 16]);
const B: RecordId = RecordId::from_bytes([2; 16]);
const C: RecordId = RecordId::from_bytes([3; 16]);
const OTHER: UserId = UserId::from_bytes([7; 16]);

struct Item {
    id: RecordId,
    owner: UserId,
    priority: i64,
}
cantus_entity! {Item,collection="items",id=id {owner:UserId, priority:i64}}
fn item(id: RecordId, owner: UserId) -> Item {
    Item {
        id,
        owner,
        priority: i64::from(id.as_bytes()[0]),
    }
}
fn credentials() -> Result<Credentials, Error> {
    Credentials::new("alice", "Synthetic!Typed73")
}

#[derive(Default)]
struct Sink {
    #[cfg(feature = "sqlite")]
    ledger: Option<std::path::PathBuf>,
    down: AtomicBool,
    lost_ack: AtomicBool,
    ids: Mutex<Vec<String>>,
}
impl AuditSink for Sink {
    fn acknowledges_delivery(&self) -> bool {
        true
    }

    fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), ScoreError> {
        if self.down.load(SeqCst) {
            return Err(ScoreError::Storage("offline".into()));
        }
        let event = entry.open_event(None)?;
        if event.action == "cantus.commit" {
            #[cfg(feature = "sqlite")]
            if let Some(path) = &self.ledger {
                let db =
                    rusqlite::Connection::open(path).map_err(|_| ScoreError::InvalidEncoding)?;
                db.execute(
                    "INSERT INTO accepted(event_id,attempts) VALUES (?1,1)
                    ON CONFLICT(event_id) DO UPDATE SET attempts=attempts+1",
                    [&event.attributes["event_id"]],
                )
                .map_err(|_| ScoreError::InvalidEncoding)?;
            }
            self.ids
                .lock()
                .map_err(|_| ScoreError::InvalidEncoding)?
                .push(event.attributes["event_id"].clone());
            if self.lost_ack.swap(false, SeqCst) {
                return Err(ScoreError::Storage("lost acknowledgement".into()));
            }
        }
        Ok(())
    }
}
fn logger(sink: &Arc<Sink>) -> Result<ScoreLogger, Box<dyn std::error::Error>> {
    Ok(ScoreLogger::builder(
        OpusId::DEFAULT,
        OctaveId::DEFAULT,
        SigningKeyPair::generate()?,
    )
    .allow_plaintext_opt_in()
    .write_to(sink.clone())
    .build()?)
}
fn policy(revision: u64) -> Result<Policy, Box<dyn std::error::Error>> {
    let mut engine = PolicyEngine::new();
    engine.add_policy(
        PolicyStatement::allow("operations")
            .actions(&["workspace:status", "workspace:audit:deliver"]),
    )?;
    engine.add_policy(
        PolicyStatement::allow("own")
            .actions(&["items:*"])
            .when(Condition::ResourceOwnerIsPrincipal),
    )?;
    Ok(Policy {
        namespace: "org.test".into(),
        opus: OpusId::DEFAULT,
        octave: OctaveId::DEFAULT,
        revision,
        refreshed_ms: NOW,
        expires_ms: NOW + 100_000,
        engine,
    })
}
fn count_ops(s: &GovernedSession<'_>, id: RecordId) -> Result<usize, Error> {
    Ok(with_engine!(s, e, e.borrow().store().list_record_ops(id))?.len())
}

fn check_access(
    session: &mut GovernedSession<'_>,
    user: UserId,
    down: &Sink,
    source: &PolicySource,
) -> Test {
    let visible = session
        .query::<Item>()
        .order_by_desc("priority")
        .page(0, 1)?;
    assert_eq!(visible[0].id, A);
    assert_eq!(session.query::<Item>().count()?, 1);
    assert_eq!(session.query::<Item>().page(1, 1)?.len(), 0);
    assert!(session.find::<Item>(B)?.is_none());
    let ops = count_ops(session, A)?;
    down.down.store(true, SeqCst);
    let (_, mut watch) = session.subscribe(
        session
            .query::<Item>()
            .order_by_desc("priority")
            .take(1)
            .into_watch_plan()?,
    )?;
    let mixed = session.transaction(|tx| {
        tx.soft_delete::<Item>(A)?;
        tx.save(&item(B, user))
    });
    assert!(matches!(mixed, Err(Error::Denied)));
    assert!(session.attempt_failed());
    assert!(session.poll(&mut watch)?.is_none());
    down.down.store(false, SeqCst);
    assert!(matches!(session.save(&item(A, OTHER)), Err(Error::Denied)));
    let mut replacement = policy(2)?;
    replacement
        .engine
        .add_policy(PolicyStatement::deny("freeze-trash").actions(&["items:trash"]))?;
    let stale = session.transaction(|tx| {
        tx.soft_delete::<Item>(A)?;
        source.refresh(replacement)
    });
    assert!(matches!(stale, Err(Error::StaleRevision)));
    assert!(
        matches!(session.poll(&mut watch)?,Some(crate::WatchUpdate::Reset{rows,..}) if rows.len()==1 && rows[0].id==A)
    );
    assert!(matches!(session.soft_delete::<Item>(A), Err(Error::Denied)));
    source.refresh(policy(3)?)?;
    assert!(session.find::<Item>(A)?.is_some());
    assert_eq!(count_ops(session, A)?, ops);
    assert_eq!(session.backlog()?.remaining, 0);
    Ok(())
}

fn exercise(config: Config) -> Test {
    let time = Rc::new(Cell::new(NOW));
    let clock = time.clone();
    let cfg = config.with_clock(move || clock.get());
    let (mut app, _kit) = cfg.create(credentials()?)?;
    let mut seed = app.login(credentials()?)?;
    let user = seed.user_id()?;
    seed.save(&item(A, user))?;
    seed.save(&item(B, OTHER))?;
    seed.lock();

    let source = PolicySource::default();
    let one = Arc::new(Sink::default());
    let two = Arc::new(Sink::default());
    let rules = Governance::new(source.clone())
        .offline_valid_for(500)
        .capacity(4)
        .destination(11, logger(&one)?)?
        .destination(22, logger(&two)?)?;
    assert!(matches!(
        app.login_governed(credentials()?, rules.clone()),
        Err(Error::PolicyUnavailable)
    ));
    source.refresh(policy(1)?)?;
    let notifications = Arc::new(AtomicUsize::new(0));
    let counter = notifications.clone();
    let mut s = app.login_governed(credentials()?, rules.clone())?;
    with_engine!(
        s,
        e,
        e.borrow_mut().on_change(move |_| {
            counter.fetch_add(1, SeqCst);
        })
    );
    check_access(&mut s, user, &one, &source)?;
    assert_eq!(s.profile(), crate::SessionProfile::Governed);
    let noop = s.save(&item(A, user))?;
    assert_eq!(noop.audit, AuditStatus::NoChange);
    assert_eq!(noop.affected_ids, []);
    assert_eq!(s.backlog()?.remaining, 0);
    assert_eq!(notifications.load(SeqCst), 0);
    let first = s.transaction(|tx| {
        tx.save(&item(C, user))?;
        tx.soft_delete::<Item>(A)
    })?;
    assert_eq!(first.audit, AuditStatus::Pending);
    assert_eq!(first.affected_ids, [A, C]);
    assert_eq!(s.query::<Item>().only_trashed().count()?, 1);
    let second = s.restore::<Item>(A)?;
    let ops = count_ops(&s, C)?;
    assert!(matches!(s.soft_delete::<Item>(C), Err(Error::OutboxFull)));
    assert_eq!(count_ops(&s, C)?, ops);
    assert_eq!(notifications.load(SeqCst), 3);
    time.set(NOW + 10);
    assert_eq!(s.backlog()?.oldest_pending_age, Some(10));
    s.lock();
    drop(app);

    let mut reopened = cfg.open()?;
    let mut s = reopened.login_governed(credentials()?, rules)?;
    assert_eq!(s.backlog()?.remaining, 4);
    assert_eq!(count_ops(&s, C)?, ops);
    two.lost_ack.store(true, SeqCst);
    let partial = s.flush_audit(4)?;
    assert_eq!(
        (partial.delivered, partial.failed, partial.remaining),
        (2, 1, 2)
    );
    let first_id = first.transaction_id;
    let ids = [first, second].map(|r| RecordId::from_bytes(r.transaction_id).to_string());
    assert_eq!(*one.ids.lock().map_err(|_| "lock")?, ids);
    assert_eq!(s.retry_audit(first_id)?.remaining, 1);
    assert_eq!(s.retry_audit(first_id)?.delivered, 0);
    assert_eq!(s.flush_audit(2)?.remaining, 0);
    assert_eq!(
        *two.ids.lock().map_err(|_| "lock")?,
        [ids[0].clone(), ids[0].clone(), ids[1].clone()]
    );
    assert_eq!(notifications.load(SeqCst), 3);
    assert_eq!(s.soft_delete::<Item>(C)?.audit, AuditStatus::Pending);
    time.set(NOW + 501);
    assert!(matches!(
        s.query::<Item>().count(),
        Err(Error::PolicyUnavailable)
    ));
    assert!(matches!(
        s.restore::<Item>(C),
        Err(Error::PolicyUnavailable)
    ));
    let mut wrong = policy(4)?;
    wrong.octave = OctaveId::from_bytes([77; 16]);
    wrong.refreshed_ms = NOW + 501;
    source.refresh(wrong)?;
    assert!(matches!(s.find::<Item>(A), Err(Error::PolicyUnavailable)));
    Ok(())
}

#[test]
fn memory_contract() -> Test {
    exercise(Cantus::local("org.test").device(DeviceId::from_bytes([3; 16])))
}
#[cfg(feature = "sqlite")]
#[test]
fn sqlite_contract() -> Test {
    let path = std::env::temp_dir().join(format!("governed-{}.db", crate::new_record_id()?));
    let result = exercise(Cantus::local("org.test").local_sqlite(&path)?);
    std::fs::remove_file(path)?;
    result
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_commit_and_ack_faults() -> Test {
    let path = std::env::temp_dir().join(format!("faults-{}.db", crate::new_record_id()?));
    let cfg = Cantus::local("org.test")
        .local_sqlite(&path)?
        .with_clock(|| NOW);
    let (mut app, _kit) = cfg.create(credentials()?)?;
    let source = PolicySource::default();
    source.refresh(policy(1)?)?;
    let ledger = path.with_extension("accepted");
    rusqlite::Connection::open(&ledger)?.execute_batch(
        "CREATE TABLE accepted(event_id TEXT PRIMARY KEY, attempts INTEGER NOT NULL)",
    )?;
    let sink = Arc::new(Sink {
        ledger: Some(ledger.clone()),
        ..Sink::default()
    });
    let rules = Governance::new(source).destination(1, logger(&sink)?)?;
    let mut s = app.login_governed(credentials()?, rules.clone())?;
    let user = s.user_id()?;
    let db = rusqlite::Connection::open(&path)?;
    let (_, mut watch) = s.subscribe(s.query::<Item>().take(5).into_watch_plan()?)?;
    db.execute_batch("CREATE TRIGGER fail_enqueue BEFORE INSERT ON cadence_outbox BEGIN SELECT RAISE(ABORT, 'test'); END;")?;
    assert!(matches!(s.save(&item(A, user)), Err(Error::Data(_))));
    assert!(s.poll(&mut watch)?.is_none());
    assert!(s.find::<Item>(A)?.is_none());
    assert_eq!(count_ops(&s, A)?, 0);
    assert_eq!(s.backlog()?.remaining, 0);
    db.execute_batch("DROP TRIGGER fail_enqueue;")?;
    let receipt = s.save(&item(A, user))?;
    let ops = count_ops(&s, A)?;
    let event_id = RecordId::from_bytes(receipt.transaction_id).to_string();
    let sealed: Vec<u8> = db.query_row("SELECT sealed FROM cadence_outbox", [], |r| r.get(0))?;
    assert!(
        !sealed
            .windows(event_id.len())
            .any(|w| w == event_id.as_bytes())
    );
    db.execute_batch("CREATE TRIGGER fail_ack BEFORE DELETE ON cadence_outbox BEGIN SELECT RAISE(ABORT, 'test'); END;")?;
    assert!(matches!(s.flush_audit(1), Err(Error::Data(_))));
    assert_eq!(s.backlog()?.remaining, 1);
    s.lock();
    drop(app);
    db.execute_batch("DROP TRIGGER fail_ack;")?;
    drop(db);

    let mut reopened = cfg.open()?;
    let mut s = reopened.login_governed(credentials()?, rules)?;
    assert_eq!(s.flush_audit(1)?.remaining, 0);
    assert_eq!(
        *sink.ids.lock().map_err(|_| "lock")?,
        [event_id.clone(), event_id]
    );
    let (events, attempts): (i64, i64) = rusqlite::Connection::open(&ledger)?.query_row(
        "SELECT COUNT(*), SUM(attempts) FROM accepted",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    assert_eq!((events, attempts), (1, 2));
    std::fs::remove_file(ledger)?;
    assert_eq!(count_ops(&s, A)?, ops);
    assert_eq!(s.query::<Item>().count()?, 1);
    s.lock();
    drop(reopened);
    std::fs::remove_file(path)?;
    Ok(())
}

#[test]
fn concurrent_revision_and_foreign_id() -> Test {
    let cfg = Cantus::local("org.test")
        .device(DeviceId::from_bytes([4; 16]))
        .with_clock(|| NOW);
    let (mut app, _kit) = cfg.create(credentials()?)?;
    let source = PolicySource::default();
    source.refresh(policy(1)?)?;
    let sink = Arc::new(Sink::default());
    assert!(matches!(
        app.login_governed(credentials()?, Governance::new(source.clone())),
        Err(Error::InvalidGovernance)
    ));
    let rules = Governance::new(source).destination(1, logger(&sink)?)?;
    let mut s = app.login_governed(credentials()?, rules.clone())?;
    let user = s.user_id()?;
    s.save(&item(A, user))?;
    let mut other = cfg.open()?;
    let mut writer = other.login_governed(credentials()?, rules)?;
    let stale = s.transaction(|tx| {
        tx.soft_delete::<Item>(A)?;
        let mut changed = item(A, user);
        changed.priority = 55;
        writer.save(&changed)?;
        Ok(())
    });
    assert!(matches!(stale, Err(Error::StaleRevision)));
    assert_eq!(s.find::<Item>(A)?.ok_or(Error::NotFound)?.priority, 55);
    let (mut foreign, _kit) = Cantus::local("org.test")
        .workspace(OpusId::DEFAULT, OctaveId::from_bytes([88; 16]))
        .device(DeviceId::from_bytes([5; 16]))
        .with_clock(|| NOW)
        .create(credentials()?)?;
    foreign.login(credentials()?)?.save(&item(B, user))?;
    assert!(s.find::<Item>(B)?.is_none());
    assert!(matches!(s.soft_delete::<Item>(B), Err(Error::NotFound)));
    assert_eq!(s.backlog()?.remaining, 2);
    Ok(())
}

#[test]
fn configuration_and_attempts_fail_closed() -> Test {
    let time = Rc::new(Cell::new(NOW));
    let clock = time.clone();
    let (mut app, _kit) = Cantus::local("org.test")
        .device(DeviceId::from_bytes([4; 16]))
        .with_clock(move || clock.get())
        .create(credentials()?)?;
    let source = PolicySource::default();
    source.refresh(policy(1)?)?;
    let no_sink = ScoreLogger::builder(
        OpusId::DEFAULT,
        OctaveId::DEFAULT,
        SigningKeyPair::generate()?,
    )
    .allow_plaintext_opt_in()
    .build()?;
    let invalid = Governance::new(source.clone()).destination(1, no_sink)?;
    assert!(matches!(
        app.login_governed(credentials()?, invalid),
        Err(Error::InvalidGovernance)
    ));

    let sink = Arc::new(Sink::default());
    let rules = Governance::new(source.clone()).destination(1, logger(&sink)?)?;
    sink.down.store(true, SeqCst);
    assert!(matches!(
        app.login_governed(Credentials::new("alice", "Wrong!Test84")?, rules.clone()),
        Err(Error::AuthenticationFailed)
    ));
    assert!(rules.attempt_failed());
    sink.down.store(false, SeqCst);
    let mut session = app.login_governed(credentials()?, rules)?;
    assert_eq!(session.last_refresh_ms(), Some(NOW));
    let user = session.user_id()?;
    let result = session.transaction(|tx| {
        tx.save(&item(A, user))?;
        time.set(NOW + 100_000);
        Ok(())
    });
    assert!(matches!(result, Err(Error::PolicyUnavailable)));
    assert_eq!(count_ops(&session, A)?, 0);
    assert!(matches!(
        source.refresh(policy(1)?),
        Err(Error::PolicyUnavailable)
    ));
    Ok(())
}

#[test]
fn status_and_watch_respect_revocation() -> Test {
    use crate::{ConflictPolicy, FieldValue, Metric, WatchUpdate};
    use cantus_cadence::{BlindRelayHub, MemoryCadenceStore};
    let (mut app, _kit) = Cantus::local("org.test")
        .device(DeviceId::from_bytes([4; 16]))
        .with_clock(|| NOW)
        .create(credentials()?)?;
    let mut seed = app.login(credentials()?)?;
    let user = seed.user_id()?;
    seed.save(&item(A, user))?;
    seed.save(&item(B, OTHER))?;
    let mut peer = CadenceEngine::new(
        MemoryCadenceStore::new(),
        OpusId::DEFAULT,
        OctaveId::DEFAULT,
        DeviceId::from_bytes([5; 16]),
        NOW,
    );
    let relay = BlindRelayHub::new();
    for id in [A, B] {
        seed.set_field(
            id,
            "items",
            "extra",
            FieldValue::Int64(10),
            ConflictPolicy::PreserveConflicts,
        )?;
        peer.set_field(
            id,
            "items",
            "extra",
            FieldValue::Int64(11),
            ConflictPolicy::PreserveConflicts,
            &seed.grant.key,
            NOW + 1,
        )?;
    }
    peer.sync_with(&relay, "peer", &seed.grant.key, NOW + 2)?;
    match &seed.records {
        crate::session::Records::Memory(e) => {
            e.borrow_mut()
                .sync_with(&relay, "test", &seed.grant.key, NOW + 3)?;
        }
        #[cfg(feature = "sqlite")]
        _ => unreachable!(),
    }
    assert_eq!(seed.status()?.visible_conflicts, 2);
    seed.lock();
    let source = PolicySource::default();
    source.refresh(policy(1)?)?;
    let rules =
        Governance::new(source.clone()).destination(1, logger(&Arc::new(Sink::default()))?)?;
    let mut s = app.login_governed(credentials()?, rules)?;
    assert_eq!(s.status()?.visible_conflicts, 1);
    let (first, mut watch) = s.subscribe(s.query::<Item>().take(2).into_watch_plan()?)?;
    assert!(matches!(first,WatchUpdate::Reset{rows,..} if rows.len()==1 && rows[0].id==A));
    // B sorts between the visible rows and must never consume a page slot.
    let plan = s
        .query::<Item>()
        .order_by_desc("priority")
        .skip(1)
        .take(1)
        .into_watch_plan()?;
    let (initial, mut window) = s.subscribe(plan)?;
    assert!(matches!(initial,WatchUpdate::Reset{rows,..} if rows.is_empty()));
    s.save(&item(C, user))?;
    let fresh = s.query::<Item>().order_by_desc("priority").page(1, 1)?;
    assert_eq!(fresh[0].id, A);
    assert!(
        matches!(s.poll(&mut window)?, Some(WatchUpdate::Delta{ordered_ids,upserts,..})
        if ordered_ids==[fresh[0].id] && upserts.len()==1 && upserts[0].id==A)
    );
    s.soft_delete::<Item>(C)?;
    assert!(
        matches!(s.poll(&mut window)?,Some(WatchUpdate::Delta{removed_ids,ordered_ids,..})
        if removed_ids==[A] && ordered_ids.is_empty())
    );
    assert_eq!(
        s.query::<Item>()
            .order_by_desc("priority")
            .page(1, 1)?
            .len(),
        0
    );
    s.restore::<Item>(C)?;
    assert!(
        matches!(s.poll(&mut window)?,Some(WatchUpdate::Delta{ordered_ids,..}) if ordered_ids==[A])
    );
    // The other handle has coalesced all three mutations. Revocation wins.
    let mut revoked = policy(2)?;
    revoked.engine = PolicyEngine::new();
    source.refresh(revoked)?;
    let status = s.status()?;
    assert_eq!(status.visible_conflicts, 0);
    assert_eq!(status.audit_backlog, Metric::Unavailable);
    assert_eq!(status.last_sync, Metric::Unavailable);
    assert_eq!(status.pending_purges, Metric::Unavailable);
    assert!(matches!(s.backlog(), Err(Error::Denied)));
    assert!(matches!(s.poll(&mut watch)?,Some(WatchUpdate::Reset{rows,..}) if rows.is_empty()));
    assert!(s.poll(&mut watch)?.is_none());
    assert_eq!(s.query::<Item>().count()?, 0);
    Ok(())
}

#[test]
fn audit_delivery_requires_both_permissions_after_refresh() -> Test {
    let (mut app, _kit) = Cantus::local("org.test")
        .device(DeviceId::from_bytes([4; 16]))
        .with_clock(|| NOW)
        .create(credentials()?)?;
    let source = PolicySource::default();
    source.refresh(policy(1)?)?;
    let sink = Arc::new(Sink::default());
    let rules = Governance::new(source.clone()).destination(1, logger(&sink)?)?;
    let mut s = app.login_governed(credentials()?, rules)?;
    let receipt = s.save(&item(A, s.user_id()?))?;
    for (revision, action) in [(2, "workspace:status"), (3, "workspace:audit:deliver")] {
        let mut limited = policy(revision)?;
        limited.engine = PolicyEngine::new();
        limited
            .engine
            .add_policy(PolicyStatement::allow("limited").actions(&[action]))?;
        source.refresh(limited)?;
        if revision == 2 {
            assert_eq!(s.backlog()?.remaining, 1);
        }
        assert!(matches!(s.flush_audit(1), Err(Error::Denied)));
        assert!(matches!(
            s.retry_audit(receipt.transaction_id),
            Err(Error::Denied)
        ));
        assert!(sink.ids.lock().map_err(|_| "lock")?.is_empty());
    }
    source.refresh(policy(4)?)?;
    assert_eq!(s.backlog()?.remaining, 1);
    assert_eq!(s.retry_audit(receipt.transaction_id)?.delivered, 1);
    assert_eq!(s.backlog()?.remaining, 0);
    Ok(())
}

fn paged_delivery(config: Config) -> Test {
    let (mut app, _kit) = config.with_clock(|| NOW).create(credentials()?)?;
    let source = PolicySource::default();
    source.refresh(policy(1)?)?;
    let blocked = Arc::new(Sink::default());
    let healthy = Arc::new(Sink::default());
    let rules = Governance::new(source)
        .destination(1, logger(&blocked)?)?
        .destination(2, logger(&healthy)?)?;
    let mut session = app.login_governed(credentials()?, rules)?;
    let user = session.user_id()?;
    let mut ids = Vec::new();
    for n in 1..=35 {
        ids.push(
            session
                .save(&item(RecordId::from_bytes([n; 16]), user))?
                .transaction_id,
        );
    }
    blocked.down.store(true, SeqCst);
    assert_eq!(session.flush_audit(0)?.remaining, 70);
    assert_eq!(session.flush_audit(1)?.failed, 1);
    let partial = session.retry_audit(ids[32])?;
    assert_eq!(
        (partial.delivered, partial.failed, partial.remaining),
        (33, 1, 37)
    );
    blocked.down.store(false, SeqCst);
    assert_eq!(session.retry_audit(ids[32])?.remaining, 4);
    assert_eq!(session.flush_audit(3)?.remaining, 1);
    assert_eq!(session.flush_audit(1)?.remaining, 0);
    let expected = ids
        .into_iter()
        .map(|id| RecordId::from_bytes(id).to_string())
        .collect::<Vec<_>>();
    for sink in [blocked, healthy] {
        assert_eq!(*sink.ids.lock().map_err(|_| "lock")?, expected);
    }
    Ok(())
}

#[test]
fn page_boundaries() -> Test {
    paged_delivery(Cantus::local("org.test").device(DeviceId::from_bytes([3; 16])))?;
    #[cfg(feature = "sqlite")]
    {
        let path = std::env::temp_dir().join(format!("paged-{}.db", crate::new_record_id()?));
        paged_delivery(Cantus::local("org.test").local_sqlite(&path)?)?;
        std::fs::remove_file(path)?;
    }
    Ok(())
}
