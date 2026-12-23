//! One workflow across every milestone. Two devices sync through Echo under different
//! mappings. An editor and a restricted viewer then open the result under local policy.
//! Governed sessions cannot sync, so records reach them through an encrypted archive.
//! The viewer's store still holds every record. Policy constrains the governed facade only.
#[path = "support/relay.rs"]
mod relay;
mod support;
#[path = "../src/task.rs"]
mod task;
use cantus::{
    AuditStatus, Cantus, Condition, Config, Credentials, EntitySchema, Error, Governance, Metric,
    OctaveId, OpusId, Policy, PolicyEngine, PolicySource, PolicyStatement, Protection, RecordId,
    ScoreLogger, UserId, WatchUpdate, cantus_entity, new_record_id,
};
use cantus_fermata::SigningKeyPair;
use cantus_score::{AuditSink, ScoreError, SignedAuditEntry};
use relay::{directory, now, setup, start, sync};
use std::{
    fs,
    path::Path,
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
};
use support::{Result, Workspace};
use task::Task;

const CHILD: &str = "CANTUS_REHEARSAL_EDITOR";
const PASSWORD: &str = "Synthetic!Tasks57";
const ARCHIVE: &str = "Synthetic!Archive72";

/// The second device names fields as stored and assigns an owner Tasks does not know.
struct Assignment {
    id: RecordId,
    name: String,
    owner: Option<UserId>,
    due: Option<String>,
}
cantus_entity! {
    Assignment, collection = "tasks", id = id {
        name: String,
        owner: Option<UserId>,
        due: Option<String>,
    }
}

fn config(directory: &Workspace) -> Result<Config> {
    Ok(Cantus::local("org.example.tasks").local_sqlite(directory.0.join("tasks.sqlite"))?)
}
fn login(user: &str) -> Result<Credentials> {
    Ok(Credentials::new(user, PASSWORD)?)
}
fn protection() -> Result<Protection> {
    Ok(Protection::new(ARCHIVE.into())?)
}

/// An audit destination owned by another system. It outlives every session.
#[derive(Default)]
struct Destination {
    down: AtomicBool,
    commits: Mutex<Vec<String>>,
}
impl AuditSink for Destination {
    fn acknowledges_delivery(&self) -> bool {
        true
    }
    fn write_entry(&self, entry: &SignedAuditEntry) -> std::result::Result<(), ScoreError> {
        if self.down.load(SeqCst) {
            return Err(ScoreError::Storage("offline".into()));
        }
        let event = entry.open_event(None)?;
        if event.action == "cantus.commit" {
            self.commits
                .lock()
                .map_err(|_| ScoreError::InvalidEncoding)?
                .push(event.attributes["event_id"].clone());
        }
        Ok(())
    }
}

fn governance(engine: PolicyEngine, sink: &Arc<Destination>) -> Result<Governance> {
    let source = PolicySource::default();
    let refreshed_ms = now()?;
    source.refresh(Policy {
        namespace: "org.example.tasks".into(),
        opus: OpusId::DEFAULT,
        octave: OctaveId::DEFAULT,
        revision: 1,
        refreshed_ms,
        expires_ms: refreshed_ms + 600_000,
        engine,
    })?;
    let signing = SigningKeyPair::generate()?;
    let logger = ScoreLogger::builder(OpusId::DEFAULT, OctaveId::DEFAULT, signing)
        .allow_plaintext_opt_in()
        .write_to(sink.clone())
        .build()?;
    Ok(Governance::new(source).destination(1, logger)?)
}

/// Full access except that titles are fixed.
fn editor(sink: &Arc<Destination>) -> Result<Governance> {
    let mut engine = PolicyEngine::new();
    engine.add_policy(
        PolicyStatement::allow("operations")
            .actions(&["workspace:status", "workspace:audit:deliver"]),
    )?;
    engine.add_policy(PolicyStatement::allow("editor").actions(&["tasks:*"]))?;
    engine.add_policy(
        PolicyStatement::deny("fixed-title")
            .actions(&["tasks:update"])
            .when(Condition::ResourceAttrEquals {
                key: "changed.title".into(),
                value: "true".into(),
            }),
    )?;
    governance(engine, sink)
}

/// Read access to assigned tasks and nothing else.
fn viewer(sink: &Arc<Destination>) -> Result<Governance> {
    let mut engine = PolicyEngine::new();
    engine.add_policy(
        PolicyStatement::allow("assigned")
            .actions(&["tasks:read"])
            .when(Condition::ResourceOwnerIsPrincipal),
    )?;
    governance(engine, sink)
}

#[test]
fn every_milestone_in_one_workflow() -> Result<()> {
    if let Some(path) = std::env::var_os(CHILD) {
        return commit_then_crash(Path::new(&path));
    }
    let (relay, a, b) = (directory()?, directory()?, directory()?);
    let (for_editor, for_viewer, restored) = (directory()?, directory()?, directory()?);
    let server = start(&relay.0)?;
    let pin = setup(&server, &a, &b)?;
    let addr = server.local_addr().to_string();

    // The viewer has an identity of their own before anything is assigned to them.
    let viewer_id = {
        let (mut app, _kit) = config(&for_viewer)?.create(login("viewer")?)?;
        app.login(login("viewer")?)?.user_id()?
    };
    let shared = RecordId::from_hex(&a.run(&["add", "private shared"], 0)?)?;
    let hidden = RecordId::from_hex(&a.run(&["add", "private hidden"], 0)?)?;
    sync(&a, &addr, &pin)?;
    sync(&b, &addr, &pin)?;
    {
        let mut device = config(&b)?.replica()?;
        device.register_schema(
            EntitySchema::for_type::<Assignment>(1)
                .optional("owner")
                .optional("due")
                .finish()?,
        )?;
        let mut session = device.login_offline(login("local")?)?;
        let mut row = session.find::<Assignment>(shared)?.ok_or(Error::NotFound)?;
        assert_eq!(row.name, "private shared");
        row.owner = Some(viewer_id);
        row.due = Some("2028-02-29".into());
        session.save(&row)?;
    }
    a.run(&["complete", &hidden.to_string()], 0)?;
    for client in [&b, &a, &b] {
        sync(client, &addr, &pin)?;
    }
    let agreed = a.run(&["list", "--all"], 0)?;
    assert_eq!(agreed, b.run(&["list", "--all"], 0)?);
    assert!(agreed.contains("2028-02-29"));

    let archive = a.0.join("backup.cantus");
    let path = archive.to_str().ok_or("path")?;
    a.script(&["backup", path], 0, &format!("{ARCHIVE}\n"))?;
    restored.issue(&["restore-backup", path], 0, &format!("{ARCHIVE}\n"))?;
    assert_eq!(restored.run(&["list", "--all"], 0)?, agreed);

    let (_, _kit) = Cantus::restore_into_empty(
        config(&for_editor)?,
        &archive,
        protection()?,
        login("editor")?,
    )?;
    interrupted_editor(&for_editor, shared, hidden)?;
    {
        let mut app = config(&for_viewer)?.open()?;
        app.login(login("viewer")?)?
            .import_backup(&archive, protection()?)?;
    }
    restricted_viewer(&for_viewer, shared, hidden)
}

/// Runs in its own process. The commit is durable but nothing has been delivered.
fn commit_then_crash(directory: &Path) -> Result<()> {
    let shared = RecordId::from_hex(&fs::read_to_string(directory.join("task"))?)?;
    let config = Cantus::local("org.example.tasks").local_sqlite(directory.join("tasks.sqlite"))?;
    let mut app = config.open()?;
    app.register_schema(Task::schema()?)?;
    let mut session = app.login_governed(login("editor")?, editor(&Arc::default())?)?;
    let mut task = session.find::<Task>(shared)?.ok_or(Error::NotFound)?;
    task.done = true;
    let receipt = session.save(&task)?;
    assert_eq!(receipt.audit, AuditStatus::Pending);
    fs::write(
        directory.join("receipt"),
        RecordId::from_bytes(receipt.transaction_id).to_string(),
    )?;
    std::process::abort();
}

fn interrupted_editor(directory: &Workspace, shared: RecordId, hidden: RecordId) -> Result<()> {
    let sink = Arc::new(Destination::default());
    let rules = editor(&sink)?;
    let mut app = config(directory)?.open()?;
    app.register_schema(Task::schema()?)?;
    {
        let mut session = app.login_governed(login("editor")?, rules.clone())?;
        let mut task = session.find::<Task>(shared)?.ok_or(Error::NotFound)?;
        task.title = "Renamed".into();
        let denied = session.transaction(|tx| {
            tx.soft_delete::<Task>(hidden)?;
            tx.save(&task)
        });
        assert!(matches!(denied, Err(Error::Denied)));
        assert_eq!(session.query::<Task>().count()?, 2);
        assert_eq!(session.status()?.audit_backlog, Metric::Value(0));
    }
    drop(app);

    fs::write(directory.0.join("task"), shared.to_string())?;
    let child = Command::new(std::env::current_exe()?)
        .args(["--exact", "every_milestone_in_one_workflow"])
        .env(CHILD, &directory.0)
        .output()?;
    assert!(!child.status.success());
    let committed = fs::read_to_string(directory.0.join("receipt"))?;

    let mut app = config(directory)?.open()?;
    app.register_schema(Task::schema()?)?;
    let mut session = app.login_governed(login("editor")?, rules.clone())?;
    let open = || session.query::<Task>().where_eq("done", false).count();
    assert_eq!(open()?, 0);
    assert_eq!(session.backlog()?.remaining, 1);
    sink.down.store(true, SeqCst);
    assert_eq!(session.flush_audit(10)?.failed, 1);
    sink.down.store(false, SeqCst);
    assert_eq!(session.flush_audit(10)?.delivered, 1);
    assert_eq!(session.flush_audit(10)?.delivered, 0);
    assert_eq!(*sink.commits.lock().map_err(|_| "lock")?, [committed]);

    let plan = session.query::<Task>().take(5).into_watch_plan()?;
    let (_, mut watch) = session.subscribe(plan)?;
    session.lock();
    let mut next = app.login_governed(login("editor")?, rules)?;
    assert!(matches!(next.poll(&mut watch), Err(Error::InvalidWatch)));
    Ok(())
}

fn restricted_viewer(directory: &Workspace, shared: RecordId, hidden: RecordId) -> Result<()> {
    let mut app = config(directory)?.open()?;
    app.register_schema(Task::schema()?)?;
    let mut session = app.login_governed(login("viewer")?, viewer(&Arc::default())?)?;
    let rows = session.query::<Task>().to_vec()?;
    assert_eq!(rows.iter().map(|t| t.id).collect::<Vec<_>>(), [shared]);
    assert_eq!(session.query::<Task>().count()?, 1);
    assert_eq!(
        session.query::<Task>().where_eq("done", true).count()?,
        0,
        "a filter must not reveal the hidden completed task"
    );
    assert!(session.find::<Task>(hidden)?.is_none());
    assert!(session.find::<Task>(new_record_id()?)?.is_none());
    let plan = session.query::<Task>().take(5).into_watch_plan()?;
    let (initial, _watch) = session.subscribe(plan)?;
    assert!(matches!(initial, WatchUpdate::Reset { rows, .. } if rows.len() == 1));
    assert!(matches!(session.save(&rows[0]), Err(Error::Denied)));
    assert!(matches!(
        session.soft_delete::<Task>(shared),
        Err(Error::Denied)
    ));
    assert!(matches!(session.backlog(), Err(Error::Denied)));
    assert_eq!(session.status()?.quarantine, Metric::Unavailable);
    Ok(())
}
