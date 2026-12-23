//! The host supplies trusted policy and a disposable Score destination.
//! Task operations only see the governed facade.
#[path = "../src/task.rs"]
mod task;
use cantus::{
    App, AuditStatus, Cantus, Condition, Credentials, DeviceId, Error, Governance, GovernedSession,
    OctaveId, OpusId, Policy, PolicyEngine, PolicySource, PolicyStatement, ScoreLogger,
    new_record_id,
};
use cantus_fermata::{EpochKey, SigningKeyPair};
use cantus_score::MemoryAuditSink;
use std::sync::Arc;
use task::Task;

const NOW: u64 = 1_800_000_000_000;

fn host() -> Result<(App, Governance), Box<dyn std::error::Error>> {
    let config = Cantus::local("org.example.tasks")
        .device(DeviceId::from_bytes([3; 16]))
        .with_clock(|| NOW);
    let (mut app, _kit) = config.create(login()?)?;
    app.register_schema(Task::schema()?)?;
    let mut engine = PolicyEngine::new();
    engine.add_policy(
        PolicyStatement::allow("operations")
            .actions(&["workspace:status", "workspace:audit:deliver"]),
    )?;
    engine.add_policy(
        PolicyStatement::allow("editor")
            .actions(&["tasks:*"])
            .on_resource_type("tasks"),
    )?;
    engine.add_policy(
        PolicyStatement::deny("fixed-priority")
            .actions(&["tasks:update"])
            .when(Condition::ResourceAttrEquals {
                key: "changed.priority".into(),
                value: "true".into(),
            }),
    )?;
    engine.add_policy(
        PolicyStatement::deny("fixed-title")
            .actions(&["tasks:update"])
            .when(Condition::ResourceAttrEquals {
                key: "changed.title".into(),
                value: "true".into(),
            }),
    )?;
    let source = PolicySource::default();
    source.refresh(Policy {
        namespace: "org.example.tasks".into(),
        opus: OpusId::DEFAULT,
        octave: OctaveId::DEFAULT,
        revision: 1,
        refreshed_ms: NOW,
        expires_ms: NOW + 60_000,
        engine,
    })?;
    let logger = ScoreLogger::builder(
        OpusId::DEFAULT,
        OctaveId::DEFAULT,
        SigningKeyPair::generate()?,
    )
    .encrypted_with(EpochKey::generate(1)?)
    .write_to(Arc::new(MemoryAuditSink::new()))
    .build()?;
    Ok((app, Governance::new(source).destination(1, logger)?))
}

fn login() -> Result<Credentials, Error> {
    Credentials::new("local", "Synthetic!Tasks57")
}

fn create(session: &mut GovernedSession<'_>, name: &str) -> Result<Task, Error> {
    let task = Task {
        id: new_record_id()?,
        title: name.into(),
        done: false,
        description: String::new(),
        due: None,
        priority: 1,
    };
    session.save(&task)?;
    Ok(task)
}

#[test]
fn complete_and_archive_together() -> Result<(), Box<dyn std::error::Error>> {
    let (mut app, rules) = host()?;
    let mut session = app.login_governed(login()?, rules)?;
    let mut current = create(&mut session, "Review notes")?;
    let old = create(&mut session, "Draft notes")?;
    let plan = session
        .query::<Task>()
        .where_eq("done", false)
        .order_by_desc("priority")
        .take(20)
        .into_watch_plan()?;
    let (_, mut watch) = session.subscribe(plan)?;
    session.index_field::<Task>("title")?;
    current.title = "Changed".into();
    assert!(matches!(session.save(&current), Err(Error::Denied)));
    assert_eq!(
        session
            .query::<Task>()
            .where_eq("title", "Review notes")
            .count()?,
        1
    );
    current.title = "Review notes".into();
    current.priority = 9;
    let denied = session.transaction(|tx| {
        tx.soft_delete::<Task>(old.id)?;
        tx.save(&current)
    });
    assert!(matches!(denied, Err(Error::Denied)));
    assert_eq!(session.query::<Task>().count()?, 2);
    assert!(session.poll(&mut watch)?.is_none());

    let mut saved = session.find::<Task>(current.id)?.ok_or(Error::NotFound)?;
    assert_eq!(saved.priority, 1);
    saved.done = true;
    let receipt = session.transaction(|tx| {
        tx.save(&saved)?;
        tx.soft_delete::<Task>(old.id)
    })?;
    assert_eq!(receipt.audit, AuditStatus::Pending);
    assert_eq!(session.query::<Task>().where_eq("done", false).count()?, 0);
    assert!(
        matches!(session.poll(&mut watch)?,Some(cantus::WatchUpdate::Delta{removed_ids,ordered_ids,..}) if removed_ids.len()==2 && ordered_ids.is_empty())
    );
    assert_eq!(session.status()?.audit_backlog, cantus::Metric::Value(3));
    assert_eq!(session.flush_audit(10)?.delivered, 3);
    assert_eq!(session.status()?.audit_backlog, cantus::Metric::Value(0));
    session.lock();
    Ok(())
}

#[test]
fn governed_watch_resolves_missing_completion() -> Result<(), Box<dyn std::error::Error>> {
    use cantus::{ConflictPolicy, FieldValue, WatchUpdate};
    let (mut app, rules) = host()?;
    let id = new_record_id()?;
    {
        let mut seed = app.login(login()?)?;
        for (field, value) in [
            ("title", FieldValue::Text("Draft".into())),
            ("priority", FieldValue::Int64(1)),
        ] {
            seed.set_field(id, "tasks", field, value, ConflictPolicy::LastWriteWins)?;
        }
    }
    let mut session = app.login_governed(login()?, rules)?;
    assert_eq!(session.query::<Task>().where_eq("done", false).count()?, 1);
    session.index_field::<Task>("done")?;
    let plan = session
        .query::<Task>()
        .where_eq("done", false)
        .order_by_desc("title")
        .take(1)
        .into_watch_plan()?;
    let (initial, mut watch) = session.subscribe(plan)?;
    assert!(matches!(initial,WatchUpdate::Reset{rows,..} if rows[0].id==id));
    let mut task = session.find::<Task>(id)?.ok_or(Error::NotFound)?;
    task.title = "Denied".into();
    assert!(matches!(session.save(&task), Err(Error::Denied)));
    assert!(session.poll(&mut watch)?.is_none());
    task.title = "Draft".into();
    task.done = true;
    session.save(&task)?;
    assert!(
        matches!(session.poll(&mut watch)?,Some(WatchUpdate::Delta{removed_ids,..}) if removed_ids==[id])
    );
    Ok(())
}
