//! Two current-build views over one disposable SQLite store.
#[path = "../src/task.rs"]
mod task;
use cantus::{
    Cantus, Credentials, EntitySchema, Error, RecordId, WatchUpdate, cantus_entity, new_record_id,
};
use std::{fs, path::PathBuf};
use task::Task;

struct Directory(PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct StoredTask {
    id: RecordId,
    name: String,
    priority: i64,
    due: Option<String>,
    extra: String,
}
cantus_entity! {
    StoredTask, collection="tasks",id=id {
        name:String, priority:i64, due:Option<String>, extra:String,
    }
}

fn credentials() -> Result<Credentials, Error> {
    Credentials::new("local", "Synthetic!Tasks57")
}

#[test]
fn edit_through_either_descriptor() -> Result<(), Error> {
    let path = std::env::temp_dir().join(format!("mapping-{}", new_record_id()?));
    fs::create_dir(&path)?;
    let dir = Directory(path);
    let config = || Cantus::local("org.example.tasks").local_sqlite(dir.0.join("tasks.sqlite"));
    let first = new_record_id()?;
    let second = new_record_id()?;
    {
        let (mut app, _kit) = config()?.create(credentials()?)?;
        app.register_schema(
            EntitySchema::for_type::<StoredTask>(1)
                .optional("due")
                .finish()?,
        )?;
        let mut session = app.login(credentials()?)?;
        for (id, name) in [(first, "A"), (second, "Z")] {
            session.save(&StoredTask {
                id,
                name: name.into(),
                priority: 1,
                due: Some("2028-02-29".into()),
                extra: "unchanged".into(),
            })?;
        }
    }
    {
        let mut app = config()?.open()?;
        app.register_schema(Task::schema()?)?;
        let mut session = app.login(credentials()?)?;
        let scan = session
            .query::<Task>()
            .where_eq("done", false)
            .order_by_desc("title")
            .to_vec()?;
        assert_eq!(
            scan.iter().map(|t| t.id).collect::<Vec<_>>(),
            [second, first]
        );
        session.index_field::<Task>("title")?;
        session.index_field::<Task>("done")?;
        assert_eq!(
            session
                .query::<Task>()
                .where_eq("title", "A")
                .where_eq("done", false)
                .count()?,
            1
        );
        let plan = session
            .query::<Task>()
            .where_eq("done", false)
            .order_by_desc("title")
            .take(1)
            .into_watch_plan()?;
        let (initial, mut watch) = session.subscribe(plan)?;
        assert!(matches!(initial,WatchUpdate::Reset{rows,..} if rows[0].id==second));
        let mut task = session.find::<Task>(first)?.ok_or(Error::NotFound)?;
        assert_eq!(task.title, "A");
        assert!(!task.done);
        task.priority = 7;
        session.save(&task)?;
        assert!(session.poll(&mut watch)?.is_none());
        task.title = "ZZ".into();
        session.save(&task)?;
        assert!(
            matches!(session.poll(&mut watch)?,Some(WatchUpdate::Delta{ordered_ids,..}) if ordered_ids==[first])
        );
        assert_eq!(session.query::<Task>().where_eq("title", "A").count()?, 0);
        assert_eq!(session.query::<Task>().where_eq("title", "ZZ").count()?, 1);
        let third = new_record_id()?;
        {
            let mut other = config()?.open()?;
            other.login(credentials()?)?.save(&StoredTask {
                id: third,
                name: "ZZZ".into(),
                priority: 2,
                due: None,
                extra: "external".into(),
            })?;
        }
        assert!(
            matches!(session.refresh(&mut watch)?, WatchUpdate::Reset{rows,..} if rows[0].id==third)
        );
        assert_eq!(session.query::<Task>().where_eq("title", "ZZZ").count()?, 1);
    }
    let mut raw = config()?.open()?;
    let session = raw.login(credentials()?)?;
    let stored = session.find::<StoredTask>(first)?.ok_or(Error::NotFound)?;
    assert_eq!(stored.name, "ZZ");
    assert_eq!(stored.priority, 7);
    assert_eq!(stored.due.as_deref(), Some("2028-02-29"));
    assert_eq!(stored.extra, "unchanged");
    assert_eq!(session.field(first, "title")?, None);
    assert_eq!(session.field(first, "done")?, None);
    Ok(())
}
