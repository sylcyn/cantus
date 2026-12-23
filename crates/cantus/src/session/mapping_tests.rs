use super::*;
use crate::data::read_engine;
use crate::{
    Cantus, ConflictPolicy, Credentials, DeviceId, EntitySchema, FieldValue, RecordId, SchemaIssue,
    cantus_entity, new_record_id,
};
use cantus_cadence::CadenceStore;

struct Item {
    id: RecordId,
    title: String,
    done: bool,
    due: Option<String>,
}
cantus_entity! {
    Item, collection = "items", id = id {
        title: String,
        done: bool,
        due: Option<String>,
    }
}

#[test]
fn reject_ambiguous_or_lossy_descriptors() {
    let schema = || EntitySchema::for_type::<Item>(2);
    for builder in [
        schema()
            .field("title")
            .stored_as("x")
            .field("done")
            .stored_as("x"),
        schema().field("title").stored_as("done"),
        schema()
            .field("title")
            .stored_as("done")
            .field("done")
            .stored_as("title"),
        schema().field("title").field("title"),
        schema().field("title").stored_as("title").stored_as("name"),
        schema().field("done").default_if_missing("false"),
        schema()
            .field("done")
            .default_if_missing(false)
            .default_if_missing(true),
        schema().optional("done"),
        schema().field("unknown"),
    ] {
        assert!(builder.finish().is_err());
    }
}

fn operations(s: &Session<'_>, id: RecordId) -> Result<usize, Error> {
    Ok(read_engine!(s, e, e.store().list_record_ops(id)?.len()))
}

#[test]
fn virtual_fields_do_not_create_operations() -> Result<(), Error> {
    let login = || Credentials::new("local", "Synthetic!Tasks57");
    let (mut app, _kit) = Cantus::local("org.test")
        .device(DeviceId::from_bytes([4; 16]))
        .create(login()?)?;
    let mut seed = app.login(login()?)?;
    let id = new_record_id()?;
    let null = new_record_id()?;
    let invalid = new_record_id()?;
    let missing = new_record_id()?;
    let policy = ConflictPolicy::LastWriteWins;
    for key in [id, null, invalid] {
        seed.set_field(
            key,
            "items",
            "name",
            FieldValue::Text("present".into()),
            policy,
        )?;
    }
    let private = FieldValue::Text("private marker".into());
    seed.set_field(null, "items", "done", FieldValue::Null, policy)?;
    seed.set_field(invalid, "items", "done", private.clone(), policy)?;
    seed.set_field(missing, "items", "done", FieldValue::Bool(true), policy)?;
    let before = operations(&seed, id)?;
    let physical = seed
        .query::<Item>()
        .where_eq("name", "present")
        .take(1)
        .into_watch_plan()?;
    seed.lock();
    let schema = EntitySchema::for_type::<Item>(2)
        .field("title")
        .stored_as("name")
        .field("done")
        .default_if_missing(false)
        .optional("due")
        .finish()?;
    app.register_schema(schema.clone())?;
    assert!(app.register_schema(schema).is_err());
    let mut session = app.login(login()?)?;
    assert!(
        matches!(session.subscribe(physical),Err(Error::Schema(e)) if e.issue==SchemaIssue::UnknownField)
    );
    for (key, field, issue) in [
        (missing, "title", SchemaIssue::Missing),
        (null, "done", SchemaIssue::Null),
        (invalid, "done", SchemaIssue::UnsupportedConversion),
    ] {
        let Err(Error::Schema(e)) = session.find::<Item>(key) else {
            return Err(Error::NotFound);
        };
        assert_eq!(e.issue, issue);
        assert_eq!(e.field, field);
        assert!(e.entity.ends_with("::Item"));
        assert!(!format!("{e:?} {e}").contains("private marker"));
    }
    assert_eq!(session.field(id, "done")?, Some(FieldValue::Bool(false)));
    assert!(
        session
            .set_field(id, "items", "done", private, policy)
            .is_err()
    );
    assert!(session.field(id, "name").is_err());
    assert_eq!(session.query::<Item>().where_eq("done", false).count()?, 1);
    session.index_field::<Item>("done")?;
    let plan = session
        .query::<Item>()
        .where_eq("done", false)
        .take(1)
        .into_watch_plan()?;
    let (_, mut watch) = session.subscribe(plan)?;
    let item = session.find::<Item>(id)?.ok_or(Error::NotFound)?;
    assert_eq!(item.due, None);
    assert_eq!(session.save(&item)?.affected_ids.len(), 0);
    assert_eq!(operations(&session, id)?, before);
    session.set_field(id, "items", "done", FieldValue::Bool(true), policy)?;
    assert_eq!(operations(&session, id)?, before + 1);
    assert!(
        matches!(session.poll(&mut watch)?,Some(crate::WatchUpdate::Delta{removed_ids,..}) if removed_ids==[id])
    );
    Ok(())
}
