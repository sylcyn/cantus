//! Public typed session contract.
#![cfg(feature = "identity")]
use cantus::{
    AuditStatus, Cantus, Credentials, DeviceId, Error, RecordId, cantus_entity, new_record_id,
};
use std::{cell::Cell, rc::Rc};

struct Note {
    id: RecordId,
    done: bool,
    description: String,
}
cantus_entity! {
    Note, collection = "notes", id = id { done: bool, description: String [collab] }
}

struct Other {
    id: RecordId,
    done: bool,
}
cantus_entity! { Other, collection = "other", id = id { done: bool } }

fn credentials() -> Result<Credentials, Error> {
    Credentials::new("alice", "Synthetic!Typed73")
}

#[test]
fn typed_session_enforces_expiry_collection_and_lifecycle() -> Result<(), Error> {
    let time = Rc::new(Cell::new(1_800_000_000_000));
    let clock = time.clone();
    let cfg = Cantus::local("org.example.notes")
        .device(DeviceId::from_bytes([1; 16]))
        .with_clock(move || clock.get());
    let (mut app, _kit) = cfg.create(credentials()?)?;
    let mut session = app.login(credentials()?)?;
    let id = new_record_id()?;
    let note = Note {
        id,
        done: false,
        description: "start".into(),
    };
    let saved = session.save(&note)?;
    assert_eq!(saved.affected_ids, [id]);
    assert_eq!(saved.audit, AuditStatus::Disabled);
    let unchanged = session.save(&note)?;
    assert_ne!(saved.transaction_id, unchanged.transaction_id);
    assert_eq!(unchanged.affected_ids.len(), 0);
    assert!(session.find::<Other>(id)?.is_none());
    assert!(matches!(
        session.save(&Other { id, done: true }),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        session.soft_delete::<Other>(id),
        Err(Error::NotFound)
    ));
    assert!(matches!(session.restore::<Note>(id), Err(Error::NotFound)));
    assert_eq!(session.soft_delete::<Note>(id)?.affected_ids, [id]);
    assert!(session.find::<Note>(id)?.is_none());
    assert!(matches!(session.save(&note), Err(Error::NotFound)));
    assert_eq!(session.query::<Note>().only_trashed().to_vec()?.len(), 1);
    assert_eq!(session.restore::<Note>(id)?.affected_ids, [id]);
    assert!(matches!(
        session.query::<Note>().where_eq("", false).to_vec(),
        Err(Error::InvalidField)
    ));
    let query = session.query::<Note>();
    time.set(session.expires_at_ms());
    assert!(matches!(query.to_vec(), Err(Error::Expired)));
    assert!(matches!(session.save(&note), Err(Error::Expired)));
    Ok(())
}

#[cfg(feature = "sqlite")]
#[test]
fn independent_edits_and_failed_save_survive_reopen() -> Result<(), Error> {
    use cantus::{ConflictPolicy, FieldValue};
    struct Temp(std::path::PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    struct Incompatible {
        id: RecordId,
        done: bool,
        description: String,
    }
    cantus_entity! { Incompatible, collection = "notes", id = id { done: bool, description: String } }

    let path = std::env::temp_dir().join(format!("notes-{}", new_record_id()?));
    std::fs::create_dir(&path)?;
    let temp = Temp(path);
    let config = || Cantus::local("org.example.notes").local_sqlite(temp.0.join("notes.db"));
    let id = new_record_id()?;
    {
        let (mut first, _kit) = config()?.create(credentials()?)?;
        let mut a = first.login(credentials()?)?;
        a.save(&Note {
            id,
            done: false,
            description: "base".into(),
        })?;
        let mut left = a.find::<Note>(id)?.ok_or(Error::NotFound)?;
        let mut second = config()?.open()?;
        let mut b = second.login(credentials()?)?;
        let mut right = b.query::<Note>().to_vec()?.pop().ok_or(Error::NotFound)?;
        right.description.push_str(" right");
        b.save(&right)?;
        b.set_field(
            id,
            "notes",
            "future",
            FieldValue::Bool(true),
            ConflictPolicy::LastWriteWins,
        )?;
        left.description.insert_str(0, "left ");
        left.done = true;
        a.save(&left)?;
        // This stages a scalar change before trying to overwrite collaborative text.
        assert!(matches!(
            a.save(&Incompatible {
                id,
                done: false,
                description: "overwrite".into()
            }),
            Err(Error::Data(_))
        ));
    }
    let mut reopened = config()?.open()?;
    let session = reopened.login(credentials()?)?;
    let note = session.find::<Note>(id)?.ok_or(Error::NotFound)?;
    assert!(note.done);
    assert_eq!(note.description, "left base right");
    assert_eq!(session.field(id, "future")?, Some(FieldValue::Bool(true)));
    Ok(())
}
