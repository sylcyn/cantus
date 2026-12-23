//! Two local apps share one identity through the broker without sharing records.
#![cfg(feature = "ipc")]
use cantus::{
    Cantus, Config, ConflictPolicy, DeviceId, Error, FieldValue, IpcTokenScope, LocalIpcDescriptor,
    OctaveId, OpusId, Protection, RecordId, Session,
};
use cantus_clef::{
    ClefError, ClefService, LocalIdentityBroker, LocalIpcServer, MemoryClefStore,
    PendingPasswordLogin, RegisterUserRequest, Username,
};
use cantus_fermata::{EpochKey, SigningKeyPair};
use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const PASSWORD: &str = "Synthetic!Broker64";
const TASKS: &str = "org.example.tasks";
const NOTES: &str = "org.example.notes";
const ID: RecordId = RecordId::from_bytes([9; 16]);

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

/// The process that owns the identity. Apps only ever see their own descriptor.
struct Host {
    clef: ClefService<MemoryClefStore>,
    ipc: LocalIpcServer,
}
impl Host {
    fn start() -> Result<Self> {
        let clef = ClefService::new(
            MemoryClefStore::new(),
            SigningKeyPair::generate()?,
            EpochKey::generate(1)?,
        );
        clef.bootstrap_default_workspace(now()?)?;
        clef.register_user(
            &RegisterUserRequest::new(Username::parse("alice")?, PASSWORD),
            now()?,
        )?;
        let broker = LocalIdentityBroker::new(clef.authority_verifying_key());
        let ipc = LocalIpcServer::builder(broker).start()?;
        let host = Self { clef, ipc };
        host.unlock()?;
        Ok(host)
    }
    fn unlock(&self) -> Result<()> {
        let (pending, request) = PendingPasswordLogin::start(PASSWORD.as_bytes())?;
        let user = Username::parse("alice")?;
        let challenge = self
            .clef
            .begin_login(OpusId::DEFAULT, &user, &request, now()?)?;
        let (proof, kek) = pending.finish(&challenge, None)?;
        let session = self.clef.finish_password_login(&proof, now()?)?;
        let master = ClefService::<MemoryClefStore>::unwrap_session_master_key(&session, &kek)?;
        self.ipc
            .broker()
            .write()
            .map_err(|_| "broker lock")?
            .unlock(session.token, master, now()?)?;
        Ok(())
    }
    fn lock(&self) -> Result<()> {
        self.ipc.broker().write().map_err(|_| "broker lock")?.lock();
        Ok(())
    }
}

struct Directory(PathBuf);
impl Directory {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("ipc-{}", cantus::new_record_id()?));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
    fn app(&self, namespace: &str, file: &str) -> Config {
        Cantus::local(namespace)
            .sqlite(self.0.join(file))
            .device(DeviceId::from_bytes([3; 16]))
            .workspace(OpusId::DEFAULT, OctaveId::DEFAULT)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write(session: &mut Session<'_>, text: &str) -> std::result::Result<(), Error> {
    session.set_field(
        ID,
        "items",
        "name",
        FieldValue::Text(text.into()),
        ConflictPolicy::LastWriteWins,
    )
}

#[test]
fn scoped_grants_stay_with_their_app() -> Result<()> {
    let (host, dir) = (Host::start()?, Directory::new()?);
    let authority = host.clef.authority_verifying_key();
    let tasks = host.ipc.issue_app_descriptor(TASKS)?;
    let notes = host.ipc.issue_app_descriptor(NOTES)?;
    let shown = format!("{tasks:?}");
    assert!(shown.contains(TASKS) && !shown.contains("session_token"));
    assert!(!shown.contains(&format!("{:?}", tasks.session_token)));
    // Relabelling a descriptor does not widen the token behind it.
    let relabelled = LocalIpcDescriptor {
        scope: IpcTokenScope::App(TASKS.into()),
        ..notes.clone()
    };
    let controller = host.ipc.controller_descriptor().clone();

    for descriptor in [notes.clone(), controller] {
        let mut app = dir.app(TASKS, "tasks.sqlite").replica()?;
        assert!(matches!(
            app.attach_ipc(descriptor, authority),
            Err(Error::Denied)
        ));
    }
    let mut app = dir.app(TASKS, "tasks.sqlite").replica()?;
    assert!(matches!(
        app.attach_ipc(relabelled, authority),
        Err(Error::Identity(ClefError::Unauthorized))
    ));
    let stranger = SigningKeyPair::generate()?.verifying_key();
    assert!(app.attach_ipc(tasks.clone(), stranger).is_err());
    assert_eq!(fs::read_dir(&dir.0)?.count(), 0);

    let mut other = dir.app(NOTES, "notes.sqlite").replica()?;
    let mut a = app.attach_ipc(tasks, authority)?;
    assert_eq!(a.profile(), cantus::SessionProfile::Ipc);
    let mut b = other.attach_ipc(notes.clone(), authority)?;
    write(&mut a, "task")?;
    write(&mut b, "note")?;
    assert_eq!(a.user_id()?, b.user_id()?);
    assert_eq!(a.field(ID, "name")?, Some(FieldValue::Text("task".into())));
    assert_eq!(b.field(ID, "name")?, Some(FieldValue::Text("note".into())));
    let archive = dir.0.join("backup.cantus");
    assert!(matches!(
        a.backup(&archive, Protection::new("Synthetic!Archive72".into())?),
        Err(Error::UnsupportedOperation)
    ));
    a.lock();
    // A sibling app cannot open the store with its own valid grant.
    let mut foreign = dir.app(NOTES, "tasks.sqlite").replica()?;
    assert!(matches!(
        foreign.attach_ipc(notes, authority),
        Err(Error::ScopeMismatch)
    ));
    Ok(())
}

#[test]
fn broker_lock_and_reopen() -> Result<()> {
    let (host, dir) = (Host::start()?, Directory::new()?);
    let authority = host.clef.authority_verifying_key();
    let descriptor = host.ipc.issue_app_descriptor(TASKS)?;
    let config = dir.app(TASKS, "tasks.sqlite");
    {
        let mut app = config.clone().replica()?;
        let mut session = app.attach_ipc(descriptor.clone(), authority)?;
        write(&mut session, "kept")?;
        host.lock()?;
        assert!(session.field(ID, "name").is_err());
        assert!(write(&mut session, "after lock").is_err());
        assert!(session.status().is_err());
    }
    let mut app = config.replica()?;
    assert!(app.attach_ipc(descriptor.clone(), authority).is_err());
    host.unlock()?;
    let session = app.attach_ipc(descriptor.clone(), authority)?;
    assert_eq!(
        session.field(ID, "name")?,
        Some(FieldValue::Text("kept".into()))
    );
    assert!(host.ipc.revoke_app_token(TASKS)?);
    assert!(session.field(ID, "name").is_err());
    session.lock();
    assert!(app.attach_ipc(descriptor, authority).is_err());
    Ok(())
}
