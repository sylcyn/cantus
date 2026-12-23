//! Echo accounts through the public facade: leases, local failures and mismatched files.
#![cfg(feature = "echo")]
use cantus::{
    Cantus, Config, ConflictPolicy, Credentials, EchoKitFile, EchoRecoveryKit, EchoTarget, Error,
    FieldValue, OctaveId, OpusId, RecordId, RecoveryPurpose, RecoveryStatus, Session,
    SessionProfile,
};
use cantus_echo::{EchoKeyBundle, EchoServer, EchoServerBuilder};
use std::{
    cell::Cell,
    fs,
    path::{Path, PathBuf},
    rc::Rc,
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const OLD: &str = "Original!Pass41";
const NEW: &str = "Replaced!Pass67";
const ID: RecordId = RecordId::from_bytes([9; 16]);

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

struct Directory(PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Directory {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("facade-{}", cantus::new_record_id()?));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
    fn kit(&self, name: &str) -> Result<EchoRecoveryKit> {
        Ok(EchoRecoveryKit::read_private(self.0.join(name))?)
    }
    fn reserve(&self, name: &str) -> Result<EchoKitFile> {
        Ok(EchoKitFile::reserve(self.0.join(name))?)
    }
}

/// A device whose clock the test controls.
struct Device {
    config: Config,
    clock: Rc<Cell<u64>>,
}
impl Device {
    fn new(database: &Path) -> Result<Self> {
        let clock = Rc::new(Cell::new(now()?));
        let shared = Rc::clone(&clock);
        Ok(Self {
            config: Cantus::local("org.example.tasks")
                .local_sqlite(database)?
                .with_clock(move || shared.get()),
            clock,
        })
    }
}

#[cfg(feature = "passkeys")]
#[path = "echo/passkeys.rs"]
mod passkeys;

fn relay() -> Result<(EchoServer, EchoTarget)> {
    start(EchoServer::builder())
}

fn start(builder: EchoServerBuilder) -> Result<(EchoServer, EchoTarget)> {
    let server = builder.start()?;
    server.clef().bootstrap_default_workspace(now()?)?;
    let target = EchoTarget {
        address: server.local_addr(),
        node: server.node_verifying_key(),
    };
    Ok((server, target))
}

fn invite(server: &EchoServer) -> Result<[u8; 32]> {
    Ok(server.issue_registration_invite(OpusId::DEFAULT, OctaveId::DEFAULT, 60_000)?)
}

fn login(password: &str) -> std::result::Result<Credentials, Error> {
    Credentials::new("ada", password)
}

fn write(session: &mut Session<'_>, text: &str) -> std::result::Result<(), Error> {
    let value = FieldValue::Text(text.into());
    session.set_field(ID, "items", "name", value, ConflictPolicy::LastWriteWins)
}

/// The file holds access sealed under the password, so a copy would allow guessing offline.
#[test]
fn a_new_device_database_is_private() -> Result<()> {
    let dir = Directory::new()?;
    let (server, target) = relay()?;
    let path = dir.0.join("a.sqlite");
    let mut replica = Device::new(&path)?.config.replica()?;
    let _enrolled = replica.enroll(
        target,
        login(OLD)?,
        invite(&server)?,
        &mut dir.reserve("1")?,
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    }
    #[cfg(windows)]
    {
        use cantus_tonic::os_security::{create_owner_only_file, windows::read_file_dacl_sddl};
        let private = dir.0.join("private");
        drop(create_owner_only_file(&private)?);
        assert_eq!(read_file_dacl_sddl(&path)?, read_file_dacl_sddl(&private)?);
    }
    Ok(())
}

#[test]
fn a_lease_keeps_its_original_expiry_through_a_recovery() -> Result<()> {
    let dir = Directory::new()?;
    let (server, target) = relay()?;
    let a = Device::new(&dir.0.join("a.sqlite"))?;
    let mut old = a.config.clone().replica()?;
    let mut enrolled = old.enroll(
        target,
        login(OLD)?,
        invite(&server)?,
        &mut dir.reserve("1")?,
    )?;
    assert_eq!(enrolled.receipt.purpose, RecoveryPurpose::Enrol);
    assert_eq!(enrolled.receipt.user_id, enrolled.session.user_id()?);
    let expires = enrolled.session.expires_at_ms();
    write(&mut enrolled.session, "kept")?;

    // Device B has never signed in and does not know the old password.
    let b = Device::new(&dir.0.join("b.sqlite"))?;
    let mut fresh = b.config.replica()?;
    let receipt =
        fresh.recover_with_kit(target, &dir.kit("1")?, login(NEW)?, &mut dir.reserve("2")?)?;
    assert_eq!(receipt.purpose, RecoveryPurpose::Recover);
    assert!(!dir.0.join("b.sqlite").exists());
    let session = fresh.login_remote(target, login(NEW)?)?;
    assert_eq!(session.user_id()?, receipt.user_id);
    assert_eq!(session.security_events()?.len(), 2);

    // The session that was open on A stops at its next online check.
    assert!(enrolled.session.sync().is_err());
    assert!(enrolled.session.security_events().is_err());
    enrolled.session.lock();

    // Offline access lasts to the last millisecond, and failed sign-ins do not move the end.
    let mut a_again = a.config.clone().replica()?;
    for _ in 0..2 {
        assert!(a_again.login_remote(target, login(OLD)?).is_err());
        let offline = a_again.login_offline(login(OLD)?)?;
        assert_eq!(offline.expires_at_ms(), expires);
        assert_eq!(offline.profile(), SessionProfile::EchoOffline);
        offline.lock();
    }
    assert!(a_again.login_offline(login(NEW)?).is_err());
    a.clock.set(expires - 1);
    let mut offline = a_again.login_offline(login(OLD)?)?;
    write(&mut offline, "written at the last moment")?;
    a.clock.set(expires);
    assert!(matches!(offline.field(ID, "name"), Err(Error::Expired)));
    offline.lock();
    let has_expired = |r: &mut cantus::Replica| -> std::result::Result<bool, Error> {
        Ok(matches!(r.login_offline(login(OLD)?), Err(Error::Expired)))
    };
    assert!(has_expired(&mut a_again)?);
    assert!(a_again.login_remote(target, login(OLD)?).is_err());
    assert!(has_expired(&mut a_again)?);

    // Only the new password renews it. Local work is still there and now reaches the relay.
    a.clock.set(now()?);
    let mut session = a_again.login_remote(target, login(NEW)?)?;
    assert_eq!(session.sync()?.pushed_ops, 2);
    session.lock();
    // A handle opened before the renewal reads the new lease and refuses the old password.
    assert!(old.login_offline(login(OLD)?).is_err());
    old.login_offline(login(NEW)?)?.lock();
    Ok(())
}

#[test]
fn local_failures_after_a_commit_need_no_second_change() -> Result<()> {
    let dir = Directory::new()?;
    let (server, target) = relay()?;
    let token = invite(&server)?;

    // The database directory does not exist yet, so only the local step fails.
    let missing = dir.0.join("later");
    let device = Device::new(&missing.join("tasks.sqlite"))?;
    let mut replica = device.config.replica()?;
    let result = replica.enroll(target, login(OLD)?, token, &mut dir.reserve("1")?);
    assert!(matches!(result, Err(Error::NeedsBinding(_))));
    drop(result);
    let kit = dir.kit("1")?;
    assert!(matches!(
        replica.reconcile_recovery(target, &kit)?,
        RecoveryStatus::Committed { active: true, .. }
    ));
    fs::create_dir(&missing)?;
    replica.login_remote(target, login(OLD)?)?.lock();
    assert!(matches!(
        replica.enroll(target, login(OLD)?, token, &mut dir.reserve("2")?),
        Err(Error::AlreadyProvisioned)
    ));
    assert!(!dir.0.join("2").exists());

    // This device's clock is wrong, so it can't accept the first session.
    let device = Device::new(&dir.0.join("clock.sqlite"))?;
    device.clock.set(now()? + 24 * 60 * 60 * 1_000);
    let mut replica = device.config.replica()?;
    let bob = || Credentials::new("bob", OLD);
    let result = replica.enroll(target, bob()?, invite(&server)?, &mut dir.reserve("3")?);
    assert!(matches!(result, Err(Error::NeedsLogin(_))));
    drop(result);
    device.clock.set(now()?);
    replica.login_remote(target, bob()?)?.lock();
    Ok(())
}

#[test]
fn a_file_for_another_place_is_never_sent() -> Result<()> {
    let dir = Directory::new()?;
    let (server, target) = relay()?;
    let a = Device::new(&dir.0.join("a.sqlite"))?;
    let mut replica = a.config.clone().replica()?;
    replica
        .enroll(
            target,
            login(OLD)?,
            invite(&server)?,
            &mut dir.reserve("1")?,
        )?
        .session
        .lock();
    let b = Device::new(&dir.0.join("b.sqlite"))?;
    let bob = || Credentials::new("bob", OLD);
    let mut other = b.config.clone().replica()?;
    other
        .enroll(target, bob()?, invite(&server)?, &mut dir.reserve("2")?)?
        .session
        .lock();
    // With the relay gone, only a local refusal can give these exact answers.
    drop(server);
    let kit = dir.kit("1")?;
    let refuse = |config: Config, target| -> Result<Error> {
        let result =
            config
                .replica()?
                .recover_with_kit(target, &kit, login(NEW)?, &mut dir.reserve("3")?);
        assert!(!dir.0.join("3").exists());
        Ok(result.err().ok_or("accepted")?)
    };
    let changed = EchoTarget {
        node: EchoKeyBundle::generate()?.node_identity.verifying_key(),
        ..target
    };
    assert!(matches!(
        refuse(a.config.clone(), changed)?,
        Error::RelayIdentity
    ));
    let elsewhere = a
        .config
        .clone()
        .workspace(OpusId::DEFAULT, OctaveId::from_bytes([7; 16]));
    assert!(matches!(refuse(elsewhere, target)?, Error::ScopeMismatch));
    assert!(matches!(
        refuse(b.config.clone(), target)?,
        Error::ScopeMismatch
    ));
    assert!(matches!(
        refuse(a.config.clone(), target)?,
        Error::RelayUnavailable
    ));
    Ok(())
}
