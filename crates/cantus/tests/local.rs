//! Local profile public contract tests.
#![cfg(feature = "identity")]
use cantus::{
    Cantus, Config, ConflictPolicy, Credentials, DeviceId, Error, FieldValue, MemoryStore,
    RecordId, RecoveryKit, Storage,
};
use std::{cell::Cell, rc::Rc};

const ID: RecordId = RecordId::from_bytes([9; 16]);
const DEVICE: DeviceId = DeviceId::from_bytes([2; 16]);
const PASSWORD: &str = "Daylight!Libraries53";
const MARKER: &str = "synthetic-local-task-862";
const NOW: u64 = 1_800_000_000_000;

fn config() -> Config {
    Cantus::local("org.example.tasks").device(DEVICE)
}
fn credentials() -> Result<Credentials, Error> {
    Credentials::new("alice", PASSWORD)
}

#[test]
fn memory_reopen_and_expiry() -> Result<(), Error> {
    let clock = Rc::new(Cell::new(NOW));
    let store = MemoryStore::default();
    let cfg = config().memory(store.clone()).with_clock({
        let clock = clock.clone();
        move || clock.get()
    });
    assert!(matches!(cfg.open(), Err(Error::MissingStore)));
    let (mut app, _kit) = cfg.create(credentials()?)?;
    let capabilities = app.capabilities();
    assert_eq!(capabilities.storage, Storage::Memory);
    assert_eq!(
        capabilities.supports(cantus::Feature::Echo),
        cfg!(feature = "echo")
    );
    assert_eq!(
        capabilities.supports(cantus::Feature::Ipc),
        cfg!(feature = "ipc")
    );
    assert_eq!(
        capabilities.supports(cantus::Feature::Governance),
        cfg!(feature = "governance")
    );
    assert_eq!(
        capabilities.supports(cantus::Feature::Sqlite),
        cfg!(feature = "sqlite")
    );
    assert!(matches!(
        cfg.create(credentials()?),
        Err(Error::AlreadyProvisioned)
    ));
    assert!(matches!(
        Cantus::local("other").memory(store).device(DEVICE).open(),
        Err(Error::ScopeMismatch)
    ));
    let mut session = app.login(credentials()?)?;
    assert_eq!(session.profile(), cantus::SessionProfile::Local);
    let uid = session.user_id()?;
    assert_eq!(format!("{session:?}"), "Session([REDACTED])");
    session.set_field(
        ID,
        "tasks",
        "name",
        FieldValue::Text(MARKER.into()),
        ConflictPolicy::LastWriteWins,
    )?;
    clock.set(session.expires_at_ms());
    assert!(matches!(session.field(ID, "name"), Err(Error::Expired)));
    assert!(matches!(
        session.set_field(
            ID,
            "tasks",
            "name",
            FieldValue::Text("bad".into()),
            ConflictPolicy::LastWriteWins
        ),
        Err(Error::Expired)
    ));
    clock.set(NOW);
    assert!(matches!(session.user_id(), Err(Error::Expired)));
    session.lock();
    assert!(matches!(
        app.login(Credentials::new("alice", "incorrect")?),
        Err(Error::AuthenticationFailed)
    ));
    drop(app);
    let mut reopened = cfg.open()?;
    let session = reopened.login(credentials()?)?;
    assert_eq!(uid, session.user_id()?);
    assert_eq!(
        session.field(ID, "name")?,
        Some(FieldValue::Text(MARKER.into()))
    );
    assert!(matches!(session.field(ID, " "), Err(Error::InvalidField)));
    drop(session);
    reopened.login(credentials()?)?.lock();
    Ok(())
}

/// Everything a user can do with a kit, on either store.
fn kit_lifecycle(cfg: &Config) -> Result<(), Error> {
    const NEXT: &str = "Moonlit!Archives68";
    let login = |password: &str| Credentials::new("alice", password);
    let task = Some(FieldValue::Text(MARKER.into()));
    let (mut app, kit) = cfg.create(credentials()?)?;
    assert_eq!(format!("{kit:?}"), "RecoveryKit([REDACTED])");
    let mut session = app.login(credentials()?)?;
    let user = session.user_id()?;
    session.set_field(
        ID,
        "tasks",
        "name",
        FieldValue::Text(MARKER.into()),
        ConflictPolicy::LastWriteWins,
    )?;
    session.lock();

    // Another workspace's kit is well formed but opens nothing here.
    let (_, foreign) = Cantus::local("other")
        .device(DEVICE)
        .create(credentials()?)?;
    let typed = kit.to_printable();
    assert!(matches!(
        RecoveryKit::parse(&typed[1..]),
        Err(Error::InvalidRecoveryKit)
    ));
    let typed = RecoveryKit::parse(typed.to_lowercase().replace('-', " "))?;
    assert!(!app.recovery_kit_confirmed()?);
    assert!(matches!(
        app.confirm_recovery_kit(&foreign),
        Err(Error::AuthenticationFailed)
    ));
    assert!(!app.recovery_kit_confirmed()?);
    app.confirm_recovery_kit(&typed)?;
    assert!(app.recovery_kit_confirmed()?);

    // Refused attempts leave the password, kit and confirmation alone.
    for (kit, login) in [
        (&foreign, login(NEXT)?),
        (&typed, Credentials::new("bob", NEXT)?),
    ] {
        assert!(matches!(
            app.recover(kit, login),
            Err(Error::AuthenticationFailed)
        ));
    }
    let weak = app.recover(&typed, login("weak")?);
    assert_eq!(
        weak.err().map(|e| e.to_string()).as_deref(),
        Some("password is too weak")
    );
    assert!(matches!(
        app.replace_recovery_kit(login(NEXT)?),
        Err(Error::AuthenticationFailed)
    ));
    assert!(app.recovery_kit_confirmed()?);
    app.login(credentials()?)?.lock();

    let second = app.recover(&typed, login(NEXT)?)?;
    assert!(!app.recovery_kit_confirmed()?);
    drop(app);
    let mut app = cfg.open()?;
    assert!(matches!(
        app.login(credentials()?),
        Err(Error::AuthenticationFailed)
    ));
    let session = app.login(login(NEXT)?)?;
    assert_eq!(session.user_id()?, user);
    assert_eq!(session.field(ID, "name")?, task);
    session.lock();

    // The used kit is cancelled, then replacing cancels the second one.
    let third = app.replace_recovery_kit(login(NEXT)?)?;
    for old in [&typed, &second] {
        assert!(matches!(
            app.recover(old, credentials()?),
            Err(Error::AuthenticationFailed)
        ));
        assert!(matches!(
            app.confirm_recovery_kit(old),
            Err(Error::AuthenticationFailed)
        ));
    }
    app.login(login(NEXT)?)?.lock();
    let _fourth = app.recover(&third, credentials()?)?;
    assert_eq!(app.login(credentials()?)?.field(ID, "name")?, task);
    Ok(())
}

#[test]
fn recovery_kit_in_memory() -> Result<(), Error> {
    kit_lifecycle(&config())
}

#[test]
fn invalid_scope_and_redaction() -> Result<(), Error> {
    assert_eq!(format!("{:?}", credentials()?), "Credentials([REDACTED])");
    assert!(matches!(
        Cantus::local("bad..app")
            .device(DEVICE)
            .create(credentials()?),
        Err(Error::InvalidScope)
    ));
    assert!(matches!(
        Cantus::local("tasks").open(),
        Err(Error::InvalidScope)
    ));
    assert!(matches!(
        config()
            .workspace(
                cantus::OpusId::from_bytes([0; 16]),
                cantus::OctaveId::DEFAULT
            )
            .open(),
        Err(Error::InvalidScope)
    ));
    #[cfg(not(feature = "sqlite"))]
    assert!(matches!(
        config().sqlite("ignored").open(),
        Err(Error::UnsupportedFeature)
    ));
    Ok(())
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use super::*;
    use cantus::{OctaveId, OpusId};
    use std::{
        fs,
        path::{Path, PathBuf},
        process::Command,
    };
    type Test = Result<(), Box<dyn std::error::Error>>;
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn db(path: &Path) -> Config {
        config()
            .workspace(OpusId::from_bytes([3; 16]), OctaveId::from_bytes([4; 16]))
            .sqlite(path)
    }

    fn child(path: &Path) -> Test {
        let cfg = db(path);
        let create = std::env::var_os("CANTUS_M1_CREATE").is_some();
        let mut app = if create {
            cfg.create(credentials()?)?.0
        } else {
            cfg.open()?
        };
        assert_eq!(app.capabilities().storage, Storage::Sqlite);
        assert!(!format!("{app:?}").contains(PASSWORD));
        let mut s = app.login(credentials()?)?;
        if create {
            s.set_field(
                ID,
                "tasks",
                "name",
                FieldValue::Text(MARKER.into()),
                ConflictPolicy::LastWriteWins,
            )?;
        } else {
            assert_eq!(s.field(ID, "name")?, Some(FieldValue::Text(MARKER.into())));
        }
        s.lock();
        Ok(())
    }

    fn run(path: &Path, create: bool) -> Test {
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.args(["--exact", "sqlite::independent_processes_and_no_overwrite"])
            .env("CANTUS_M1_TEST_DB", path)
            .env_remove("CANTUS_M1_CREATE");
        if create {
            cmd.env("CANTUS_M1_CREATE", "1");
        }
        let result = cmd.output()?;
        assert!(
            result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
            "{result:?}"
        );
        Ok(())
    }

    fn temp() -> Result<Temp, Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("cantus-kit-{}", cantus::new_record_id()?));
        fs::create_dir(&dir)?;
        Ok(Temp(dir))
    }

    #[test]
    fn recovery_kit_on_disk() -> Test {
        let dir = temp()?;
        Ok(kit_lifecycle(&db(&dir.0.join("app.db")))?)
    }

    /// An app left open while another process recovers the same workspace.
    #[test]
    fn recovery_beside_an_open_app() -> Test {
        let dir = temp()?;
        let cfg = db(&dir.0.join("app.db"));
        let next = || Credentials::new("alice", "Moonlit!Archives68");
        let (mut stale, kit) = cfg.create(credentials()?)?;
        let replacement = cfg.open()?.recover(&kit, next()?)?;
        assert!(matches!(
            stale.replace_recovery_kit(credentials()?),
            Err(Error::AuthenticationFailed)
        ));
        assert!(matches!(
            stale.confirm_recovery_kit(&kit),
            Err(Error::AuthenticationFailed)
        ));
        stale.login(next()?)?.lock();
        stale.confirm_recovery_kit(&replacement)?;
        assert!(cfg.open()?.recovery_kit_confirmed()?);
        Ok(())
    }

    #[test]
    fn independent_processes_and_no_overwrite() -> Test {
        if let Some(path) = std::env::var_os("CANTUS_M1_TEST_DB") {
            return child(Path::new(&path));
        }
        let dir = std::env::temp_dir().join(format!(
            "cantus-m1-{}",
            RecordId::from_bytes(cantus_fermata::random_array()?)
        ));
        fs::create_dir(&dir)?;
        let dir = Temp(dir);
        let path = dir.0.join("app.db");
        let cfg = db(&path);
        assert!(matches!(cfg.open(), Err(Error::MissingStore)));
        assert!(cfg.create(Credentials::new("alice", "bad")?).is_err());
        assert!(!path.exists());
        run(&path, true)?;
        let old = fs::read(&path)?;
        for text in [PASSWORD, MARKER] {
            assert!(!old.windows(text.len()).any(|w| w == text.as_bytes()));
        }
        assert!(matches!(
            cfg.create(credentials()?),
            Err(Error::AlreadyProvisioned)
        ));
        for wrong in [
            config().sqlite(&path),
            cfg.clone().device(DeviceId::from_bytes([1; 16])),
            Cantus::local("other")
                .device(DEVICE)
                .workspace(OpusId::from_bytes([3; 16]), OctaveId::from_bytes([4; 16]))
                .sqlite(&path),
        ] {
            assert!(matches!(wrong.open(), Err(Error::ScopeMismatch)));
        }
        assert_eq!(old, fs::read(&path)?);
        {
            let mut app = cfg.open()?;
            assert!(matches!(
                app.login(Credentials::new("alice", "wrong")?),
                Err(Error::AuthenticationFailed)
            ));
            assert!(matches!(
                app.login(Credentials::new("bob", PASSWORD)?),
                Err(Error::AuthenticationFailed)
            ));
        }
        assert_eq!(old, fs::read(&path)?);
        run(&path, false)?;
        let conn = rusqlite::Connection::open(&path)?;
        let migrations: i64 =
            conn.query_row("SELECT COUNT(*) FROM _cantus_migrations", [], |r| r.get(0))?;
        assert_eq!(migrations, 2);
        let other = dir.0.join("other.db");
        fs::write(&other, b"unrelated")?;
        assert!(matches!(db(&other).open(), Err(Error::UnsupportedLayout)));
        assert_eq!(fs::read(other)?, b"unrelated");
        Ok(())
    }
}
