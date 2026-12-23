//! Account-free vaults through the public API. `Host` stands in for the operating system and lives
//! only here. Real Windows protection is tested in `vault_windows.rs`.
#![cfg(feature = "vault")]
use cantus::{
    Cantus, ConflictPolicy, EntitySchema, Error, FieldValue, KeyProtector, Protection, RecordId,
    SecretBytes, Vault, VaultConfig, VaultKit, VaultKitFile, VaultRecovery, WatchUpdate,
    cantus_entity, new_record_id,
};
use rusqlite::Connection;
use std::{
    cell::{Cell, RefCell},
    fs,
    path::PathBuf,
    rc::Rc,
};

type Hook = Rc<RefCell<Option<Box<dyn FnOnce()>>>>;

/// Masks the key with its own number, so another host releases a different key.
#[derive(Clone, Default)]
struct Host {
    number: u8,
    lost: Rc<Cell<bool>>,
    before_protect: Hook,
    before_release: Hook,
}
impl Host {
    fn new(number: u8) -> Self {
        Self {
            number,
            ..Self::default()
        }
    }
    fn mask(&self, bytes: &[u8]) -> Vec<u8> {
        bytes.iter().map(|b| b ^ self.number).collect()
    }
}
fn fire(hook: &Hook) {
    let hook = hook.borrow_mut().take();
    if let Some(hook) = hook {
        hook();
    }
}
impl KeyProtector for Host {
    fn protect(&self, key: &SecretBytes) -> Result<Vec<u8>, Error> {
        fire(&self.before_protect);
        Ok(self.mask(key.as_slice()))
    }
    fn release(&self, blob: &[u8]) -> Result<SecretBytes, Error> {
        fire(&self.before_release);
        if self.lost.get() {
            return Err(Error::ProtectorUnavailable);
        }
        Ok(SecretBytes::from_vec(self.mask(blob)))
    }
}

struct Dir(PathBuf);
impl Dir {
    fn new() -> Result<Self, Error> {
        let path = std::env::temp_dir().join(format!("cantus-vault-{}", new_record_id()?));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
    fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    fn vault(&self, host: &Host) -> VaultConfig {
        Cantus::vault("org.example.vault")
            .sqlite(self.at("vault.sqlite"))
            .device_protected(host.clone())
    }
    fn output(&self, name: &str) -> Result<VaultKitFile, Error> {
        Ok(VaultKitFile::create(self.at(name))?)
    }
    fn kit(&self, name: &str) -> Result<VaultKit, Error> {
        VaultKit::parse(fs::read_to_string(self.at(name))?)
    }
    fn create(&self, host: &Host, kit: &str) -> Result<Vault, Error> {
        self.vault(host)
            .create(VaultRecovery::WithKit(self.output(kit)?))
    }
    fn names(&self) -> Result<Vec<String>, Error> {
        let mut names = Vec::new();
        for entry in fs::read_dir(&self.0)? {
            names.push(entry?.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Note {
    id: RecordId,
    title: String,
    done: bool,
}
cantus_entity! { Note, collection = "notes", id = id { title: String, done: bool } }
fn note(title: &str) -> Result<Note, Error> {
    Ok(Note {
        id: new_record_id()?,
        title: title.into(),
        done: false,
    })
}

fn passphrase() -> Result<Protection, Error> {
    Protection::new("synthetic archive passphrase".into())
}

/// The same calls must behave the same on a session and a vault.
macro_rules! records_contract {
    ($store:expr) => {{
        let store = $store;
        store.save(&note("first")?)?;
        let mut second = note("second")?;
        store.save(&second)?;
        assert_eq!(store.save(&second)?.affected_ids.len(), 0);
        store.index_field::<Note>("title")?;

        let plan = store
            .query::<Note>()
            .where_eq("done", false)
            .order_by_desc("title")
            .take(5)
            .into_watch_plan()?;
        let (start, mut watch) = store.subscribe(plan)?;
        assert!(matches!(start, WatchUpdate::Reset { rows, .. } if rows.len() == 2));
        assert!(store.poll(&mut watch)?.is_none());
        second.done = true;
        store.save(&second)?;
        assert!(matches!(
            store.poll(&mut watch)?,
            Some(WatchUpdate::Delta { removed_ids, .. }) if removed_ids == [second.id]
        ));
        assert!(matches!(store.refresh(&mut watch)?, WatchUpdate::Reset { .. }));
        watch.close();
        assert!(matches!(store.poll(&mut watch), Err(Error::InvalidWatch)));

        assert_eq!(store.query::<Note>().where_eq("title", "second").count()?, 1);
        assert!(matches!(
            store.query::<Note>().where_eq("", false).to_vec(),
            Err(Error::InvalidField)
        ));
        store.set_field(
            second.id,
            "notes",
            "title",
            FieldValue::Text("renamed".into()),
            ConflictPolicy::LastWriteWins,
        )?;
        assert_eq!(
            store.field(second.id, "title")?,
            Some(FieldValue::Text("renamed".into()))
        );
        store.soft_delete::<Note>(second.id)?;
        assert!(store.find::<Note>(second.id)?.is_none());
        assert!(matches!(store.save(&second), Err(Error::NotFound)));
        assert_eq!(store.query::<Note>().only_trashed().count()?, 1);
        store.restore::<Note>(second.id)?;
        assert!(matches!(store.shred::<Note>(second.id), Err(Error::NotFound)));
        store.soft_delete::<Note>(second.id)?;
        store.shred::<Note>(second.id)?;
        assert_eq!(store.query::<Note>().only_trashed().count()?, 0);
        assert_eq!(store.status()?.visible_conflicts, 0);
        assert_eq!(store.query::<Note>().count()?, 1);
    }};
}

#[test]
fn records_survive_restarts_and_leave_no_plaintext() -> Result<(), Error> {
    let (dir, host) = (Dir::new()?, Host::new(7));
    let note = note("marker-plaintext-title")?;
    {
        let mut vault = dir.create(&host, "kit")?;
        assert!(vault.has_kit());
        assert_eq!(format!("{vault:?}"), "Vault([REDACTED])");
        records_contract!(&mut vault);
        vault.save(&note)?;
        let kit = fs::read_to_string(dir.at("kit"))?;
        let kit = kit.trim().as_bytes();
        // The log is still open here, so check it too.
        for name in dir.names()?.iter().filter(|name| *name != "kit") {
            let bytes = fs::read(dir.at(name))?;
            for secret in [b"marker-plaintext-title".as_slice(), kit] {
                assert!(!bytes.windows(secret.len()).any(|part| part == secret));
            }
        }
    }
    assert_eq!(dir.names()?, ["kit", "vault.sqlite"]);
    let vault = dir.vault(&host).open()?;
    assert_eq!(vault.find::<Note>(note.id)?.as_ref(), Some(&note));
    assert!(
        format!("{:?} {:?}", dir.vault(&host), dir.kit("kit")?)
            .find("vault.sqlite")
            .is_none()
    );
    vault.lock();

    let db = Connection::open(dir.at("vault.sqlite"))?;
    let mut names = db.prepare("SELECT name FROM sqlite_schema WHERE type='table'")?;
    for name in names.query_map([], |r| r.get::<_, String>(0))? {
        let name = name?;
        assert!(
            name.starts_with("cadence_") || matches!(&*name, "cantus_vault" | "_cantus_migrations"),
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn schemas_apply_and_a_watch_belongs_to_one_handle() -> Result<(), Error> {
    let (dir, host) = (Dir::new()?, Host::new(7));
    let mut vault = dir.create(&host, "kit")?;
    let schema = || {
        EntitySchema::for_type::<Note>(1)
            .field("title")
            .stored_as("name")
            .finish()
    };
    vault.register_schema(schema()?)?;
    assert!(matches!(
        vault.register_schema(schema()?),
        Err(Error::Schema(_))
    ));
    let note = note("mapped")?;
    vault.save(&note)?;
    let plan = vault.query::<Note>().take(5).into_watch_plan()?;
    let (_, mut watch) = vault.subscribe(plan)?;
    vault.lock();
    let mut vault = dir.vault(&host).open()?;
    assert!(matches!(vault.poll(&mut watch), Err(Error::InvalidWatch)));
    assert_eq!(
        vault.field(note.id, "name")?,
        Some(FieldValue::Text("mapped".into()))
    );
    Ok(())
}

#[test]
fn creation_never_replaces_and_failures_leave_nothing() -> Result<(), Error> {
    struct Unsupported;
    impl KeyProtector for Unsupported {
        fn protect(&self, _: &SecretBytes) -> Result<Vec<u8>, Error> {
            Err(Error::UnsupportedFeature)
        }
        fn release(&self, _: &[u8]) -> Result<SecretBytes, Error> {
            Err(Error::UnsupportedFeature)
        }
    }
    struct Broken(Vec<u8>);
    impl KeyProtector for Broken {
        fn protect(&self, _: &SecretBytes) -> Result<Vec<u8>, Error> {
            Ok(vec![0; 40])
        }
        fn release(&self, _: &[u8]) -> Result<SecretBytes, Error> {
            Ok(SecretBytes::from_vec(self.0.clone()))
        }
    }
    let (dir, host) = (Dir::new()?, Host::new(7));
    let with = |dir: &Dir| dir.output("kit").map(VaultRecovery::WithKit);
    let bare = Cantus::vault("org.example.vault").sqlite(dir.at("vault.sqlite"));
    assert!(matches!(
        bare.create(with(&dir)?),
        Err(Error::UnsupportedFeature)
    ));
    assert!(matches!(
        bare.clone()
            .device_protected(Unsupported)
            .create(with(&dir)?),
        Err(Error::UnsupportedFeature)
    ));
    for bytes in [vec![], vec![0; 32], vec![1; 31], vec![1; 33]] {
        assert!(matches!(
            bare.clone()
                .device_protected(Broken(bytes))
                .create(with(&dir)?),
            Err(Error::ProtectorUnavailable)
        ));
    }
    // The right shape but the wrong key.
    assert!(matches!(
        bare.clone()
            .device_protected(Broken(vec![1; 32]))
            .create(with(&dir)?),
        Err(Error::AuthenticationFailed)
    ));
    assert!(matches!(dir.vault(&host).open(), Err(Error::MissingStore)));
    for name in ["", "a..b", "a:b"] {
        let config = Cantus::vault(name)
            .sqlite(dir.at("vault.sqlite"))
            .device_protected(host.clone());
        assert!(matches!(
            config.create(with(&dir)?),
            Err(Error::InvalidScope)
        ));
    }
    let nowhere = dir.vault(&host).sqlite(dir.at("missing").join("v.sqlite"));
    assert!(matches!(
        nowhere.create(with(&dir)?),
        Err(Error::MissingStore)
    ));
    assert_eq!(dir.names()?.len(), 0);

    dir.create(&host, "kit")?.lock();
    let before = fs::read(dir.at("vault.sqlite"))?;
    assert!(VaultKitFile::create(dir.at("kit")).is_err());
    assert!(matches!(
        dir.vault(&host).create(VaultRecovery::DeviceOnly),
        Err(Error::AlreadyProvisioned)
    ));
    assert_eq!(fs::read(dir.at("vault.sqlite"))?, before);

    // Another creator wins while the host is busy.
    let race = Dir::new()?;
    let slow = Host::new(7);
    let (winner, other) = (race.vault(&host), slow.before_protect.clone());
    *other.borrow_mut() = Some(Box::new(move || {
        assert!(winner.create(VaultRecovery::DeviceOnly).is_ok());
    }));
    assert!(matches!(
        race.vault(&slow).create(VaultRecovery::DeviceOnly),
        Err(Error::AlreadyProvisioned)
    ));
    assert!(!race.vault(&host).open()?.has_kit());
    assert_eq!(race.names()?, ["vault.sqlite"]);
    Ok(())
}

#[test]
fn a_changed_store_is_refused_and_left_alone() -> Result<(), Error> {
    let (dir, other, host) = (Dir::new()?, Dir::new()?, Host::new(7));
    dir.create(&host, "kit")?.lock();
    other.create(&host, "kit")?.lock();
    let path = dir.at("vault.sqlite");
    let good = fs::read(&path)?;
    let refused = |config: &VaultConfig, what: &str| -> Result<Error, Error> {
        let before = fs::read(&path)?;
        let error = config.open().err().ok_or(Error::OutcomeUnknown)?;
        assert_eq!(fs::read(&path)?, before, "{what}");
        assert_eq!(dir.names()?, ["kit", "vault.sqlite"], "{what}");
        Ok(error)
    };
    let config = dir.vault(&host);
    let wrong_name = Cantus::vault("org.example.other")
        .sqlite(&path)
        .device_protected(host.clone());
    assert!(matches!(
        refused(&wrong_name, "name")?,
        Error::ScopeMismatch
    ));
    let lost = Host::new(7);
    lost.lost.set(true);
    assert!(matches!(
        refused(&dir.vault(&lost), "lost")?,
        Error::ProtectorUnavailable
    ));
    assert!(matches!(
        refused(&dir.vault(&Host::new(8)), "host")?,
        Error::AuthenticationFailed
    ));
    let change = |sql: &str| -> Result<(), Error> {
        fs::write(&path, &good)?;
        let db = Connection::open(&path)?;
        db.execute(
            "ATTACH ?1 AS o",
            [other.at("vault.sqlite").to_string_lossy()],
        )?;
        db.execute_batch(sql)?;
        Ok(())
    };
    for sql in [
        "UPDATE cantus_vault SET kit=0",
        "UPDATE cantus_vault SET generation=2",
        "UPDATE cantus_vault SET salt=randomblob(16)",
        "UPDATE cantus_vault SET blob=randomblob(32)",
        "UPDATE cantus_vault SET sealed=randomblob(length(sealed))",
        "UPDATE cantus_vault SET sealed=x''",
        "UPDATE cantus_vault SET scope=(SELECT scope FROM o.cantus_vault)",
        "UPDATE cantus_vault SET (salt,blob)=(SELECT salt,blob FROM o.cantus_vault)",
        "UPDATE cantus_vault SET sealed=(SELECT sealed FROM o.cantus_vault)",
    ] {
        change(sql)?;
        assert!(
            matches!(refused(&config, sql)?, Error::AuthenticationFailed),
            "{sql}"
        );
    }
    for sql in [
        "UPDATE cantus_vault SET version=2",
        "UPDATE cantus_vault SET generation=0",
        "UPDATE cantus_vault SET salt=x'00'",
        "UPDATE cantus_vault SET sealed=zeroblob(9000)",
        "UPDATE cantus_vault SET blob=zeroblob(9000)",
        "DELETE FROM cantus_vault",
        "DROP TABLE cantus_vault",
        "CREATE TABLE cantus_local(singleton)",
        "CREATE TABLE clef_users(id)",
        "CREATE TABLE cadencex(id)",
        "CREATE VIEW cadence_view AS SELECT 1",
        "CREATE TRIGGER cadence_t AFTER UPDATE ON cantus_vault BEGIN SELECT 1; END",
    ] {
        change(sql)?;
        assert!(
            matches!(refused(&config, sql)?, Error::UnsupportedLayout),
            "{sql}"
        );
    }
    fs::write(&path, b"not a database at all")?;
    assert!(matches!(
        refused(&config, "text")?,
        Error::UnsupportedLayout
    ));
    fs::write(&path, &good)?;
    config.open()?.lock();
    Ok(())
}

#[test]
fn a_kit_replaces_a_lost_host_key() -> Result<(), Error> {
    let (dir, host, next) = (Dir::new()?, Host::new(7), Host::new(9));
    let note = note("kept")?;
    dir.create(&host, "first")?.save(&note)?;
    let copy = fs::read(dir.at("vault.sqlite"))?;
    host.lost.set(true);
    assert!(matches!(
        dir.vault(&host).open(),
        Err(Error::ProtectorUnavailable)
    ));

    let config = dir.vault(&next);
    let stranger = Dir::new()?;
    stranger.create(&next, "kit")?.lock();
    assert!(matches!(
        config.recover(&stranger.kit("kit")?, dir.output("unused")?),
        Err(Error::AuthenticationFailed)
    ));
    assert!(!dir.at("unused").exists());
    assert!(matches!(
        VaultKit::parse("ABCD-1234"),
        Err(Error::InvalidRecoveryKit)
    ));

    let first = dir.kit("first")?;
    config.verify_kit(&first)?;
    let vault = config.recover(&first, dir.output("second")?)?;
    assert_eq!(vault.find::<Note>(note.id)?.as_ref(), Some(&note));
    vault.lock();
    host.lost.set(false);
    assert!(matches!(
        dir.vault(&host).open(),
        Err(Error::AuthenticationFailed)
    ));
    assert!(matches!(
        config.verify_kit(&first),
        Err(Error::AuthenticationFailed)
    ));
    assert!(matches!(
        config.recover(&first, dir.output("unused")?),
        Err(Error::AuthenticationFailed)
    ));

    let mut vault = config.open()?;
    vault.replace_kit(dir.output("third")?)?;
    // The open handle keeps working, because the records keep their key.
    assert_eq!(vault.find::<Note>(note.id)?.as_ref(), Some(&note));
    vault.lock();
    assert!(config.verify_kit(&dir.kit("second")?).is_err());
    config.verify_kit(&dir.kit("third")?)?;
    config.open()?.lock();

    // Documented limit: a copy made before the change still opens with the old kit.
    fs::write(dir.at("old.sqlite"), copy)?;
    let old = dir.vault(&next).sqlite(dir.at("old.sqlite"));
    old.verify_kit(&first)?;
    Ok(())
}

/// Once a vault is stored, a second refusal by the host must not make it look as if it was not.
#[test]
fn a_change_asks_the_host_only_once() -> Result<(), Error> {
    let (dir, host) = (Dir::new()?, Host::new(7));
    let refuse_next_time = || {
        let (lost, hook) = (host.lost.clone(), host.before_release.clone());
        let refuse = Box::new(move || lost.set(true));
        *host.before_release.borrow_mut() =
            Some(Box::new(move || *hook.borrow_mut() = Some(refuse)));
    };
    refuse_next_time();
    dir.create(&host, "first")?.lock();
    refuse_next_time();
    let config = dir.vault(&host);
    config
        .recover(&dir.kit("first")?, dir.output("second")?)?
        .lock();
    assert!(!host.lost.get());
    assert!(matches!(config.open(), Err(Error::ProtectorUnavailable)));
    Ok(())
}

#[test]
fn device_only_has_no_kit() -> Result<(), Error> {
    let (dir, other, host) = (Dir::new()?, Dir::new()?, Host::new(7));
    let config = dir.vault(&host);
    let mut vault = config.create(VaultRecovery::DeviceOnly)?;
    assert!(!vault.has_kit());
    assert!(matches!(
        vault.replace_kit(dir.output("kit")?),
        Err(Error::UnsupportedOperation)
    ));
    vault.lock();
    other.create(&host, "kit")?.lock();
    assert!(matches!(
        config.recover(&other.kit("kit")?, dir.output("kit")?),
        Err(Error::UnsupportedOperation)
    ));
    assert_eq!(dir.names()?, ["vault.sqlite"]);
    config.open()?.lock();
    Ok(())
}

#[test]
fn competing_changes_have_one_winner() -> Result<(), Error> {
    let (dir, host) = (Dir::new()?, Host::new(7));
    dir.create(&host, "first")?.lock();
    let slow = Host::new(7);

    // Someone else replaces the kit while this recovery waits for the host.
    let (config, output) = (dir.vault(&host), dir.output("winner")?);
    *slow.before_protect.borrow_mut() = Some(Box::new(move || {
        assert!(
            config
                .open()
                .and_then(|mut v| v.replace_kit(output))
                .is_ok()
        );
    }));
    assert!(matches!(
        dir.vault(&slow)
            .recover(&dir.kit("first")?, dir.output("loser")?),
        Err(Error::StaleRevision)
    ));
    let config = dir.vault(&host);
    config.verify_kit(&dir.kit("winner")?)?;
    assert!(config.verify_kit(&dir.kit("loser")?).is_err());

    // The same while opening.
    let (config, output) = (dir.vault(&host), dir.output("last")?);
    *slow.before_release.borrow_mut() = Some(Box::new(move || {
        assert!(
            config
                .open()
                .and_then(|mut v| v.replace_kit(output))
                .is_ok()
        );
    }));
    assert!(matches!(dir.vault(&slow).open(), Err(Error::StaleRevision)));
    dir.vault(&slow).open()?.lock();

    // A write that cannot happen leaves the current kit in charge.
    let mut vault = dir.vault(&host).open()?;
    let blocker = Connection::open(dir.at("vault.sqlite"))?;
    blocker.execute_batch("BEGIN IMMEDIATE")?;
    assert!(vault.replace_kit(dir.output("blocked")?).is_err());
    blocker.execute_batch("ROLLBACK")?;
    dir.vault(&host).verify_kit(&dir.kit("last")?)?;
    assert!(dir.vault(&host).verify_kit(&dir.kit("blocked")?).is_err());
    Ok(())
}

#[test]
fn a_backup_restores_under_fresh_protection() -> Result<(), Error> {
    let (dir, new, host) = (Dir::new()?, Dir::new()?, Host::new(7));
    let archive = dir.at("notes.cantus");
    let (kept, gone) = (note("kept")?, note("gone")?);
    let mut vault = dir.create(&host, "kit")?;
    for note in [&kept, &gone] {
        vault.save(note)?;
    }
    vault.soft_delete::<Note>(gone.id)?;
    vault.shred::<Note>(gone.id)?;
    assert_eq!(vault.backup(&archive, passphrase()?)?, 2);
    assert!(vault.backup(&archive, passphrase()?).is_err());

    let config = new.vault(&Host::new(9));
    let wrong = Protection::new("a different passphrase".into())?;
    assert!(
        config
            .restore_into_empty(&archive, wrong, VaultRecovery::DeviceOnly)
            .is_err()
    );
    assert_eq!(new.names()?.len(), 0);
    let restored = config.restore_into_empty(
        &archive,
        passphrase()?,
        VaultRecovery::WithKit(dir.output("new-kit")?),
    )?;
    assert_eq!(restored.find::<Note>(kept.id)?.as_ref(), Some(&kept));
    assert!(restored.find::<Note>(gone.id)?.is_none());
    restored.lock();
    assert_eq!(new.names()?, ["vault.sqlite"]);
    config.verify_kit(&dir.kit("new-kit")?)?;
    assert!(config.verify_kit(&dir.kit("kit")?).is_err());
    let scope = |dir: &Dir| -> Result<String, Error> {
        let db = Connection::open(dir.at("vault.sqlite"))?;
        Ok(db.query_row("SELECT scope FROM cantus_vault", [], |r| r.get(0))?)
    };
    assert_ne!(scope(&dir)?, scope(&new)?);
    assert!(matches!(
        config.restore_into_empty(&archive, passphrase()?, VaultRecovery::DeviceOnly),
        Err(Error::AlreadyProvisioned)
    ));
    let mut vault = config.open()?;
    vault.import_backup(&archive, passphrase()?)?;
    assert_eq!(vault.query::<Note>().count()?, 1);
    Ok(())
}

#[test]
fn a_crash_leaves_a_vault_that_opens() -> Result<(), Error> {
    let dir = Dir::new()?;
    let run = |step: &str| -> Result<(), Error> {
        let done = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "crash_child", "--ignored"])
            .env("CANTUS_CRASH", step)
            .env("CANTUS_CRASH_DIR", &dir.0)
            .output()?;
        assert!(!done.status.success(), "{step} did not crash");
        Ok(())
    };
    run("create")?;
    assert_eq!(
        dir.names()?.iter().filter(|n| *n == "vault.sqlite").count(),
        0
    );
    let (host, note) = (Host::new(7), note("before")?);
    dir.create(&host, "first")?.save(&note)?;
    run("replace")?;
    dir.vault(&host).verify_kit(&dir.kit("first")?)?;
    run("after")?;
    let config = dir.vault(&host);
    config.verify_kit(&dir.kit("kit-after")?)?;
    assert!(config.verify_kit(&dir.kit("first")?).is_err());
    let vault = config.open()?;
    assert_eq!(vault.find::<Note>(note.id)?.as_ref(), Some(&note));
    assert_eq!(vault.query::<Note>().count()?, 2);
    Ok(())
}

/// Not a test of its own. Stops without cleaning up, as a power cut would.
#[test]
#[ignore = "run by a_crash_leaves_a_vault_that_opens"]
fn crash_child() -> Result<(), Error> {
    let (Ok(step), Ok(path)) = (
        std::env::var("CANTUS_CRASH"),
        std::env::var("CANTUS_CRASH_DIR"),
    ) else {
        return Ok(());
    };
    let dir = std::mem::ManuallyDrop::new(Dir(path.into()));
    let host = Host::new(7);
    let crash = || Some(Box::new(|| -> () { std::process::abort() }) as Box<dyn FnOnce()>);
    let output = dir.output(&format!("kit-{step}"))?;
    if step == "create" {
        *host.before_release.borrow_mut() = crash();
        return dir
            .vault(&host)
            .create(VaultRecovery::WithKit(output))
            .map(drop);
    }
    let mut vault = dir.vault(&host).open()?;
    if step == "replace" {
        *host.before_protect.borrow_mut() = crash();
    }
    vault.replace_kit(output)?;
    vault.save(&note("after")?)?;
    std::process::abort()
}

#[cfg(feature = "identity")]
mod with_accounts {
    use super::*;
    use cantus::{Config, Credentials, DeviceId};
    use std::path::Path;

    const DEVICE: DeviceId = DeviceId::from_bytes([1; 16]);

    fn login() -> Result<Credentials, Error> {
        Credentials::new("alice", "Synthetic!Vaults73")
    }
    fn account(path: &Path) -> Result<Config, Error> {
        Cantus::local("org.example.vault").local_sqlite(path)
    }

    #[test]
    fn a_session_behaves_the_same_and_archives_cross_over() -> Result<(), Error> {
        let (dir, host) = (Dir::new()?, Host::new(7));
        let (mut app, _kit) = account(&dir.at("account.sqlite"))?.create(login()?)?;
        let mut session = app.login(login()?)?;
        records_contract!(&mut session);
        let mut vault = dir.create(&host, "kit")?;
        let (ours, theirs) = (note("from the vault")?, note("from the account")?);
        vault.save(&ours)?;
        session.save(&theirs)?;
        vault.backup(&dir.at("a"), passphrase()?)?;
        session.backup(&dir.at("b"), passphrase()?)?;
        session.import_backup(&dir.at("a"), passphrase()?)?;
        vault.import_backup(&dir.at("b"), passphrase()?)?;
        assert_eq!(session.find::<Note>(ours.id)?, Some(ours));
        assert_eq!(vault.find::<Note>(theirs.id)?, Some(theirs));
        Ok(())
    }

    #[test]
    fn accounts_and_vaults_never_open_each_other() -> Result<(), Error> {
        let (dir, host) = (Dir::new()?, Host::new(7));
        let (vault, store) = (dir.at("vault.sqlite"), dir.at("account.sqlite"));
        dir.create(&host, "kit")?.lock();
        drop(account(&store)?.create(login()?)?);
        let (one, two) = (fs::read(&vault)?, fs::read(&store)?);

        assert!(matches!(account(&vault), Err(Error::UnsupportedLayout)));
        let forced = || {
            Cantus::local("org.example.vault")
                .device(DEVICE)
                .sqlite(&vault)
        };
        assert!(
            forced()
                .open()
                .and_then(|mut a| a.login(login()?).map(drop))
                .is_err()
        );
        assert!(matches!(
            forced().create(login()?),
            Err(Error::AlreadyProvisioned)
        ));
        let swapped = dir.vault(&host).sqlite(&store);
        assert!(matches!(swapped.open(), Err(Error::UnsupportedLayout)));
        assert!(matches!(
            swapped.recover(&dir.kit("kit")?, dir.output("unused")?),
            Err(Error::UnsupportedLayout)
        ));
        assert_eq!((fs::read(&vault)?, fs::read(&store)?), (one, two));

        // Both layouts in one file belong to neither.
        Connection::open(&store)?.execute_batch("CREATE TABLE cantus_vault(singleton)")?;
        assert!(
            account(&store)?
                .open()
                .and_then(|mut a| a.login(login()?).map(drop))
                .is_err()
        );
        Ok(())
    }

    #[test]
    #[cfg(feature = "echo")]
    fn a_relay_account_cannot_use_a_vault_file() -> Result<(), Error> {
        let (dir, host) = (Dir::new()?, Host::new(7));
        dir.create(&host, "kit")?.lock();
        let before = fs::read(dir.at("vault.sqlite"))?;
        let config = Cantus::local("org.example.vault")
            .device(DEVICE)
            .sqlite(dir.at("vault.sqlite"));
        let mut replica = config.replica()?;
        assert!(replica.login_offline(login()?).is_err());
        assert_eq!(fs::read(dir.at("vault.sqlite"))?, before);
        Ok(())
    }
}
