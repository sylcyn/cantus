//! Test-only authenticator. Signs the exact client bytes with a disposable
//! ES256 test key. The child process never reads a password or inherits a session.
#[path = "../../../../crates/cantus-clef/tests/support/authenticator.rs"]
mod authenticator;
mod echo;

use super::{Config, Error, PasskeyPrompt, run_with};
use crate::{
    commands::{Command, View},
    task::Task,
};
use authenticator::Authenticator;
use cantus::PasskeySecret as SecretBytes;
use cantus::{
    Cantus, Credentials, DeviceId, MemoryStore, PasskeyCreation, PasskeyResponse, SignInMethod,
    new_record_id,
};
use sha2::{Digest, Sha256};
use std::{
    cell::{Cell, RefCell},
    env, fs,
    path::{Path, PathBuf},
    process::{Command as Process, Stdio},
    rc::Rc,
};

type Test = Result<(), Box<dyn std::error::Error>>;
const PASSWORD: &str = "Synthetic!Tasks57";
const DOMAIN: &str = "cantus-tasks.test";

fn login() -> Result<Credentials, Error> {
    Credentials::new("local", PASSWORD)
}

struct Prompt {
    device: u8,
    key: RefCell<Authenticator>,
    owner: Cell<Option<[u8; 16]>>,
    count: Cell<u32>,
    fail: Option<u32>,
}

impl Prompt {
    fn new(device: u8) -> Self {
        Self {
            device,
            key: RefCell::new(Authenticator::new(device, device == 1)),
            owner: Cell::new(None),
            count: Cell::new(0),
            fail: None,
        }
    }
}

impl PasskeyPrompt for Prompt {
    fn create(
        &self,
        domain: &str,
        user: &[u8; 16],
        _: &str,
        _: &[u8],
        exclude: &[&[u8]],
    ) -> Result<PasskeyCreation, Error> {
        let key = self.key.borrow();
        let id = key.id(user);
        if exclude.contains(&id.as_slice()) {
            return Err(Error::PasskeyPrompt);
        }
        self.owner.set(Some(*user));
        let attestation = key.create(domain, user);
        Ok(PasskeyCreation { id, attestation })
    }

    fn get(
        &self,
        domain: &str,
        allow: &[&[u8]],
        json: &[u8],
        salt: &[u8; 32],
    ) -> Result<PasskeyResponse, Error> {
        self.count.set(self.count.get() + 1);
        if self.fail == Some(self.count.get()) {
            return Err(Error::PasskeyPrompt);
        }
        // Local sign-in names one credential. The tests also ask another device to answer for it.
        let user = match allow {
            [] => self.owner.get().ok_or(Error::PasskeyPrompt)?,
            [first, ..] => first[1..].try_into().map_err(|_| Error::InvalidField)?,
        };
        let mut key = self.key.borrow_mut();
        let mut secret = Sha256::new();
        secret.update([self.device]);
        secret.update(salt);
        if self.device == 4 && self.count.get() == 2 {
            secret.update([9]);
        }
        let prf = if self.device == 3 {
            SecretBytes::zeroed(0)
        } else {
            SecretBytes::from_vec(secret.finalize().to_vec())
        };
        let signed = key.sign(domain, json);
        Ok(PasskeyResponse {
            id: allow
                .first()
                .map_or_else(|| key.id(&user), |id| id.to_vec()),
            user: user.to_vec(),
            data: signed.data,
            signature: signed.signature,
            prf,
        })
    }
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let path = env::temp_dir().join(format!("cantus-m4-{}", new_record_id()?));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn disk(path: &Path) -> Result<Config, Error> {
    Cantus::local("org.example.tasks")
        .local_sqlite(path.join("tasks.sqlite"))?
        .passkey_domain(DOMAIN)
}

fn exercise(c: &Config) -> Test {
    let (mut app, kit) = c.create(login()?)?;
    app.register_schema(Task::schema()?)?;
    let id = new_record_id()?;
    let task = Task {
        id,
        title: "Private restart record".to_owned(),
        description: String::new(),
        done: false,
        priority: 1,
        due: None,
    };
    app.login(login()?)?.save(&task)?;
    let key = Prompt::new(1);
    let phone = Prompt::new(2);
    app.add_passkey(login()?, "key", &key)?;
    app.add_passkey(login()?, "phone", &phone)?;
    assert!(app.add_passkey(login()?, "duplicate", &phone).is_err());
    assert!(
        app.remove_passkey(Credentials::new("local", "wrong")?, "key")
            .is_err()
    );
    for step in [1, 2] {
        let interrupted = Prompt {
            fail: Some(step),
            ..Prompt::new(5)
        };
        assert!(matches!(
            app.add_passkey(login()?, "cancel", &interrupted),
            Err(Error::PasskeyPrompt)
        ));
    }
    assert!(matches!(
        app.add_passkey(login()?, "missing", &Prompt::new(3)),
        Err(Error::MissingPrf)
    ));
    assert!(matches!(
        app.add_passkey(login()?, "changed", &Prompt::new(4)),
        Err(Error::AuthenticationFailed)
    ));
    drop(app);
    let mut app = c.open()?;
    app.register_schema(Task::schema()?)?;
    assert!(app.login_with_passkey("key", &phone).is_err());
    key.key.borrow_mut().counter = Some(1);
    assert!(app.login_with_passkey("key", &key).is_err());
    let session = app.login_with_passkey("key", &key)?;
    assert_eq!(
        session.sign_in_methods()?,
        [
            SignInMethod::Password,
            SignInMethod::Passkey("key".into()),
            SignInMethod::Passkey("phone".into())
        ]
    );
    assert_eq!(
        session.find::<Task>(id)?.ok_or(Error::NotFound)?.title,
        task.title
    );
    session.lock();
    app.confirm_recovery_kit(&kit)?;
    let next = app.replace_recovery_kit(login()?)?;
    app.login_with_passkey("phone", &phone)?.lock();
    let password = || Credentials::new("local", "New-Example!Password-47");
    let replacement = app.recover(&next, password()?)?;
    app.confirm_recovery_kit(&replacement)?;
    assert!(app.login(login()?).is_err());
    // Replacing the kit kept both passkeys. Recovery ends them.
    assert!(app.login_with_passkey("key", &key).is_err());
    assert!(app.login_with_passkey("phone", &phone).is_err());
    let session = app.login(password()?)?;
    assert_eq!(session.sign_in_methods()?, [SignInMethod::Password]);
    session.lock();
    app.add_passkey(password()?, "key", &key)?;
    app.add_passkey(password()?, "phone", &phone)?;
    app.login_with_passkey("key", &key)?.lock();
    app.remove_passkey(password()?, "key")?;
    assert!(app.login_with_passkey("key", &key).is_err());
    let session = app.login_with_passkey("phone", &phone)?;
    assert_eq!(
        session.find::<Task>(id)?.ok_or(Error::NotFound)?.title,
        task.title
    );
    assert_eq!(session.sign_in_methods()?.len(), 2);
    Ok(())
}

/// Answers `create` and `get` after the given delays, or with a damaged new passkey.
struct Slow<'a> {
    clock: Rc<Cell<u64>>,
    create: u64,
    get: u64,
    damaged: bool,
    inner: &'a Prompt,
}

impl PasskeyPrompt for Slow<'_> {
    fn create(
        &self,
        domain: &str,
        user: &[u8; 16],
        label: &str,
        json: &[u8],
        exclude: &[&[u8]],
    ) -> Result<PasskeyCreation, Error> {
        self.clock.set(self.clock.get() + self.create);
        let mut made = self.inner.create(domain, user, label, json, exclude)?;
        if self.damaged {
            made.attestation.pop();
        }
        Ok(made)
    }

    fn get(
        &self,
        domain: &str,
        allow: &[&[u8]],
        json: &[u8],
        salt: &[u8; 32],
    ) -> Result<PasskeyResponse, Error> {
        self.clock.set(self.clock.get() + self.get);
        self.inner.get(domain, allow, json, salt)
    }
}

#[test]
fn a_late_answer_and_a_refused_one_are_different_errors() -> Test {
    let clock = Rc::new(Cell::new(1_800_000_000_000));
    let time = Rc::clone(&clock);
    let c = Cantus::local("org.example.tasks")
        .memory(MemoryStore::default())
        .device(DeviceId::from_bytes([1; 16]))
        .with_clock(move || time.get())
        .passkey_domain(DOMAIN)?;
    let (mut app, _kit) = c.create(login()?)?;
    let phone = Prompt::new(2);
    let slow = |create, get, damaged| Slow {
        clock: Rc::clone(&clock),
        create,
        get,
        damaged,
        inner: &phone,
    };
    for late in [slow(240_000, 0, false), slow(0, 120_000, false)] {
        assert!(matches!(
            app.add_passkey(login()?, "phone", &late),
            Err(Error::PasskeyTimeout)
        ));
    }
    let refused = app.add_passkey(login()?, "phone", &slow(0, 0, true));
    assert_eq!(
        refused.err().map(|e| e.to_string()).as_deref(),
        Some("passkey response refused")
    );
    app.add_passkey(login()?, "phone", &slow(239_999, 0, false))?;
    assert!(matches!(
        app.login_with_passkey("phone", &slow(0, 120_000, false)),
        Err(Error::PasskeyTimeout)
    ));
    app.login_with_passkey("phone", &slow(0, 119_999, false))?
        .lock();
    Ok(())
}

#[test]
fn memory_lifecycle() -> Test {
    let c = Cantus::local("org.example.tasks")
        .memory(MemoryStore::default())
        .device(DeviceId::from_bytes([1; 16]))
        .passkey_domain(DOMAIN)?;
    exercise(&c)
}

#[test]
fn sqlite_lifecycle_and_process_restart() -> Test {
    const CHILD: &str = "CANTUS_M4_TEST_DIRECTORY";
    if let Some(path) = env::var_os(CHILD) {
        run_with(
            &disk(Path::new(&path))?,
            "phone",
            Command::List(View::Open),
            &Prompt::new(2),
        )?;
        return Ok(());
    }
    let dir = Scratch::new()?;
    exercise(&disk(&dir.0)?)?;
    let db = fs::read(dir.0.join("tasks.sqlite"))?;
    let title = "Private restart record";
    assert!(!db.windows(title.len()).any(|w| w == title.as_bytes()));
    let output = Process::new(env::current_exe()?)
        .args([
            "--exact",
            "passkeys::tests::sqlite_lifecycle_and_process_restart",
            "--nocapture",
        ])
        .env(CHILD, &dir.0)
        .stdin(Stdio::null())
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8(output.stdout)?.contains(title));
    Ok(())
}
