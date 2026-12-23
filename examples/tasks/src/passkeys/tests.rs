//! Test-only authenticator. Signs the exact client bytes with a disposable
//! ES256 test key. The child process never reads a password or inherits a session.
use super::{Config, Error, PasskeyPrompt, run_with};
use crate::{
    commands::{Command, View},
    task::Task,
};
use cantus::PasskeySecret as SecretBytes;
use cantus::{
    Cantus, Credentials, DeviceId, MemoryStore, PasskeyCreation, PasskeyResponse, SignInMethod,
    new_record_id,
};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    env, fs,
    path::{Path, PathBuf},
    process::{Command as Process, Stdio},
};

type Test = Result<(), Box<dyn std::error::Error>>;
const PASSWORD: &str = "Synthetic!Tasks57";
const DOMAIN: &str = "cantus-tasks.test";

fn login() -> Result<Credentials, Error> {
    Credentials::new("local", PASSWORD)
}

struct Prompt {
    device: u8,
    count: Cell<u32>,
    fail: Option<u32>,
}

impl Prompt {
    fn new(device: u8) -> Self {
        Self {
            device,
            count: Cell::new(0),
            fail: None,
        }
    }
    fn signing(&self) -> Result<SigningKey, Error> {
        SigningKey::from_slice(&[self.device; 32]).map_err(|_| Error::PasskeyPrompt)
    }
    fn header(&self, domain: &str, flags: u8) -> Vec<u8> {
        let mut auth = Sha256::digest(domain.as_bytes()).to_vec();
        auth.push(flags);
        let counter = if self.device == 1 {
            self.count.get()
        } else {
            0
        };
        auth.extend(counter.to_be_bytes());
        auth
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
        let id = [&[self.device][..], user].concat();
        if exclude.contains(&id.as_slice()) {
            return Err(Error::PasskeyPrompt);
        }
        let mut data = self.header(domain, 0x45);
        data.extend([0; 16]);
        data.extend([0, 17]);
        data.extend(&id);
        let point = self.signing()?.verifying_key().to_sec1_point(false);
        data.extend([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32]);
        data.extend(&point.as_bytes()[1..33]);
        data.extend([0x22, 0x58, 32]);
        data.extend(&point.as_bytes()[33..]);
        let mut attestation = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".to_vec();
        attestation.push(u8::try_from(data.len()).map_err(|_| Error::InvalidField)?);
        attestation.extend(data);
        Ok(PasskeyCreation { id, attestation })
    }

    fn get(
        &self,
        domain: &str,
        id: &[u8],
        json: &[u8],
        salt: &[u8; 32],
    ) -> Result<PasskeyResponse, Error> {
        self.count.set(self.count.get() + 1);
        if self.fail == Some(self.count.get()) {
            return Err(Error::PasskeyPrompt);
        }
        let data = self.header(domain, 5);
        let mut msg = data.clone();
        msg.extend(Sha256::digest(json));
        let signature: Signature = self.signing()?.sign(&msg);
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
        Ok(PasskeyResponse {
            id: id.to_vec(),
            user: id[1..].to_vec(),
            data,
            signature: signature.to_der().as_bytes().to_vec(),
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
    key.count.set(1);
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
    app.login(password()?)?.lock();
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
