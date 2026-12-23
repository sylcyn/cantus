//! Passkeys on Echo accounts through the public facade, with a software authenticator.
#[path = "../../../cantus-clef/tests/support/authenticator.rs"]
mod authenticator;

use super::*;
use authenticator::Authenticator;
use cantus::{
    Approval, PasskeyCreation, PasskeyPrompt, PasskeyResponse, PasskeySecret, Replica, SignInMethod,
};
use cantus_cadence::{read_length_prefixed, read_length_prefixed_limited, write_length_prefixed};
use cantus_clef::{
    ClefService, IdentityToken, MemoryClefStore, PendingPasswordLogin, UserId, Username,
};
use cantus_echo::{
    EchoClient, EchoError, EchoRequest, EchoResponse, PasskeySummary, server::ECHO_CHANNEL_PROLOGUE,
};
use cantus_fermata::{ChannelResponder, UserMasterKey};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::io::Write;
use std::net::TcpListener;
use std::sync::{Arc, Mutex, PoisonError};

const NO_PRF: u32 = 0;
const ZERO_PRF: u32 = u32::MAX;
const DOMAIN: &str = "example.test";
type Hook = Box<dyn Fn(u32) -> std::result::Result<(), Error>>;

/// One authenticator, which may hold passkeys of several accounts.
struct Prompt {
    key: RefCell<Authenticator>,
    owner: Cell<Option<[u8; 16]>>,
    /// Prompts shown so far.
    shown: Cell<u32>,
    /// Runs in each prompt and may refuse it.
    hook: Hook,
    /// Every PRF output it gave out.
    outputs: RefCell<Vec<Vec<u8>>>,
    /// Gives a different PRF output in this prompt, none for `NO_PRF` and zeros for `ZERO_PRF`.
    broken: Option<u32>,
}

impl Prompt {
    fn new(seed: u8) -> Self {
        Self {
            key: RefCell::new(Authenticator::new(seed, seed == 1)),
            owner: Cell::new(None),
            shown: Cell::new(0),
            hook: Box::new(|_| Ok(())),
            outputs: RefCell::default(),
            broken: None,
        }
    }

    fn user(&self) -> Result<UserId> {
        Ok(UserId::from_bytes(self.owner.get().ok_or("no owner")?))
    }

    fn show(&self) -> std::result::Result<u32, Error> {
        self.shown.set(self.shown.get() + 1);
        (self.hook)(self.shown.get())?;
        Ok(self.shown.get())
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
    ) -> std::result::Result<PasskeyCreation, Error> {
        self.show()?;
        let id = self.key.borrow().id(user);
        if exclude.contains(&id.as_slice()) {
            return Err(Error::PasskeyPrompt);
        }
        self.owner.set(Some(*user));
        let attestation = self.key.borrow().create(domain, user);
        Ok(PasskeyCreation { id, attestation })
    }

    fn get(
        &self,
        domain: &str,
        allow: &[&[u8]],
        json: &[u8],
        salt: &[u8; 32],
    ) -> std::result::Result<PasskeyResponse, Error> {
        let shown = self.show()?;
        let user = self.owner.get().ok_or(Error::PasskeyPrompt)?;
        let mut key = self.key.borrow_mut();
        let id = key.id(&user);
        if !allow.is_empty() && !allow.contains(&id.as_slice()) {
            return Err(Error::PasskeyPrompt);
        }
        let mut secret = Sha256::new();
        secret.update(&id);
        secret.update(salt);
        if self.broken == Some(shown) {
            secret.update([0]);
        }
        let mut output = secret.finalize().to_vec();
        match self.broken {
            Some(NO_PRF) => output.clear(),
            Some(ZERO_PRF) => output.fill(0),
            _ => {}
        }
        self.outputs.borrow_mut().push(output.clone());
        let signed = key.sign(domain, json);
        Ok(PasskeyResponse {
            id,
            user: user.to_vec(),
            data: signed.data,
            signature: signed.signature,
            prf: PasskeySecret::from_vec(output),
        })
    }
}

/// A relay for passkeys whose database the test can reach.
struct Setup {
    dir: Directory,
    server: EchoServer,
    target: EchoTarget,
    db: Arc<Mutex<Connection>>,
    keys: Vec<u8>,
}

impl Setup {
    fn new() -> Result<Self> {
        let db = Arc::new(Mutex::new(Connection::open_in_memory()?));
        let keys = EchoKeyBundle::generate()?.to_canonical_bytes()?;
        let builder = EchoServer::builder()
            .with_shared_sqlite(Arc::clone(&db))
            .with_key_bundle(EchoKeyBundle::from_canonical_bytes(&keys)?)
            .with_passkey_domain(DOMAIN);
        let (server, target) = start(builder)?;
        Ok(Self {
            dir: Directory::new()?,
            server,
            target,
            db,
            keys,
        })
    }

    fn device(&self, name: &str) -> Result<(Device, Replica)> {
        let mut device = Device::new(&self.dir.0.join(name))?;
        device.config = device.config.passkey_domain(DOMAIN)?;
        let replica = device.config.clone().replica()?;
        Ok((device, replica))
    }

    fn enrol(&self, replica: &mut Replica, name: &str) -> Result<()> {
        let mut kit = self.dir.reserve(&format!("{name}.kit"))?;
        let login = Credentials::new(name, OLD)?;
        let mut enrolled = replica.enroll(self.target, login, invite(&self.server)?, &mut kit)?;
        write(&mut enrolled.session, "from the first device")?;
        enrolled.session.sync()?;
        enrolled.session.lock();
        Ok(())
    }

    fn sql(&self, text: &str) -> Result<()> {
        let db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(db.execute_batch(text)?)
    }

    /// A device database with the changes still in its write-ahead log.
    fn on_device(&self, name: &str) -> Result<Vec<u8>> {
        let mut bytes = fs::read(self.dir.0.join(name))?;
        bytes.extend(fs::read(self.dir.0.join(format!("{name}-wal")))?);
        Ok(bytes)
    }

    fn stored(&self) -> Result<Vec<u8>> {
        let path = self.dir.0.join("copy.sqlite");
        let _ = fs::remove_file(&path);
        let name = path.to_str().ok_or("path")?;
        self.db
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .execute("VACUUM INTO ?1", [name])?;
        Ok(fs::read(path)?)
    }
}

fn password() -> std::result::Result<Approval<'static>, Error> {
    Ok(Approval::Password(login(OLD)?))
}

fn passkeys(session: &Session<'_>) -> Result<Vec<String>> {
    let labels = session
        .sign_in_methods()?
        .into_iter()
        .filter_map(|m| match m {
            SignInMethod::Passkey(label) => Some(label),
            SignInMethod::Password => None,
        });
    Ok(labels.collect())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn a_new_device_needs_only_a_passkey() -> Result<()> {
    let setup = Setup::new()?;
    let target = setup.target;
    let (_a, mut first) = setup.device("a.sqlite")?;
    setup.enrol(&mut first, "ada")?;
    let (key, phone, hello) = (Prompt::new(1), Prompt::new(2), Prompt::new(3));
    first.add_passkey(target, password()?, "key", &key)?;
    first.add_passkey(target, Approval::Passkey(&key), "phone", &phone)?;

    // Device B knows neither the username nor the password.
    let (b, mut second) = setup.device("b.sqlite")?;
    assert!(matches!(
        second.login_offline_with_passkey(&phone),
        Err(Error::MissingStore)
    ));
    let mut session = second.login_remote_with_passkey(target, &phone)?;
    assert_eq!(session.profile(), SessionProfile::EchoOnline);
    session.sync()?;
    assert_eq!(
        session.field(ID, "name")?,
        Some(FieldValue::Text("from the first device".into()))
    );
    write(&mut session, "from the second device")?;
    assert_eq!(session.sync()?.pushed_ops, 1);
    assert_eq!(passkeys(&session)?, ["key", "phone"]);
    session.lock();
    second.add_passkey(target, Approval::Passkey(&phone), "hello", &hello)?;

    // Each method gets offline access from its own online sign-in and keeps the others'.
    let mut second = b.config.replica()?;
    assert!(matches!(
        second.login_offline(login(OLD)?),
        Err(Error::NoOfflineAccess)
    ));
    assert!(second.login_offline_with_passkey(&hello).is_err());
    let offline = second.login_offline_with_passkey(&phone)?;
    assert_eq!(offline.profile(), SessionProfile::EchoOffline);
    assert!(offline.field(ID, "name")?.is_some());
    assert!(offline.sign_in_methods().is_err());
    offline.lock();
    second.login_remote_with_passkey(target, &hello)?.lock();
    second.login_remote(target, login(OLD)?)?.lock();
    second.login_offline_with_passkey(&phone)?.lock();
    second.login_offline_with_passkey(&hello)?.lock();
    second.login_offline(login(OLD)?)?.lock();

    let mut session = first.login_remote(target, login(OLD)?)?;
    session.sync()?;
    assert_eq!(
        session.field(ID, "name")?,
        Some(FieldValue::Text("from the second device".into()))
    );
    assert_eq!(passkeys(&session)?, ["hello", "key", "phone"]);
    // A password sign-in is not a passkey sign-in.
    session.lock();
    assert!(matches!(
        first.login_offline_with_passkey(&key),
        Err(Error::NoOfflineAccess)
    ));
    Ok(())
}

#[test]
fn removal_ends_online_access_and_leases_keep_their_end() -> Result<()> {
    let setup = Setup::new()?;
    let target = setup.target;
    let (_a, mut first) = setup.device("a.sqlite")?;
    setup.enrol(&mut first, "ada")?;
    let (key, phone) = (Prompt::new(1), Prompt::new(2));
    first.add_passkey(target, password()?, "key", &key)?;
    first.add_passkey(target, password()?, "phone", &phone)?;
    first.login_remote_with_passkey(target, &phone)?.lock();

    let (b, mut second) = setup.device("b.sqlite")?;
    second.login_remote_with_passkey(target, &key)?.lock();
    let mut online = second.login_remote_with_passkey(target, &phone)?;
    let expires = online.expires_at_ms();
    assert!(matches!(
        first.remove_passkey(target, password()?, "missing"),
        Err(Error::NotFound)
    ));
    online.sync()?;
    first.remove_passkey(target, Approval::Passkey(&key), "phone")?;

    // The session that was open stops at once, and that passkey can't start another.
    assert!(online.sync().is_err());
    assert!(online.sign_in_methods().is_err());
    online.lock();
    // The device that removed it has no lease left. The other one keeps its own.
    assert!(matches!(
        first.login_offline_with_passkey(&phone),
        Err(Error::NoOfflineAccess)
    ));
    let mut second = b.config.clone().replica()?;
    for _ in 0..2 {
        assert!(matches!(
            second.login_remote_with_passkey(target, &phone),
            Err(Error::AuthenticationFailed)
        ));
        let offline = second.login_offline_with_passkey(&phone)?;
        assert_eq!(offline.expires_at_ms(), expires);
        offline.lock();
    }
    b.clock.set(expires - 1);
    let mut offline = second.login_offline_with_passkey(&phone)?;
    write(&mut offline, "written at the last moment")?;
    b.clock.set(expires);
    assert!(matches!(offline.field(ID, "name"), Err(Error::Expired)));
    offline.lock();
    assert!(matches!(
        second.login_offline_with_passkey(&phone),
        Err(Error::Expired)
    ));

    // The prompt itself can run past the end.
    b.clock.set(expires - 1);
    let clock = Rc::clone(&b.clock);
    let slow = Prompt {
        hook: Box::new(move |_| {
            clock.set(expires);
            Ok(())
        }),
        ..Prompt::new(2)
    };
    slow.owner.set(phone.owner.get());
    assert!(matches!(
        second.login_offline_with_passkey(&slow),
        Err(Error::Expired)
    ));

    // The other passkey still renews access, and the offline work reaches the relay.
    b.clock.set(now()?);
    let mut session = second.login_remote_with_passkey(target, &key)?;
    assert_eq!(session.sync()?.pushed_ops, 1);
    assert_eq!(passkeys(&session)?, ["key"]);
    session.lock();

    // With the relay gone, a failed reconnect changes nothing.
    drop(setup.server);
    let before = second.login_offline_with_passkey(&key)?.expires_at_ms();
    assert!(matches!(
        second.login_remote_with_passkey(target, &key),
        Err(Error::RelayUnavailable)
    ));
    let after = second.login_offline_with_passkey(&key)?.expires_at_ms();
    assert_eq!(before, after);
    Ok(())
}

#[test]
fn a_failed_enrolment_adds_nothing() -> Result<()> {
    let setup = Setup::new()?;
    let target = setup.target;
    let (_a, mut first) = setup.device("a.sqlite")?;
    setup.enrol(&mut first, "ada")?;
    let phone = Prompt::new(2);
    first.add_passkey(target, password()?, "phone", &phone)?;
    let add = |label: &str, prompt: &Prompt| first.add_passkey(target, password()?, label, prompt);

    for step in 1..=3 {
        let cancelled = Prompt {
            hook: Box::new(move |shown| {
                if shown == step {
                    return Err(Error::PasskeyPrompt);
                }
                Ok(())
            }),
            ..Prompt::new(3)
        };
        assert!(matches!(add("x", &cancelled), Err(Error::PasskeyPrompt)));
    }
    let broken = |broken| Prompt {
        broken: Some(broken),
        ..Prompt::new(4)
    };
    assert!(matches!(add("x", &broken(NO_PRF)), Err(Error::MissingPrf)));
    assert!(matches!(
        add("x", &broken(ZERO_PRF)),
        Err(Error::MissingPrf)
    ));
    // The two checks have to agree. Prompt 1 creates, 2 and 3 check.
    assert!(matches!(
        add("x", &broken(3)),
        Err(Error::AuthenticationFailed)
    ));
    assert!(matches!(add("x", &phone), Err(Error::PasskeyPrompt)));
    let unused = Prompt::new(5);
    assert!(matches!(
        add("phone", &unused),
        Err(Error::AlreadyProvisioned)
    ));
    assert!(matches!(add(" x", &unused), Err(Error::InvalidField)));
    let wrong = Approval::Password(login(NEW)?);
    assert!(first.add_passkey(target, wrong, "x", &unused).is_err());
    assert_eq!(unused.shown.get(), 0);

    let session = first.login_remote(target, login(OLD)?)?;
    assert_eq!(passkeys(&session)?, ["phone"]);
    session.lock();
    // Without a PRF output nothing is sent, even if the signature is good.
    let mute = Prompt {
        broken: Some(NO_PRF),
        ..Prompt::new(2)
    };
    mute.owner.set(phone.owner.get());
    assert!(matches!(
        first.login_remote_with_passkey(target, &mute),
        Err(Error::MissingPrf)
    ));
    Ok(())
}

#[test]
fn a_device_stays_with_its_relay_account_and_domain() -> Result<()> {
    let setup = Setup::new()?;
    let target = setup.target;
    let (_a, mut first) = setup.device("a.sqlite")?;
    setup.enrol(&mut first, "ada")?;
    let (b, mut second) = setup.device("b.sqlite")?;
    setup.enrol(&mut second, "bob")?;
    let (ada, bob) = (Prompt::new(1), Prompt::new(2));
    first.add_passkey(target, password()?, "ada", &ada)?;
    let approval = Approval::Password(Credentials::new("bob", OLD)?);
    second.add_passkey(target, approval, "bob", &bob)?;

    // Ada's passkey and password are good, but this device is Bob's.
    let before = setup.on_device("b.sqlite")?;
    let is_scope = |r: std::result::Result<(), Error>| matches!(r, Err(Error::ScopeMismatch));
    assert!(is_scope(
        second
            .login_remote_with_passkey(target, &ada)
            .map(Session::lock)
    ));
    let new = Prompt::new(3);
    assert!(is_scope(second.add_passkey(target, password()?, "x", &new)));
    assert!(is_scope(second.remove_passkey(target, password()?, "ada")));
    assert_eq!(new.shown.get(), 0);
    assert!(setup.on_device("b.sqlite")? == before);

    let changed = EchoTarget {
        node: EchoKeyBundle::generate()?.node_identity.verifying_key(),
        ..target
    };
    let shown = bob.shown.get();
    assert!(matches!(
        second.login_remote_with_passkey(changed, &bob),
        Err(Error::RelayIdentity)
    ));
    assert_eq!(bob.shown.get(), shown);

    let elsewhere = b.config.clone().passkey_domain("other.test")?;
    assert!(
        elsewhere
            .replica()?
            .login_remote_with_passkey(target, &bob)
            .is_err()
    );
    let (plain, _target) = relay()?;
    let target = EchoTarget {
        address: plain.local_addr(),
        node: plain.node_verifying_key(),
    };
    let (_c, mut third) = setup.device("c.sqlite")?;
    assert!(matches!(
        third.login_remote_with_passkey(target, &bob),
        Err(Error::Relay)
    ));
    Ok(())
}

#[test]
fn a_lease_taken_away_during_the_prompt_is_refused() -> Result<()> {
    let setup = Setup::new()?;
    let target = setup.target;
    let (_a, mut first) = setup.device("a.sqlite")?;
    setup.enrol(&mut first, "ada")?;
    let phone = Prompt::new(2);
    first.add_passkey(target, password()?, "phone", &phone)?;
    first.login_remote_with_passkey(target, &phone)?.lock();
    let path = setup.dir.0.join("a.sqlite");
    for change in [
        "UPDATE cantus_passkey_leases SET sealed=x'00'",
        "DELETE FROM cantus_passkey_leases",
    ] {
        let path = path.clone();
        let racing = Prompt {
            hook: Box::new(move |_| Ok(Connection::open(&path)?.execute_batch(change)?)),
            ..Prompt::new(2)
        };
        racing.owner.set(phone.owner.get());
        assert!(matches!(
            first.login_offline_with_passkey(&racing),
            Err(Error::ScopeMismatch)
        ));
        first.login_remote_with_passkey(target, &phone)?.lock();
    }
    Ok(())
}

#[test]
fn a_changed_relay_row_is_noticed_and_never_hides_a_passkey() -> Result<()> {
    let setup = Setup::new()?;
    let target = setup.target;
    let (_a, mut first) = setup.device("a.sqlite")?;
    setup.enrol(&mut first, "ada")?;
    let (key, phone) = (Prompt::new(1), Prompt::new(2));
    first.add_passkey(target, password()?, "key", &key)?;
    first.add_passkey(target, password()?, "phone", &phone)?;

    // Hand each passkey the other's sealed values.
    setup.sql(
        "CREATE TEMP TABLE old AS SELECT * FROM clef_passkey_credentials;
         UPDATE clef_passkey_credentials SET
           sealed_master_key = (SELECT sealed_master_key FROM old
             WHERE old.credential_id <> clef_passkey_credentials.credential_id),
           sealed_label = (SELECT sealed_label FROM old
             WHERE old.credential_id <> clef_passkey_credentials.credential_id);",
    )?;
    assert!(matches!(
        first.login_remote_with_passkey(target, &phone),
        Err(Error::AuthenticationFailed)
    ));
    let session = first.login_remote(target, login(OLD)?)?;
    let labels = passkeys(&session)?;
    session.lock();
    assert_eq!(labels.len(), 2);
    assert!(labels.iter().all(|label| label.starts_with("unreadable (")));
    first.remove_passkey(target, password()?, &labels[0])?;
    first.remove_passkey(target, password()?, &labels[1])?;
    let session = first.login_remote(target, login(OLD)?)?;
    assert_eq!(passkeys(&session)?, Vec::<String>::new());
    Ok(())
}

/// What a dishonest relay does with one request, first with `None` and then with the real reply.
/// An answer to the first call is sent without asking the real relay. `None` to the second one
/// drops the connection halfway through the reply.
type Meddle = Box<dyn FnMut(&EchoRequest, Option<EchoResponse>) -> Option<EchoResponse> + Send>;

/// A relay with these `keys` that passes one connection on to the relay in `setup`. Also returns
/// every plain message that went through it.
fn dishonest(
    setup: &Setup,
    keys: &[u8],
    mut meddle: Meddle,
) -> Result<(EchoTarget, Arc<Mutex<Vec<u8>>>)> {
    let identity = EchoKeyBundle::from_canonical_bytes(keys)?.node_identity;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let target = EchoTarget {
        address: listener.local_addr()?,
        node: identity.verifying_key(),
    };
    let upstream = EchoClient::builder()
        .connect_to(setup.target.address)
        .expect_server_key(setup.target.node)
        .connect()?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || -> std::result::Result<(), EchoError> {
        let io = |e: std::io::Error| EchoError::Io(e.to_string());
        let keep = |bytes: &[u8]| {
            log.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(bytes);
        };
        let (mut stream, _) = listener.accept().map_err(io)?;
        let hello = read_length_prefixed_limited(&mut stream, 65_536)?.unwrap_or_default();
        let (responder, reply) =
            ChannelResponder::accept(&identity, ECHO_CHANNEL_PROLOGUE, &hello, None)?;
        write_length_prefixed(&mut stream, &reply)?;
        let finish = read_length_prefixed_limited(&mut stream, 65_536)?.unwrap_or_default();
        let mut channel = responder.finish(&finish)?;
        while let Some(frame) = read_length_prefixed(&mut stream)? {
            let plain = channel.open_frame(&frame)?;
            keep(&plain);
            let request = EchoRequest::decode(&plain)?;
            let mut reply = meddle(&request, None);
            if reply.is_none() {
                let real = match upstream.call(&request) {
                    Err(EchoError::Protocol(message)) => EchoResponse::Error(message),
                    other => other?,
                };
                reply = meddle(&request, Some(real));
            }
            let Some(reply) = reply else {
                return stream.write_all(&[0]).map_err(io);
            };
            let plain = reply.encode()?;
            keep(&plain);
            write_length_prefixed(&mut stream, &channel.seal_frame(&plain)?)?;
        }
        Ok(())
    });
    Ok((target, seen))
}

/// A relay that keeps its own keys but doesn't follow the rules.
fn turned(setup: &Setup, meddle: Meddle) -> Result<EchoTarget> {
    Ok(dishonest(setup, &setup.keys, meddle)?.0)
}

fn tap(setup: &Setup) -> Result<(EchoTarget, Arc<Mutex<Vec<u8>>>)> {
    dishonest(setup, &setup.keys, Box::new(|_, reply| reply))
}

#[test]
fn a_relay_cannot_lengthen_offline_access() -> Result<()> {
    let setup = Setup::new()?;
    let (_a, mut first) = setup.device("a.sqlite")?;
    setup.enrol(&mut first, "ada")?;
    let phone = Prompt::new(2);
    first.add_passkey(setup.target, password()?, "phone", &phone)?;
    let (_b, mut second) = setup.device("b.sqlite")?;
    for (extra, accepted) in [(1, false), (0, true)] {
        let greedy = || {
            let authority = EchoKeyBundle::from_canonical_bytes(&setup.keys)?.authority_keypair;
            turned(
                &setup,
                Box::new(move |_, reply| match reply {
                    Some(EchoResponse::AuthenticatedSession(mut session)) => {
                        let mut claims = session.token.claims.clone();
                        claims.expires_at_ms += extra;
                        session.token = IdentityToken::sign(claims, &authority).ok()?;
                        Some(EchoResponse::AuthenticatedSession(session))
                    }
                    other => other,
                }),
            )
        };
        let by_passkey = second.login_remote_with_passkey(greedy()?, &phone);
        assert_eq!(by_passkey.map(Session::lock).is_ok(), accepted);
        let by_password = second.login_remote(greedy()?, login(OLD)?);
        assert_eq!(by_password.map(Session::lock).is_ok(), accepted);
        assert_eq!(setup.dir.0.join("b.sqlite").exists(), accepted);
    }
    Ok(())
}

#[test]
fn a_lost_reply_is_not_a_refusal() -> Result<()> {
    let setup = Setup::new()?;
    let (_a, mut first) = setup.device("a.sqlite")?;
    setup.enrol(&mut first, "ada")?;
    let phone = Prompt::new(2);
    let lose = |lost: fn(&EchoRequest) -> bool| {
        let cut: Meddle = Box::new(move |request, reply| reply.filter(|_| !lost(request)));
        turned(&setup, cut)
    };
    let is_lost = |r: std::result::Result<(), Error>| matches!(r, Err(Error::RelayUnavailable));

    let target = lose(|r| matches!(r, EchoRequest::ActivatePasskey(_)))?;
    assert!(is_lost(first.add_passkey(
        target,
        password()?,
        "phone",
        &phone
    )));
    let session = first.login_remote(setup.target, login(OLD)?)?;
    assert_eq!(passkeys(&session)?, ["phone"]);
    session.lock();
    let target = lose(|r| matches!(r, EchoRequest::FinishPasskeyLogin(_)))?;
    let result = first.login_remote_with_passkey(target, &phone);
    assert!(is_lost(result.map(Session::lock)));

    // This device gives up its own access before it asks, so a refusal can't leave any behind.
    first
        .login_remote_with_passkey(setup.target, &phone)?
        .lock();
    let target = turned(
        &setup,
        Box::new(|request, reply| match request {
            EchoRequest::RemovePasskey { .. } => Some(EchoResponse::Error("no".to_owned())),
            _ => reply,
        }),
    )?;
    let refused = first.remove_passkey(target, password()?, "phone");
    assert!(matches!(refused, Err(Error::Relay)));
    assert!(matches!(
        first.login_offline_with_passkey(&phone),
        Err(Error::NoOfflineAccess)
    ));
    let target = lose(|r| matches!(r, EchoRequest::RemovePasskey { .. }))?;
    assert!(is_lost(first.remove_passkey(target, password()?, "phone")));
    assert_eq!(setup.server.clef().list_passkeys(phone.user()?)?.len(), 0);
    Ok(())
}

#[test]
fn another_relay_cannot_borrow_a_sign_in_or_flood_the_list() -> Result<()> {
    let setup = Setup::new()?;
    let (_a, mut first) = setup.device("a.sqlite")?;
    setup.enrol(&mut first, "ada")?;
    let phone = Prompt::new(2);
    first.add_passkey(setup.target, password()?, "phone", &phone)?;

    // This relay has its own key, says so, and passes everything else on to the real one.
    let keys = EchoKeyBundle::generate()?.to_canonical_bytes()?;
    let node = EchoKeyBundle::from_canonical_bytes(&keys)?
        .node_identity
        .verifying_key();
    let won = Arc::new(Mutex::new(false));
    let victory = Arc::clone(&won);
    let (between, seen) = dishonest(
        &setup,
        &keys,
        Box::new(move |_, reply| match reply {
            Some(EchoResponse::AuthenticatedSession(_)) => {
                *victory.lock().unwrap_or_else(PoisonError::into_inner) = true;
                reply
            }
            Some(EchoResponse::ServerInfo(mut info)) => {
                info.node_verifying_key = node;
                Some(EchoResponse::ServerInfo(info))
            }
            other => other,
        }),
    )?;
    let (_b, mut second) = setup.device("b.sqlite")?;
    let shown = phone.shown.get();
    assert!(matches!(
        second.login_remote_with_passkey(between, &phone),
        Err(Error::AuthenticationFailed)
    ));
    assert_eq!(phone.shown.get(), shown + 1);
    // The real relay itself refused, before it could hand out a session.
    assert!(!*won.lock().unwrap_or_else(PoisonError::into_inner));
    let id = phone.key.borrow().id(phone.user()?.as_bytes());
    assert!(contains(
        &seen.lock().unwrap_or_else(PoisonError::into_inner),
        &id
    ));

    for (count, accepted) in [(33, false), (32, true)] {
        let flood = turned(
            &setup,
            Box::new(move |request, reply| match request {
                EchoRequest::ListPasskeys => Some(EchoResponse::Passkeys(vec![
                    PasskeySummary {
                        credential_id: Vec::new(),
                        sealed_label: Vec::new(),
                    };
                    count
                ])),
                _ => reply,
            }),
        )?;
        let session = first.login_remote(flood, login(OLD)?)?;
        assert_eq!(session.sign_in_methods().is_ok(), accepted);
    }
    Ok(())
}

#[test]
fn a_passkey_and_a_password_keep_separate_leases() -> Result<()> {
    let setup = Setup::new()?;
    let target = setup.target;
    let (a, mut first) = setup.device("a.sqlite")?;
    setup.enrol(&mut first, "ada")?;
    let phone = Prompt::new(2);
    first.add_passkey(target, password()?, "phone", &phone)?;
    first.login_remote_with_passkey(target, &phone)?.lock();
    first.login_offline(login(OLD)?)?.lock();

    // Another process renews the password's access while the passkey prompt is open.
    let config = a.config.clone();
    let slow = Prompt {
        hook: Box::new(move |_| {
            config
                .clone()
                .replica()?
                .login_remote(target, login(OLD)?)?
                .lock();
            Ok(())
        }),
        ..Prompt::new(2)
    };
    slow.owner.set(phone.owner.get());
    first.login_offline_with_passkey(&slow)?.lock();
    first.login_remote_with_passkey(target, &slow)?.lock();
    first.login_offline(login(OLD)?)?.lock();

    // Offline, the authenticator must still have checked the user.
    for flags in [0x01, 0x04] {
        slow.key.borrow_mut().flags = flags;
        assert!(matches!(
            first.login_offline_with_passkey(&slow),
            Err(Error::AuthenticationFailed)
        ));
    }

    // A device stays with its relay even when the other one is genuine and takes the password.
    let other = Setup::new()?;
    let (_b, mut elsewhere) = other.device("b.sqlite")?;
    other.enrol(&mut elsewhere, "ada")?;
    let shown = phone.shown.get();
    for result in [
        first
            .login_remote_with_passkey(other.target, &phone)
            .map(Session::lock),
        first
            .login_remote(other.target, login(OLD)?)
            .map(Session::lock),
        first.add_passkey(other.target, password()?, "x", &phone),
    ] {
        assert!(matches!(result, Err(Error::RelayIdentity)));
    }
    assert_eq!(phone.shown.get(), shown);
    Ok(())
}

/// Ada's master key, opened with the password as a client would.
fn master_key(setup: &Setup) -> Result<UserMasterKey> {
    let client = EchoClient::builder()
        .connect_to(setup.target.address)
        .expect_server_key(setup.target.node)
        .connect()?;
    let (pending, ke1) = PendingPasswordLogin::start(OLD.as_bytes())?;
    let challenge = client.begin_password_login(OpusId::DEFAULT, &Username::parse("ada")?, &ke1)?;
    let (proof, kek) = pending.finish(&challenge, None)?;
    let session = client.finish_password_login(&proof)?;
    Ok(ClefService::<MemoryClefStore>::unwrap_session_master_key(
        &session, &kek,
    )?)
}

#[test]
fn the_relay_never_gets_a_passkey_secret() -> Result<()> {
    let setup = Setup::new()?;
    let (_a, mut first) = setup.device("a.sqlite")?;
    setup.enrol(&mut first, "ada")?;
    let phone = Prompt::new(2);
    let label = "Private label 4711";
    let mut messages = Vec::new();

    let (target, seen) = tap(&setup)?;
    first.add_passkey(target, password()?, label, &phone)?;
    messages.extend(seen.lock().unwrap_or_else(PoisonError::into_inner).clone());
    let (target, seen) = tap(&setup)?;
    let session = first.login_remote_with_passkey(target, &phone)?;
    assert_eq!(passkeys(&session)?, [label]);
    session.lock();
    messages.extend(seen.lock().unwrap_or_else(PoisonError::into_inner).clone());

    let id = phone.key.borrow().id(&phone.owner.get().ok_or("owner")?);
    let stored = setup.stored()?;
    let device = setup.on_device("a.sqlite")?;
    assert!(contains(&messages, &id), "messages");
    assert!(contains(&stored, &id), "relay database");
    assert!(contains(&device, &id), "device database");
    let outputs = phone.outputs.borrow();
    assert_eq!(outputs.len(), 3);
    let master = master_key(&setup)?;
    for place in [&messages, &stored, &device] {
        assert!(!contains(place, label.as_bytes()));
        assert!(!contains(place, master.as_bytes()));
        for output in outputs.iter() {
            assert!(!contains(place, output));
            let kek = cantus_clef::derive_passkey_prf_kek(output.as_slice().try_into()?)?;
            assert!(!contains(place, kek.as_bytes()));
        }
    }
    Ok(())
}
