//! Account recovery against a real pinned relay.
//!
//! The proxy holds the relay's own test key. It sees every request before encryption and every
//! reply after decryption, and can change, drop or interleave them.

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use cantus_cadence::{
    SyncTransport, read_length_prefixed, read_length_prefixed_limited, write_length_prefixed,
};
use cantus_clef::{
    AuthenticatedSession, ClefStore, OctaveId, OpusId, PasskeyAssertion, PasskeyCredentialRecord,
    PasswordCredentialRecord, PasswordPolicy, PendingPasswordLogin, RecoveryAccount,
    RecoveryPurpose, RegisterUserRequest, SecurityEvent, SharedSqliteConnection,
    TotpCredentialRecord, UserId, UserRecord, Username, build_passkey_transcript,
};
use cantus_echo::server::ECHO_CHANNEL_PROLOGUE;
use cantus_echo::{
    EchoClient, EchoError, EchoKeyBundle, EchoKitFile, EchoRecoveryKit, EchoRequest, EchoResponse,
    EchoServer, EnrolledUser, KitStore, NewPassword, RecoveryStatus,
};
use cantus_fermata::{
    Argon2Params, ChannelResponder, FermataError, SigningKeyPair, UserMasterKey, random_array,
};
use cantus_tonic::SecretBytes;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const FAST: Argon2Params = Argon2Params {
    memory_kib: 1_024,
    iterations: 1,
    lanes: 1,
};
const T0: u64 = 1_790_000_000_000;
const OLD: &str = "Original!Pass41";
const NEW: &str = "Replaced!Pass67";
const MINUTE: u64 = 60_000;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A relay whose database and keys outlive the process it stands for.
struct Relay {
    keys: Vec<u8>,
    db: SharedSqliteConnection,
    clock: Arc<AtomicU64>,
    server: EchoServer,
    events: Arc<Mutex<Vec<(UserId, SecurityEvent)>>>,
}

impl Relay {
    fn start() -> Result<Self> {
        let keys = EchoKeyBundle::generate()?.to_canonical_bytes()?;
        let db = Arc::new(Mutex::new(rusqlite_memory()?));
        let clock = Arc::new(AtomicU64::new(T0));
        let events = Arc::default();
        let server = Self::boot(&keys, &db, &clock, &events)?;
        server.clef().bootstrap_default_workspace(T0)?;
        Ok(Self {
            keys,
            db,
            clock,
            server,
            events,
        })
    }

    fn boot(
        keys: &[u8],
        db: &SharedSqliteConnection,
        clock: &Arc<AtomicU64>,
        events: &Arc<Mutex<Vec<(UserId, SecurityEvent)>>>,
    ) -> Result<EchoServer> {
        let (clock, events) = (Arc::clone(clock), Arc::clone(events));
        Ok(EchoServer::builder()
            .with_shared_sqlite(Arc::clone(db))
            .with_key_bundle(EchoKeyBundle::from_canonical_bytes(keys)?)
            .with_argon2_params(FAST)
            .with_clock(move || clock.load(Ordering::SeqCst))
            .on_security_event(move |user, event| lock(&events).push((user, event)))
            .start()?)
    }

    fn restart(&mut self) -> Result<()> {
        self.server.shutdown();
        self.server = Self::boot(&self.keys, &self.db, &self.clock, &self.events)?;
        Ok(())
    }

    fn advance(&self, ms: u64) {
        self.clock.fetch_add(ms, Ordering::SeqCst);
    }

    fn connect(&self) -> Result<EchoClient> {
        self.connect_to(self.server.local_addr())
    }

    fn connect_to(&self, address: SocketAddr) -> Result<EchoClient> {
        Ok(EchoClient::builder()
            .connect_to(address)
            .expect_server_key(self.server.node_verifying_key())
            .connect()?)
    }

    fn invite(&self) -> Result<[u8; 32]> {
        Ok(self.server.issue_registration_invite(
            OpusId::DEFAULT,
            OctaveId::DEFAULT,
            60 * MINUTE,
        )?)
    }

    fn sql(&self, text: &str) -> Result<()> {
        Ok(lock(&self.db).execute_batch(text)?)
    }

    fn snapshot(&self, user: UserId) -> Result<Snapshot> {
        let clef = self.server.clef();
        let store = clef.store();
        Ok(Snapshot {
            user: store.get_user(user)?,
            password: store.get_password_credential(user)?,
            totp: store.get_totp_credential(user)?,
            events: store.list_security_events(user)?,
            recovery: lock(&self.db).query_row(
                "SELECT CAST(locator || envelope || verifying_key || operation_id AS BLOB) FROM clef_recovery
                 WHERE user_id = ?1",
                [user.as_bytes().as_slice()],
                |row| row.get(0),
            )?,
        })
    }
}

fn rusqlite_memory() -> Result<rusqlite::Connection> {
    Ok(rusqlite::Connection::open_in_memory()?)
}

#[derive(Debug, PartialEq)]
struct Snapshot {
    user: Option<UserRecord>,
    password: Option<PasswordCredentialRecord>,
    totp: Option<TotpCredentialRecord>,
    events: Vec<SecurityEvent>,
    recovery: Vec<u8>,
}

/// A saved file another thread can read.
struct Shared(Arc<Mutex<Option<Vec<u8>>>>);
impl KitStore for Shared {
    fn save(&mut self, private: &[u8]) -> io::Result<()> {
        *lock(&self.0) = Some(private.to_vec());
        Ok(())
    }
    fn reopen(&mut self) -> io::Result<SecretBytes> {
        let bytes = lock(&self.0).clone().ok_or(io::ErrorKind::NotFound)?;
        Ok(SecretBytes::from_vec(bytes))
    }
}

#[derive(Default)]
struct Memory {
    saved: Option<Vec<u8>>,
    fail_save: bool,
    corrupt: bool,
}

impl KitStore for Memory {
    fn save(&mut self, private: &[u8]) -> io::Result<()> {
        if self.fail_save {
            return Err(io::Error::other("disk full"));
        }
        self.saved = Some(private.to_vec());
        Ok(())
    }

    fn reopen(&mut self) -> io::Result<SecretBytes> {
        let mut bytes = self.saved.clone().ok_or(io::ErrorKind::NotFound)?;
        if self.corrupt {
            bytes[200] ^= 1;
        }
        Ok(SecretBytes::from_vec(bytes))
    }
}

impl Memory {
    fn kit(&self) -> Result<EchoRecoveryKit> {
        Ok(EchoRecoveryKit::from_private(
            self.saved.as_deref().ok_or("nothing saved")?,
        )?)
    }
}

fn policy() -> PasswordPolicy {
    PasswordPolicy::standard()
}

fn enrol_into(
    client: &EchoClient,
    name: &str,
    invite: [u8; 32],
    out: &mut dyn KitStore,
) -> std::result::Result<EnrolledUser, EchoError> {
    client.enrol_account(
        &RegisterUserRequest::new(Username::parse(name)?, OLD),
        &NewPassword {
            policy: &policy(),
            min_argon2: FAST,
        },
        Some(invite),
        T0,
        out,
    )
}

fn enrol(relay: &Relay, name: &str) -> Result<(EnrolledUser, EchoRecoveryKit)> {
    let mut out = Memory::default();
    let user = enrol_into(&relay.connect()?, name, relay.invite()?, &mut out)?;
    Ok((user, out.kit()?))
}

fn recover_into(
    client: &EchoClient,
    kit: &EchoRecoveryKit,
    name: &str,
    out: &mut dyn KitStore,
) -> std::result::Result<cantus_clef::RecoveryReceipt, EchoError> {
    client.recover_account(
        kit,
        &Username::parse(name)?,
        NEW,
        &NewPassword {
            policy: &policy(),
            min_argon2: FAST,
        },
        out,
    )
}

fn login(
    client: &EchoClient,
    name: &str,
    password: &str,
) -> std::result::Result<(AuthenticatedSession, UserMasterKey), EchoError> {
    let (pending, ke1) = PendingPasswordLogin::start(password.as_bytes())?;
    let challenge = client.begin_password_login(OpusId::DEFAULT, &Username::parse(name)?, &ke1)?;
    let (proof, kek) = pending.finish_with_floor(&challenge, None, FAST)?;
    let session = client.finish_password_login(&proof)?;
    let master =
        cantus_clef::ClefService::<cantus_clef::MemoryClefStore>::unwrap_session_master_key(
            &session, &kek,
        )?;
    Ok((session, master))
}

/// One protected call.
fn pull(client: &EchoClient) -> bool {
    client
        .pull_ops(OpusId::DEFAULT, OctaveId::DEFAULT, 0, 1)
        .is_ok()
}

/// What the proxy does with one request.
enum Pass {
    Forward,
    /// The relay handles it, and its reply is lost.
    LoseReply,
    /// The relay never sees it.
    LoseRequest,
}

type Tap = dyn FnMut(&mut EchoRequest, &EchoClient) -> Pass + Send;

struct Proxy {
    address: SocketAddr,
    /// Plain request and reply bytes in order.
    messages: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Proxy {
    /// Serve one connection.
    fn start(
        relay: &Relay,
        mut tap: impl FnMut(&mut EchoRequest, &EchoClient) -> Pass + Send + 'static,
    ) -> Result<Self> {
        let identity = EchoKeyBundle::from_canonical_bytes(&relay.keys)?.node_identity;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let upstream = relay.connect()?;
        let messages = Arc::default();
        let log = Arc::clone(&messages);
        thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let _ = Self::serve(stream, &identity, &upstream, &log, &mut tap);
            }
        });
        Ok(Self { address, messages })
    }

    fn serve(
        mut stream: TcpStream,
        identity: &SigningKeyPair,
        upstream: &EchoClient,
        log: &Mutex<Vec<Vec<u8>>>,
        tap: &mut Tap,
    ) -> std::result::Result<(), EchoError> {
        let hello = read_length_prefixed_limited(&mut stream, 65_536)?.unwrap_or_default();
        let (responder, reply) =
            ChannelResponder::accept(identity, ECHO_CHANNEL_PROLOGUE, &hello, None)?;
        write_length_prefixed(&mut stream, &reply)?;
        let finish = read_length_prefixed_limited(&mut stream, 65_536)?.unwrap_or_default();
        let mut channel = responder.finish(&finish)?;
        while let Some(frame) = read_length_prefixed(&mut stream)? {
            let plain = channel.open_frame(&frame)?;
            lock(log).push(plain.clone());
            let mut request = EchoRequest::decode(&plain)?;
            let pass = tap(&mut request, upstream);
            if matches!(pass, Pass::LoseRequest) {
                break;
            }
            let response = match upstream.call(&request) {
                Err(EchoError::Protocol(message)) => EchoResponse::Error(message),
                other => other?,
            };
            if matches!(pass, Pass::LoseReply) {
                break;
            }
            let plain = response.encode()?;
            lock(log).push(plain.clone());
            write_length_prefixed(&mut stream, &channel.seal_frame(&plain)?)?;
        }
        Ok(())
    }
}

#[allow(clippy::too_many_lines)]
#[test]
fn recovery_keeps_the_account_and_ends_old_access() -> Result<()> {
    let relay = Relay::start()?;
    let (user, kit) = enrol(&relay, "ada")?;
    let before = relay.snapshot(user.user_id)?;
    let old = relay.connect()?;
    let (session, _) = login(&old, "ada", OLD)?;
    assert!(pull(&old));
    // A long poll and two logins are under way when the recovery commits.
    let watcher = relay.connect()?;
    watcher.authenticate_session(&session.token)?;
    let (pending, ke1) = PendingPasswordLogin::start(OLD.as_bytes())?;
    let stale = relay.connect()?;
    let challenge = stale.begin_password_login(OpusId::DEFAULT, &Username::parse("ada")?, &ke1)?;
    let (stale_proof, _) = pending.finish_with_floor(&challenge, None, FAST)?;
    let authenticator = SigningKeyPair::generate()?;
    old.register_passkey(
        &session.token,
        &PasskeyCredentialRecord {
            credential_id: vec![4; 16],
            user_id: user.user_id,
            rp_id: "example.test".to_owned(),
            public_key: authenticator.verifying_key(),
            sign_count: 0,
            prf_wrapped_umk: None,
            created_at_ms: T0,
        },
    )?;
    let passkey = relay.connect()?;
    let challenge = passkey.begin_passkey_login(&[4; 16])?;
    let client_nonce = random_array()?;
    let transcript = build_passkey_transcript("example.test", &challenge, &client_nonce, 1)?;
    let assertion = PasskeyAssertion {
        credential_id: vec![4; 16],
        challenge_id: challenge.challenge_id,
        client_nonce,
        sign_count: 1,
        signature: authenticator.sign(&transcript)?,
    };

    let mut next = Memory::default();
    let receipt = thread::scope(|scope| -> Result<_> {
        let poll = scope.spawn(|| {
            watcher.watch_octave(
                OpusId::DEFAULT,
                OctaveId::DEFAULT,
                0,
                u64::MAX,
                Duration::from_millis(1_500),
            )
        });
        thread::sleep(Duration::from_millis(300));
        let receipt = recover_into(&relay.connect()?, &kit, "ada", &mut next)?;
        assert!(!poll.is_finished());
        assert!(poll.join().map_err(|_| "poll panicked")?.is_err());
        Ok(receipt)
    })?;
    assert_eq!(receipt.purpose, RecoveryPurpose::Recover);
    assert_eq!((receipt.user_id, receipt.generation), (user.user_id, 2));

    // The clock never moved, so only the session generation can tell old access from new.
    assert!(!pull(&old));
    assert!(
        relay
            .connect()?
            .authenticate_session(&session.token)
            .is_err()
    );
    assert!(stale.finish_password_login(&stale_proof).is_err());
    assert!(passkey.finish_passkey_login(&assertion).is_err());
    assert!(old.security_events().is_err());
    assert!(
        old.register_passkey(
            &session.token,
            &PasskeyCredentialRecord {
                credential_id: vec![5; 16],
                user_id: user.user_id,
                rp_id: "example.test".to_owned(),
                public_key: authenticator.verifying_key(),
                sign_count: 0,
                prf_wrapped_umk: None,
                created_at_ms: T0,
            }
        )
        .is_err()
    );
    assert!(login(&relay.connect()?, "ada", OLD).is_err());

    let client = relay.connect()?;
    let (session, master) = login(&client, "ada", NEW)?;
    assert_eq!(session.token.claims.user_id, user.user_id);
    assert_eq!(master.as_bytes(), user.master_key.as_bytes());
    assert!(pull(&client));
    let purposes = |events: &[SecurityEvent]| events.iter().map(|e| e.purpose).collect::<Vec<_>>();
    let expected = [RecoveryPurpose::Enrol, RecoveryPurpose::Recover];
    assert_eq!(purposes(&client.security_events()?), expected);
    let seen: Vec<_> = lock(&relay.events).iter().map(|(_, e)| *e).collect();
    assert_eq!(purposes(&seen), expected);

    // Identity, scope and profile are exactly as before.
    let after = relay.snapshot(user.user_id)?;
    let (before, after) = (before.user.ok_or("no user")?, after.user.ok_or("no user")?);
    assert_eq!(
        UserRecord {
            revision: before.revision,
            session_generation: before.session_generation,
            ..after
        },
        before
    );

    // The replacement file works in turn, and the old one no longer does.
    relay.advance(10 * MINUTE);
    let mut third = Memory::default();
    assert!(matches!(
        recover_into(&relay.connect()?, &kit, "ada", &mut third),
        Err(EchoError::RecoveryRefused)
    ));
    assert!(third.saved.is_none());
    recover_into(&relay.connect()?, &next.kit()?, "ada", &mut third)?;
    Ok(())
}

#[test]
fn wrong_or_stale_evidence_changes_nothing() -> Result<()> {
    let relay = Relay::start()?;
    let (ada, kit) = enrol(&relay, "ada")?;
    let mut raw = Memory::default();
    let bob = enrol_into(&relay.connect()?, "bob", relay.invite()?, &mut raw)?;
    let bytes = raw.saved.clone().ok_or("nothing saved")?;
    let before = [relay.snapshot(ada.user_id)?, relay.snapshot(bob.user_id)?];
    let unchanged = || -> Result<()> {
        assert_eq!(
            [relay.snapshot(ada.user_id)?, relay.snapshot(bob.user_id)?],
            before
        );
        relay.advance(6 * MINUTE);
        Ok(())
    };

    // Any damaged byte is noticed locally.
    for i in 0..bytes.len() {
        let mut bad = bytes.clone();
        bad[i] ^= 0x40;
        assert!(matches!(
            EchoRecoveryKit::from_private(&bad),
            Err(EchoError::InvalidRecoveryKit)
        ));
    }
    assert!(EchoRecoveryKit::from_private(&bytes[1..]).is_err());
    assert!(EchoRecoveryKit::from_private(&[]).is_err());

    // Another person's file, and a mistyped username.
    let mut out = Memory::default();
    assert!(matches!(
        recover_into(&relay.connect()?, &kit, "bob", &mut out),
        Err(EchoError::AccountMismatch)
    ));
    assert!(out.saved.is_none());
    unchanged()?;

    // A file for a different relay never gets as far as a challenge.
    let other = Relay::start()?;
    assert!(matches!(
        recover_into(&other.connect()?, &kit, "ada", &mut out),
        Err(EchoError::Fermata(FermataError::HandshakeFailed))
    ));
    let unpinned = EchoClient::builder()
        .connect_to(relay.server.local_addr())
        .allow_unpinned_tofu(true)
        .connect()?;
    assert!(matches!(
        recover_into(&unpinned, &kit, "ada", &mut out),
        Err(EchoError::Config(_))
    ));
    unchanged()?;

    // A weak password is refused before anything is sent.
    assert!(
        relay
            .connect()?
            .recover_account(
                &kit,
                &Username::parse("ada")?,
                "short",
                &NewPassword::new(&policy()),
                &mut out
            )
            .is_err()
    );
    // So are relay parameters below the client's floor. Only the unused new file was written.
    assert!(
        relay
            .connect()?
            .recover_account(
                &kit,
                &Username::parse("ada")?,
                NEW,
                &NewPassword::new(&policy()),
                &mut out
            )
            .is_err()
    );
    unchanged()?;
    recover_into(&relay.connect()?, &kit, "ada", &mut Memory::default())?;
    Ok(())
}

#[test]
fn disabled_and_second_factor_accounts_stay_as_they_are() -> Result<()> {
    let relay = Relay::start()?;
    let clef = relay.server.clef();
    let (user, kit) = enrol(&relay, "ada")?;
    let refused = || -> Result<()> {
        let before = relay.snapshot(user.user_id)?;
        let mut out = Memory::default();
        assert!(matches!(
            recover_into(&relay.connect()?, &kit, "ada", &mut out),
            Err(EchoError::RecoveryRefused)
        ));
        assert!(out.saved.is_none());
        assert_eq!(relay.snapshot(user.user_id)?, before);
        Ok(())
    };
    clef.set_user_disabled(user.user_id, true)?;
    refused()?;
    clef.set_user_disabled(user.user_id, false)?;
    let secret = clef.enroll_totp(user.user_id)?;
    let code = secret.generate_code(T0 / 1_000, cantus_clef::TotpConfig::default());
    clef.confirm_totp(user.user_id, code, T0 / 1_000)?;
    refused()?;
    clef.disable_totp(user.user_id)?;
    recover_into(&relay.connect()?, &kit, "ada", &mut Memory::default())?;
    Ok(())
}

/// Runs one recovery through a proxy.
fn tapped(
    relay: &Relay,
    kit: &EchoRecoveryKit,
    tap: impl FnMut(&mut EchoRequest, &EchoClient) -> Pass + Send + 'static,
) -> Result<(
    std::result::Result<cantus_clef::RecoveryReceipt, EchoError>,
    Memory,
)> {
    let proxy = Proxy::start(relay, tap)?;
    let mut out = Memory::default();
    let result = recover_into(&relay.connect_to(proxy.address)?, kit, "ada", &mut out);
    Ok((result, out))
}

#[test]
fn proof_and_operation_deadlines_are_exact() -> Result<()> {
    // Milliseconds passing before Authorise, Stage and Commit, and whether recovery succeeds.
    for (delays, accepted) in [
        ([119_999, 0, 119_999], true),
        ([120_000, 0, 0], false),
        ([0, 0, 120_000], false),
        ([0, 180_001, 119_998], true),
        ([0, 180_001, 119_999], false),
        ([0, 300_000, 0], false),
    ] {
        let relay = Relay::start()?;
        let (user, kit) = enrol(&relay, "ada")?;
        let before = relay.snapshot(user.user_id)?;
        let clock = Arc::clone(&relay.clock);
        let (result, _) = tapped(&relay, &kit, move |request, _| {
            let delay = match request {
                EchoRequest::AuthoriseRecovery { .. } => delays[0],
                EchoRequest::StageRecovery { .. } => delays[1],
                EchoRequest::CommitRecovery { .. } => delays[2],
                _ => 0,
            };
            clock.fetch_add(delay, Ordering::SeqCst);
            Pass::Forward
        })?;
        if accepted {
            result?;
        } else {
            assert!(
                matches!(result, Err(EchoError::RecoveryRefused)),
                "{delays:?}"
            );
            assert_eq!(relay.snapshot(user.user_id)?, before);
        }
    }
    for (delay, accepted) in [(299_999, true), (300_000, false)] {
        let relay = Relay::start()?;
        let clock = Arc::clone(&relay.clock);
        let proxy = Proxy::start(&relay, move |request, _| {
            if matches!(request, EchoRequest::FinishBlindRegistration { .. }) {
                clock.fetch_add(delay, Ordering::SeqCst);
            }
            Pass::Forward
        })?;
        let client = relay.connect_to(proxy.address)?;
        let result = enrol_into(&client, "ada", relay.invite()?, &mut Memory::default());
        assert_eq!(result.is_ok(), accepted, "{delay}");
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn changed_reordered_and_replayed_messages_are_refused() -> Result<()> {
    type Edit = fn(&mut EchoRequest, &EchoClient) -> Pass;
    fn flip(bytes: &mut [u8]) {
        bytes[0] ^= 1;
    }
    let edits: [Edit; 10] = [
        |request, _| {
            if let EchoRequest::BeginRecoveryProof { operation_id, .. } = request {
                flip(operation_id);
            }
            Pass::Forward
        },
        |request, _| {
            if let EchoRequest::BeginRecoveryProof { locator, .. } = request {
                flip(locator);
            }
            Pass::Forward
        },
        |request, _| {
            if let EchoRequest::AuthoriseRecovery { signature, .. } = request {
                flip(signature);
            }
            Pass::Forward
        },
        // A challenge works once, even for the right key.
        |request, upstream| {
            if let EchoRequest::AuthoriseRecovery { .. } = request {
                let mut bad = request.clone();
                if let EchoRequest::AuthoriseRecovery { signature, .. } = &mut bad {
                    flip(signature);
                }
                assert!(upstream.call(&bad).is_err());
            }
            Pass::Forward
        },
        |request, _| {
            if let EchoRequest::StageRecovery { recovery, .. } = request {
                flip(&mut recovery.locator);
            }
            Pass::Forward
        },
        |request, _| {
            if let EchoRequest::StageRecovery { credential, .. } = request {
                flip(&mut credential.encrypted_umk);
            }
            Pass::Forward
        },
        |request, _| {
            if let EchoRequest::StageRecovery { credential, .. } = request {
                credential.credential_version += 1;
            }
            Pass::Forward
        },
        |request, _| {
            if let EchoRequest::CommitRecovery { trial, .. } = request {
                flip(&mut trial.client_mac);
            }
            Pass::Forward
        },
        |request, _| {
            if let EchoRequest::CommitRecovery {
                current_signature, ..
            } = request
            {
                flip(current_signature);
            }
            Pass::Forward
        },
        |request, _| {
            if let EchoRequest::CommitRecovery {
                current_signature,
                next_signature,
                ..
            } = request
            {
                *next_signature = *current_signature;
            }
            Pass::Forward
        },
    ];
    let relay = Relay::start()?;
    let (user, kit) = enrol(&relay, "ada")?;
    let before = relay.snapshot(user.user_id)?;
    for (i, edit) in edits.into_iter().enumerate() {
        let (result, _) = tapped(&relay, &kit, edit)?;
        assert!(
            matches!(result, Err(EchoError::RecoveryRefused)),
            "edit {i}: {result:?}"
        );
        assert_eq!(relay.snapshot(user.user_id)?, before, "edit {i}");
        relay.advance(6 * MINUTE);
    }

    // Repeating a step inside a good run doesn't help either, and the good run still commits.
    let (result, _) = tapped(&relay, &kit, |request, upstream| {
        if matches!(
            request,
            EchoRequest::AuthoriseRecovery { .. } | EchoRequest::StageRecovery { .. }
        ) {
            assert!(
                upstream
                    .call(&EchoRequest::CommitRecovery {
                        trial: cantus_clef::OpaqueLoginFinish {
                            client_mac: [0; 32],
                        },
                        current_signature: [0; 64],
                        next_signature: [0; 64],
                    })
                    .is_err()
            );
        }
        Pass::Forward
    })?;
    // The early commit used up the operation, so this run is refused too.
    assert!(matches!(result, Err(EchoError::RecoveryRefused)));
    assert_eq!(relay.snapshot(user.user_id)?, before);
    let after: Arc<Mutex<Option<EchoRequest>>> = Arc::default();
    let kept = Arc::clone(&after);
    let (result, _) = tapped(&relay, &kit, move |request, _| {
        if matches!(request, EchoRequest::CommitRecovery { .. }) {
            *lock(&kept) = Some(request.clone());
        }
        Pass::Forward
    })?;
    result?;
    let settled = relay.snapshot(user.user_id)?;
    let repeated = lock(&after).take().ok_or("no commit seen")?;
    assert!(relay.connect()?.call(&repeated).is_err());
    assert_eq!(relay.snapshot(user.user_id)?, settled);
    Ok(())
}

#[test]
fn failed_private_storage_leaves_invite_and_account_alone() -> Result<()> {
    let relay = Relay::start()?;
    let invite = relay.invite()?;
    let broken = || {
        [
            Memory {
                fail_save: true,
                ..Memory::default()
            },
            Memory {
                corrupt: true,
                ..Memory::default()
            },
        ]
    };
    for mut out in broken() {
        assert!(matches!(
            enrol_into(&relay.connect()?, "ada", invite, &mut out),
            Err(EchoError::KitStorage)
        ));
    }
    let mut out = Memory::default();
    let user = enrol_into(&relay.connect()?, "ada", invite, &mut out)?;
    let before = relay.snapshot(user.user_id)?;
    for mut next in broken() {
        assert!(matches!(
            recover_into(&relay.connect()?, &out.kit()?, "ada", &mut next),
            Err(EchoError::KitStorage)
        ));
    }
    assert_eq!(relay.snapshot(user.user_id)?, before);
    recover_into(
        &relay.connect()?,
        &out.kit()?,
        "ada",
        &mut Memory::default(),
    )?;
    Ok(())
}

#[test]
fn a_kit_file_is_private_new_and_verified() -> Result<()> {
    let path = std::env::temp_dir().join(format!(
        "cantus-echo-kit-{:016x}",
        u64::from_be_bytes(random_array()?)
    ));
    // An unused reservation leaves nothing behind.
    drop(EchoKitFile::reserve(&path)?);
    assert!(!path.exists());
    let relay = Relay::start()?;
    let mut out = EchoKitFile::reserve(&path)?;
    assert!(EchoKitFile::reserve(&path).is_err());
    enrol_into(&relay.connect()?, "ada", relay.invite()?, &mut out)?;
    assert!(out.save(b"again").is_err());
    drop(out);
    let kit = EchoRecoveryKit::read_private(&path)?;
    assert_eq!(kit.node(), relay.server.node_verifying_key());
    assert_eq!(format!("{kit:?}"), "EchoRecoveryKit([REDACTED])");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o600
        );
    }
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .and_then(|mut f| io::Write::write_all(&mut f, b"x"))?;
    assert!(EchoRecoveryKit::read_private(&path).is_err());
    std::fs::remove_file(&path)?;
    assert!(EchoRecoveryKit::read_private(&path).is_err());
    Ok(())
}

#[test]
fn a_lost_reply_is_reconciled_after_restart() -> Result<()> {
    let mut relay = Relay::start()?;
    let invite = relay.invite()?;
    let proxy = Proxy::start(&relay, |request, _| match request {
        EchoRequest::FinishBlindRegistration { .. } => Pass::LoseReply,
        _ => Pass::Forward,
    })?;
    let mut first = Memory::default();
    assert!(matches!(
        enrol_into(&relay.connect_to(proxy.address)?, "ada", invite, &mut first),
        Err(EchoError::OutcomeUnknown)
    ));
    relay.restart()?;
    // Only the saved file is needed to ask. Asking changes nothing and gives no session.
    let first = first.kit()?;
    for _ in 0..2 {
        let client = relay.connect()?;
        let RecoveryStatus::Committed { receipt, active } = client.reconcile(&first)? else {
            return Err("enrolment should have committed".into());
        };
        assert!(active);
        assert_eq!(receipt.purpose, RecoveryPurpose::Enrol);
        assert!(!pull(&client));
    }
    assert!(enrol_into(&relay.connect()?, "eve", invite, &mut Memory::default()).is_err());
    login(&relay.connect()?, "ada", OLD)?;

    let (result, next) = tapped(&relay, &first, |request, _| match request {
        EchoRequest::CommitRecovery { .. } => Pass::LoseReply,
        _ => Pass::Forward,
    })?;
    assert!(matches!(result, Err(EchoError::OutcomeUnknown)));
    relay.restart()?;
    let next = next.kit()?;
    let user = match relay.connect()?.reconcile(&next)? {
        RecoveryStatus::Committed {
            receipt,
            active: true,
        } => receipt.user_id,
        other => return Err(format!("{other:?}").into()),
    };
    // The replaced file can still learn that it was replaced.
    assert!(matches!(
        relay.connect()?.reconcile(&first)?,
        RecoveryStatus::Committed { active: false, .. }
    ));
    assert_eq!(relay.snapshot(user)?.events.len(), 2);
    login(&relay.connect()?, "ada", NEW)?;
    Ok(())
}

#[test]
fn an_unfinished_operation_is_cancelled_or_gone() -> Result<()> {
    let mut relay = Relay::start()?;
    let (user, kit) = enrol(&relay, "ada")?;
    let before = relay.snapshot(user.user_id)?;

    // Asking about a staged operation cancels it, so its delayed commit fails.
    let saved: Arc<Mutex<Option<Vec<u8>>>> = Arc::default();
    let status = Arc::new(Mutex::new(Vec::new()));
    let proxy = {
        let (saved, status, second) = (Arc::clone(&saved), Arc::clone(&status), relay.connect()?);
        Proxy::start(&relay, move |request, _| {
            if matches!(request, EchoRequest::CommitRecovery { .. })
                && let Some(kit) = lock(&saved)
                    .as_deref()
                    .and_then(|b| EchoRecoveryKit::from_private(b).ok())
            {
                lock(&status).extend(second.reconcile(&kit));
                lock(&status).extend(second.reconcile(&kit));
            }
            Pass::Forward
        })?
    };
    let result = recover_into(
        &relay.connect_to(proxy.address)?,
        &kit,
        "ada",
        &mut Shared(Arc::clone(&saved)),
    );
    assert!(matches!(result, Err(EchoError::RecoveryRefused)));
    assert_eq!(
        *lock(&status),
        [RecoveryStatus::Cancelled, RecoveryStatus::NoRecord]
    );
    assert_eq!(relay.snapshot(user.user_id)?, before);

    // The commit never arrives, or the relay stops first. Either way nothing can commit later.
    relay.advance(6 * MINUTE);
    let (result, next) = tapped(&relay, &kit, |request, _| match request {
        EchoRequest::CommitRecovery { .. } => Pass::LoseRequest,
        _ => Pass::Forward,
    })?;
    assert!(matches!(result, Err(EchoError::OutcomeUnknown)));
    assert!(matches!(
        relay.connect()?.reconcile(&next.kit()?)?,
        RecoveryStatus::Cancelled | RecoveryStatus::NoRecord
    ));
    let shutdown = relay.server.shutdown_handle();
    let (result, next) = tapped(&relay, &kit, move |request, _| {
        if matches!(request, EchoRequest::CommitRecovery { .. }) {
            shutdown.trigger();
        }
        Pass::Forward
    })?;
    assert!(matches!(result, Err(EchoError::RecoveryRefused)));
    relay.restart()?;
    assert_eq!(
        relay.connect()?.reconcile(&next.kit()?)?,
        RecoveryStatus::NoRecord
    );
    assert_eq!(relay.snapshot(user.user_id)?, before);
    recover_into(&relay.connect()?, &kit, "ada", &mut Memory::default())?;
    Ok(())
}

#[test]
fn a_failed_database_write_changes_nothing() -> Result<()> {
    let relay = Relay::start()?;
    let invite = relay.invite()?;
    let fault = "CREATE TRIGGER fault BEFORE INSERT ON clef_security_events
                 BEGIN SELECT RAISE(ABORT, 'fault'); END";
    relay.sql(fault)?;
    let mut out = Memory::default();
    assert!(matches!(
        enrol_into(&relay.connect()?, "ada", invite, &mut out),
        Err(EchoError::Protocol(_))
    ));
    assert_eq!(
        relay.connect()?.reconcile(&out.kit()?)?,
        RecoveryStatus::NoRecord
    );
    relay.sql("DROP TRIGGER fault")?;
    let mut out = Memory::default();
    let user = enrol_into(&relay.connect()?, "ada", invite, &mut out)?;
    let before = relay.snapshot(user.user_id)?;
    relay.sql(fault)?;
    let mut next = Memory::default();
    assert!(matches!(
        recover_into(&relay.connect()?, &out.kit()?, "ada", &mut next),
        Err(EchoError::RecoveryRefused)
    ));
    relay.sql("DROP TRIGGER fault")?;
    assert_eq!(relay.snapshot(user.user_id)?, before);
    assert_eq!(
        relay.connect()?.reconcile(&next.kit()?)?,
        RecoveryStatus::NoRecord
    );
    recover_into(
        &relay.connect()?,
        &out.kit()?,
        "ada",
        &mut Memory::default(),
    )?;
    Ok(())
}

#[test]
fn only_one_of_several_changes_wins() -> Result<()> {
    // Another recovery or an administrator gets in just before the commit.
    let relay = Relay::start()?;
    let (user, kit) = enrol(&relay, "ada")?;
    let clef = relay.server.clef();
    let (result, _) = tapped(&relay, &kit, move |request, _| {
        if matches!(request, EchoRequest::CommitRecovery { .. }) {
            assert_eq!(clef.set_user_disabled(user.user_id, true), Ok(()));
        }
        Pass::Forward
    })?;
    assert!(matches!(result, Err(EchoError::RecoveryRefused)));
    let state = relay.snapshot(user.user_id)?;
    assert!(state.user.is_some_and(|u| u.disabled));
    assert_eq!(state.events.len(), 1);
    relay.server.clef().set_user_disabled(user.user_id, false)?;

    // Real threads, started together, with the same file.
    for round in 1..=4 {
        relay.advance(6 * MINUTE);
        let account = format!("racer{round}");
        let (racer, kit) = enrol(&relay, &account)?;
        let start = Barrier::new(2);
        let wins = thread::scope(|scope| -> Result<usize> {
            let runs: Vec<_> = (0..2)
                .map(|_| {
                    scope.spawn(|| -> std::result::Result<bool, String> {
                        let client = relay.connect().map_err(|e| e.to_string())?;
                        start.wait();
                        Ok(recover_into(&client, &kit, &account, &mut Memory::default()).is_ok())
                    })
                })
                .collect();
            let mut wins = 0;
            for run in runs {
                wins += usize::from(run.join().map_err(|_| "panicked")??);
            }
            Ok(wins)
        })?;
        assert_eq!(wins, 1);
        let state = relay.snapshot(racer.user_id)?;
        assert_eq!(state.events.len(), 2);
        assert_eq!(state.password.map(|p| p.credential_version), Some(2));
    }
    Ok(())
}

#[test]
fn a_password_thief_cannot_keep_the_owner_from_recovering() -> Result<()> {
    let relay = Relay::start()?;
    let (user, kit) = enrol(&relay, "ada")?;
    let thief = relay.connect()?;
    let (session, _) = login(&thief, "ada", OLD)?;
    let add = |tag: u8| {
        thief.register_passkey(
            &session.token,
            &PasskeyCredentialRecord {
                credential_id: vec![tag; 16],
                user_id: user.user_id,
                rp_id: "example.test".to_owned(),
                public_key: kit.node(),
                sign_count: 0,
                prf_wrapped_umk: None,
                created_at_ms: T0,
            },
        )
    };
    // Every accepted passkey makes a recovery in progress stale, so the relay must stop somewhere.
    let accepted = (0..=u8::MAX).take_while(|tag| add(*tag).is_ok()).count();
    assert_eq!(accepted, cantus_clef::MAX_PASSKEYS_PER_USER);
    let revision = |relay: &Relay| -> Result<Option<u64>> {
        Ok(relay.snapshot(user.user_id)?.user.map(|u| u.revision))
    };
    let full = revision(&relay)?;
    assert!(add(200).is_err());
    assert_eq!(revision(&relay)?, full);
    recover_into(&relay.connect()?, &kit, "ada", &mut Memory::default())?;
    assert!(add(201).is_err());
    Ok(())
}

#[test]
fn a_confirmed_change_is_already_on_disk() -> Result<()> {
    // 2 is FULL. Anything less can lose a commit the owner was told about in a power failure.
    let relay = Relay::start()?;
    let level: i64 = lock(&relay.db).query_row("PRAGMA synchronous", [], |row| row.get(0))?;
    assert_eq!(level, 2);
    Ok(())
}

#[test]
fn guesses_are_limited_without_blocking_login() -> Result<()> {
    let relay = Relay::start()?;
    let (_, kit) = enrol(&relay, "ada")?;
    for _ in 0..5 {
        let (result, _) = tapped(&relay, &kit, |request, _| {
            if let EchoRequest::AuthoriseRecovery { signature, .. } = request {
                signature[5] ^= 1;
            }
            Pass::Forward
        })?;
        assert!(matches!(result, Err(EchoError::RecoveryRefused)));
    }
    // The real owner now waits, but signs in as usual.
    let mut out = Memory::default();
    relay.advance(MINUTE);
    assert!(matches!(
        recover_into(&relay.connect()?, &kit, "ada", &mut out),
        Err(EchoError::RecoveryRefused)
    ));
    login(&relay.connect()?, "ada", OLD)?;
    relay.advance(5 * MINUTE);
    recover_into(&relay.connect()?, &kit, "ada", &mut out)?;
    Ok(())
}

#[test]
fn accounts_need_an_encrypted_relay_with_sessions() -> Result<()> {
    let refused = |request: &EchoRequest, client: &EchoClient| client.call(request).is_err();
    let begin = EchoRequest::BeginRecoveryProof {
        purpose: cantus_echo::protocol::ProofPurpose::Recover,
        operation_id: [1; 16],
        locator: [2; 32],
    };
    // An unknown locator still gets a challenge from a protected relay.
    assert!(!refused(&begin, &Relay::start()?.connect()?));
    let plain = EchoServer::builder().allow_plaintext_dev(true).start()?;
    let client = EchoClient::builder()
        .connect_to(plain.local_addr())
        .allow_plaintext_dev(true)
        .connect()?;
    assert!(refused(&begin, &client));
    let open = EchoServer::builder()
        .allow_unauthenticated_relay_dev(true)
        .start()?;
    let client = EchoClient::builder()
        .connect_to(open.local_addr())
        .expect_server_key(open.node_verifying_key())
        .connect()?;
    assert!(refused(&begin, &client));
    assert!(enrol_into(&client, "ada", [0; 32], &mut Memory::default()).is_err());

    // The previous wire version is refused outright.
    let mut old = EchoRequest::ServerInfo.encode()?;
    // Each number follows a one-byte tag, so the version sits before the request tag and number.
    let version = old.len() - 3;
    assert_eq!(old[version], 3);
    old[version] = 2;
    assert!(EchoRequest::decode(&old).is_err());
    Ok(())
}

#[test]
fn no_private_material_reaches_the_relay() -> Result<()> {
    let relay = Relay::start()?;
    let proxy = Proxy::start(&relay, |_, _| Pass::Forward)?;
    let mut messages = Vec::new();
    let mut first = Memory::default();
    let user = enrol_into(
        &relay.connect_to(proxy.address)?,
        "ada",
        relay.invite()?,
        &mut first,
    )?;
    messages.append(&mut lock(&proxy.messages));
    let proxy = Proxy::start(&relay, |_, _| Pass::Forward)?;
    let mut second = Memory::default();
    recover_into(
        &relay.connect_to(proxy.address)?,
        &first.kit()?,
        "ada",
        &mut second,
    )?;
    messages.append(&mut lock(&proxy.messages));
    assert_eq!(messages.len(), 6 + 10);
    let path = temp_db()?;
    lock(&relay.db).execute("VACUUM INTO ?1", [path.to_str().ok_or("path")?])?;
    messages.push(std::fs::read(&path)?);
    std::fs::remove_file(&path)?;

    let mut secrets: Vec<(&str, Vec<u8>)> = vec![
        ("old password", OLD.into()),
        ("new password", NEW.into()),
        ("master key", user.master_key.as_bytes().to_vec()),
    ];
    for kit in [&first, &second] {
        let bytes = kit.saved.as_deref().ok_or("nothing saved")?;
        secrets.push(("signing seed", bytes[178..210].to_vec()));
        secrets.push(("kit secret", bytes[210..242].to_vec()));
    }
    for (name, secret) in &secrets {
        for (i, message) in messages.iter().enumerate() {
            assert!(
                !message.windows(secret.len()).any(|w| w == secret),
                "{name} in message {i}"
            );
        }
    }
    // The scan can find things: public fields of the same file are there.
    let locator = &first.saved.as_deref().ok_or("nothing saved")?[138..170];
    assert!(
        messages
            .iter()
            .any(|m| m.windows(locator.len()).any(|w| w == locator))
    );
    for message in &messages[..16] {
        let text = EchoRequest::decode(message)
            .map(|r| format!("{r:?}"))
            .or_else(|_| EchoResponse::decode(message).map(|r| format!("{r:?}")))?;
        assert!(text.ends_with("([REDACTED])"), "{text}");
    }
    Ok(())
}

fn temp_db() -> Result<PathBuf> {
    Ok(std::env::temp_dir().join(format!(
        "cantus-echo-scan-{:016x}.db",
        u64::from_be_bytes(random_array()?)
    )))
}

/// A stored account and its recovery key always belong together.
#[test]
fn accounts_made_by_the_operator_have_no_recovery_key() -> Result<()> {
    let relay = Relay::start()?;
    let clef = relay.server.clef();
    clef.register_user(&RegisterUserRequest::new(Username::parse("ops")?, OLD), T0)?;
    let found: Option<RecoveryAccount> = clef.store().find_recovery_account(&[0; 32])?;
    assert!(found.is_none());
    login(&relay.connect()?, "ops", OLD)?;
    Ok(())
}
