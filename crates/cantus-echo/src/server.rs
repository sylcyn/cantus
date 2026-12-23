//! Live standalone `EchoServer` with fluent [`EchoServerBuilder`].
//!
//! Serves both blind `Clef` identity endpoints and blind `Cadence` sync/presence/blob relay
//! endpoints over `std::net::TcpListener` with zero async runtime dependencies.

use std::collections::BTreeMap;
use std::io::Read;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cantus_cadence::{
    MAX_WIRE_FRAME_LEN, SyncTransport, SyncWireRequest, SyncWireResponse, dispatch_sync_request,
    write_length_prefixed,
};
use cantus_clef::webauthn::{RelyingParty, TTL_MS};
use cantus_clef::{
    BlindRegistrationPayload, ClefError, ClefService, ClefStore, IdentityClaims,
    MAX_TOKEN_CLOCK_SKEW_MS, PasswordPolicy, RecoveryReceipt, RecoveryRecord, SecurityEvent,
    SharedSqliteConnection, SqliteClefStore,
};
use cantus_fermata::{
    Argon2Params, ChannelResponder, EpochKey, OpaqueServerSetup, SigningKeyPair, VerifyingKey,
};
use cantus_tonic::migration::MigrationReport;
use cantus_tonic::{OctaveId, OpusId, UserId};

use crate::config::{EchoConfig, EchoKeyBundle, RegistrationPolicy};
use crate::error::EchoError;
use crate::protocol::{
    EchoRequest, EchoResponse, EchoServerInfo, OctaveWatchEvent, TransportSecurity,
};
use crate::storage::{DEFAULT_USER_STORAGE_QUOTA_BYTES, EchoRelayStore};

mod desk;
mod passkeys;

/// Handshake prologue separating `cantus-echo` connections from LAN P2P or other channels.
pub const ECHO_CHANNEL_PROLOGUE: &[u8] = b"cantus.echo.v1";
/// Audience claim stamped into `IdentityToken`s issued by `cantus-echo` and required on RPCs.
pub const ECHO_TOKEN_AUDIENCE: &str = "cantus-echo";
const MAX_WATCH_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_MAX_ECHO_CONNECTIONS: usize = 256;
const DEFAULT_MAX_CONNECTIONS_PER_IP: usize = 16;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 5 * 60;
const DEFAULT_HANDSHAKE_TIMEOUT_SECS: u64 = 10;
const DEFAULT_FRAME_TIMEOUT_SECS: u64 = 30;
const DEFAULT_AUTH_TIMEOUT_SECS: u64 = 60;
/// Largest frame accepted before the channel handshake completes (handshake messages are a few
/// KiB), so an unauthenticated peer cannot make the server buffer a full-size frame.
const MAX_HANDSHAKE_FRAME_LEN: usize = 64 * 1024;
/// Largest request accepted before sign-in. A token with every group it may carry fits.
const MAX_SIGN_IN_FRAME_LEN: usize = 256 * 1024;
const FRAME_READ_CHUNK_LEN: usize = 64 * 1024;
const MAX_REG_REQUESTS_PER_PEER_WINDOW: u32 = 20;
const REG_RATE_WINDOW_MS: u64 = 60_000;
const MAX_REG_RATE_BUCKETS: usize = 4_096;
/// How recently a connection must have logged in (password or Passkey, on that connection) to
/// change credentials or register members.
const FRESH_LOGIN_WINDOW_MS: u64 = 5 * 60 * 1_000;
const REGISTRATION_FAILED_MSG: &str = "registration could not be completed";
const TOO_MANY_REGISTRATIONS_MSG: &str = "too many registration requests";

type SecurityEventHook = Arc<dyn Fn(UserId, SecurityEvent) + Send + Sync>;

/// At most `limit` uses per tag and window. When full, the oldest window makes room.
struct PeerRates {
    limit: u32,
    window_ms: u64,
    windows: Mutex<BTreeMap<Vec<u8>, (u32, u64)>>,
}

impl PeerRates {
    fn new(limit: u32, window_ms: u64) -> Self {
        Self {
            limit,
            window_ms,
            windows: Mutex::default(),
        }
    }

    /// Whether `tag` has no uses left. Counts nothing.
    fn exhausted(&self, tag: &[u8], now_ms: u64) -> bool {
        self.windows.lock().map_or(true, |map| {
            map.get(tag).is_some_and(|(uses, start)| {
                *uses >= self.limit && now_ms.saturating_sub(*start) < self.window_ms
            })
        })
    }

    fn forget(&self, tag: &[u8]) {
        if let Ok(mut map) = self.windows.lock() {
            map.remove(tag);
        }
    }

    fn count(&self, tag: &[u8], now_ms: u64) {
        let Ok(mut map) = self.windows.lock() else {
            return;
        };
        if !map.contains_key(tag) && map.len() >= MAX_REG_RATE_BUCKETS {
            map.retain(|_, (_, start)| now_ms.saturating_sub(*start) < self.window_ms);
            // Still full of live windows: drop the oldest one rather than refuse a new peer.
            if map.len() >= MAX_REG_RATE_BUCKETS
                && let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, (_, start))| *start)
                    .map(|(tag, _)| tag.clone())
            {
                map.remove(&oldest);
            }
        }
        let entry = map.entry(tag.to_vec()).or_insert((0, now_ms));
        if now_ms.saturating_sub(entry.1) >= self.window_ms {
            *entry = (0, now_ms);
        }
        entry.0 = entry.0.saturating_add(1);
    }

    /// Count one use by `peer`, or refuse it.
    fn admit(&self, peer: Option<&[u8]>, now_ms: u64) -> bool {
        let Some(tag) = peer else { return true };
        if self.exhausted(tag, now_ms) {
            return false;
        }
        self.count(tag, now_ms);
        true
    }
}

#[cfg(test)]
mod peer_rate_tests {
    use super::*;

    #[test]
    fn full_rate_map_evicts_the_oldest_window_instead_of_refusing_new_peers() {
        let gate = PeerRates::new(2, REG_RATE_WINDOW_MS);
        let t0 = 1_000_000u64;
        for i in 0..MAX_REG_RATE_BUCKETS {
            let tag = format!("peer-{i}").into_bytes();
            assert!(gate.admit(Some(&tag), t0 + i as u64));
        }
        // Every window is still live, yet a new peer is admitted...
        assert!(gate.admit(Some(b"new-peer"), t0 + 10_000));
        {
            let map = gate
                .windows
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert_eq!(map.len(), MAX_REG_RATE_BUCKETS);
            // ...by displacing the oldest window only.
            assert!(!map.contains_key(b"peer-0".as_slice()));
            assert!(map.contains_key(b"peer-1".as_slice()));
        }
        assert!(gate.admit(Some(b"new-peer"), t0 + 10_001));
        assert!(!gate.admit(Some(b"new-peer"), t0 + 10_002));
        assert!(!gate.admit(Some(b"new-peer"), t0 + 9_999 + REG_RATE_WINDOW_MS));
        assert!(gate.admit(Some(b"new-peer"), t0 + 10_000 + REG_RATE_WINDOW_MS));
    }
}

#[derive(Default)]
struct WatchHubInner {
    octaves: BTreeMap<(OpusId, OctaveId), (u64, u64)>,
    closed: bool,
}

#[derive(Default)]
struct OctaveWatchHub {
    state: Mutex<WatchHubInner>,
    cond: Condvar,
}

impl OctaveWatchHub {
    fn notify_ops(&self, opus_id: OpusId, octave_id: OctaveId, latest_seq: u64) {
        if let Ok(mut guard) = self.state.lock() {
            let entry = guard.octaves.entry((opus_id, octave_id)).or_insert((0, 0));
            if latest_seq > entry.0 {
                entry.0 = latest_seq;
                self.cond.notify_all();
            }
        }
    }

    fn notify_presence(&self, opus_id: OpusId, octave_id: OctaveId) {
        if let Ok(mut guard) = self.state.lock() {
            let entry = guard.octaves.entry((opus_id, octave_id)).or_insert((0, 0));
            entry.1 = entry.1.saturating_add(1);
            self.cond.notify_all();
        }
    }

    fn close(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.closed = true;
            self.cond.notify_all();
        }
    }

    fn wait(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        after_op_seq: u64,
        after_presence_version: u64,
        timeout: Duration,
    ) -> OctaveWatchEvent {
        let deadline = Instant::now() + timeout;
        let Ok(mut guard) = self.state.lock() else {
            return OctaveWatchEvent {
                latest_op_seq: after_op_seq,
                presence_version: after_presence_version,
                has_new_ops: false,
                has_new_presence: false,
                timed_out: true,
            };
        };

        loop {
            let (cur_op, cur_pres) = guard
                .octaves
                .get(&(opus_id, octave_id))
                .copied()
                .unwrap_or((0, 0));
            let has_new_ops = cur_op > after_op_seq;
            let has_new_presence = cur_pres > after_presence_version;
            if has_new_ops || has_new_presence || guard.closed {
                return OctaveWatchEvent {
                    latest_op_seq: cur_op,
                    presence_version: cur_pres,
                    has_new_ops,
                    has_new_presence,
                    timed_out: !has_new_ops && !has_new_presence,
                };
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return OctaveWatchEvent {
                    latest_op_seq: cur_op,
                    presence_version: cur_pres,
                    has_new_ops: false,
                    has_new_presence: false,
                    timed_out: true,
                };
            };
            let Ok((next_guard, wait_res)) = self.cond.wait_timeout(guard, remaining) else {
                return OctaveWatchEvent {
                    latest_op_seq: cur_op,
                    presence_version: cur_pres,
                    has_new_ops: false,
                    has_new_presence: false,
                    timed_out: true,
                };
            };
            guard = next_guard;
            if wait_res.timed_out() {
                let (fin_op, fin_pres) = guard
                    .octaves
                    .get(&(opus_id, octave_id))
                    .copied()
                    .unwrap_or((0, 0));
                let ops = fin_op > after_op_seq;
                let pres = fin_pres > after_presence_version;
                return OctaveWatchEvent {
                    latest_op_seq: fin_op,
                    presence_version: fin_pres,
                    has_new_ops: ops,
                    has_new_presence: pres,
                    timed_out: !ops && !pres,
                };
            }
        }
    }
}

enum SqliteTarget {
    InMemory,
    File(PathBuf),
    Shared(SharedSqliteConnection),
}

fn system_wall_clock_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

type EchoClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Fluent builder for [`EchoServer`].
pub struct EchoServerBuilder {
    bind_addr: String,
    sqlite_target: SqliteTarget,
    node_identity: Option<SigningKeyPair>,
    authority_keypair: Option<SigningKeyPair>,
    totp_seal_key: Option<EpochKey>,
    opaque_setup: Option<OpaqueServerSetup>,
    password_policy: PasswordPolicy,
    argon2_params: Argon2Params,
    security: TransportSecurity,
    require_session_auth: bool,
    clock: EchoClockFn,
    io_timeout: Duration,
    max_connections: usize,
    max_connections_per_ip: usize,
    idle_timeout: Duration,
    handshake_timeout: Duration,
    frame_timeout: Duration,
    auth_timeout: Duration,
    passkey_domain: Option<String>,
    user_storage_quota: u64,
    registration_policy: RegistrationPolicy,
    allow_member_registration: bool,
    on_security_event: Option<SecurityEventHook>,
}

impl EchoServerBuilder {
    /// Sets the TCP listen address (defaults to `"127.0.0.1:0"`).
    #[must_use]
    pub fn bind(mut self, addr: impl Into<String>) -> Self {
        self.bind_addr = addr.into();
        self
    }

    /// Configures an in-memory SQLite database (ideal for ephemeral tests or stateless relays).
    #[must_use]
    pub fn with_sqlite_in_memory(mut self) -> Self {
        self.sqlite_target = SqliteTarget::InMemory;
        self
    }

    /// Configures a persistent file-backed SQLite database shared by `clef_*` and `echo_*` tables.
    #[must_use]
    pub fn with_sqlite_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.sqlite_target = SqliteTarget::File(path.into());
        self
    }

    /// Attaches an already-opened [`SharedSqliteConnection`].
    #[must_use]
    pub fn with_shared_sqlite(mut self, conn: SharedSqliteConnection) -> Self {
        self.sqlite_target = SqliteTarget::Shared(conn);
        self
    }

    /// Sets the echo's static `Ed25519` transport identity keypair (auto-generated if omitted).
    #[must_use]
    pub fn with_node_identity(mut self, keypair: SigningKeyPair) -> Self {
        self.node_identity = Some(keypair);
        self
    }

    /// Sets the `Clef` `Opus` authority signing keypair and TOTP sealing epoch key.
    #[must_use]
    pub fn with_authority_keys(
        mut self,
        authority_keypair: SigningKeyPair,
        totp_seal_key: EpochKey,
    ) -> Self {
        self.authority_keypair = Some(authority_keypair);
        self.totp_seal_key = Some(totp_seal_key);
        self
    }

    /// Applies a persistent [`EchoKeyBundle`] (node transport key, authority key, TOTP seal key,
    /// and RFC 9807 `OPAQUE` server setup).
    #[must_use]
    pub fn with_key_bundle(mut self, bundle: EchoKeyBundle) -> Self {
        self.node_identity = Some(bundle.node_identity);
        self.authority_keypair = Some(bundle.authority_keypair);
        self.totp_seal_key = Some(bundle.totp_seal_key);
        self.opaque_setup = Some(bundle.opaque_setup);
        self
    }

    /// Explicitly configures an RFC 9807 [`OpaqueServerSetup`] kept outside the SQLite database.
    #[must_use]
    pub fn with_opaque_setup(mut self, setup: OpaqueServerSetup) -> Self {
        self.opaque_setup = Some(setup);
        self
    }

    /// Applies a declarative [`EchoConfig`] loaded from `cantus-echo.toml`.
    #[must_use]
    pub fn with_config(mut self, config: &EchoConfig) -> Self {
        self.bind_addr.clone_from(&config.bind);
        if let Some(ref db) = config.db_path {
            self.sqlite_target = SqliteTarget::File(db.clone());
        } else {
            self.sqlite_target = SqliteTarget::InMemory;
        }
        self.password_policy = config.password_policy.into_policy();
        self.io_timeout = Duration::from_secs(config.io_timeout_secs.max(1));
        self.security = if config.allow_plaintext_dev {
            TransportSecurity::PlaintextDev
        } else {
            TransportSecurity::FermataChannel
        };
        self.registration_policy = config.registration_policy;
        self.allow_member_registration = config.allow_member_registration;
        self.max_connections_per_ip = config.max_connections_per_ip.max(1);
        self.handshake_timeout = Duration::from_secs(config.handshake_timeout_secs.max(1));
        self.idle_timeout = Duration::from_secs(config.idle_timeout_secs.max(1));
        self.auth_timeout = Duration::from_secs(config.auth_timeout_secs.max(1));
        self.user_storage_quota = config.max_stored_bytes_per_user;
        self.passkey_domain.clone_from(&config.passkey_domain);
        self
    }

    /// Configures the `Clef` [`PasswordPolicy`] enforced on this node.
    #[must_use]
    pub fn with_password_policy(mut self, policy: PasswordPolicy) -> Self {
        self.password_policy = policy;
        self
    }

    /// Configures `Argon2id` parameters for password stretching.
    #[must_use]
    pub const fn with_argon2_params(mut self, params: Argon2Params) -> Self {
        self.argon2_params = params;
        self
    }

    /// Explicitly toggles local-only plaintext wire framing (`false` by default = encrypted Noise channel).
    #[must_use]
    pub const fn allow_plaintext_dev(mut self, allow: bool) -> Self {
        self.security = if allow {
            TransportSecurity::PlaintextDev
        } else {
            TransportSecurity::FermataChannel
        };
        self
    }

    /// Explicitly disables per-session `IdentityToken` authorization on relay & roster RPCs for
    /// local/embedded relay-only harnesses.
    ///
    /// Defaults to `false` (`require_session_auth = true`), enforcing verified `IdentityToken` +
    /// `(OpusId, OctaveId)` scope checks on every `Sync`, `WatchOctave`, `RegisterPresencePeer`,
    /// and roster RPC.
    #[must_use]
    pub const fn allow_unauthenticated_relay_dev(mut self, allow: bool) -> Self {
        self.require_session_auth = !allow;
        self
    }

    /// Overrides the server-side wall clock used for token issuance, expiry checks, challenge TTL,
    /// and rate limiting (defaults to `SystemTime::now()`). Primarily intended for deterministic tests.
    #[must_use]
    pub fn with_clock<F>(mut self, clock: F) -> Self
    where
        F: Fn() -> u64 + Send + Sync + 'static,
    {
        self.clock = Arc::new(clock);
        self
    }

    /// Configures the per-connection socket write timeout (defaults to 10 seconds). Reads are
    /// bounded by the handshake, frame and idle timeouts instead.
    #[must_use]
    pub const fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    /// Configures maximum concurrent client TCP connections (defaults to `256`).
    #[must_use]
    pub const fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.max_connections = if max_connections == 0 {
            1
        } else {
            max_connections
        };
        self
    }

    /// Configures maximum concurrent TCP connections per normalized peer IP / IPv6 `/64`
    /// (defaults to `16`).
    #[must_use]
    pub const fn with_max_connections_per_ip(mut self, max_per_ip: usize) -> Self {
        self.max_connections_per_ip = if max_per_ip == 0 { 1 } else { max_per_ip };
        self
    }

    /// Configures how long a connection may stay open without completing a request frame
    /// (defaults to 5 minutes). Time spent trickling an unfinished frame does not count as
    /// activity.
    #[must_use]
    pub const fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// Configures the total time a new connection has, from accept, to complete the encrypted
    /// channel handshake (defaults to 10 seconds).
    #[must_use]
    pub const fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Configures how long one request frame may take to arrive in full once its first byte has
    /// been received (defaults to 30 seconds).
    #[must_use]
    pub const fn with_frame_timeout(mut self, timeout: Duration) -> Self {
        self.frame_timeout = timeout;
        self
    }

    /// Configures how long a connection has, once its handshake completes, to log in or resume a
    /// session (defaults to 60 seconds). A connection still unauthenticated by then is closed
    /// however active it is, so idle-looking traffic such as `ServerInfo` requests cannot hold
    /// connection slots. Authenticated connections are limited by the idle timeout only. Not
    /// applied when session authorization is disabled
    /// ([`Self::allow_unauthenticated_relay_dev`]).
    #[must_use]
    pub const fn with_auth_timeout(mut self, timeout: Duration) -> Self {
        self.auth_timeout = timeout;
        self
    }

    /// Configures the most bytes of ops and blob chunks one user may have stored on the relay
    /// (defaults to 1 GiB). A push that would exceed it fails and stores nothing.
    #[must_use]
    pub const fn with_user_storage_quota(mut self, max_bytes: u64) -> Self {
        self.user_storage_quota = max_bytes;
        self
    }

    /// Accepts passkeys that belong to `domain`, for example `"example.com"` (refused by default).
    /// Apps must be built for the same domain. Changing it makes existing passkeys unusable.
    #[must_use]
    pub fn with_passkey_domain(mut self, domain: impl Into<String>) -> Self {
        self.passkey_domain = Some(domain.into());
        self
    }

    /// Lets an authenticated member register further users into their own `Octave` without an
    /// invite (`false` by default, so invites are the only way into an existing `Octave`). Even
    /// when enabled, the member must have logged in on the same connection within the last
    /// 5 minutes.
    #[must_use]
    pub const fn allow_member_registration(mut self, allow: bool) -> Self {
        self.allow_member_registration = allow;
        self
    }

    /// Configures the Mode 3 blind registration admission policy (defaults to
    /// [`RegistrationPolicy::InviteOnly`]).
    #[must_use]
    pub const fn with_registration_policy(mut self, policy: RegistrationPolicy) -> Self {
        self.registration_policy = policy;
        self
    }

    /// Calls `hook` after each committed enrolment or recovery, for example to send a notice.
    /// Other requests wait until it returns, so it must be quick and must not call this server.
    #[must_use]
    pub fn on_security_event<F>(mut self, hook: F) -> Self
    where
        F: Fn(UserId, SecurityEvent) + Send + Sync + 'static,
    {
        self.on_security_event = Some(Arc::new(hook));
        self
    }

    /// Applies pure-Rust migrations, binds the TCP socket, spawns the accept loop, and returns
    /// the running [`EchoServer`].
    #[allow(clippy::too_many_lines)]
    pub fn start(self) -> Result<EchoServer, EchoError> {
        let passkeys = self
            .passkey_domain
            .as_deref()
            .map(RelyingParty::new)
            .transpose()
            .map_err(|_| EchoError::Config("invalid passkey domain".to_owned()))?;
        let shared_conn = match self.sqlite_target {
            SqliteTarget::InMemory => EchoRelayStore::open_in_memory_connection()?,
            SqliteTarget::File(ref path) => EchoRelayStore::open_file_connection(path)?,
            SqliteTarget::Shared(conn) => conn,
        };

        let clef_store = SqliteClefStore::from_shared(Arc::clone(&shared_conn))?;
        let relay = Arc::new(
            EchoRelayStore::attach(&clef_store)?.with_user_storage_quota(self.user_storage_quota),
        );

        let node_identity = match self.node_identity {
            Some(kp) => kp,
            None => SigningKeyPair::generate()?,
        };
        let authority_keypair = match self.authority_keypair {
            Some(kp) => kp,
            None => SigningKeyPair::generate()?,
        };
        let totp_seal_key = match self.totp_seal_key {
            Some(k) => k,
            None => EpochKey::generate(1)?,
        };

        let mut clef_builder = ClefService::new(clef_store, authority_keypair, totp_seal_key)
            .with_password_policy(self.password_policy)
            .with_argon2_params(self.argon2_params)
            .with_token_audience(ECHO_TOKEN_AUDIENCE);
        if let Some(setup) = self.opaque_setup {
            clef_builder = clef_builder.with_opaque_setup(setup);
        }
        let clef = Arc::new(clef_builder);

        let listener = TcpListener::bind(&self.bind_addr)
            .map_err(|e| EchoError::Io(format!("failed to bind {}: {e}", self.bind_addr)))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| EchoError::Io(e.to_string()))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| EchoError::Io(format!("local_addr failed: {e}")))?;
        if self.security == TransportSecurity::PlaintextDev && !local_addr.ip().is_loopback() {
            return Err(EchoError::Config(
                "plaintext dev mode only works on a loopback address".to_owned(),
            ));
        }

        let node_verifying_key = node_identity.verifying_key();
        let authority_verifying_key = clef.authority_verifying_key();
        let watch_hub = Arc::new(OctaveWatchHub::default());
        let recovery = Arc::new(desk::RecoveryDesk::default());
        let state = Arc::new(EchoSharedState {
            node_identity,
            clef: Arc::clone(&clef),
            relay: Arc::clone(&relay),
            watch_hub: Arc::clone(&watch_hub),
            reg_gate: PeerRates::new(MAX_REG_REQUESTS_PER_PEER_WINDOW, REG_RATE_WINDOW_MS),
            recovery: Arc::clone(&recovery),
            sessions: RwLock::new(()),
            on_security_event: self.on_security_event,
            security: self.security,
            require_session_auth: self.require_session_auth,
            registration_policy: self.registration_policy,
            allow_member_registration: self.allow_member_registration,
            clock: self.clock,
            io_timeout: self.io_timeout,
            idle_timeout: self.idle_timeout,
            handshake_timeout: self.handshake_timeout,
            frame_timeout: self.frame_timeout,
            auth_timeout: self.auth_timeout,
            passkeys,
            passkey_removals: PeerRates::new(
                passkeys::MAX_REMOVALS_PER_WINDOW,
                passkeys::REMOVAL_WINDOW_MS,
            ),
        });

        let shutdown = Arc::new(AtomicBool::new(false));
        let loop_shutdown = Arc::clone(&shutdown);
        let loop_state = Arc::clone(&state);
        let active_conns = Arc::new(AtomicUsize::new(0));
        let per_ip_conns: Arc<Mutex<BTreeMap<Vec<u8>, usize>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let max_conns = self.max_connections;
        let max_per_ip = self.max_connections_per_ip;

        let accept_thread = thread::Builder::new()
            .name("cantus-echo-accept".to_owned())
            .spawn(move || {
                // Shutdown must work even when the OS denies loopback connections.
                while !loop_shutdown.load(Ordering::Acquire) {
                    let stream = match listener.accept() {
                        Ok((stream, _)) => stream,
                        Err(e) => {
                            let delay = if e.kind() == std::io::ErrorKind::WouldBlock {
                                10
                            } else {
                                50
                            };
                            thread::park_timeout(Duration::from_millis(delay));
                            continue;
                        }
                    };
                    if loop_shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    // Accepted sockets can inherit nonblocking mode on Windows.
                    if stream.set_nonblocking(false).is_err() {
                        continue;
                    }
                    if active_conns.fetch_add(1, Ordering::AcqRel) >= max_conns {
                        active_conns.fetch_sub(1, Ordering::AcqRel);
                        drop(stream);
                        continue;
                    }
                    // A peer whose address cannot be read shares one tag, so it is still limited.
                    let peer_key = stream.peer_addr().ok().map_or_else(
                        || UNKNOWN_PEER_TAG.to_vec(),
                        |addr| rate_limit_client_tag(addr.ip()),
                    );
                    let per_ip_ok = per_ip_conns.lock().is_ok_and(|mut map| {
                        let count = map.entry(peer_key.clone()).or_insert(0);
                        if *count >= max_per_ip {
                            false
                        } else {
                            *count += 1;
                            true
                        }
                    });
                    if !per_ip_ok {
                        active_conns.fetch_sub(1, Ordering::AcqRel);
                        drop(stream);
                        continue;
                    }
                    // Releases both counters when the connection ends, when its thread panics,
                    // and when the thread cannot be spawned at all.
                    let guard = ConnGuard {
                        total: Arc::clone(&active_conns),
                        per_ip: Arc::clone(&per_ip_conns),
                        peer_key,
                    };
                    let conn_state = Arc::clone(&loop_state);
                    let spawned = thread::Builder::new()
                        .name("cantus-echo-conn".to_owned())
                        .spawn(move || {
                            let _ = handle_connection(stream, &conn_state, &guard.peer_key);
                        });
                    if spawned.is_err() {
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            })
            .map_err(|e| EchoError::Io(format!("failed to spawn accept loop: {e}")))?;

        Ok(EchoServer {
            local_addr,
            node_verifying_key,
            authority_verifying_key,
            security: self.security,
            clef,
            relay,
            watch_hub,
            recovery,
            clock: Arc::clone(&state.clock),
            shutdown,
            accept_thread: Some(accept_thread),
        })
    }
}

const UNKNOWN_PEER_TAG: &[u8] = b"<unknown-peer>";

struct ConnGuard {
    total: Arc<AtomicUsize>,
    per_ip: Arc<Mutex<BTreeMap<Vec<u8>, usize>>>,
    peer_key: Vec<u8>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.total.fetch_sub(1, Ordering::AcqRel);
        if let Ok(mut map) = self.per_ip.lock()
            && let Some(c) = map.get_mut(&self.peer_key)
        {
            *c = c.saturating_sub(1);
            if *c == 0 {
                map.remove(&self.peer_key);
            }
        }
    }
}

/// Per-connection authentication state.
#[derive(Default)]
struct ConnSession<'a> {
    /// Claims of the session this connection is acting under.
    claims: Option<IdentityClaims>,
    /// `(user, session generation, server time)` of the last password or Passkey login completed
    /// on this connection. A session resumed from a bearer token alone never sets it.
    login: Option<(UserId, u64, u64)>,
    /// One unused recovery challenge.
    proof: Option<desk::HeldProof>,
    /// Enrolment or recovery this connection opened. It is cancelled when the connection ends.
    operation: Option<[u8; 16]>,
    /// The one passkey step this connection has begun.
    passkey: Option<passkeys::Held<'a>>,
    /// Whether it ever began a passkey sign-in, which earns it one longer login limit.
    passkey_login: bool,
}

impl ConnSession<'_> {
    fn set_login(&mut self, claims: IdentityClaims, now_ms: u64) {
        self.login = Some((claims.user_id, claims.session_generation, now_ms));
        self.claims = Some(claims);
    }

    fn set_resumed(&mut self, claims: IdentityClaims) {
        if self.login.is_some_and(|(user_id, generation, _)| {
            user_id != claims.user_id || generation != claims.session_generation
        }) {
            self.login = None;
        }
        self.claims = Some(claims);
    }

    /// Whether the session in `claims` logged in here recently. The exact limit is too late.
    fn has_fresh_login(&self, claims: &IdentityClaims, now_ms: u64) -> bool {
        self.login.is_some_and(|(user_id, generation, at_ms)| {
            user_id == claims.user_id
                && generation == claims.session_generation
                && now_ms >= at_ms
                && now_ms - at_ms < FRESH_LOGIN_WINDOW_MS
        })
    }
}

struct EchoSharedState {
    node_identity: SigningKeyPair,
    clef: Arc<ClefService<SqliteClefStore>>,
    relay: Arc<EchoRelayStore>,
    watch_hub: Arc<OctaveWatchHub>,
    reg_gate: PeerRates,
    recovery: Arc<desk::RecoveryDesk>,
    /// Requests share it. A recovery or passkey removal takes it alone, so no request can check a
    /// session before it ends and act on it afterwards.
    sessions: RwLock<()>,
    on_security_event: Option<SecurityEventHook>,
    security: TransportSecurity,
    require_session_auth: bool,
    registration_policy: RegistrationPolicy,
    allow_member_registration: bool,
    clock: EchoClockFn,
    io_timeout: Duration,
    idle_timeout: Duration,
    handshake_timeout: Duration,
    frame_timeout: Duration,
    auth_timeout: Duration,
    /// Set when this relay accepts passkeys.
    passkeys: Option<RelyingParty>,
    passkey_removals: PeerRates,
}

impl EchoSharedState {
    fn notify(&self, receipt: &RecoveryReceipt) {
        if let Some(hook) = &self.on_security_event {
            hook(receipt.user_id, desk::event(receipt));
        }
    }
}

/// Derives the per-connection client tag that `ClefService` rate limits on from the TCP peer IP.
///
/// The tag identifies a *network origin*, not an address: IPv4-mapped IPv6 (`::ffff:a.b.c.d`)
/// collapses to its IPv4 form (so dual-stack listeners see one tag per IPv4 host), and any other
/// IPv6 address collapses to its `/64` prefix, because a single host (or customer line) normally
/// controls a whole `/64` and could otherwise rotate through 2^64 addresses to get fresh limits.
///
/// The tag is only as good as the peer address the echo sees: behind a reverse proxy, load
/// balancer, or NAT every user shares the proxy's address and therefore ONE tag, so the
/// per-client limits (failures and login begins) are shared by all of them. Terminate client
/// connections on the echo itself where per-client limiting matters.
fn rate_limit_client_tag(ip: IpAddr) -> Vec<u8> {
    let v6 = match ip {
        IpAddr::V4(v4) => return v4.to_string().into_bytes(),
        IpAddr::V6(v6) => v6,
    };
    if let Some(v4) = v6.to_ipv4_mapped() {
        return v4.to_string().into_bytes();
    }
    let s = v6.segments();
    format!("{}/64", Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0)).into_bytes()
}

#[cfg(test)]
mod client_tag_tests {
    use super::*;

    fn tag(ip: &str) -> Option<String> {
        let ip: IpAddr = ip.parse().ok()?;
        String::from_utf8(rate_limit_client_tag(ip)).ok()
    }

    #[test]
    fn client_tag_collapses_mapped_ipv4_and_ipv6_to_slash_64() {
        assert_eq!(tag("203.0.113.9").as_deref(), Some("203.0.113.9"));
        // IPv4-mapped IPv6 is the same client as its IPv4 form.
        assert_eq!(tag("::ffff:203.0.113.9"), tag("203.0.113.9"));
        // One host cannot rotate addresses inside its /64 to obtain fresh limits...
        assert_eq!(
            tag("2001:db8:1:2:aaaa:bbbb:cccc:dddd").as_deref(),
            Some("2001:db8:1:2::/64")
        );
        assert_eq!(
            tag("2001:db8:1:2::1"),
            tag("2001:db8:1:2:ffff:ffff:ffff:ffff")
        );
        // ...while a different /64 is a different client.
        assert_ne!(tag("2001:db8:1:2::1"), tag("2001:db8:1:3::1"));
        assert_eq!(tag("::1").as_deref(), Some("::/64"));
    }
}

/// Reads one length-prefixed (`u32` big-endian) frame of at most `max_len` bytes.
///
/// The first byte must arrive by `first_byte_deadline` (`Ok(None)` otherwise, and on a clean
/// close). From its first byte the whole frame must arrive within `frame_timeout`, and never
/// later than `hard_deadline`, however slowly the peer trickles bytes. The body buffer grows
/// only as bytes arrive, so a length prefix alone never reserves memory.
fn read_frame_bounded(
    stream: &mut TcpStream,
    max_len: usize,
    first_byte_deadline: Instant,
    frame_timeout: Duration,
    hard_deadline: Option<Instant>,
) -> Result<Option<Vec<u8>>, EchoError> {
    let clamp = |deadline: Instant| hard_deadline.map_or(deadline, |hard| deadline.min(hard));
    let mut deadline = clamp(first_byte_deadline);
    let mut started = false;
    let mut len_buf = [0u8; 4];
    let mut have = 0usize;
    let mut body_len: Option<usize> = None;
    let mut payload: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 4];

    loop {
        if let Some(len) = body_len
            && payload.len() >= len
        {
            return Ok(Some(payload));
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            if started {
                return Err(EchoError::Io("timed out reading request frame".to_owned()));
            }
            return Ok(None);
        };
        stream
            .set_read_timeout(Some(remaining.max(Duration::from_millis(1))))
            .map_err(|e| EchoError::Io(format!("set read timeout failed: {e}")))?;
        let want = body_len.map_or(4 - have, |len| {
            (len - payload.len()).min(FRAME_READ_CHUNK_LEN)
        });
        chunk.resize(want, 0);
        let n = match stream.read(&mut chunk) {
            Ok(0) => {
                if started {
                    return Err(EchoError::Io("unexpected EOF inside frame".to_owned()));
                }
                return Ok(None);
            }
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(EchoError::Io(format!("stream read failed: {e}"))),
        };
        if !started {
            started = true;
            deadline = clamp(Instant::now() + frame_timeout);
        }
        if body_len.is_some() {
            payload.extend_from_slice(&chunk[..n]);
        } else {
            len_buf[have..have + n].copy_from_slice(&chunk[..n]);
            have += n;
            if have == 4 {
                let len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
                if len > max_len {
                    return Err(EchoError::Protocol(format!(
                        "incoming frame length {len} exceeds maximum {max_len}"
                    )));
                }
                body_len = Some(len);
            }
        }
    }
}

fn handle_connection(
    stream: TcpStream,
    state: &EchoSharedState,
    peer_tag: &[u8],
) -> Result<(), EchoError> {
    let mut conn = ConnSession::default();
    let result = serve_connection(stream, state, peer_tag, &mut conn);
    if let Some(operation) = conn.operation {
        state.recovery.cancel(&operation);
    }
    result
}

fn serve_connection<'a>(
    mut stream: TcpStream,
    state: &'a EchoSharedState,
    peer_tag: &[u8],
    conn: &mut ConnSession<'a>,
) -> Result<(), EchoError> {
    let accepted_at = Instant::now();
    let _ = stream.set_write_timeout(Some(state.io_timeout));

    let mut channel = match state.security {
        TransportSecurity::FermataChannel => {
            // The whole handshake shares one deadline counted from accept.
            let handshake_deadline = accepted_at + state.handshake_timeout;
            let read_handshake_msg = |stream: &mut TcpStream| {
                read_frame_bounded(
                    stream,
                    MAX_HANDSHAKE_FRAME_LEN,
                    handshake_deadline,
                    state.handshake_timeout,
                    Some(handshake_deadline),
                )
            };
            let Some(msg1) = read_handshake_msg(&mut stream)? else {
                return Ok(());
            };
            let (responder, msg2) =
                ChannelResponder::accept(&state.node_identity, ECHO_CHANNEL_PROLOGUE, &msg1, None)?;
            write_length_prefixed(&mut stream, &msg2)?;
            let Some(msg3) = read_handshake_msg(&mut stream)? else {
                return Ok(());
            };
            Some(responder.finish(&msg3)?)
        }
        TransportSecurity::PlaintextDev => None,
    };

    // Idle time is measured from the last complete request, not from the last byte received.
    let mut last_complete = Instant::now();
    // Until it authenticates, a connection is also closed at a fixed deadline however active it
    // is, so cheap requests cannot hold connection slots indefinitely.
    let auth_deadline = state
        .require_session_auth
        .then(|| last_complete + state.auth_timeout);
    loop {
        // A phone prompt can take minutes, so beginning a passkey sign-in extends the limit once.
        let unauthenticated_deadline = auth_deadline
            .filter(|_| conn.claims.is_none())
            .map(|d| d + Duration::from_millis(if conn.passkey_login { TTL_MS } else { 0 }));
        let idle_deadline = last_complete + state.idle_timeout;
        let Some(req_frame) = read_frame_bounded(
            &mut stream,
            if unauthenticated_deadline.is_some() {
                MAX_SIGN_IN_FRAME_LEN
            } else {
                MAX_WIRE_FRAME_LEN
            },
            unauthenticated_deadline.map_or(idle_deadline, |d| d.min(idle_deadline)),
            state.frame_timeout,
            unauthenticated_deadline,
        )?
        else {
            break;
        };
        let resp_frame = match channel.as_mut() {
            Some(session) => {
                let plain_req = session.open_frame(&req_frame)?;
                let resp = dispatch_echo_bytes(state, conn, Some(peer_tag), &plain_req);
                session.seal_frame(&resp.encode()?)?
            }
            None => dispatch_echo_bytes(state, conn, Some(peer_tag), &req_frame).encode()?,
        };
        write_length_prefixed(&mut stream, &resp_frame)?;
        last_complete = Instant::now();
    }
    Ok(())
}

fn authorize_octave(
    state: &EchoSharedState,
    session_claims: Option<&IdentityClaims>,
    opus_id: OpusId,
    octave_id: OctaveId,
) -> Result<Option<IdentityClaims>, String> {
    if !state.require_session_auth {
        return Ok(session_claims.cloned());
    }
    let Some(claims) = session_claims else {
        return Err("unauthorized: echo session is not authenticated".to_owned());
    };
    let server_now_ms = (state.clock)();
    if claims.issued_at_ms >= claims.expires_at_ms
        || claims.issued_at_ms > server_now_ms.saturating_add(MAX_TOKEN_CLOCK_SKEW_MS)
        || server_now_ms >= claims.expires_at_ms
    {
        return Err("unauthorized: echo session token has expired".to_owned());
    }
    let user = state
        .clef
        .store()
        .get_user(claims.user_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "unauthorized: session user does not exist".to_owned())?;
    if !user.accepts_session(claims) {
        return Err("unauthorized: session has been revoked or disabled".to_owned());
    }
    if claims.audience.as_deref() != Some(ECHO_TOKEN_AUDIENCE) {
        return Err("unauthorized: session token audience does not match echo".to_owned());
    }
    if claims.opus_id != opus_id || claims.octave_id != octave_id {
        return Err("unauthorized: session scope does not match target opus/octave".to_owned());
    }
    Ok(Some(claims.clone()))
}

/// What authorized a blind registration request.
#[derive(PartialEq, Eq)]
enum RegistrationGrant {
    /// A live invite (identified by its hash) bound to the requested `(opus_id, octave_id)`.
    Invite([u8; 32]),
    /// A member of the target `Octave`, freshly logged in on this connection.
    Member,
    /// Open self-signup into an `Opus` and `Octave` that do not exist yet.
    NewOpus,
}

/// Authorizes a blind registration request according to the server's registration settings.
/// Never writes anything: invites are only consumed when a registration commits.
fn authorize_registration(
    state: &EchoSharedState,
    conn: &ConnSession<'_>,
    invite_token: Option<&[u8; 32]>,
    opus_id: OpusId,
    octave_id: OctaveId,
    now_ms: u64,
) -> Result<RegistrationGrant, String> {
    if !desk::protected(state) {
        return Err(
            "unauthorized: accounts need an encrypted relay with session authorization".to_owned(),
        );
    }
    if let Some(tok) = invite_token {
        let hash = EchoRelayStore::hash_invite(tok);
        if state
            .relay
            .invite_is_live(&hash, opus_id, octave_id, now_ms)
            .map_err(|e| e.to_string())?
        {
            return Ok(RegistrationGrant::Invite(hash));
        }
        return Err(
            "unauthorized: invalid, expired, or wrong-scope registration invite".to_owned(),
        );
    }
    if state.allow_member_registration
        && let Ok(Some(claims)) = authorize_octave(state, conn.claims.as_ref(), opus_id, octave_id)
        && conn.has_fresh_login(&claims, now_ms)
    {
        return Ok(RegistrationGrant::Member);
    }
    match state.registration_policy {
        RegistrationPolicy::InviteOnly => {
            Err("unauthorized: registration requires an invite token".to_owned())
        }
        RegistrationPolicy::OpenIsolatedOpus => {
            // The default workspace is reserved for the operator: `mint-invite` targets it unless
            // told otherwise, so a self-registered founder must never own it.
            if opus_id == OpusId::DEFAULT || octave_id == OctaveId::DEFAULT {
                return Err(
                    "unauthorized: open registration cannot use the default Opus or Octave"
                        .to_owned(),
                );
            }
            let store = state.clef.store();
            let taken = store
                .get_opus(opus_id)
                .map_err(|e| e.to_string())?
                .is_some()
                || store
                    .get_octave(octave_id)
                    .map_err(|e| e.to_string())?
                    .is_some();
            if taken {
                Err(
                    "unauthorized: open registration cannot join an existing Opus without an invite"
                        .to_owned(),
                )
            } else {
                Ok(RegistrationGrant::NewOpus)
            }
        }
    }
}

/// Commits a registration under `grant`. Workspace rows a founding registration needs are
/// created (never updated) in the same transaction as the user, and an invite is consumed in
/// that transaction too, so a registration that fails leaves the invite usable.
fn commit_registration(
    state: &EchoSharedState,
    grant: &RegistrationGrant,
    payload: &BlindRegistrationPayload,
    (record, receipt): (&RecoveryRecord, &RecoveryReceipt),
    now_ms: u64,
) -> Result<(), ClefError> {
    let (opus_id, octave_id) = (payload.user.opus_id, payload.user.octave_id);
    let (new_opus, new_octave) = state.clef.plan_founding_registration(payload, now_ms)?;
    match grant {
        RegistrationGrant::Member if new_octave.is_some() => return Err(ClefError::NotFound),
        RegistrationGrant::NewOpus if new_opus.is_none() || new_octave.is_none() => {
            return Err(ClefError::Unauthorized);
        }
        _ => {}
    }
    state.clef.store().create_registration_with(
        new_opus.as_ref(),
        new_octave.as_ref(),
        &payload.user,
        &payload.credential,
        Some((record, receipt)),
        |tx| match grant {
            RegistrationGrant::Invite(hash) => {
                EchoRelayStore::consume_invite_in_tx(tx, hash, opus_id, octave_id, now_ms)
            }
            _ => Ok(()),
        },
    )
}

fn extract_sync_scope(req: &SyncWireRequest) -> (OpusId, OctaveId) {
    match req {
        SyncWireRequest::PushOps {
            opus_id, octave_id, ..
        }
        | SyncWireRequest::PullOps {
            opus_id, octave_id, ..
        }
        | SyncWireRequest::PollPresence {
            opus_id, octave_id, ..
        }
        | SyncWireRequest::FetchBlobChunk {
            opus_id, octave_id, ..
        }
        | SyncWireRequest::PurgeRecordOps {
            opus_id, octave_id, ..
        } => (*opus_id, *octave_id),
        SyncWireRequest::BroadcastPresence { frame } => (frame.opus_id, frame.octave_id),
        SyncWireRequest::PutBlobChunk { chunk } => (chunk.opus_id, chunk.octave_id),
    }
}

fn handle_sync_request(
    state: &EchoSharedState,
    session_claims: Option<&IdentityClaims>,
    sync_req: &SyncWireRequest,
) -> EchoResponse {
    let (opus_id, octave_id) = extract_sync_scope(sync_req);
    let session_user = match authorize_octave(state, session_claims, opus_id, octave_id) {
        Ok(claims) => claims.map(|c| c.user_id),
        Err(msg) => return EchoResponse::Error(msg),
    };
    if let SyncWireRequest::PushOps { ops, .. } = sync_req
        && ops
            .iter()
            .any(|op| op.opus_id != opus_id || op.octave_id != octave_id)
    {
        return EchoResponse::Error(
            "unauthorized: op envelope opus/octave does not match push scope".to_owned(),
        );
    }
    // Pushes, blob uploads and purges go to the relay directly so it knows which session user
    // is acting.
    let sync_resp = match sync_req {
        SyncWireRequest::PushOps { ops, .. } => {
            match state
                .relay
                .push_ops_as(opus_id, octave_id, ops, session_user)
            {
                Ok(acks) => SyncWireResponse::PushOpsAck { acks },
                Err(err) => SyncWireResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        SyncWireRequest::PutBlobChunk { chunk } => {
            match state.relay.put_blob_chunk_as(chunk, session_user) {
                Ok(()) => SyncWireResponse::OkEmpty,
                Err(err) => SyncWireResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        SyncWireRequest::PurgeRecordOps {
            record_id,
            keep_op_id,
            ..
        } => match state.relay.purge_record_ops_as(
            opus_id,
            octave_id,
            *record_id,
            *keep_op_id,
            session_user,
        ) {
            Ok(purged) => SyncWireResponse::PurgeRecordOpsAck {
                purged: u64::try_from(purged).unwrap_or(u64::MAX),
            },
            Err(err) => SyncWireResponse::Error {
                message: err.to_string(),
            },
        },
        _ => dispatch_sync_request(state.relay.as_ref(), sync_req),
    };
    match (sync_req, &sync_resp) {
        (
            SyncWireRequest::PushOps {
                opus_id, octave_id, ..
            },
            SyncWireResponse::PushOpsAck { acks },
        ) => {
            if let Some(max_seq) = acks.iter().map(|(_, seq)| *seq).max() {
                state.watch_hub.notify_ops(*opus_id, *octave_id, max_seq);
            }
        }
        (SyncWireRequest::BroadcastPresence { frame }, SyncWireResponse::OkEmpty) => {
            state
                .watch_hub
                .notify_presence(frame.opus_id, frame.octave_id);
        }
        _ => {}
    }
    EchoResponse::Sync(sync_resp)
}

fn handle_watch_octave(
    state: &EchoSharedState,
    opus_id: OpusId,
    octave_id: OctaveId,
    after_op_seq: u64,
    after_presence_version: u64,
    timeout_ms: u64,
) -> EchoResponse {
    if let Ok(existing) = state.relay.pull_ops(opus_id, octave_id, after_op_seq, 1)
        && let Some(first_seq) = existing.first().and_then(|op| op.server_seq)
    {
        state.watch_hub.notify_ops(opus_id, octave_id, first_seq);
    }
    let clamped = Duration::from_millis(timeout_ms.min(MAX_WATCH_TIMEOUT_MS));
    let ev = state.watch_hub.wait(
        opus_id,
        octave_id,
        after_op_seq,
        after_presence_version,
        clamped,
    );
    EchoResponse::WatchUpdate(ev)
}

#[allow(clippy::too_many_lines)]
fn dispatch_echo_bytes<'a>(
    state: &'a EchoSharedState,
    conn: &mut ConnSession<'a>,
    peer_tag: Option<&[u8]>,
    req_bytes: &[u8],
) -> EchoResponse {
    let req = match EchoRequest::decode(req_bytes) {
        Ok(r) => r,
        Err(e) => return EchoResponse::Error(e.to_string()),
    };

    // A recovery commit or a passkey removal waits for running requests and holds back new ones.
    // Long polls take the gate themselves, so they never hold it while waiting. One that is
    // refused anyway must not hold anyone up.
    let commits = match req {
        EchoRequest::CommitRecovery { .. } => conn.operation.is_some(),
        EchoRequest::RemovePasskey { .. } => conn.login.is_some(),
        _ => false,
    };
    let _exclusive = commits.then(|| {
        state
            .sessions
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    });
    let _shared = (!commits && !matches!(req, EchoRequest::WatchOctave { .. })).then(|| {
        state
            .sessions
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    });
    // Read after the gate, so time spent waiting for it counts against every deadline.
    let server_now_ms = (state.clock)();

    match req {
        EchoRequest::ServerInfo => EchoResponse::ServerInfo(EchoServerInfo {
            four_part_version: cantus_tonic::version_info().four_part.to_owned(),
            node_verifying_key: state.node_identity.verifying_key(),
            authority_verifying_key: state.clef.authority_verifying_key(),
        }),
        EchoRequest::AuthenticateSession { token } => {
            match state.clef.verify_session_token(&token, server_now_ms) {
                Ok(()) => {
                    conn.set_resumed(token.claims);
                    EchoResponse::OkEmpty
                }
                Err(e) => EchoResponse::Error(e.to_string()),
            }
        }
        EchoRequest::Sync(sync_req) => handle_sync_request(state, conn.claims.as_ref(), &sync_req),
        EchoRequest::WatchOctave {
            opus_id,
            octave_id,
            after_op_seq,
            after_presence_version,
            timeout_ms,
        } => {
            let authorized = || {
                let _shared = state
                    .sessions
                    .read()
                    .unwrap_or_else(PoisonError::into_inner);
                authorize_octave(state, conn.claims.as_ref(), opus_id, octave_id)
            };
            if let Err(msg) = authorized() {
                return EchoResponse::Error(msg);
            }
            let update = handle_watch_octave(
                state,
                opus_id,
                octave_id,
                after_op_seq,
                after_presence_version,
                timeout_ms,
            );
            // The session may have ended during the wait.
            authorized().map_or_else(EchoResponse::Error, |_| update)
        }
        EchoRequest::RegisterPresencePeer {
            opus_id,
            octave_id,
            device_id,
        } => {
            if let Err(msg) = authorize_octave(state, conn.claims.as_ref(), opus_id, octave_id) {
                return EchoResponse::Error(msg);
            }
            match state
                .relay
                .register_presence_peer(opus_id, octave_id, device_id)
            {
                Ok(()) => EchoResponse::OkEmpty,
                Err(e) => EchoResponse::Error(e.to_string()),
            }
        }
        EchoRequest::BeginPasswordLogin {
            opus_id,
            username_lookup_hash,
            ke1,
        } => match state.clef.begin_login_by_lookup_hash_for_client(
            opus_id,
            &username_lookup_hash,
            &ke1,
            peer_tag,
            server_now_ms,
        ) {
            Ok(ch) => EchoResponse::OpaqueLoginChallenge(Box::new(ch)),
            Err(e) => EchoResponse::Error(e.to_string()),
        },
        EchoRequest::FinishPasswordLogin { proof } => {
            match state
                .clef
                .finish_password_login_for_client(&proof, peer_tag, server_now_ms)
            {
                Ok(session) => {
                    conn.set_login(session.token.claims.clone(), server_now_ms);
                    EchoResponse::AuthenticatedSession(session)
                }
                Err(e) => EchoResponse::Error(e.to_string()),
            }
        }
        EchoRequest::BeginBlindRegistration {
            request,
            invite_token,
            operation_id,
            recovery_key,
        } => {
            if !state.reg_gate.admit(peer_tag, server_now_ms) {
                return EchoResponse::Error(TOO_MANY_REGISTRATIONS_MSG.to_owned());
            }
            desk::begin_enrolment(
                state,
                conn,
                request,
                invite_token.as_ref(),
                operation_id,
                recovery_key,
                server_now_ms,
            )
        }
        EchoRequest::FinishBlindRegistration {
            operation_id,
            payload,
            recovery,
            invite_token,
            signature,
        } => {
            if !state.reg_gate.admit(peer_tag, server_now_ms) {
                return EchoResponse::Error(TOO_MANY_REGISTRATIONS_MSG.to_owned());
            }
            let request = desk::Enrolment {
                operation: operation_id,
                payload,
                recovery,
                invite: invite_token,
                signature,
            };
            desk::finish_enrolment(state, conn, &request, server_now_ms)
        }
        EchoRequest::BeginRecoveryProof {
            purpose,
            operation_id,
            locator,
        } => desk::begin_proof(
            state,
            conn,
            peer_tag,
            purpose,
            operation_id,
            locator,
            server_now_ms,
        ),
        EchoRequest::AuthoriseRecovery {
            next_key,
            password,
            signature,
        } => desk::authorise(
            state,
            conn,
            peer_tag,
            next_key,
            &password,
            &signature,
            server_now_ms,
        ),
        EchoRequest::StageRecovery {
            credential,
            recovery,
            trial,
        } => desk::stage(state, conn, *credential, recovery, &trial, server_now_ms),
        EchoRequest::CommitRecovery {
            trial,
            current_signature,
            next_signature,
        } => desk::commit(
            state,
            conn,
            peer_tag,
            &trial,
            [&current_signature, &next_signature],
            server_now_ms,
        ),
        EchoRequest::ReconcileRecovery { signature } => {
            desk::reconcile(state, conn, &signature, server_now_ms)
        }
        EchoRequest::ListSecurityEvents => {
            let Some(claims) = conn.claims.as_ref() else {
                return EchoResponse::Error(
                    "unauthorized: echo session is not authenticated".to_owned(),
                );
            };
            if let Err(msg) =
                authorize_octave(state, Some(claims), claims.opus_id, claims.octave_id)
            {
                return EchoResponse::Error(msg);
            }
            match state.clef.store().list_security_events(claims.user_id) {
                Ok(events) => EchoResponse::SecurityEvents(events),
                Err(e) => EchoResponse::Error(e.to_string()),
            }
        }
        EchoRequest::BeginPasskeyRegistration => {
            passkeys::begin_registration(state, conn, server_now_ms)
                .unwrap_or_else(EchoResponse::Error)
        }
        EchoRequest::StagePasskey(request) => passkeys::stage(state, conn, *request, server_now_ms)
            .unwrap_or_else(EchoResponse::Error),
        EchoRequest::ActivatePasskey(proof) => {
            passkeys::activate(state, conn, &proof, server_now_ms)
                .unwrap_or_else(EchoResponse::Error)
        }
        EchoRequest::BeginPasskeyLogin => {
            passkeys::begin_login(state, conn, peer_tag, server_now_ms)
                .unwrap_or_else(EchoResponse::Error)
        }
        EchoRequest::FinishPasskeyLogin(proof) => {
            passkeys::finish_login(state, conn, peer_tag, &proof, server_now_ms)
                .unwrap_or_else(EchoResponse::Error)
        }
        EchoRequest::ListPasskeys => {
            passkeys::list(state, conn).unwrap_or_else(EchoResponse::Error)
        }
        EchoRequest::RemovePasskey { credential_id } => {
            passkeys::remove(state, conn, &credential_id, server_now_ms)
                .unwrap_or_else(EchoResponse::Error)
        }
        EchoRequest::CommitGroupCreate { group, event } => {
            let claims =
                match authorize_octave(state, conn.claims.as_ref(), group.opus_id, group.octave_id)
                {
                    Ok(c) => c,
                    Err(msg) => return EchoResponse::Error(msg),
                };
            if let Some(c) = claims {
                if c.user_id != event.actor_user_id {
                    return EchoResponse::Error(
                        "unauthorized: roster actor does not match authenticated user".to_owned(),
                    );
                }
                match state.clef.store().get_user(c.user_id) {
                    Ok(Some(user)) if user.signing_verifying_key == group.admin_verifying_key => {}
                    Ok(_) => {
                        return EchoResponse::Error(
                            "unauthorized: group admin_verifying_key does not match caller"
                                .to_owned(),
                        );
                    }
                    Err(e) => return EchoResponse::Error(e.to_string()),
                }
            }
            match state.clef.commit_signed_group_create(&group, &event) {
                Ok(()) => EchoResponse::OkEmpty,
                Err(e) => EchoResponse::Error(e.to_string()),
            }
        }
        EchoRequest::CommitRosterUpdate { group_id, event } => {
            let group = match state.clef.store().get_group(group_id) {
                Ok(Some(g)) => g,
                Ok(None) => return EchoResponse::Error("group not found".to_owned()),
                Err(e) => return EchoResponse::Error(e.to_string()),
            };
            let claims =
                match authorize_octave(state, conn.claims.as_ref(), group.opus_id, group.octave_id)
                {
                    Ok(c) => c,
                    Err(msg) => return EchoResponse::Error(msg),
                };
            if let Some(c) = claims
                && c.user_id != event.actor_user_id
            {
                return EchoResponse::Error(
                    "unauthorized: roster actor does not match authenticated user".to_owned(),
                );
            }
            match state.clef.commit_signed_roster_update(group_id, &event) {
                Ok(()) => EchoResponse::OkEmpty,
                Err(e) => EchoResponse::Error(e.to_string()),
            }
        }
        EchoRequest::ListGroupRoster { group_id } => {
            let group = match state.clef.store().get_group(group_id) {
                Ok(Some(g)) => g,
                Ok(None) => return EchoResponse::Error("group not found".to_owned()),
                Err(e) => return EchoResponse::Error(e.to_string()),
            };
            if let Err(msg) =
                authorize_octave(state, conn.claims.as_ref(), group.opus_id, group.octave_id)
            {
                return EchoResponse::Error(msg);
            }
            match state.clef.verify_group_roster(group_id) {
                Ok(events) => EchoResponse::GroupRoster(events),
                Err(e) => EchoResponse::Error(e.to_string()),
            }
        }
    }
}

/// Cloneable handle allowing external threads or OS signal hooks to trigger graceful shutdown.
#[derive(Clone)]
pub struct EchoShutdownHandle {
    accept_thread: Option<thread::Thread>,
    shutdown: Arc<AtomicBool>,
    watch_hub: Arc<OctaveWatchHub>,
    recovery: Arc<desk::RecoveryDesk>,
}

impl EchoShutdownHandle {
    /// Signals the echo accept loop to exit cleanly and wakes the listener thread and any
    /// waiting `WatchOctave` clients. Unfinished enrolments and recoveries are cancelled, also on
    /// connections that are still open.
    pub fn trigger(&self) {
        self.recovery.close();
        self.watch_hub.close();
        self.shutdown.store(true, Ordering::Release);
        if let Some(thread) = &self.accept_thread {
            thread.unpark();
        }
    }

    /// Returns `true` once shutdown has been triggered.
    pub fn is_triggered(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }
}

/// Running standalone `cantus-echo` server hosting blind `Clef` auth and blind `Cadence` relay.
pub struct EchoServer {
    local_addr: SocketAddr,
    node_verifying_key: VerifyingKey,
    authority_verifying_key: VerifyingKey,
    security: TransportSecurity,
    clef: Arc<ClefService<SqliteClefStore>>,
    relay: Arc<EchoRelayStore>,
    watch_hub: Arc<OctaveWatchHub>,
    recovery: Arc<desk::RecoveryDesk>,
    clock: EchoClockFn,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl EchoServer {
    /// Starts a fluent [`EchoServerBuilder`] with secure defaults (encrypted `FermataChannel`,
    /// invite-only registration).
    pub fn builder() -> EchoServerBuilder {
        EchoServerBuilder {
            bind_addr: "127.0.0.1:0".to_owned(),
            sqlite_target: SqliteTarget::InMemory,
            node_identity: None,
            authority_keypair: None,
            totp_seal_key: None,
            opaque_setup: None,
            password_policy: PasswordPolicy::standard(),
            argon2_params: Argon2Params::INTERACTIVE,
            security: TransportSecurity::FermataChannel,
            require_session_auth: true,
            clock: Arc::new(system_wall_clock_ms),
            io_timeout: Duration::from_secs(10),
            max_connections: DEFAULT_MAX_ECHO_CONNECTIONS,
            max_connections_per_ip: DEFAULT_MAX_CONNECTIONS_PER_IP,
            idle_timeout: Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS),
            handshake_timeout: Duration::from_secs(DEFAULT_HANDSHAKE_TIMEOUT_SECS),
            frame_timeout: Duration::from_secs(DEFAULT_FRAME_TIMEOUT_SECS),
            auth_timeout: Duration::from_secs(DEFAULT_AUTH_TIMEOUT_SECS),
            passkey_domain: None,
            user_storage_quota: DEFAULT_USER_STORAGE_QUOTA_BYTES,
            registration_policy: RegistrationPolicy::InviteOnly,
            allow_member_registration: false,
            on_security_event: None,
        }
    }

    /// Mints a single-use 256-bit blind-registration invite token bound strictly to
    /// `(opus_id, octave_id)` with lifetime `ttl_ms`.
    ///
    /// Only the token's hash is stored, in the relay database, so invites survive a restart. An
    /// invite for an `Opus` or `Octave` that does not exist yet creates it when the invited
    /// registration commits, which is how the first user of a new deployment is bootstrapped.
    pub fn issue_registration_invite(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        ttl_ms: u64,
    ) -> Result<[u8; 32], EchoError> {
        self.relay
            .mint_registration_invite(opus_id, octave_id, (self.clock)(), ttl_ms)
    }

    /// Returns `true` once the accept loop thread has ended. Outside a shutdown that means the
    /// server stopped accepting connections and should be restarted.
    pub fn accept_loop_finished(&self) -> bool {
        self.accept_thread
            .as_ref()
            .is_none_or(JoinHandle::is_finished)
    }

    /// Returns the actual bound TCP [`SocketAddr`].
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the echo node's `Ed25519` public transport key for client pinning.
    pub const fn node_verifying_key(&self) -> VerifyingKey {
        self.node_verifying_key
    }

    /// Returns the `Clef` authority `Ed25519` public key for offline `IdentityToken` verification.
    pub const fn authority_verifying_key(&self) -> VerifyingKey {
        self.authority_verifying_key
    }

    /// Returns the active [`TransportSecurity`] mode.
    pub const fn security(&self) -> TransportSecurity {
        self.security
    }

    /// Returns a handle to the embedded `ClefService` (e.g., for initial admin bootstrap/tests).
    pub fn clef(&self) -> Arc<ClefService<SqliteClefStore>> {
        Arc::clone(&self.clef)
    }

    /// Returns a handle to the blind SQLite relay store.
    pub fn relay(&self) -> Arc<EchoRelayStore> {
        Arc::clone(&self.relay)
    }

    /// Returns read-only migration reports for both `"cantus-clef"` and `"cantus-echo"`.
    pub fn inspect_migrations(
        &self,
    ) -> Result<(Vec<MigrationReport>, Vec<MigrationReport>), EchoError> {
        let clef_report = self.clef.store().inspect_migrations()?;
        let echo_report = EchoRelayStore::inspect_migrations(self.clef.store())?;
        Ok((clef_report, echo_report))
    }

    /// Returns a cloneable [`EchoShutdownHandle`] for triggering graceful shutdown asynchronously.
    pub fn shutdown_handle(&self) -> EchoShutdownHandle {
        EchoShutdownHandle {
            accept_thread: self.accept_thread.as_ref().map(|h| h.thread().clone()),
            shutdown: Arc::clone(&self.shutdown),
            watch_hub: Arc::clone(&self.watch_hub),
            recovery: Arc::clone(&self.recovery),
        }
    }

    /// Gracefully shuts down the TCP accept loop and joins its background thread.
    pub fn shutdown(&mut self) {
        self.shutdown_handle().trigger();
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for EchoServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}
