//! Live standalone `BrokerServer` with fluent [`BrokerServerBuilder`].
//!
//! Serves both blind `Clef` identity endpoints and blind `Cadence` sync/presence/blob relay
//! endpoints over `std::net::TcpListener` with zero async runtime dependencies.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cantus_cadence::{
    SyncTransport, SyncWireRequest, SyncWireResponse, dispatch_sync_request, read_length_prefixed,
    write_length_prefixed,
};
use cantus_clef::{
    ClefService, ClefStore, IdentityClaims, MAX_TOKEN_CLOCK_SKEW_MS, OctaveRecord, OpusRecord,
    PasswordPolicy, SharedSqliteConnection, SqliteClefStore,
};
use cantus_core::migration::MigrationReport;
use cantus_core::{OctaveId, OpusId};
use cantus_fermata::{
    Argon2Params, ChannelResponder, EpochKey, OpaqueServerSetup, SigningKeyPair, VerifyingKey,
    kdf_derive_key, random_array,
};

use crate::config::{BrokerConfig, BrokerKeyBundle, RegistrationPolicy};
use crate::error::BrokerError;
use crate::protocol::{
    BrokerRequest, BrokerResponse, BrokerServerInfo, OctaveWatchEvent, TransportSecurity,
};
use crate::storage::BrokerRelayStore;

/// Handshake prologue separating `cantus-broker` connections from LAN P2P or other channels.
pub const BROKER_CHANNEL_PROLOGUE: &[u8] = b"cantus.broker.v1";
/// Audience claim stamped into `IdentityToken`s issued by `cantus-broker` and required on RPCs.
pub const BROKER_TOKEN_AUDIENCE: &str = "cantus-broker";
const MAX_WATCH_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_MAX_BROKER_CONNECTIONS: usize = 256;
const DEFAULT_MAX_CONNECTIONS_PER_IP: usize = 16;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 5 * 60;
const MAX_ACTIVE_INVITES: usize = 4_096;
const MAX_REG_REQUESTS_PER_PEER_WINDOW: u32 = 20;
const REG_RATE_WINDOW_MS: u64 = 60_000;
const MAX_REG_RATE_BUCKETS: usize = 4_096;

#[derive(Debug, Clone, Copy)]
struct RegistrationInvite {
    opus_id: OpusId,
    octave_id: OctaveId,
    expires_at_ms: u64,
}

#[derive(Default)]
struct RegistrationGate {
    invites: Mutex<BTreeMap<[u8; 32], RegistrationInvite>>,
    peer_rates: Mutex<BTreeMap<Vec<u8>, (u32, u64)>>,
    /// Tracks brand-new Opuses provisionally created in `BeginBlindRegistration` under
    /// `OpenIsolatedOpus` so `FinishBlindRegistration` can commit the founding user exactly once.
    pending_open_opuses: Mutex<BTreeMap<OpusId, (OctaveId, u64)>>,
}

impl RegistrationGate {
    fn hash_invite(token: &[u8; 32]) -> [u8; 32] {
        kdf_derive_key("cantus.broker.v1.registration-invite", token)
    }

    fn issue_invite(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<[u8; 32], BrokerError> {
        let raw = random_array::<32>()?;
        let hash = Self::hash_invite(&raw);
        let mut map = self
            .invites
            .lock()
            .map_err(|_| BrokerError::Storage("registration invite lock poisoned".to_owned()))?;
        map.retain(|_, inv| inv.expires_at_ms > now_ms);
        if map.len() >= MAX_ACTIVE_INVITES {
            return Err(BrokerError::Protocol(
                "registration invite capacity reached".to_owned(),
            ));
        }
        map.insert(
            hash,
            RegistrationInvite {
                opus_id,
                octave_id,
                expires_at_ms: now_ms.saturating_add(ttl_ms),
            },
        );
        Ok(raw)
    }

    fn check_peer_rate(&self, peer_tag: &[u8], now_ms: u64) -> Result<(), String> {
        let mut map = self
            .peer_rates
            .lock()
            .map_err(|_| "registration rate limiter lock poisoned".to_owned())?;
        if !map.contains_key(peer_tag) && map.len() >= MAX_REG_RATE_BUCKETS {
            map.retain(|_, (_, win_start)| now_ms.saturating_sub(*win_start) < REG_RATE_WINDOW_MS);
            if map.len() >= MAX_REG_RATE_BUCKETS {
                return Err("too many registration requests".to_owned());
            }
        }
        let entry = map.entry(peer_tag.to_vec()).or_insert((0, now_ms));
        if now_ms.saturating_sub(entry.1) >= REG_RATE_WINDOW_MS {
            *entry = (0, now_ms);
        }
        if entry.0 >= MAX_REG_REQUESTS_PER_PEER_WINDOW {
            return Err("too many registration requests".to_owned());
        }
        entry.0 = entry.0.saturating_add(1);
        Ok(())
    }

    fn verify_invite(
        &self,
        token: &[u8; 32],
        opus_id: OpusId,
        octave_id: OctaveId,
        now_ms: u64,
        consume: bool,
    ) -> Result<bool, String> {
        let hash = Self::hash_invite(token);
        let mut map = self
            .invites
            .lock()
            .map_err(|_| "registration invite lock poisoned".to_owned())?;
        let Some(inv) = map.get(&hash).copied() else {
            return Ok(false);
        };
        if now_ms >= inv.expires_at_ms {
            map.remove(&hash);
            return Ok(false);
        }
        if inv.opus_id != opus_id || inv.octave_id != octave_id {
            return Ok(false);
        }
        if consume {
            map.remove(&hash);
        }
        Ok(true)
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

type BrokerClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Fluent builder for [`BrokerServer`].
pub struct BrokerServerBuilder {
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
    clock: BrokerClockFn,
    io_timeout: Duration,
    max_connections: usize,
    max_connections_per_ip: usize,
    idle_timeout: Duration,
    registration_policy: RegistrationPolicy,
}

impl BrokerServerBuilder {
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

    /// Configures a persistent file-backed SQLite database shared by `clef_*` and `broker_*` tables.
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

    /// Sets the broker's static `Ed25519` transport identity keypair (auto-generated if omitted).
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

    /// Applies a persistent [`BrokerKeyBundle`] (node transport key, authority key, TOTP seal key,
    /// and RFC 9807 `OPAQUE` server setup).
    #[must_use]
    pub fn with_key_bundle(mut self, bundle: BrokerKeyBundle) -> Self {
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

    /// Applies a declarative [`BrokerConfig`] loaded from `cantus-broker.toml`.
    #[must_use]
    pub fn with_config(mut self, config: &BrokerConfig) -> Self {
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

    /// Configures per-connection read/write timeouts (defaults to 10 seconds).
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

    /// Configures maximum idle duration before an inactive TCP connection is closed (defaults to
    /// 5 minutes).
    #[must_use]
    pub const fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// Configures the Mode 3 blind registration admission policy (defaults to
    /// [`RegistrationPolicy::InviteOnly`]).
    #[must_use]
    pub const fn with_registration_policy(mut self, policy: RegistrationPolicy) -> Self {
        self.registration_policy = policy;
        self
    }

    /// Applies pure-Rust migrations, binds the TCP socket, spawns the accept loop, and returns
    /// the running [`BrokerServer`].
    #[allow(clippy::too_many_lines)]
    pub fn start(self) -> Result<BrokerServer, BrokerError> {
        let shared_conn = match self.sqlite_target {
            SqliteTarget::InMemory => BrokerRelayStore::open_in_memory_connection()?,
            SqliteTarget::File(ref path) => BrokerRelayStore::open_file_connection(path)?,
            SqliteTarget::Shared(conn) => conn,
        };

        let clef_store = SqliteClefStore::from_shared(Arc::clone(&shared_conn))?;
        let relay = Arc::new(BrokerRelayStore::attach(&clef_store)?);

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
            .with_token_audience(BROKER_TOKEN_AUDIENCE);
        if let Some(setup) = self.opaque_setup {
            clef_builder = clef_builder.with_opaque_setup(setup);
        }
        let clef = Arc::new(clef_builder);

        let listener = TcpListener::bind(&self.bind_addr)
            .map_err(|e| BrokerError::Io(format!("failed to bind {}: {e}", self.bind_addr)))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| BrokerError::Io(format!("local_addr failed: {e}")))?;

        let node_verifying_key = node_identity.verifying_key();
        let authority_verifying_key = clef.authority_verifying_key();
        let watch_hub = Arc::new(OctaveWatchHub::default());
        let reg_gate = Arc::new(RegistrationGate::default());
        let state = Arc::new(BrokerSharedState {
            node_identity,
            clef: Arc::clone(&clef),
            relay: Arc::clone(&relay),
            watch_hub: Arc::clone(&watch_hub),
            reg_gate: Arc::clone(&reg_gate),
            security: self.security,
            require_session_auth: self.require_session_auth,
            registration_policy: self.registration_policy,
            clock: self.clock,
            io_timeout: self.io_timeout,
            idle_timeout: self.idle_timeout,
        });

        let shutdown = Arc::new(AtomicBool::new(false));
        let loop_shutdown = Arc::clone(&shutdown);
        let loop_state = Arc::clone(&state);
        let active_conns = Arc::new(AtomicUsize::new(0));
        let per_ip_conns: Arc<Mutex<BTreeMap<Vec<u8>, usize>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let max_conns = self.max_connections;
        let max_per_ip = self.max_connections_per_ip;

        let accept_thread = thread::spawn(move || {
            for incoming in listener.incoming() {
                if loop_shutdown.load(Ordering::Acquire) {
                    break;
                }
                let Ok(stream) = incoming else {
                    continue;
                };
                if active_conns.fetch_add(1, Ordering::AcqRel) >= max_conns {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                    drop(stream);
                    continue;
                }
                let peer_key = stream.peer_addr().ok().map_or_else(
                    || b"<unknown-peer>".to_vec(),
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
                let conn_state = Arc::clone(&loop_state);
                let conn_counter = Arc::clone(&active_conns);
                let conn_per_ip = Arc::clone(&per_ip_conns);
                thread::spawn(move || {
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
                    let _guard = ConnGuard {
                        total: conn_counter,
                        per_ip: conn_per_ip,
                        peer_key: peer_key.clone(),
                    };
                    let _ = handle_connection(stream, &conn_state, &peer_key);
                });
            }
        });

        Ok(BrokerServer {
            local_addr,
            node_verifying_key,
            authority_verifying_key,
            security: self.security,
            clef,
            relay,
            watch_hub,
            reg_gate,
            clock: Arc::clone(&state.clock),
            shutdown,
            accept_thread: Some(accept_thread),
        })
    }
}

struct BrokerSharedState {
    node_identity: SigningKeyPair,
    clef: Arc<ClefService<SqliteClefStore>>,
    relay: Arc<BrokerRelayStore>,
    watch_hub: Arc<OctaveWatchHub>,
    reg_gate: Arc<RegistrationGate>,
    security: TransportSecurity,
    require_session_auth: bool,
    registration_policy: RegistrationPolicy,
    clock: BrokerClockFn,
    io_timeout: Duration,
    idle_timeout: Duration,
}

/// Derives the per-connection client tag that `ClefService` rate limits on from the TCP peer IP.
///
/// The tag identifies a *network origin*, not an address: IPv4-mapped IPv6 (`::ffff:a.b.c.d`)
/// collapses to its IPv4 form (so dual-stack listeners see one tag per IPv4 host), and any other
/// IPv6 address collapses to its `/64` prefix, because a single host (or customer line) normally
/// controls a whole `/64` and could otherwise rotate through 2^64 addresses to get fresh limits.
///
/// The tag is only as good as the peer address the broker sees: behind a reverse proxy, load
/// balancer, or NAT every user shares the proxy's address and therefore ONE tag, so the
/// per-client limits (failures and login begins) are shared by all of them. Terminate client
/// connections on the broker itself where per-client limiting matters.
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

fn handle_connection(
    mut stream: TcpStream,
    state: &BrokerSharedState,
    peer_tag: &[u8],
) -> Result<(), BrokerError> {
    let _ = stream.set_read_timeout(Some(state.io_timeout));
    let _ = stream.set_write_timeout(Some(state.io_timeout));
    let mut session_claims: Option<IdentityClaims> = None;
    let mut last_activity = Instant::now();

    match state.security {
        TransportSecurity::FermataChannel => {
            let Some(msg1) = read_length_prefixed(&mut stream)? else {
                return Ok(());
            };
            let (responder, msg2) = ChannelResponder::accept(
                &state.node_identity,
                BROKER_CHANNEL_PROLOGUE,
                &msg1,
                None,
            )?;
            write_length_prefixed(&mut stream, &msg2)?;
            let Some(msg3) = read_length_prefixed(&mut stream)? else {
                return Ok(());
            };
            let mut session = responder.finish(&msg3)?;
            last_activity = Instant::now();

            while let Some(enc_req) = read_length_prefixed(&mut stream)? {
                if last_activity.elapsed() > state.idle_timeout {
                    return Ok(());
                }
                let plain_req = session.open_frame(&enc_req)?;
                let resp =
                    dispatch_broker_bytes(state, &mut session_claims, Some(peer_tag), &plain_req);
                let plain_resp = resp.encode()?;
                let enc_resp = session.seal_frame(&plain_resp)?;
                write_length_prefixed(&mut stream, &enc_resp)?;
                last_activity = Instant::now();
            }
        }
        TransportSecurity::PlaintextDev => {
            while let Some(plain_req) = read_length_prefixed(&mut stream)? {
                if last_activity.elapsed() > state.idle_timeout {
                    return Ok(());
                }
                let resp =
                    dispatch_broker_bytes(state, &mut session_claims, Some(peer_tag), &plain_req);
                let plain_resp = resp.encode()?;
                write_length_prefixed(&mut stream, &plain_resp)?;
                last_activity = Instant::now();
            }
        }
    }
    Ok(())
}

fn authorize_octave(
    state: &BrokerSharedState,
    session_claims: Option<&IdentityClaims>,
    opus_id: OpusId,
    octave_id: OctaveId,
) -> Result<Option<IdentityClaims>, String> {
    if !state.require_session_auth {
        return Ok(session_claims.cloned());
    }
    let Some(claims) = session_claims else {
        return Err("unauthorized: broker session is not authenticated".to_owned());
    };
    let server_now_ms = (state.clock)();
    if claims.issued_at_ms >= claims.expires_at_ms
        || claims.issued_at_ms > server_now_ms.saturating_add(MAX_TOKEN_CLOCK_SKEW_MS)
        || server_now_ms >= claims.expires_at_ms
    {
        return Err("unauthorized: broker session token has expired".to_owned());
    }
    let user = state
        .clef
        .store()
        .get_user(claims.user_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "unauthorized: session user does not exist".to_owned())?;
    if user.disabled || claims.issued_at_ms < user.min_token_issued_at_ms {
        return Err("unauthorized: session has been revoked or disabled".to_owned());
    }
    if claims.audience.as_deref() != Some(BROKER_TOKEN_AUDIENCE) {
        return Err("unauthorized: session token audience does not match broker".to_owned());
    }
    if claims.opus_id != opus_id || claims.octave_id != octave_id {
        return Err("unauthorized: session scope does not match target opus/octave".to_owned());
    }
    Ok(Some(claims.clone()))
}

/// Authorizes a blind registration request according to `state.registration_policy`.
///
/// Returns `Ok(true)` when `OpenIsolatedOpus` authorizes creating a brand-new `Opus` + `Octave`,
/// or `Ok(false)` when authorized via a valid invite token or authenticated session in the target
/// `(opus_id, octave_id)`.
fn authorize_registration(
    state: &BrokerSharedState,
    session_claims: Option<&IdentityClaims>,
    invite_token: Option<&[u8; 32]>,
    opus_id: OpusId,
    octave_id: OctaveId,
    now_ms: u64,
    consume_invite: bool,
) -> Result<bool, String> {
    if !state.require_session_auth {
        return Ok(false);
    }
    if let Some(tok) = invite_token {
        if state
            .reg_gate
            .verify_invite(tok, opus_id, octave_id, now_ms, consume_invite)?
        {
            return Ok(false);
        }
        return Err(
            "unauthorized: invalid, expired, or wrong-scope registration invite".to_owned(),
        );
    }
    if authorize_octave(state, session_claims, opus_id, octave_id).is_ok() {
        return Ok(false);
    }
    match state.registration_policy {
        RegistrationPolicy::InviteOnly => Err(
            "unauthorized: registration requires an invite token or authenticated session"
                .to_owned(),
        ),
        RegistrationPolicy::OpenIsolatedOpus => {
            if consume_invite {
                let pending_ok = state
                    .reg_gate
                    .pending_open_opuses
                    .lock()
                    .map_err(|_| "pending open opus lock poisoned".to_owned())
                    .map(|mut map| {
                        map.retain(|_, (_, exp)| *exp > now_ms);
                        match map.get(&opus_id).copied() {
                            Some((oct, exp)) if oct == octave_id && exp > now_ms => {
                                map.remove(&opus_id);
                                true
                            }
                            _ => false,
                        }
                    })?;
                if pending_ok {
                    return Ok(false);
                }
            }
            let exists = state
                .clef
                .store()
                .get_opus(opus_id)
                .map_err(|e| e.to_string())?
                .is_some();
            if exists {
                Err(
                    "unauthorized: open registration cannot join an existing Opus without an invite"
                        .to_owned(),
                )
            } else {
                if !consume_invite {
                    let mut map = state
                        .reg_gate
                        .pending_open_opuses
                        .lock()
                        .map_err(|_| "pending open opus lock poisoned".to_owned())?;
                    map.retain(|_, (_, exp)| *exp > now_ms);
                    if map.len() >= MAX_ACTIVE_INVITES {
                        return Err("too many pending open registrations".to_owned());
                    }
                    map.insert(opus_id, (octave_id, now_ms.saturating_add(120_000)));
                }
                Ok(true)
            }
        }
    }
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
    state: &BrokerSharedState,
    session_claims: Option<&IdentityClaims>,
    sync_req: &SyncWireRequest,
) -> BrokerResponse {
    let (opus_id, octave_id) = extract_sync_scope(sync_req);
    if let Err(msg) = authorize_octave(state, session_claims, opus_id, octave_id) {
        return BrokerResponse::Error(msg);
    }
    if let SyncWireRequest::PushOps { ops, .. } = sync_req
        && ops
            .iter()
            .any(|op| op.opus_id != opus_id || op.octave_id != octave_id)
    {
        return BrokerResponse::Error(
            "unauthorized: op envelope opus/octave does not match push scope".to_owned(),
        );
    }
    let sync_resp = dispatch_sync_request(state.relay.as_ref(), sync_req);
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
    BrokerResponse::Sync(sync_resp)
}

fn handle_watch_octave(
    state: &BrokerSharedState,
    opus_id: OpusId,
    octave_id: OctaveId,
    after_op_seq: u64,
    after_presence_version: u64,
    timeout_ms: u64,
) -> BrokerResponse {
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
    BrokerResponse::WatchUpdate(ev)
}

#[allow(clippy::too_many_lines)]
fn dispatch_broker_bytes(
    state: &BrokerSharedState,
    session_claims: &mut Option<IdentityClaims>,
    peer_tag: Option<&[u8]>,
    req_bytes: &[u8],
) -> BrokerResponse {
    let req = match BrokerRequest::decode(req_bytes) {
        Ok(r) => r,
        Err(e) => return BrokerResponse::Error(e.to_string()),
    };

    let server_now_ms = (state.clock)();

    match req {
        BrokerRequest::ServerInfo => BrokerResponse::ServerInfo(BrokerServerInfo {
            four_part_version: cantus_core::version_info().four_part.to_owned(),
            node_verifying_key: state.node_identity.verifying_key(),
            authority_verifying_key: state.clef.authority_verifying_key(),
        }),
        BrokerRequest::AuthenticateSession { token } => {
            match state.clef.verify_session_token(&token, server_now_ms) {
                Ok(()) => {
                    *session_claims = Some(token.claims);
                    BrokerResponse::OkEmpty
                }
                Err(e) => BrokerResponse::Error(e.to_string()),
            }
        }
        BrokerRequest::Sync(sync_req) => {
            handle_sync_request(state, session_claims.as_ref(), &sync_req)
        }
        BrokerRequest::WatchOctave {
            opus_id,
            octave_id,
            after_op_seq,
            after_presence_version,
            timeout_ms,
        } => {
            if let Err(msg) = authorize_octave(state, session_claims.as_ref(), opus_id, octave_id) {
                return BrokerResponse::Error(msg);
            }
            handle_watch_octave(
                state,
                opus_id,
                octave_id,
                after_op_seq,
                after_presence_version,
                timeout_ms,
            )
        }
        BrokerRequest::RegisterPresencePeer {
            opus_id,
            octave_id,
            device_id,
        } => {
            if let Err(msg) = authorize_octave(state, session_claims.as_ref(), opus_id, octave_id) {
                return BrokerResponse::Error(msg);
            }
            match state
                .relay
                .register_presence_peer(opus_id, octave_id, device_id)
            {
                Ok(()) => BrokerResponse::OkEmpty,
                Err(e) => BrokerResponse::Error(e.to_string()),
            }
        }
        BrokerRequest::BeginPasswordLogin {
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
            Ok(ch) => BrokerResponse::OpaqueLoginChallenge(Box::new(ch)),
            Err(e) => BrokerResponse::Error(e.to_string()),
        },
        BrokerRequest::FinishPasswordLogin { proof } => {
            match state
                .clef
                .finish_password_login_for_client(&proof, peer_tag, server_now_ms)
            {
                Ok(session) => {
                    *session_claims = Some(session.token.claims.clone());
                    BrokerResponse::AuthenticatedSession(session)
                }
                Err(e) => BrokerResponse::Error(e.to_string()),
            }
        }
        BrokerRequest::BeginBlindRegistration {
            request: start_req,
            invite_token,
        } => {
            if let Some(tag) = peer_tag
                && let Err(msg) = state.reg_gate.check_peer_rate(tag, server_now_ms)
            {
                return BrokerResponse::Error(msg);
            }
            let auto_create_opus = match authorize_registration(
                state,
                session_claims.as_ref(),
                invite_token.as_ref(),
                start_req.opus_id,
                start_req.octave_id,
                server_now_ms,
                false,
            ) {
                Ok(create_new) => create_new,
                Err(msg) => return BrokerResponse::Error(msg),
            };
            if auto_create_opus {
                let _ = state.clef.store().save_opus(&OpusRecord {
                    opus_id: start_req.opus_id,
                    authority_verifying_key: state.clef.authority_verifying_key(),
                    encrypted_metadata: Vec::new(),
                    created_at_ms: server_now_ms,
                });
                let _ = state.clef.store().save_octave(&OctaveRecord {
                    octave_id: start_req.octave_id,
                    opus_id: start_req.opus_id,
                    escrow_public_key: None,
                    encrypted_metadata: Vec::new(),
                    created_at_ms: server_now_ms,
                });
            }
            match state.clef.begin_blind_registration(&start_req) {
                Ok(resp) => BrokerResponse::BlindRegistrationStart(resp),
                Err(e) => BrokerResponse::Error(e.to_string()),
            }
        }
        BrokerRequest::FinishBlindRegistration {
            payload,
            invite_token,
        } => {
            if let Some(tag) = peer_tag
                && let Err(msg) = state.reg_gate.check_peer_rate(tag, server_now_ms)
            {
                return BrokerResponse::Error(msg);
            }
            let auto_create_opus = match authorize_registration(
                state,
                session_claims.as_ref(),
                invite_token.as_ref(),
                payload.user.opus_id,
                payload.user.octave_id,
                server_now_ms,
                true,
            ) {
                Ok(create_new) => create_new,
                Err(msg) => return BrokerResponse::Error(msg),
            };
            if auto_create_opus {
                let _ = state.clef.store().save_opus(&OpusRecord {
                    opus_id: payload.user.opus_id,
                    authority_verifying_key: state.clef.authority_verifying_key(),
                    encrypted_metadata: Vec::new(),
                    created_at_ms: server_now_ms,
                });
                let _ = state.clef.store().save_octave(&OctaveRecord {
                    octave_id: payload.user.octave_id,
                    opus_id: payload.user.opus_id,
                    escrow_public_key: None,
                    encrypted_metadata: Vec::new(),
                    created_at_ms: server_now_ms,
                });
            }
            match state.clef.commit_blind_registration(&payload) {
                Ok(()) => BrokerResponse::OkEmpty,
                Err(e) => BrokerResponse::Error(e.to_string()),
            }
        }
        BrokerRequest::RegisterPasskey {
            session_token,
            passkey,
        } => {
            match state
                .clef
                .register_passkey_authenticated(&session_token, &passkey, server_now_ms)
            {
                Ok(()) => BrokerResponse::OkEmpty,
                Err(e) => BrokerResponse::Error(e.to_string()),
            }
        }
        BrokerRequest::BeginPasskeyLogin { credential_id } => {
            match state
                .clef
                .begin_passkey_login_for_client(&credential_id, peer_tag, server_now_ms)
            {
                Ok(ch) => BrokerResponse::LoginChallenge(ch),
                Err(e) => BrokerResponse::Error(e.to_string()),
            }
        }
        BrokerRequest::FinishPasskeyLogin { assertion } => {
            match state
                .clef
                .finish_passkey_login_for_client(&assertion, peer_tag, server_now_ms)
            {
                Ok(session) => {
                    *session_claims = Some(session.token.claims.clone());
                    BrokerResponse::AuthenticatedSession(session)
                }
                Err(e) => BrokerResponse::Error(e.to_string()),
            }
        }
        BrokerRequest::CommitGroupCreate { group, event } => {
            let claims = match authorize_octave(
                state,
                session_claims.as_ref(),
                group.opus_id,
                group.octave_id,
            ) {
                Ok(c) => c,
                Err(msg) => return BrokerResponse::Error(msg),
            };
            if let Some(c) = claims {
                if c.user_id != event.actor_user_id {
                    return BrokerResponse::Error(
                        "unauthorized: roster actor does not match authenticated user".to_owned(),
                    );
                }
                match state.clef.store().get_user(c.user_id) {
                    Ok(Some(user)) if user.signing_verifying_key == group.admin_verifying_key => {}
                    Ok(_) => {
                        return BrokerResponse::Error(
                            "unauthorized: group admin_verifying_key does not match caller"
                                .to_owned(),
                        );
                    }
                    Err(e) => return BrokerResponse::Error(e.to_string()),
                }
            }
            match state.clef.commit_signed_group_create(&group, &event) {
                Ok(()) => BrokerResponse::OkEmpty,
                Err(e) => BrokerResponse::Error(e.to_string()),
            }
        }
        BrokerRequest::CommitRosterUpdate { group_id, event } => {
            let group = match state.clef.store().get_group(group_id) {
                Ok(Some(g)) => g,
                Ok(None) => return BrokerResponse::Error("group not found".to_owned()),
                Err(e) => return BrokerResponse::Error(e.to_string()),
            };
            let claims = match authorize_octave(
                state,
                session_claims.as_ref(),
                group.opus_id,
                group.octave_id,
            ) {
                Ok(c) => c,
                Err(msg) => return BrokerResponse::Error(msg),
            };
            if let Some(c) = claims
                && c.user_id != event.actor_user_id
            {
                return BrokerResponse::Error(
                    "unauthorized: roster actor does not match authenticated user".to_owned(),
                );
            }
            match state.clef.commit_signed_roster_update(group_id, &event) {
                Ok(()) => BrokerResponse::OkEmpty,
                Err(e) => BrokerResponse::Error(e.to_string()),
            }
        }
        BrokerRequest::ListGroupRoster { group_id } => {
            let group = match state.clef.store().get_group(group_id) {
                Ok(Some(g)) => g,
                Ok(None) => return BrokerResponse::Error("group not found".to_owned()),
                Err(e) => return BrokerResponse::Error(e.to_string()),
            };
            if let Err(msg) = authorize_octave(
                state,
                session_claims.as_ref(),
                group.opus_id,
                group.octave_id,
            ) {
                return BrokerResponse::Error(msg);
            }
            match state.clef.verify_group_roster(group_id) {
                Ok(events) => BrokerResponse::GroupRoster(events),
                Err(e) => BrokerResponse::Error(e.to_string()),
            }
        }
    }
}

/// Cloneable handle allowing external threads or OS signal hooks to trigger graceful shutdown.
#[derive(Clone)]
pub struct BrokerShutdownHandle {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    watch_hub: Arc<OctaveWatchHub>,
}

impl BrokerShutdownHandle {
    /// Signals the broker accept loop to exit cleanly and wakes the listening socket and any
    /// waiting `WatchOctave` clients.
    pub fn trigger(&self) {
        self.watch_hub.close();
        if !self.shutdown.swap(true, Ordering::AcqRel) {
            let wake_ip = match self.local_addr.ip() {
                IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
                other => other,
            };
            let _ = TcpStream::connect(SocketAddr::new(wake_ip, self.local_addr.port()));
        }
    }

    /// Returns `true` once shutdown has been triggered.
    pub fn is_triggered(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }
}

/// Running standalone `cantus-broker` server hosting blind `Clef` auth and blind `Cadence` relay.
pub struct BrokerServer {
    local_addr: SocketAddr,
    node_verifying_key: VerifyingKey,
    authority_verifying_key: VerifyingKey,
    security: TransportSecurity,
    clef: Arc<ClefService<SqliteClefStore>>,
    relay: Arc<BrokerRelayStore>,
    watch_hub: Arc<OctaveWatchHub>,
    reg_gate: Arc<RegistrationGate>,
    clock: BrokerClockFn,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl BrokerServer {
    /// Starts a fluent [`BrokerServerBuilder`] with secure defaults (encrypted `FermataChannel`,
    /// invite-only registration).
    pub fn builder() -> BrokerServerBuilder {
        BrokerServerBuilder {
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
            max_connections: DEFAULT_MAX_BROKER_CONNECTIONS,
            max_connections_per_ip: DEFAULT_MAX_CONNECTIONS_PER_IP,
            idle_timeout: Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS),
            registration_policy: RegistrationPolicy::InviteOnly,
        }
    }

    /// Mints a single-use 256-bit blind-registration invite token bound strictly to
    /// `(opus_id, octave_id)` with lifetime `ttl_ms`.
    pub fn issue_registration_invite(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        ttl_ms: u64,
    ) -> Result<[u8; 32], BrokerError> {
        let now_ms = (self.clock)();
        self.reg_gate
            .issue_invite(opus_id, octave_id, now_ms, ttl_ms)
    }

    /// Returns the actual bound TCP [`SocketAddr`].
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the broker node's `Ed25519` public transport key for client pinning.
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
    pub fn relay(&self) -> Arc<BrokerRelayStore> {
        Arc::clone(&self.relay)
    }

    /// Returns read-only migration reports for both `"cantus-clef"` and `"cantus-broker"`.
    pub fn inspect_migrations(
        &self,
    ) -> Result<(Vec<MigrationReport>, Vec<MigrationReport>), BrokerError> {
        let clef_report = self.clef.store().inspect_migrations()?;
        let broker_report = BrokerRelayStore::inspect_migrations(self.clef.store())?;
        Ok((clef_report, broker_report))
    }

    /// Returns a cloneable [`BrokerShutdownHandle`] for triggering graceful shutdown asynchronously.
    pub fn shutdown_handle(&self) -> BrokerShutdownHandle {
        BrokerShutdownHandle {
            local_addr: self.local_addr,
            shutdown: Arc::clone(&self.shutdown),
            watch_hub: Arc::clone(&self.watch_hub),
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

impl Drop for BrokerServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}
