//! Phase 2 offline LAN Peer-to-Peer transport (`lan-p2p` feature).
//!
//! Combines:
//! * **Blinded Rotating Discovery Beacons** (`DiscoveryBeacon`, `LanBeaconSocket`): fixed 50-byte
//!   keyed `BLAKE3` UDP datagrams hiding both `OpusId` and TCP port from outside Wi-Fi sniffers.
//! * **Direct Mutually Authenticated P2P Sync** (`LanPeerNode`, `LanPeerTransport`): direct TCP
//!   sync over `cantus-fermata::channel` (`X25519 + Ed25519 + XChaCha20-Poly1305`) implementing
//!   [`SyncTransport`] with **zero broker or internet connectivity**.

use std::collections::BTreeSet;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cantus_fermata::{
    ChannelInitiator, ChannelResponder, SigningKeyPair, TransportSession, VerifyingKey,
    blake3_keyed_hash, kdf_derive_key, random_array,
};
use cantus_tonic::secret::ct_eq;
use cantus_tonic::{DeviceId, OctaveId, OpusId, RecordId, SecretBytes};

use crate::adapters::relay::BlindRelayHub;
use crate::adapters::wire::{
    MAX_HANDSHAKE_FRAME_LEN, SyncWireRequest, SyncWireResponse, dispatch_sync_request,
    read_length_prefixed, read_length_prefixed_limited, write_length_prefixed,
};
use crate::domain::blobs::EncryptedBlobChunk;
use crate::domain::ops::{EncryptedOpEnvelope, OpId};
use crate::domain::presence::EncryptedPresenceFrame;
use crate::error::CadenceError;
use crate::ports::transport::SyncTransport;

/// Fixed byte size of one blinded rotating LAN discovery beacon (`salt[16] || masked_port[2] || tag[32]`).
pub const BEACON_PACKET_LEN: usize = 50;

const DISCOVERY_KEY_CTX: &str = "cantus.cadence.lan.v1.discovery-key";
const BEACON_DOMAIN: &[u8] = b"cantus.cadence.lan.v1.beacon";
const PORT_MASK_DOMAIN: &[u8] = b"cantus.cadence.lan.v1.port-mask";
const LAN_PROLOGUE_PREFIX: &[u8] = b"cantus.cadence.lan.v1";

/// Symmetric 32-byte key shared by devices inside the same `(OpusId, OctaveId)` for blinded LAN discovery.
pub struct DiscoveryKey {
    bytes: SecretBytes,
}

impl DiscoveryKey {
    /// Derives a scope-bound LAN discovery key from a shared secret (e.g., `EpochKey` or `Opus` secret).
    pub fn derive(opus_id: OpusId, octave_id: OctaveId, shared_secret: &[u8]) -> Self {
        let mut input = Vec::with_capacity(32 + shared_secret.len());
        input.extend_from_slice(opus_id.as_bytes());
        input.extend_from_slice(octave_id.as_bytes());
        input.extend_from_slice(shared_secret);
        let derived = kdf_derive_key(DISCOVERY_KEY_CTX, &input);
        Self {
            bytes: SecretBytes::from_vec(derived.to_vec()),
        }
    }

    /// Explicitly duplicates this discovery key for passing into a second socket or worker.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self {
            bytes: SecretBytes::from_vec(self.bytes.as_slice().to_vec()),
        }
    }

    fn as_array(&self) -> Result<[u8; 32], CadenceError> {
        self.bytes
            .as_slice()
            .try_into()
            .map_err(|_| CadenceError::InvalidOperation)
    }
}

/// Returns the current Unix epoch minute (`unix_seconds / 60`).
pub fn current_epoch_minute() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 60)
}

/// Fixed-size rotating blinded UDP discovery packet.
///
/// To any observer lacking the [`DiscoveryKey`], every packet looks like 50 uniform random bytes
/// and rotates completely on every broadcast.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryBeacon;

impl DiscoveryBeacon {
    /// Produces a fresh 50-byte blinded discovery beacon advertising `tcp_port` at `epoch_minute`.
    pub fn seal(
        discovery_key: &DiscoveryKey,
        epoch_minute: u64,
        tcp_port: u16,
    ) -> Result<[u8; BEACON_PACKET_LEN], CadenceError> {
        let key = discovery_key.as_array()?;
        let salt = random_array::<16>()?;
        let masked_port = mask_port(&key, &salt, tcp_port);
        let tag = compute_beacon_tag(&key, epoch_minute, &salt, tcp_port);

        let mut packet = [0u8; BEACON_PACKET_LEN];
        packet[..16].copy_from_slice(&salt);
        packet[16..18].copy_from_slice(&masked_port);
        packet[18..50].copy_from_slice(&tag);
        Ok(packet)
    }

    /// Verifies a raw UDP beacon against `discovery_key` within `now_epoch_minute +/- skew_minutes`.
    ///
    /// Returns `Some(tcp_port)` only if the constant-time keyed `BLAKE3` tag matches.
    pub fn verify_and_extract_port(
        packet: &[u8],
        discovery_key: &DiscoveryKey,
        now_epoch_minute: u64,
        skew_minutes: u64,
    ) -> Option<u16> {
        if packet.len() != BEACON_PACKET_LEN {
            return None;
        }
        let key = discovery_key.as_array().ok()?;
        let salt: [u8; 16] = packet[..16].try_into().ok()?;
        let masked_port: [u8; 2] = packet[16..18].try_into().ok()?;
        let packet_tag: [u8; 32] = packet[18..50].try_into().ok()?;

        let port = unmask_port(&key, &salt, masked_port);
        let min_min = now_epoch_minute.saturating_sub(skew_minutes);
        let max_min = now_epoch_minute.saturating_add(skew_minutes);

        for minute in min_min..=max_min {
            let expected = compute_beacon_tag(&key, minute, &salt, port);
            if ct_eq(&expected, &packet_tag) {
                return Some(port);
            }
        }
        None
    }
}

fn mask_port(key: &[u8; 32], salt: &[u8; 16], port: u16) -> [u8; 2] {
    let mut msg = Vec::with_capacity(PORT_MASK_DOMAIN.len() + 16);
    msg.extend_from_slice(PORT_MASK_DOMAIN);
    msg.extend_from_slice(salt);
    let mask = blake3_keyed_hash(key, &msg);
    let raw = port.to_be_bytes();
    [raw[0] ^ mask[0], raw[1] ^ mask[1]]
}

fn unmask_port(key: &[u8; 32], salt: &[u8; 16], masked: [u8; 2]) -> u16 {
    let mut msg = Vec::with_capacity(PORT_MASK_DOMAIN.len() + 16);
    msg.extend_from_slice(PORT_MASK_DOMAIN);
    msg.extend_from_slice(salt);
    let mask = blake3_keyed_hash(key, &msg);
    u16::from_be_bytes([masked[0] ^ mask[0], masked[1] ^ mask[1]])
}

fn compute_beacon_tag(key: &[u8; 32], epoch_minute: u64, salt: &[u8; 16], port: u16) -> [u8; 32] {
    let mut msg = Vec::with_capacity(BEACON_DOMAIN.len() + 8 + 16 + 2);
    msg.extend_from_slice(BEACON_DOMAIN);
    msg.extend_from_slice(&epoch_minute.to_be_bytes());
    msg.extend_from_slice(salt);
    msg.extend_from_slice(&port.to_be_bytes());
    blake3_keyed_hash(key, &msg)
}

/// Discovered LAN peer endpoint returned by [`LanBeaconSocket::poll_discover`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveredPeer {
    /// Verified TCP address of the peer's [`LanPeerNode`].
    pub sync_addr: SocketAddr,
}

/// UDP helper for emitting and discovering blinded rotating LAN beacons.
pub struct LanBeaconSocket {
    socket: UdpSocket,
    discovery_key: DiscoveryKey,
}

impl LanBeaconSocket {
    /// Binds a UDP discovery socket on `bind_addr` (e.g., `"0.0.0.0:0"` or `"127.0.0.1:0"`).
    pub fn bind(bind_addr: &str, discovery_key: DiscoveryKey) -> Result<Self, CadenceError> {
        let socket = UdpSocket::bind(bind_addr)
            .map_err(|e| CadenceError::Transport(format!("LAN UDP bind failed: {e}")))?;
        let _ = socket.set_broadcast(true);
        Ok(Self {
            socket,
            discovery_key,
        })
    }

    /// Returns the local UDP socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, CadenceError> {
        self.socket
            .local_addr()
            .map_err(|e| CadenceError::Transport(format!("local_addr failed: {e}")))
    }

    /// Broadcasts one freshly blinded beacon advertising `sync_tcp_port` to `target_addr`.
    pub fn announce(
        &self,
        target_addr: SocketAddr,
        sync_tcp_port: u16,
    ) -> Result<(), CadenceError> {
        let pkt =
            DiscoveryBeacon::seal(&self.discovery_key, current_epoch_minute(), sync_tcp_port)?;
        self.socket
            .send_to(&pkt, target_addr)
            .map_err(|e| CadenceError::Transport(format!("LAN beacon send failed: {e}")))?;
        Ok(())
    }

    /// Waits up to `timeout` for a valid blinded beacon belonging to this `Opus`/`Octave`.
    ///
    /// Invalid or foreign-`Opus` datagrams are silently ignored.
    pub fn poll_discover(&self, timeout: Duration) -> Result<Option<DiscoveredPeer>, CadenceError> {
        self.socket
            .set_read_timeout(Some(timeout))
            .map_err(|e| CadenceError::Transport(format!("set_read_timeout failed: {e}")))?;
        let mut buf = [0u8; 128];
        match self.socket.recv_from(&mut buf) {
            Ok((n, src)) => {
                if let Some(port) = DiscoveryBeacon::verify_and_extract_port(
                    &buf[..n],
                    &self.discovery_key,
                    current_epoch_minute(),
                    1,
                ) {
                    Ok(Some(DiscoveredPeer {
                        sync_addr: SocketAddr::new(src.ip(), port),
                    }))
                } else {
                    Ok(None)
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(CadenceError::Transport(format!(
                "LAN beacon recv failed: {e}"
            ))),
        }
    }
}

fn build_lan_prologue(opus_id: OpusId, octave_id: OctaveId) -> Vec<u8> {
    let mut out = Vec::with_capacity(LAN_PROLOGUE_PREFIX.len() + 32);
    out.extend_from_slice(LAN_PROLOGUE_PREFIX);
    out.extend_from_slice(opus_id.as_bytes());
    out.extend_from_slice(octave_id.as_bytes());
    out
}

const DEFAULT_MAX_LAN_CONNECTIONS: usize = 64;

/// Fluent builder for [`LanPeerNode`] (host-side direct LAN sync listener).
pub struct LanPeerNodeBuilder {
    opus_id: OpusId,
    octave_id: OctaveId,
    identity: SigningKeyPair,
    bind_addr: String,
    hub: Option<Arc<BlindRelayHub>>,
    allowed_peers: BTreeSet<[u8; 32]>,
    allow_any_peer: bool,
    max_connections: usize,
    io_timeout: Duration,
}

impl LanPeerNodeBuilder {
    /// Sets the TCP bind address (defaults to `"127.0.0.1:0"`).
    #[must_use]
    pub fn bind(mut self, addr: impl Into<String>) -> Self {
        self.bind_addr = addr.into();
        self
    }

    /// Supplies a shared [`BlindRelayHub`] backing this peer's local op/presence/blob state.
    #[must_use]
    pub fn with_hub(mut self, hub: Arc<BlindRelayHub>) -> Self {
        self.hub = Some(hub);
        self
    }

    /// Restricts incoming LAN handshakes to an explicit allow-list of peer `Ed25519` keys.
    ///
    /// [`Self::start`] fails closed unless at least one peer key is allow-listed (or
    /// [`Self::allow_any_peer_insecure`] is explicitly enabled).
    #[must_use]
    pub fn allow_peer(mut self, peer_key: VerifyingKey) -> Self {
        self.allowed_peers.insert(*peer_key.as_bytes());
        self
    }

    /// Explicitly opts into accepting any LAN peer matching `(OpusId, OctaveId)` without pinning
    /// peer keys (intended strictly for initial pairing or local development).
    #[must_use]
    pub const fn allow_any_peer_insecure(mut self, allow: bool) -> Self {
        self.allow_any_peer = allow;
        self
    }

    /// Caps the maximum number of concurrent peer connections (defaults to `64`).
    #[must_use]
    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.max_connections = max.max(1);
        self
    }

    /// Configures per-socket read/write timeouts (defaults to 5 seconds).
    #[must_use]
    pub const fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    /// Starts the background LAN listener thread and returns a running [`LanPeerNode`].
    pub fn start(self) -> Result<LanPeerNode, CadenceError> {
        if self.allowed_peers.is_empty() && !self.allow_any_peer {
            return Err(CadenceError::Transport(
                "LanPeerNode requires at least one allow_peer(...) key (or explicit allow_any_peer_insecure(true))"
                    .to_owned(),
            ));
        }
        let listener = TcpListener::bind(&self.bind_addr)
            .map_err(|e| CadenceError::Transport(format!("LanPeerNode bind failed: {e}")))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| CadenceError::Transport(e.to_string()))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| CadenceError::Transport(format!("local_addr failed: {e}")))?;
        let hub = self.hub.unwrap_or_else(|| Arc::new(BlindRelayHub::new()));
        let verifying_key = self.identity.verifying_key();
        let identity = Arc::new(self.identity);
        let allowed = Arc::new(self.allowed_peers);
        let allow_any = self.allow_any_peer;
        let max_conns = self.max_connections;
        let active_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let prologue = Arc::new(build_lan_prologue(self.opus_id, self.octave_id));
        let shutdown = Arc::new(AtomicBool::new(false));
        let timeout = self.io_timeout;

        let thread_hub = Arc::clone(&hub);
        let thread_shutdown = Arc::clone(&shutdown);
        let accept_thread = thread::spawn(move || {
            // Shutdown must work even when the OS denies loopback connections.
            while !thread_shutdown.load(Ordering::Acquire) {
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
                if thread_shutdown.load(Ordering::Acquire) {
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
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                let conn_hub = Arc::clone(&thread_hub);
                let conn_id = Arc::clone(&identity);
                let conn_allowed = Arc::clone(&allowed);
                let conn_prologue = Arc::clone(&prologue);
                let conn_counter = Arc::clone(&active_conns);
                thread::spawn(move || {
                    struct ConnGuard(Arc<std::sync::atomic::AtomicUsize>);
                    impl Drop for ConnGuard {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    let _guard = ConnGuard(conn_counter);
                    let _ = handle_lan_peer_connection(
                        stream,
                        &conn_hub,
                        &conn_id,
                        &conn_prologue,
                        &conn_allowed,
                        allow_any,
                    );
                });
            }
        });

        Ok(LanPeerNode {
            local_addr,
            verifying_key,
            hub,
            shutdown,
            accept_thread: Some(accept_thread),
        })
    }
}

fn handle_lan_peer_connection(
    mut stream: TcpStream,
    hub: &BlindRelayHub,
    identity: &SigningKeyPair,
    prologue: &[u8],
    allowed_peers: &BTreeSet<[u8; 32]>,
    allow_any_peer: bool,
) -> Result<(), CadenceError> {
    let Some(msg1) = read_length_prefixed_limited(&mut stream, MAX_HANDSHAKE_FRAME_LEN)? else {
        return Ok(());
    };
    let (responder, msg2) = ChannelResponder::accept(identity, prologue, &msg1, None)?;
    write_length_prefixed(&mut stream, &msg2)?;
    let Some(msg3) = read_length_prefixed_limited(&mut stream, MAX_HANDSHAKE_FRAME_LEN)? else {
        return Ok(());
    };
    let mut session = responder.finish(&msg3)?;
    if !allow_any_peer && !allowed_peers.contains(session.peer_verifying_key().as_bytes()) {
        return Err(CadenceError::Transport(
            "LAN peer identity not in allow-list".to_owned(),
        ));
    }

    while let Some(enc_req) = read_length_prefixed(&mut stream)? {
        let plain_req = session.open_frame(&enc_req)?;
        let req = SyncWireRequest::decode(&plain_req)?;
        let resp = dispatch_sync_request(hub, &req);
        let plain_resp = resp.encode()?;
        let enc_resp = session.seal_frame(&plain_resp)?;
        write_length_prefixed(&mut stream, &enc_resp)?;
    }
    Ok(())
}

/// Running local LAN peer sync server accepting direct mutually-authenticated P2P sync connections.
pub struct LanPeerNode {
    local_addr: SocketAddr,
    verifying_key: VerifyingKey,
    hub: Arc<BlindRelayHub>,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl LanPeerNode {
    /// Creates a fluent [`LanPeerNodeBuilder`] scoped to `(opus_id, octave_id)`.
    pub fn builder(
        opus_id: OpusId,
        octave_id: OctaveId,
        identity: SigningKeyPair,
    ) -> LanPeerNodeBuilder {
        LanPeerNodeBuilder {
            opus_id,
            octave_id,
            identity,
            bind_addr: "127.0.0.1:0".to_owned(),
            hub: None,
            allowed_peers: BTreeSet::new(),
            allow_any_peer: false,
            max_connections: DEFAULT_MAX_LAN_CONNECTIONS,
            io_timeout: Duration::from_secs(5),
        }
    }

    /// Returns the bound TCP address for direct sync or blinded beacon advertisements.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns this peer node's `Ed25519` public identity key.
    pub const fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    /// Returns a handle to the underlying blind hub so local [`crate::CadenceEngine`] instances
    /// can sync against the same peer state.
    pub fn hub(&self) -> Arc<BlindRelayHub> {
        Arc::clone(&self.hub)
    }

    /// Gracefully stops the listener thread.
    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.accept_thread.take() {
            handle.thread().unpark();
            let _ = handle.join();
        }
    }
}

impl Drop for LanPeerNode {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Fluent builder for [`LanPeerTransport`] (client-side direct LAN P2P [`SyncTransport`]).
pub struct LanPeerTransportBuilder {
    opus_id: OpusId,
    octave_id: OctaveId,
    identity: SigningKeyPair,
    peer_addr: Option<SocketAddr>,
    expected_peer: Option<VerifyingKey>,
    io_timeout: Duration,
}

impl LanPeerTransportBuilder {
    /// Sets the discovered or configured TCP address of the target LAN peer.
    #[must_use]
    pub const fn connect_to(mut self, addr: SocketAddr) -> Self {
        self.peer_addr = Some(addr);
        self
    }

    /// Pins the expected remote peer's `Ed25519` identity key during the Noise handshake.
    #[must_use]
    pub const fn expect_peer(mut self, key: VerifyingKey) -> Self {
        self.expected_peer = Some(key);
        self
    }

    /// Configures TCP connect/read/write timeouts (defaults to 5 seconds).
    #[must_use]
    pub const fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    /// Connects to the peer, completes the mutual `Fermata` Noise handshake, and returns a live
    /// [`LanPeerTransport`] ready to plug into [`crate::CadenceEngine`].
    pub fn connect(self) -> Result<LanPeerTransport, CadenceError> {
        let addr = self
            .peer_addr
            .ok_or_else(|| CadenceError::Transport("peer_addr not configured".to_owned()))?;
        let mut stream = TcpStream::connect_timeout(&addr, self.io_timeout)
            .map_err(|e| CadenceError::Transport(format!("LAN peer connect failed: {e}")))?;
        let _ = stream.set_read_timeout(Some(self.io_timeout));
        let _ = stream.set_write_timeout(Some(self.io_timeout));

        let prologue = build_lan_prologue(self.opus_id, self.octave_id);
        let (init, msg1) = ChannelInitiator::start(self.identity, &prologue, self.expected_peer)?;
        write_length_prefixed(&mut stream, &msg1)?;
        let msg2 = read_length_prefixed_limited(&mut stream, MAX_HANDSHAKE_FRAME_LEN)?
            .ok_or_else(|| CadenceError::Transport("peer closed during handshake".to_owned()))?;
        let (msg3, session) = init.finish(&msg2)?;
        write_length_prefixed(&mut stream, &msg3)?;

        Ok(LanPeerTransport {
            peer_key: session.peer_verifying_key(),
            conn: Mutex::new(LanConn { stream, session }),
        })
    }
}

struct LanConn {
    stream: TcpStream,
    session: TransportSession,
}

/// Direct mutually-authenticated LAN peer-to-peer [`SyncTransport`] requiring zero broker.
pub struct LanPeerTransport {
    peer_key: VerifyingKey,
    conn: Mutex<LanConn>,
}

impl LanPeerTransport {
    /// Creates a fluent [`LanPeerTransportBuilder`] scoped to `(opus_id, octave_id)`.
    pub const fn builder(
        opus_id: OpusId,
        octave_id: OctaveId,
        identity: SigningKeyPair,
    ) -> LanPeerTransportBuilder {
        LanPeerTransportBuilder {
            opus_id,
            octave_id,
            identity,
            peer_addr: None,
            expected_peer: None,
            io_timeout: Duration::from_secs(5),
        }
    }

    /// Returns the authenticated `Ed25519` public key of the connected LAN peer.
    pub const fn peer_verifying_key(&self) -> VerifyingKey {
        self.peer_key
    }

    fn rpc(&self, req: &SyncWireRequest) -> Result<SyncWireResponse, CadenceError> {
        let plain_req = req.encode()?;
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| CadenceError::Transport("LAN connection lock poisoned".to_owned()))?;
        let enc_req = guard.session.seal_frame(&plain_req)?;
        write_length_prefixed(&mut guard.stream, &enc_req)?;
        let enc_resp = read_length_prefixed(&mut guard.stream)?.ok_or_else(|| {
            CadenceError::Transport("LAN peer closed connection unexpectedly".to_owned())
        })?;
        let plain_resp = guard.session.open_frame(&enc_resp)?;
        drop(guard);
        let resp = SyncWireResponse::decode(&plain_resp)?;
        if let SyncWireResponse::Error { message } = resp {
            return Err(CadenceError::Transport(message));
        }
        Ok(resp)
    }
}

impl SyncTransport for LanPeerTransport {
    fn push_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        ops: &[EncryptedOpEnvelope],
    ) -> Result<Vec<(OpId, u64)>, CadenceError> {
        match self.rpc(&SyncWireRequest::PushOps {
            opus_id,
            octave_id,
            ops: ops.to_vec(),
        })? {
            SyncWireResponse::PushOpsAck { acks } => Ok(acks),
            _ => Err(CadenceError::Transport(
                "unexpected RPC response".to_owned(),
            )),
        }
    }

    fn pull_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        since_seq: u64,
        limit: usize,
    ) -> Result<Vec<EncryptedOpEnvelope>, CadenceError> {
        let limit_u32 = u32::try_from(limit).unwrap_or(u32::MAX);
        match self.rpc(&SyncWireRequest::PullOps {
            opus_id,
            octave_id,
            since_seq,
            limit: limit_u32,
        })? {
            SyncWireResponse::PullOpsData { ops } => Ok(ops),
            _ => Err(CadenceError::Transport(
                "unexpected RPC response".to_owned(),
            )),
        }
    }

    fn broadcast_presence(&self, frame: &EncryptedPresenceFrame) -> Result<(), CadenceError> {
        match self.rpc(&SyncWireRequest::BroadcastPresence {
            frame: frame.clone(),
        })? {
            SyncWireResponse::OkEmpty => Ok(()),
            _ => Err(CadenceError::Transport(
                "unexpected RPC response".to_owned(),
            )),
        }
    }

    fn poll_presence(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        receiver_device_id: DeviceId,
    ) -> Result<Vec<EncryptedPresenceFrame>, CadenceError> {
        match self.rpc(&SyncWireRequest::PollPresence {
            opus_id,
            octave_id,
            receiver_device_id,
        })? {
            SyncWireResponse::PollPresenceData { frames } => Ok(frames),
            _ => Err(CadenceError::Transport(
                "unexpected RPC response".to_owned(),
            )),
        }
    }

    fn put_blob_chunk(&self, chunk: &EncryptedBlobChunk) -> Result<(), CadenceError> {
        match self.rpc(&SyncWireRequest::PutBlobChunk {
            chunk: chunk.clone(),
        })? {
            SyncWireResponse::OkEmpty => Ok(()),
            _ => Err(CadenceError::Transport(
                "unexpected RPC response".to_owned(),
            )),
        }
    }

    fn fetch_blob_chunk(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        chunk_hash: &[u8; 32],
    ) -> Result<Option<EncryptedBlobChunk>, CadenceError> {
        match self.rpc(&SyncWireRequest::FetchBlobChunk {
            opus_id,
            octave_id,
            chunk_hash: *chunk_hash,
        })? {
            SyncWireResponse::BlobChunkData { chunk } => Ok(chunk),
            _ => Err(CadenceError::Transport(
                "unexpected RPC response".to_owned(),
            )),
        }
    }

    fn purge_record_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        record_id: RecordId,
        keep_op_id: OpId,
    ) -> Result<usize, CadenceError> {
        match self.rpc(&SyncWireRequest::PurgeRecordOps {
            opus_id,
            octave_id,
            record_id,
            keep_op_id,
        })? {
            SyncWireResponse::PurgeRecordOpsAck { purged } => {
                Ok(usize::try_from(purged).unwrap_or(usize::MAX))
            }
            _ => Err(CadenceError::Transport(
                "unexpected RPC response".to_owned(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blinded_beacon_rotates_hides_port_and_rejects_foreign_opus() -> Result<(), CadenceError> {
        let opus_a = OpusId::from_bytes([1u8; 16]);
        let opus_b = OpusId::from_bytes([2u8; 16]);
        let octave = OctaveId::from_bytes([9u8; 16]);

        let key_a = DiscoveryKey::derive(opus_a, octave, b"family-shared-secret");
        let key_b = DiscoveryKey::derive(opus_b, octave, b"family-shared-secret");

        let pkt1 = DiscoveryBeacon::seal(&key_a, 1_000, 7443)?;
        let pkt2 = DiscoveryBeacon::seal(&key_a, 1_000, 7443)?;
        // Randomized salt ensures rotating/non-linkable beacons on the wire.
        assert_ne!(pkt1, pkt2);
        // Same-Opus device recovers exact TCP port within clock skew window.
        assert_eq!(
            DiscoveryBeacon::verify_and_extract_port(&pkt1, &key_a, 1_000, 1),
            Some(7443)
        );
        assert_eq!(
            DiscoveryBeacon::verify_and_extract_port(&pkt1, &key_a, 1_001, 1),
            Some(7443)
        );
        // Stale beacon outside skew window is rejected.
        assert_eq!(
            DiscoveryBeacon::verify_and_extract_port(&pkt1, &key_a, 1_005, 1),
            None
        );
        // Foreign Opus key cannot verify or read port.
        assert_eq!(
            DiscoveryBeacon::verify_and_extract_port(&pkt1, &key_b, 1_000, 1),
            None
        );
        Ok(())
    }
}
