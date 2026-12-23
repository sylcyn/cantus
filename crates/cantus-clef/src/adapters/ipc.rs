//! Mode 2 Local Identity Broker (`LocalIdentityBroker`) and cross-process OS IPC daemon
//! (`LocalIpcServer` / `LocalIpcClient`) for offline multi-app account sharing on one workstation.
//!
//! Holds the unlocked [`UserMasterKey`] strictly inside the broker's locked memory and hands
//! individual applications (e.g., `"todo"`, `"contacts"`) only:
//! 1. Their offline-verifiable signed [`IdentityToken`].
//! 2. An isolated [`AppKey`] derived strictly for `(opus_id, octave_id, app_id)`.
//!
//! ## Transport & Per-App Isolation
//! * **Unix**: Listens on a Unix Domain Socket restricted strictly to mode `0600` (errors fail
//!   closed), with atomic `0600` descriptor files.
//! * **Windows**: Listens on a local Named Pipe (`\\.\pipe\cantus-clef-<hex>`) created with
//!   `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, and a Protected Owner-Only
//!   SID DACL (`D:P(A;;GA;;;<USER_SID>)`), layered with a pinned `Ed25519`
//!   `cantus-fermata::channel` Noise session, per-app 256-bit bearer tokens, and atomic
//!   owner-only NTFS DACL descriptor files.
//! * **Per-app least privilege & OS trust boundary**: Each application receives its own
//!   [`IpcTokenScope::App`] descriptor from [`LocalIpcServer::issue_app_descriptor`] and can ONLY
//!   request keys for its bound `app_id`. Only the privileged [`IpcTokenScope::Controller`]
//!   descriptor may invoke [`LocalIpcClient::lock`].
//!   **Important OS trust boundary**: OS file permissions (`0600` on Unix, owner-only NTFS DACL
//!   and pipe DACL on Windows) enforce isolation strictly across **different OS user accounts**.
//!   Unsandboxed processes running under the **same** OS user account share a single OS security
//!   boundary and can read descriptor files owned by that user (including the controller
//!   descriptor); deploy OS sandboxes (e.g., Windows `AppContainers`, macOS App Sandbox, Linux
//!   containers/namespaces, or dedicated service accounts) or keep descriptors in-memory across
//!   inherited IPC channels when stronger same-user process isolation is required.
//! * **Server-side wall clock**: Token expiration is always evaluated against the daemon's own
//!   clock (never a client-supplied timestamp).

#[cfg(not(target_arch = "wasm32"))]
use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{Read, Write};
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Arc, Mutex, RwLock};
#[cfg(not(target_arch = "wasm32"))]
use std::thread::{self, JoinHandle};
#[cfg(not(target_arch = "wasm32"))]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cantus_fermata::{AppKey, UserMasterKey, VerifyingKey};
#[cfg(not(target_arch = "wasm32"))]
use cantus_fermata::{
    ChannelInitiator, ChannelResponder, KeyId, SigningKeyPair, TransportSession, random_array,
};
#[cfg(not(target_arch = "wasm32"))]
use cantus_tonic::codec::{WireDecoder, WireEncoder};
#[cfg(not(target_arch = "wasm32"))]
use cantus_tonic::secret::{ct_eq, zeroize_slice};
#[cfg(not(target_arch = "wasm32"))]
use cantus_tonic::{OctaveId, OpusId, SecretBytes};

use crate::domain::token::IdentityToken;
use crate::error::ClefError;

/// Scoped session credentials handed to one application by [`LocalIdentityBroker`].
pub struct AppSessionGrant {
    /// Offline-verifiable signed token proving user identity and group membership.
    pub token: IdentityToken,
    /// Cryptographically isolated key scoped strictly to this application and `Octave`.
    pub app_key: AppKey,
}

/// Mode 2 Local Identity Vault Broker shared across multiple apps on a single device.
///
/// The raw [`UserMasterKey`] is never exposed to calling applications and is wiped on [`Self::lock`].
pub struct LocalIdentityBroker {
    authority_vk: VerifyingKey,
    unlocked: Option<UnlockedVault>,
}

struct UnlockedVault {
    token: IdentityToken,
    master_key: UserMasterKey,
}

impl LocalIdentityBroker {
    /// Creates a new locked broker trusting tokens signed by `authority_vk`.
    pub const fn new(authority_vk: VerifyingKey) -> Self {
        Self {
            authority_vk,
            unlocked: None,
        }
    }

    /// Returns the cached `Opus` authority verifying key used by apps for offline verification.
    pub const fn authority_verifying_key(&self) -> VerifyingKey {
        self.authority_vk
    }

    /// Unlocks the local broker after successful authentication and offline token verification.
    pub fn unlock(
        &mut self,
        token: IdentityToken,
        master_key: UserMasterKey,
        now_ms: u64,
    ) -> Result<(), ClefError> {
        token.verify(&self.authority_vk, now_ms)?;
        self.unlocked = Some(UnlockedVault { token, master_key });
        Ok(())
    }

    /// Returns `true` if a user session is currently unlocked in memory.
    pub const fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    /// Locks the broker and drops (zeroizes) the in-memory [`UserMasterKey`].
    pub fn lock(&mut self) {
        self.unlocked = None;
    }

    /// Issues an isolated [`AppSessionGrant`] for `app_id` (e.g., `"todo"` or `"contacts"`).
    ///
    /// Re-verifies token expiration locally so expired sessions are never handed to apps offline.
    pub fn request_app_session(
        &self,
        app_id: &str,
        now_ms: u64,
    ) -> Result<AppSessionGrant, ClefError> {
        let vault = self.unlocked.as_ref().ok_or(ClefError::Unauthorized)?;
        vault.token.verify(&self.authority_vk, now_ms)?;

        let app_key = vault.master_key.derive_app_key(
            vault.token.claims.opus_id,
            vault.token.claims.octave_id,
            app_id,
        )?;

        Ok(AppSessionGrant {
            token: vault.token.clone(),
            app_key,
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
const IPC_MAGIC: &[u8; 4] = b"CLIC";
#[cfg(not(target_arch = "wasm32"))]
const IPC_VERSION: u8 = 2;
#[cfg(not(target_arch = "wasm32"))]
const IPC_PROLOGUE: &[u8] = b"cantus.clef.local-ipc.v2";
#[cfg(not(target_arch = "wasm32"))]
const MAX_IPC_FRAME_LEN: usize = 1024 * 1024;
#[cfg(not(target_arch = "wasm32"))]
const DEFAULT_MAX_IPC_CONNECTIONS: usize = 64;

#[cfg(not(target_arch = "wasm32"))]
const SCOPE_CONTROLLER: u8 = 0x00;
#[cfg(not(target_arch = "wasm32"))]
const SCOPE_APP: u8 = 0x01;

#[cfg(not(target_arch = "wasm32"))]
const IPC_REQ_STATUS: u8 = 0x01;
#[cfg(not(target_arch = "wasm32"))]
const IPC_REQ_APP_SESSION: u8 = 0x02;
#[cfg(not(target_arch = "wasm32"))]
const IPC_REQ_LOCK: u8 = 0x03;

#[cfg(not(target_arch = "wasm32"))]
const IPC_RESP_STATUS: u8 = 0x81;
#[cfg(not(target_arch = "wasm32"))]
const IPC_RESP_APP_SESSION: u8 = 0x82;
#[cfg(not(target_arch = "wasm32"))]
const IPC_RESP_OK: u8 = 0x83;
#[cfg(not(target_arch = "wasm32"))]
const IPC_RESP_ERR: u8 = 0xff;

/// Privilege scope bound to a Mode 2 [`LocalIpcDescriptor`] bearer token.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcTokenScope {
    /// Privileged vault controller (authorized to query status and invoke `lock()`).
    Controller,
    /// Strictly isolated application scope (authorized ONLY to request `AppSessionGrant` for
    /// this exact `app_id` and query status; cannot access sibling apps or invoke `lock()`).
    App(String),
}

/// Local endpoint descriptor persisted for sibling OS processes on the same workstation.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, PartialEq, Eq)]
pub struct LocalIpcDescriptor {
    /// Platform-native endpoint string (`127.0.0.1:<port>` on Windows; Unix socket path on Unix).
    pub endpoint: String,
    /// Local daemon's `Ed25519` public key pinned during the `cantus-fermata::channel` handshake.
    pub server_verifying_key: VerifyingKey,
    /// Random 256-bit local session token verified in constant time on every request.
    pub session_token: [u8; 32],
    /// Privilege scope bound to `session_token` (`Controller` vs single `App(app_id)`).
    pub scope: IpcTokenScope,
}

// The session token is a bearer credential, so it must never reach a log line.
#[cfg(not(target_arch = "wasm32"))]
impl std::fmt::Debug for LocalIpcDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalIpcDescriptor")
            .field("endpoint", &self.endpoint)
            .field("server_verifying_key", &self.server_verifying_key)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl LocalIpcDescriptor {
    /// Encodes the descriptor into canonical binary bytes (`CLIC` v2).
    pub fn to_bytes(&self) -> Result<Vec<u8>, ClefError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(IPC_MAGIC)?;
        enc.write_u8(IPC_VERSION);
        enc.write_str(&self.endpoint)?;
        enc.write_bytes(self.server_verifying_key.as_bytes())?;
        enc.write_bytes(&self.session_token)?;
        match &self.scope {
            IpcTokenScope::Controller => enc.write_u8(SCOPE_CONTROLLER),
            IpcTokenScope::App(app_id) => {
                enc.write_u8(SCOPE_APP);
                enc.write_str(app_id)?;
            }
        }
        Ok(enc.finish())
    }

    /// Decodes a [`LocalIpcDescriptor`] from canonical binary bytes (`CLIC` v2).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ClefError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_bytes()? != IPC_MAGIC || dec.read_u8()? != IPC_VERSION {
            return Err(ClefError::Storage("invalid IPC descriptor".to_owned()));
        }
        let endpoint = dec.read_str()?.to_owned();
        let vk: [u8; 32] = dec
            .read_bytes()?
            .try_into()
            .map_err(|_| ClefError::Storage("invalid IPC server key".to_owned()))?;
        let token: [u8; 32] = dec
            .read_bytes()?
            .try_into()
            .map_err(|_| ClefError::Storage("invalid IPC token".to_owned()))?;
        let scope = match dec.read_u8()? {
            SCOPE_CONTROLLER => IpcTokenScope::Controller,
            SCOPE_APP => {
                let app_id = dec.read_str()?.to_owned();
                if app_id.is_empty() {
                    return Err(ClefError::Storage("empty IPC app scope".to_owned()));
                }
                IpcTokenScope::App(app_id)
            }
            _ => return Err(ClefError::Storage("invalid IPC scope tag".to_owned())),
        };
        dec.finish()?;
        Ok(Self {
            endpoint,
            server_verifying_key: VerifyingKey::from_bytes(vk),
            session_token: token,
            scope,
        })
    }

    /// Persists this descriptor to `path`, enforcing atomic owner-only OS permissions
    /// (`0600` on Unix; Protected Owner-Only NTFS SID DACL on Windows).
    pub fn write_restricted(&self, path: &Path) -> Result<(), ClefError> {
        let mut bytes = self.to_bytes()?;
        let write_res = cantus_tonic::os_security::write_owner_only_file(path, &bytes)
            .map_err(|e| ClefError::Storage(format!("write IPC descriptor failed: {e}")));
        zeroize_slice(&mut bytes);
        write_res
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn system_wall_clock_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(not(target_arch = "wasm32"))]
type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Fluent builder for [`LocalIpcServer`] (Mode 2 cross-process local vault daemon).
#[cfg(not(target_arch = "wasm32"))]
pub struct LocalIpcServerBuilder {
    broker: Arc<RwLock<LocalIdentityBroker>>,
    descriptor_path: Option<PathBuf>,
    #[cfg(unix)]
    unix_socket_path: Option<PathBuf>,
    #[cfg(windows)]
    windows_pipe_name: Option<String>,
    io_timeout: Duration,
    max_connections: usize,
    allow_controller_app_grants: bool,
    clock: ClockFn,
}

#[cfg(not(target_arch = "wasm32"))]
impl LocalIpcServerBuilder {
    /// Writes the controller [`LocalIpcDescriptor`] file at `path` with owner-only OS permissions.
    #[must_use]
    pub fn with_descriptor_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.descriptor_path = Some(path.into());
        self
    }

    /// Sets the Unix Domain Socket path on Unix platforms.
    #[cfg(unix)]
    #[must_use]
    pub fn with_unix_socket(mut self, path: impl Into<PathBuf>) -> Self {
        self.unix_socket_path = Some(path.into());
        self
    }

    /// Sets an explicit local Windows Named Pipe path (`\\.\pipe\<name>`) on Windows platforms.
    #[cfg(windows)]
    #[must_use]
    pub fn with_windows_pipe_name(mut self, pipe_name: impl Into<String>) -> Self {
        self.windows_pipe_name = Some(pipe_name.into());
        self
    }

    /// Configures per-connection read/write timeouts (defaults to 5 seconds).
    #[must_use]
    pub const fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    /// Configures maximum concurrent IPC connections (defaults to `64`).
    #[must_use]
    pub const fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.max_connections = if max_connections == 0 {
            1
        } else {
            max_connections
        };
        self
    }

    /// Overrides the server-side wall clock used to evaluate `IdentityToken` expiry (defaults to
    /// `SystemTime::now()`). Primarily intended for deterministic tests.
    #[must_use]
    pub fn with_clock<F>(mut self, clock: F) -> Self
    where
        F: Fn() -> u64 + Send + Sync + 'static,
    {
        self.clock = Arc::new(clock);
        self
    }

    /// Explicitly permits the [`IpcTokenScope::Controller`] token to request app session grants
    /// directly (`false` by default — callers should issue per-app tokens via
    /// [`LocalIpcServer::issue_app_descriptor`]).
    #[must_use]
    pub const fn allow_controller_app_grants(mut self, allow: bool) -> Self {
        self.allow_controller_app_grants = allow;
        self
    }

    /// Starts the Mode 2 local OS IPC listener thread and returns a running [`LocalIpcServer`].
    pub fn start(self) -> Result<LocalIpcServer, ClefError> {
        let server_identity = SigningKeyPair::generate()?;
        let server_vk = server_identity.verifying_key();
        let controller_token = random_array::<32>()?;
        let app_tokens = Arc::new(RwLock::new(BTreeMap::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let state = Arc::new(IpcSharedState {
            broker: Arc::clone(&self.broker),
            server_identity,
            controller_token,
            app_tokens: Arc::clone(&app_tokens),
            allow_controller_app_grants: self.allow_controller_app_grants,
            clock: self.clock,
            io_timeout: self.io_timeout,
            max_connections: self.max_connections,
        });

        #[cfg(windows)]
        let (endpoint, accept_thread, win_shutdown) =
            spawn_platform_ipc_listener(&state, Arc::clone(&shutdown), self.windows_pipe_name)?;
        #[cfg(unix)]
        let (endpoint, accept_thread) =
            spawn_platform_ipc_listener(&state, Arc::clone(&shutdown), self.unix_socket_path)?;

        let descriptor = LocalIpcDescriptor {
            endpoint,
            server_verifying_key: server_vk,
            session_token: controller_token,
            scope: IpcTokenScope::Controller,
        };
        if let Some(ref desc_path) = self.descriptor_path {
            descriptor.write_restricted(desc_path)?;
        }

        Ok(LocalIpcServer {
            descriptor,
            descriptor_path: self.descriptor_path,
            app_tokens,
            broker: self.broker,
            shutdown,
            #[cfg(windows)]
            win_shutdown,
            accept_thread: Some(accept_thread),
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct IpcSharedState {
    broker: Arc<RwLock<LocalIdentityBroker>>,
    server_identity: SigningKeyPair,
    controller_token: [u8; 32],
    app_tokens: Arc<RwLock<BTreeMap<String, [u8; 32]>>>,
    allow_controller_app_grants: bool,
    clock: ClockFn,
    io_timeout: Duration,
    max_connections: usize,
}

#[cfg(not(target_arch = "wasm32"))]
impl IpcSharedState {
    fn authenticate_token(&self, presented: &[u8; 32]) -> Result<IpcTokenScope, ClefError> {
        let is_controller = ct_eq(presented, &self.controller_token);
        let guard = self
            .app_tokens
            .read()
            .map_err(|_| ClefError::Storage("IPC app token registry poisoned".to_owned()))?;
        let mut matched_app: Option<String> = None;
        for (app_id, expected) in guard.iter() {
            if ct_eq(presented, expected) {
                matched_app = Some(app_id.clone());
            }
        }
        drop(guard);

        if is_controller {
            Ok(IpcTokenScope::Controller)
        } else if let Some(app_id) = matched_app {
            Ok(IpcTokenScope::App(app_id))
        } else {
            Err(ClefError::Unauthorized)
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct IpcConnGuard(Arc<AtomicUsize>);

#[cfg(not(target_arch = "wasm32"))]
impl Drop for IpcConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(windows)]
fn spawn_platform_ipc_listener(
    state: &Arc<IpcSharedState>,
    shutdown: Arc<AtomicBool>,
    windows_pipe_name: Option<String>,
) -> Result<
    (
        String,
        JoinHandle<()>,
        Arc<crate::adapters::win_pipe::WinPipeShutdown>,
    ),
    ClefError,
> {
    use crate::adapters::win_pipe::WinPipeListener;

    let pipe_name = if let Some(name) = windows_pipe_name {
        name
    } else {
        let rand_bytes = random_array::<16>()?;
        let suffix = cantus_tonic::RecordId::from_bytes(rand_bytes);
        format!(r"\\.\pipe\cantus-clef-{suffix}")
    };

    let (mut listener, win_shutdown) = WinPipeListener::bind(pipe_name)
        .map_err(|e| ClefError::Storage(format!("Windows Named Pipe bind failed: {e}")))?;
    let endpoint = listener.pipe_name().to_owned();
    let loop_state = Arc::clone(state);
    let active = Arc::new(AtomicUsize::new(0));
    let handle = thread::spawn(move || {
        while !shutdown.load(Ordering::Acquire) {
            let stream = match listener.accept(loop_state.io_timeout) {
                Ok(Some(s)) => s,
                Ok(None) => break,
                Err(_) => {
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    continue;
                }
            };
            if active.fetch_add(1, Ordering::AcqRel) >= loop_state.max_connections {
                active.fetch_sub(1, Ordering::AcqRel);
                drop(stream);
                continue;
            }
            let conn_state = Arc::clone(&loop_state);
            let counter = Arc::clone(&active);
            thread::spawn(move || {
                let _guard = IpcConnGuard(counter);
                let _ = handle_ipc_stream(stream, &conn_state);
            });
        }
    });
    Ok((endpoint, handle, win_shutdown))
}

#[cfg(unix)]
fn spawn_platform_ipc_listener(
    state: &Arc<IpcSharedState>,
    shutdown: Arc<AtomicBool>,
    unix_socket_path: Option<PathBuf>,
) -> Result<(String, JoinHandle<()>), ClefError> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let path = match unix_socket_path {
        Some(p) => p,
        None => {
            let suffix = u64::from_be_bytes(random_array::<8>()?);
            std::env::temp_dir().join(format!("cantus_clef_ipc_{suffix:016x}.sock"))
        }
    };
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path)
        .map_err(|e| ClefError::Storage(format!("Unix IPC bind failed: {e}")))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
        let _ = std::fs::remove_file(&path);
        ClefError::Storage(format!(
            "failed to restrict Unix IPC socket permissions to 0600: {e}"
        ))
    })?;
    let endpoint = path.to_string_lossy().into_owned();
    let loop_state = Arc::clone(state);
    let active = Arc::new(AtomicUsize::new(0));
    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            let Ok(stream) = incoming else {
                continue;
            };
            if active.fetch_add(1, Ordering::AcqRel) >= loop_state.max_connections {
                active.fetch_sub(1, Ordering::AcqRel);
                drop(stream);
                continue;
            }
            let _ = stream.set_read_timeout(Some(loop_state.io_timeout));
            let _ = stream.set_write_timeout(Some(loop_state.io_timeout));
            let conn_state = Arc::clone(&loop_state);
            let counter = Arc::clone(&active);
            thread::spawn(move || {
                let _guard = IpcConnGuard(counter);
                let _ = handle_ipc_stream(stream, &conn_state);
            });
        }
    });
    Ok((endpoint, handle))
}

#[cfg(not(target_arch = "wasm32"))]
fn handle_ipc_stream<S: Read + Write>(
    mut stream: S,
    state: &IpcSharedState,
) -> Result<(), ClefError> {
    let Some(msg1) = ipc_read_frame(&mut stream)? else {
        return Ok(());
    };
    let (resp, msg2) = ChannelResponder::accept(&state.server_identity, IPC_PROLOGUE, &msg1, None)?;
    ipc_write_frame(&mut stream, &msg2)?;
    let Some(msg3) = ipc_read_frame(&mut stream)? else {
        return Ok(());
    };
    let mut session = resp.finish(&msg3)?;

    while let Some(enc_req) = ipc_read_frame(&mut stream)? {
        let mut plain_req = session.open_frame(&enc_req)?;
        let mut plain_resp = dispatch_ipc_request(state, &plain_req);
        zeroize_slice(&mut plain_req);
        let enc_resp = session.seal_frame(&plain_resp)?;
        zeroize_slice(&mut plain_resp);
        ipc_write_frame(&mut stream, &enc_resp)?;
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn dispatch_ipc_request(state: &IpcSharedState, req_bytes: &[u8]) -> Vec<u8> {
    match handle_ipc_request_inner(state, req_bytes) {
        Ok(bytes) => bytes,
        Err(err) => {
            let mut enc = WireEncoder::new();
            let _ = enc.write_bytes(IPC_MAGIC);
            enc.write_u8(IPC_VERSION);
            enc.write_u8(IPC_RESP_ERR);
            let _ = enc.write_str(&err.to_string());
            enc.finish()
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn handle_ipc_request_inner(
    state: &IpcSharedState,
    req_bytes: &[u8],
) -> Result<Vec<u8>, ClefError> {
    let mut dec = WireDecoder::new(req_bytes);
    if dec.read_bytes()? != IPC_MAGIC || dec.read_u8()? != IPC_VERSION {
        return Err(ClefError::Unauthorized);
    }
    let token: [u8; 32] = dec
        .read_bytes()?
        .try_into()
        .map_err(|_| ClefError::Unauthorized)?;
    let scope = state.authenticate_token(&token)?;

    let tag = dec.read_u8()?;
    let mut enc = WireEncoder::new();
    enc.write_bytes(IPC_MAGIC)?;
    enc.write_u8(IPC_VERSION);

    match tag {
        IPC_REQ_STATUS => {
            dec.finish()?;
            let guard = state
                .broker
                .read()
                .map_err(|_| ClefError::Storage("IPC broker lock poisoned".to_owned()))?;
            enc.write_u8(IPC_RESP_STATUS);
            enc.write_bool(guard.is_unlocked());
            enc.write_bytes(guard.authority_verifying_key().as_bytes())?;
        }
        IPC_REQ_APP_SESSION => {
            let app_id = dec.read_str()?.to_owned();
            dec.finish()?;
            match &scope {
                IpcTokenScope::App(bound) if bound == &app_id => {}
                IpcTokenScope::Controller if state.allow_controller_app_grants => {}
                _ => return Err(ClefError::Unauthorized),
            }
            let server_now_ms = (state.clock)();
            let guard = state
                .broker
                .read()
                .map_err(|_| ClefError::Storage("IPC broker lock poisoned".to_owned()))?;
            let grant = guard.request_app_session(&app_id, server_now_ms)?;
            enc.write_u8(IPC_RESP_APP_SESSION);
            enc.write_bytes(&grant.token.to_bytes()?)?;
            enc.write_id16(grant.app_key.key_id().as_bytes());
            enc.write_id16(grant.app_key.opus_id().as_bytes());
            enc.write_id16(grant.app_key.octave_id().as_bytes());
            enc.write_bytes(grant.app_key.as_bytes())?;
        }
        IPC_REQ_LOCK => {
            dec.finish()?;
            if scope != IpcTokenScope::Controller {
                return Err(ClefError::Unauthorized);
            }
            let mut guard = state
                .broker
                .write()
                .map_err(|_| ClefError::Storage("IPC broker lock poisoned".to_owned()))?;
            guard.lock();
            enc.write_u8(IPC_RESP_OK);
        }
        _ => return Err(ClefError::Unauthorized),
    }

    Ok(enc.finish())
}

/// Running Mode 2 cross-process local OS IPC daemon hosting a [`LocalIdentityBroker`].
#[cfg(not(target_arch = "wasm32"))]
pub struct LocalIpcServer {
    descriptor: LocalIpcDescriptor,
    descriptor_path: Option<PathBuf>,
    app_tokens: Arc<RwLock<BTreeMap<String, [u8; 32]>>>,
    broker: Arc<RwLock<LocalIdentityBroker>>,
    shutdown: Arc<AtomicBool>,
    #[cfg(windows)]
    win_shutdown: Arc<crate::adapters::win_pipe::WinPipeShutdown>,
    accept_thread: Option<JoinHandle<()>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl LocalIpcServer {
    /// Starts a fluent [`LocalIpcServerBuilder`] around `broker`.
    pub fn builder(broker: LocalIdentityBroker) -> LocalIpcServerBuilder {
        LocalIpcServerBuilder {
            broker: Arc::new(RwLock::new(broker)),
            descriptor_path: None,
            #[cfg(unix)]
            unix_socket_path: None,
            #[cfg(windows)]
            windows_pipe_name: None,
            io_timeout: Duration::from_secs(5),
            max_connections: DEFAULT_MAX_IPC_CONNECTIONS,
            allow_controller_app_grants: false,
            clock: Arc::new(system_wall_clock_ms),
        }
    }

    /// Returns the privileged [`IpcTokenScope::Controller`] descriptor for daemon administration.
    pub const fn controller_descriptor(&self) -> &LocalIpcDescriptor {
        &self.descriptor
    }

    /// Alias for [`Self::controller_descriptor`].
    pub const fn descriptor(&self) -> &LocalIpcDescriptor {
        &self.descriptor
    }

    /// Mints a dedicated 256-bit bearer [`LocalIpcDescriptor`] strictly scoped to `app_id`.
    ///
    /// A client authenticating with this descriptor can ONLY obtain `AppKey`s for `app_id`;
    /// requesting any sibling `app_id` or calling [`LocalIpcClient::lock`] fails with
    /// [`ClefError::Unauthorized`]. Calling this again for the same `app_id` rotates its token.
    pub fn issue_app_descriptor(&self, app_id: &str) -> Result<LocalIpcDescriptor, ClefError> {
        if app_id.is_empty() {
            return Err(ClefError::Unauthorized);
        }
        let token = random_array::<32>()?;
        let mut guard = self
            .app_tokens
            .write()
            .map_err(|_| ClefError::Storage("IPC app token registry poisoned".to_owned()))?;
        if let Some(mut old) = guard.insert(app_id.to_owned(), token) {
            zeroize_slice(&mut old);
        }
        drop(guard);
        Ok(LocalIpcDescriptor {
            endpoint: self.descriptor.endpoint.clone(),
            server_verifying_key: self.descriptor.server_verifying_key,
            session_token: token,
            scope: IpcTokenScope::App(app_id.to_owned()),
        })
    }

    /// Mints a per-app [`LocalIpcDescriptor`] for `app_id` and writes it to `path` (`0600` on Unix).
    pub fn issue_app_descriptor_file(
        &self,
        app_id: &str,
        path: &Path,
    ) -> Result<LocalIpcDescriptor, ClefError> {
        let desc = self.issue_app_descriptor(app_id)?;
        desc.write_restricted(path)?;
        Ok(desc)
    }

    /// Revokes the per-app bearer token for `app_id`, immediately rejecting further IPC requests.
    pub fn revoke_app_token(&self, app_id: &str) -> Result<bool, ClefError> {
        let mut guard = self
            .app_tokens
            .write()
            .map_err(|_| ClefError::Storage("IPC app token registry poisoned".to_owned()))?;
        Ok(guard.remove(app_id).is_some_and(|mut tok| {
            zeroize_slice(&mut tok);
            true
        }))
    }

    /// Returns a shared handle to the underlying [`LocalIdentityBroker`] (for unlocking/locking).
    pub fn broker(&self) -> Arc<RwLock<LocalIdentityBroker>> {
        Arc::clone(&self.broker)
    }

    /// Gracefully stops the IPC daemon and removes any descriptor / Unix socket file.
    pub fn shutdown(&mut self) {
        if !self.shutdown.swap(true, Ordering::AcqRel) {
            #[cfg(windows)]
            {
                self.win_shutdown.signal();
            }
            #[cfg(unix)]
            {
                let _ = std::os::unix::net::UnixStream::connect(&self.descriptor.endpoint);
            }
        }
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        if let Some(ref desc) = self.descriptor_path {
            let _ = std::fs::remove_file(desc);
        }
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&self.descriptor.endpoint);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for LocalIpcServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(windows)]
type PlatformIpcStream = crate::adapters::win_pipe::WinPipeStream;
#[cfg(unix)]
type PlatformIpcStream = std::os::unix::net::UnixStream;

#[cfg(not(target_arch = "wasm32"))]
struct IpcConn {
    stream: PlatformIpcStream,
    session: TransportSession,
}

/// Client used by any local desktop/CLI app (e.g., To-Do, Contacts) to request isolated
/// [`AppSessionGrant`]s from a running [`LocalIpcServer`] across OS process boundaries.
#[cfg(not(target_arch = "wasm32"))]
pub struct LocalIpcClient {
    session_token: [u8; 32],
    conn: Mutex<IpcConn>,
}

#[cfg(not(target_arch = "wasm32"))]
impl LocalIpcClient {
    /// Connects to a running [`LocalIpcServer`] using a [`LocalIpcDescriptor`] read from disk
    /// or passed directly, completing the pinned `cantus-fermata::channel` Noise handshake.
    pub fn connect(descriptor: &LocalIpcDescriptor, timeout: Duration) -> Result<Self, ClefError> {
        #[cfg(windows)]
        let mut stream =
            crate::adapters::win_pipe::WinPipeStream::connect(&descriptor.endpoint, timeout)
                .map_err(|e| {
                    ClefError::Storage(format!("Windows Named Pipe connect failed: {e}"))
                })?;
        #[cfg(unix)]
        let mut stream = {
            let s = std::os::unix::net::UnixStream::connect(&descriptor.endpoint)
                .map_err(|e| ClefError::Storage(format!("Unix IPC connect failed: {e}")))?;
            let _ = s.set_read_timeout(Some(timeout));
            let _ = s.set_write_timeout(Some(timeout));
            s
        };

        let client_id = SigningKeyPair::generate()?;
        let (init, msg1) = ChannelInitiator::start(
            client_id,
            IPC_PROLOGUE,
            Some(descriptor.server_verifying_key),
        )?;
        ipc_write_frame(&mut stream, &msg1)?;
        let msg2 = ipc_read_frame(&mut stream)?
            .ok_or_else(|| ClefError::Storage("IPC server closed during handshake".to_owned()))?;
        let (msg3, session) = init.finish(&msg2)?;
        ipc_write_frame(&mut stream, &msg3)?;

        Ok(Self {
            session_token: descriptor.session_token,
            conn: Mutex::new(IpcConn { stream, session }),
        })
    }

    /// Reads a [`LocalIpcDescriptor`] file written by [`LocalIpcServer`] and connects to it.
    pub fn connect_from_descriptor_file(path: &Path, timeout: Duration) -> Result<Self, ClefError> {
        let mut bytes = std::fs::read(path)
            .map_err(|e| ClefError::Storage(format!("read IPC descriptor failed: {e}")))?;
        let desc = LocalIpcDescriptor::from_bytes(&bytes);
        zeroize_slice(&mut bytes);
        Self::connect(&desc?, timeout)
    }

    fn rpc(
        &self,
        build_payload: impl FnOnce(&mut WireEncoder) -> Result<(), ClefError>,
    ) -> Result<Vec<u8>, ClefError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(IPC_MAGIC)?;
        enc.write_u8(IPC_VERSION);
        enc.write_bytes(&self.session_token)?;
        build_payload(&mut enc)?;
        let mut plain_req = enc.finish();

        let mut guard = self
            .conn
            .lock()
            .map_err(|_| ClefError::Storage("IPC client lock poisoned".to_owned()))?;
        let IpcConn { stream, session } = &mut *guard;
        let enc_req = session.seal_frame(&plain_req)?;
        zeroize_slice(&mut plain_req);
        ipc_write_frame(stream, &enc_req)?;
        let enc_resp = ipc_read_frame(stream)?
            .ok_or_else(|| ClefError::Storage("IPC daemon closed connection".to_owned()))?;
        let plain_resp = session.open_frame(&enc_resp)?;
        drop(guard);
        Ok(plain_resp)
    }

    /// Queries whether the local broker is unlocked and retrieves the cached authority verifying key.
    pub fn status(&self) -> Result<(bool, VerifyingKey), ClefError> {
        let resp = self.rpc(|enc| {
            enc.write_u8(IPC_REQ_STATUS);
            Ok(())
        })?;
        let mut dec = WireDecoder::new(&resp);
        if dec.read_bytes()? != IPC_MAGIC || dec.read_u8()? != IPC_VERSION {
            return Err(ClefError::Unauthorized);
        }
        match dec.read_u8()? {
            IPC_RESP_STATUS => {
                let unlocked = dec.read_bool()?;
                let vk: [u8; 32] = dec
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| ClefError::Storage("invalid vk".to_owned()))?;
                dec.finish()?;
                Ok((unlocked, VerifyingKey::from_bytes(vk)))
            }
            IPC_RESP_ERR => Err(ClefError::Unauthorized),
            _ => Err(ClefError::Storage(
                "unexpected IPC status response".to_owned(),
            )),
        }
    }

    /// Requests an isolated [`AppSessionGrant`] scoped strictly to `app_id` over encrypted local IPC.
    ///
    /// Token expiration is always enforced by the daemon's own server-side clock.
    pub fn request_app_session(&self, app_id: &str) -> Result<AppSessionGrant, ClefError> {
        let mut resp = self.rpc(|enc| {
            enc.write_u8(IPC_REQ_APP_SESSION);
            enc.write_str(app_id)?;
            Ok(())
        })?;
        let parsed = (|| -> Result<AppSessionGrant, ClefError> {
            let mut dec = WireDecoder::new(&resp);
            if dec.read_bytes()? != IPC_MAGIC || dec.read_u8()? != IPC_VERSION {
                return Err(ClefError::Unauthorized);
            }
            match dec.read_u8()? {
                IPC_RESP_APP_SESSION => {
                    let token = IdentityToken::from_bytes(dec.read_bytes()?)?;
                    let key_id = KeyId::from_bytes(dec.read_id16()?);
                    let opus_id = OpusId::from_bytes(dec.read_id16()?);
                    let octave_id = OctaveId::from_bytes(dec.read_id16()?);
                    let raw_key = SecretBytes::from_vec(dec.read_bytes()?.to_vec());
                    dec.finish()?;
                    let app_key = AppKey::from_bytes(key_id, opus_id, octave_id, raw_key)?;
                    Ok(AppSessionGrant { token, app_key })
                }
                IPC_RESP_ERR => Err(ClefError::Unauthorized),
                _ => Err(ClefError::Storage(
                    "unexpected IPC grant response".to_owned(),
                )),
            }
        })();
        zeroize_slice(&mut resp);
        parsed
    }

    /// Locks the local broker immediately, wiping its in-memory `UserMasterKey`.
    ///
    /// Requires a [`IpcTokenScope::Controller`] descriptor; per-app tokens are rejected.
    pub fn lock(&self) -> Result<(), ClefError> {
        let resp = self.rpc(|enc| {
            enc.write_u8(IPC_REQ_LOCK);
            Ok(())
        })?;
        let mut dec = WireDecoder::new(&resp);
        if dec.read_bytes()? != IPC_MAGIC || dec.read_u8()? != IPC_VERSION {
            return Err(ClefError::Unauthorized);
        }
        match dec.read_u8()? {
            IPC_RESP_OK => {
                dec.finish()?;
                Ok(())
            }
            _ => Err(ClefError::Unauthorized),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn ipc_write_frame<W: Write>(w: &mut W, payload: &[u8]) -> Result<(), ClefError> {
    if payload.len() > MAX_IPC_FRAME_LEN {
        return Err(ClefError::Storage("IPC frame too large".to_owned()));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| ClefError::Storage("IPC frame length overflow".to_owned()))?;
    w.write_all(&len.to_be_bytes())
        .and_then(|()| w.write_all(payload))
        .and_then(|()| w.flush())
        .map_err(|e| ClefError::Storage(format!("IPC write failed: {e}")))
}

#[cfg(not(target_arch = "wasm32"))]
fn ipc_read_frame<R: Read>(r: &mut R) -> Result<Option<Vec<u8>>, ClefError> {
    let mut len_buf = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        match r.read(&mut len_buf[got..]) {
            Ok(0) => {
                if got == 0 {
                    return Ok(None);
                }
                return Err(ClefError::Storage("truncated IPC frame header".to_owned()));
            }
            Ok(n) => got += n,
            Err(e) => return Err(ClefError::Storage(format!("IPC read failed: {e}"))),
        }
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_IPC_FRAME_LEN {
        return Err(ClefError::Storage(
            "incoming IPC frame too large".to_owned(),
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)
        .map_err(|e| ClefError::Storage(format!("IPC body read failed: {e}")))?;
    Ok(Some(buf))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::sync::atomic::AtomicU64;

    use super::*;
    use crate::domain::token::IdentityClaims;
    use cantus_tonic::UserId;

    #[allow(clippy::too_many_lines)]
    #[test]
    fn mode2_local_ipc_enforces_per_app_isolation_controller_lock_and_server_clock()
    -> Result<(), ClefError> {
        let auth_kp = SigningKeyPair::generate()?;
        let umk = UserMasterKey::generate()?;
        let now_ms: u64 = 1_766_000_000_000;
        let token = IdentityToken::sign(
            IdentityClaims {
                token_id: random_array::<16>()?,
                user_id: UserId::from_bytes([0x11; 16]),
                opus_id: OpusId::DEFAULT,
                octave_id: OctaveId::DEFAULT,
                groups: Vec::new(),
                issued_at_ms: now_ms,
                expires_at_ms: now_ms + 60_000,
                session_generation: 0,
                audience: None,
            },
            &auth_kp,
        )?;

        let mut broker = LocalIdentityBroker::new(auth_kp.verifying_key());
        broker.unlock(token, umk, now_ms)?;

        let clock = Arc::new(AtomicU64::new(now_ms + 100));
        let clock_reader = Arc::clone(&clock);
        let suffix = u64::from_be_bytes(random_array::<8>()?);
        let ctrl_path = std::env::temp_dir().join(format!("cantus_ipc_ctrl_{suffix:016x}.bin"));
        let todo_path = std::env::temp_dir().join(format!("cantus_ipc_todo_{suffix:016x}.bin"));

        let mut server = LocalIpcServer::builder(broker)
            .with_descriptor_file(&ctrl_path)
            .with_clock(move || clock_reader.load(Ordering::Acquire))
            .with_io_timeout(Duration::from_secs(5))
            .start()?;

        // Issue strictly isolated per-app descriptors for "todo" and "contacts".
        let _todo_desc = server.issue_app_descriptor_file("todo", &todo_path)?;
        let contacts_desc = server.issue_app_descriptor("contacts")?;

        #[cfg(windows)]
        {
            assert!(
                server
                    .descriptor()
                    .endpoint
                    .starts_with(r"\\.\pipe\cantus-clef-"),
                "expected local Windows Named Pipe endpoint, got {}",
                server.descriptor().endpoint
            );
            let sid = cantus_tonic::os_security::windows::current_user_sid_string()
                .map_err(|e| ClefError::Storage(e.to_string()))?;
            for desc_file in [&ctrl_path, &todo_path] {
                let sddl = cantus_tonic::os_security::windows::read_file_dacl_sddl(desc_file)
                    .map_err(|e| ClefError::Storage(e.to_string()))?;
                assert!(
                    sddl.contains("D:P"),
                    "expected Protected DACL in descriptor SDDL: {sddl}"
                );
                assert!(
                    sddl.contains(&format!("O:{sid}")),
                    "expected owner SID O:{sid} in descriptor SDDL: {sddl}"
                );
                assert!(
                    !sddl.contains(";WD)") && !sddl.contains(";AU)") && !sddl.contains(";BU)"),
                    "unexpected non-owner ACE in descriptor file DACL: {sddl}"
                );
            }
            // Forged remote UNC pipe path must be rejected before any OS network call!
            let mut remote_desc = contacts_desc.clone();
            remote_desc.endpoint = r"\\attacker-host\pipe\cantus".to_owned();
            assert!(LocalIpcClient::connect(&remote_desc, Duration::from_secs(1)).is_err());
        }

        let ctrl_client =
            LocalIpcClient::connect_from_descriptor_file(&ctrl_path, Duration::from_secs(5))?;
        let todo_client =
            LocalIpcClient::connect_from_descriptor_file(&todo_path, Duration::from_secs(5))?;
        let contacts_client = LocalIpcClient::connect(&contacts_desc, Duration::from_secs(5))?;

        let (unlocked, vk) = todo_client.status()?;
        assert!(unlocked);
        assert_eq!(vk, auth_kp.verifying_key());

        // Each app receives ONLY its own isolated AppKey!
        let todo_grant = todo_client.request_app_session("todo")?;
        let contacts_grant = contacts_client.request_app_session("contacts")?;
        assert_ne!(todo_grant.app_key.key_id(), contacts_grant.app_key.key_id());
        todo_grant
            .token
            .verify(&auth_kp.verifying_key(), now_ms + 200)?;

        // Cross-app escalation MUST fail closed: "todo" cannot request "contacts" key!
        assert!(matches!(
            todo_client.request_app_session("contacts"),
            Err(ClefError::Unauthorized)
        ));
        // App token CANNOT lock the daemon (Controller-only privilege)!
        assert!(matches!(todo_client.lock(), Err(ClefError::Unauthorized)));
        // Controller token cannot request app keys by default (strict separation)!
        assert!(matches!(
            ctrl_client.request_app_session("todo"),
            Err(ClefError::Unauthorized)
        ));

        // Revoking "contacts" token immediately rejects subsequent requests from contacts_client!
        assert!(server.revoke_app_token("contacts")?);
        assert!(matches!(
            contacts_client.request_app_session("contacts"),
            Err(ClefError::Unauthorized)
        ));

        // Rogue process with wrong 256-bit IPC token is rejected even on localhost!
        let mut bad_desc = server.controller_descriptor().clone();
        bad_desc.session_token[0] ^= 0xff;
        let rogue = LocalIpcClient::connect(&bad_desc, Duration::from_secs(5))?;
        assert!(matches!(rogue.status(), Err(ClefError::Unauthorized)));

        // Server-side clock expiry rejects requests even though client cannot pass a fake clock!
        clock.store(now_ms + 120_000, Ordering::Release);
        assert!(matches!(
            todo_client.request_app_session("todo"),
            Err(ClefError::Unauthorized)
        ));
        clock.store(now_ms + 200, Ordering::Release);
        assert!(todo_client.request_app_session("todo").is_ok());

        // Privileged controller locks the vault -> UMK wiped, status reports locked, grants denied!
        ctrl_client.lock()?;
        assert!(!ctrl_client.status()?.0);
        assert!(matches!(
            todo_client.request_app_session("todo"),
            Err(ClefError::Unauthorized)
        ));

        let _ = std::fs::remove_file(&todo_path);
        server.shutdown();
        assert!(!ctrl_path.exists());
        Ok(())
    }
}
