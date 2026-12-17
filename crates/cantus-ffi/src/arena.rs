//! Thread-safe opaque handle arena keeping all secret keys and stateful engines strictly
//! inside Rust memory.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};

#[cfg(not(target_arch = "wasm32"))]
use cantus_broker::{BrokerClient, BrokerServer};
#[cfg(not(target_arch = "wasm32"))]
use cantus_cadence::SqliteCadenceStore;
use cantus_cadence::{BlindRelayHub, CadenceEngine, MemoryCadenceStore};
use cantus_clef::{ClefService, MemoryClefStore};
#[cfg(not(target_arch = "wasm32"))]
use cantus_clef::{LocalIpcClient, LocalIpcServer, SqliteClefStore};
use cantus_fermata::{AppKey, StreamSession, UserMasterKey};
use cantus_keysig::PolicyEngine;

/// Opaque numeric handle handed across FFI boundaries (0 is always invalid/null).
pub type CantusHandle = u64;

/// Backend storage variant for a `ClefService` arena handle.
pub enum ClefBackend {
    /// Pure in-memory `ClefService` (works on native and `wasm32`).
    Memory(Box<ClefService<MemoryClefStore>>),
    /// Persistent SQLite-backed `ClefService` (native targets only).
    #[cfg(not(target_arch = "wasm32"))]
    Sqlite(Box<ClefService<SqliteClefStore>>),
}

/// Managed `ClefService` state paired with whether the caller explicitly opted into fast test KDF.
pub struct ClefHandleState {
    /// Underlying `ClefService` storage backend.
    pub backend: ClefBackend,
    /// When `true`, client password login accepts the fast test Argon2id floor instead of
    /// `Argon2Params::MIN_PRODUCTION`.
    pub fast_test_kdf: bool,
}

/// Unified enum wrapping either in-memory or SQLite-backed `CadenceEngine`.
pub enum CadenceHandleState {
    /// Pure in-memory `CadenceEngine` (works on native and `wasm32`).
    Memory(CadenceEngine<MemoryCadenceStore>),
    /// Persistent SQLite-backed `CadenceEngine` (native targets only).
    #[cfg(not(target_arch = "wasm32"))]
    Sqlite(CadenceEngine<SqliteCadenceStore>),
}

/// Managed object trapped inside Rust memory behind an opaque handle.
pub enum ManagedObject {
    /// Root `UserMasterKey` (never leaves Rust locked memory).
    MasterKey(UserMasterKey),
    /// Per-app HKDF-isolated `AppKey`.
    AppKey(AppKey),
    /// Continuous forward-secret Hybrid PQ `Stream` (`0x02`) session.
    StreamSession(StreamSession),
    /// Offline dynamic RBAC/ABAC/`ReBAC` policy engine.
    PolicyEngine(PolicyEngine),
    /// `Clef` identity service (`Memory` or `SQLite`).
    ClefService(Box<ClefHandleState>),
    /// `Cadence` offline-first CRDT sync engine (`Memory` or `SQLite`).
    CadenceEngine(Box<CadenceHandleState>),
    /// Blind in-memory `Cadence` relay hub.
    BlindRelay(BlindRelayHub),
    /// Live TCP `cantus-broker` server (native targets only).
    #[cfg(not(target_arch = "wasm32"))]
    BrokerServer(BrokerServer),
    /// Live encrypted TCP `BrokerClient` session (native targets only).
    #[cfg(not(target_arch = "wasm32"))]
    BrokerClient(BrokerClient),
    /// Mode 2 cross-process local OS IPC vault server (native targets only).
    #[cfg(not(target_arch = "wasm32"))]
    LocalIpcServer(LocalIpcServer),
    /// Mode 2 cross-process local OS IPC client (native targets only).
    #[cfg(not(target_arch = "wasm32"))]
    LocalIpcClient(LocalIpcClient),
}

struct ArenaState {
    next_id: AtomicU64,
    objects: RwLock<BTreeMap<CantusHandle, ManagedObject>>,
}

impl ArenaState {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            objects: RwLock::new(BTreeMap::new()),
        }
    }
}

static ARENA: OnceLock<ArenaState> = OnceLock::new();

fn arena() -> &'static ArenaState {
    ARENA.get_or_init(ArenaState::new)
}

/// Inserts an object into the global arena and returns its non-zero opaque handle.
pub fn insert(obj: ManagedObject) -> Result<CantusHandle, &'static str> {
    let id = arena().next_id.fetch_add(1, Ordering::Relaxed);
    let mut map = arena()
        .objects
        .write()
        .map_err(|_| "handle arena lock poisoned")?;
    map.insert(id, obj);
    Ok(id)
}

/// Removes and drops (zeroizing any key material) the object associated with `handle`.
pub fn remove(handle: CantusHandle) -> Result<bool, &'static str> {
    if handle == 0 {
        return Ok(false);
    }
    let mut map = arena()
        .objects
        .write()
        .map_err(|_| "handle arena lock poisoned")?;
    Ok(map.remove(&handle).is_some())
}

/// Borrows an immutable reference to a [`UserMasterKey`] behind `handle`.
pub fn with_master_key<R>(
    handle: CantusHandle,
    f: impl FnOnce(&UserMasterKey) -> R,
) -> Result<R, &'static str> {
    let map = arena()
        .objects
        .read()
        .map_err(|_| "handle arena lock poisoned")?;
    match map.get(&handle) {
        Some(ManagedObject::MasterKey(mk)) => Ok(f(mk)),
        _ => Err("invalid or wrong-type MasterKey handle"),
    }
}

/// Borrows an immutable reference to an [`AppKey`] behind `handle`.
pub fn with_app_key<R>(
    handle: CantusHandle,
    f: impl FnOnce(&AppKey) -> R,
) -> Result<R, &'static str> {
    let map = arena()
        .objects
        .read()
        .map_err(|_| "handle arena lock poisoned")?;
    match map.get(&handle) {
        Some(ManagedObject::AppKey(ak)) => Ok(f(ak)),
        _ => Err("invalid or wrong-type AppKey handle"),
    }
}

/// Borrows a mutable reference to a [`StreamSession`] behind `handle`.
pub fn with_stream_mut<R>(
    handle: CantusHandle,
    f: impl FnOnce(&mut StreamSession) -> R,
) -> Result<R, &'static str> {
    let mut map = arena()
        .objects
        .write()
        .map_err(|_| "handle arena lock poisoned")?;
    match map.get_mut(&handle) {
        Some(ManagedObject::StreamSession(sess)) => Ok(f(sess)),
        _ => Err("invalid or wrong-type StreamSession handle"),
    }
}

/// Borrows an immutable reference to a [`PolicyEngine`] behind `handle`.
pub fn with_policy_engine<R>(
    handle: CantusHandle,
    f: impl FnOnce(&PolicyEngine) -> R,
) -> Result<R, &'static str> {
    let map = arena()
        .objects
        .read()
        .map_err(|_| "handle arena lock poisoned")?;
    match map.get(&handle) {
        Some(ManagedObject::PolicyEngine(eng)) => Ok(f(eng)),
        _ => Err("invalid or wrong-type PolicyEngine handle"),
    }
}

/// Borrows a mutable reference to a [`PolicyEngine`] behind `handle`.
pub fn with_policy_engine_mut<R>(
    handle: CantusHandle,
    f: impl FnOnce(&mut PolicyEngine) -> R,
) -> Result<R, &'static str> {
    let mut map = arena()
        .objects
        .write()
        .map_err(|_| "handle arena lock poisoned")?;
    match map.get_mut(&handle) {
        Some(ManagedObject::PolicyEngine(eng)) => Ok(f(eng)),
        _ => Err("invalid or wrong-type PolicyEngine handle"),
    }
}

/// Borrows an immutable reference to a [`ClefHandleState`] behind `handle`.
pub fn with_clef<R>(
    handle: CantusHandle,
    f: impl FnOnce(&ClefHandleState) -> R,
) -> Result<R, &'static str> {
    let map = arena()
        .objects
        .read()
        .map_err(|_| "handle arena lock poisoned")?;
    match map.get(&handle) {
        Some(ManagedObject::ClefService(svc)) => Ok(f(svc)),
        _ => Err("invalid or wrong-type ClefService handle"),
    }
}

/// Borrows a mutable reference to a [`CadenceHandleState`] behind `handle`.
pub fn with_cadence_mut<R>(
    handle: CantusHandle,
    f: impl FnOnce(&mut CadenceHandleState) -> R,
) -> Result<R, &'static str> {
    let mut map = arena()
        .objects
        .write()
        .map_err(|_| "handle arena lock poisoned")?;
    match map.get_mut(&handle) {
        Some(ManagedObject::CadenceEngine(eng)) => Ok(f(eng)),
        _ => Err("invalid or wrong-type CadenceEngine handle"),
    }
}

/// Borrows a mutable `CadenceHandleState` AND an immutable `AppKey` simultaneously from the arena.
pub fn with_cadence_and_app_key<R>(
    cadence_handle: CantusHandle,
    app_key_handle: CantusHandle,
    f: impl FnOnce(&mut CadenceHandleState, &AppKey) -> R,
) -> Result<R, &'static str> {
    if cadence_handle == app_key_handle {
        return Err("cadence_handle and app_key_handle must be distinct");
    }
    let mut map = arena()
        .objects
        .write()
        .map_err(|_| "handle arena lock poisoned")?;
    // Clone EpochKey via AppKey? Even cleaner: take cadence temporarily or split borrow via remove/reinsert.
    let Some(ManagedObject::AppKey(ak)) = map.get(&app_key_handle) else {
        return Err("invalid or wrong-type AppKey handle");
    };
    let app_key_copy = cantus_fermata::AppKey::from_bytes(
        ak.key_id(),
        ak.opus_id(),
        ak.octave_id(),
        cantus_core::SecretBytes::from_vec(ak.as_bytes().to_vec()),
    )
    .map_err(|_| "invalid AppKey bytes")?;
    match map.get_mut(&cadence_handle) {
        Some(ManagedObject::CadenceEngine(eng)) => Ok(f(eng, &app_key_copy)),
        _ => Err("invalid or wrong-type CadenceEngine handle"),
    }
}

/// Runs a `CadenceEngine::sync_with` call borrowing `cadence`, `relay`, and `app_key` safely.
pub fn with_cadence_relay_and_app_key<R>(
    cadence_handle: CantusHandle,
    relay_handle: CantusHandle,
    app_key_handle: CantusHandle,
    f: impl FnOnce(&mut CadenceHandleState, &BlindRelayHub, &AppKey) -> R,
) -> Result<R, &'static str> {
    if cadence_handle == relay_handle || cadence_handle == app_key_handle {
        return Err("handles must be distinct");
    }
    let mut map = arena()
        .objects
        .write()
        .map_err(|_| "handle arena lock poisoned")?;
    let Some(ManagedObject::AppKey(ak)) = map.get(&app_key_handle) else {
        return Err("invalid or wrong-type AppKey handle");
    };
    let app_key_copy = cantus_fermata::AppKey::from_bytes(
        ak.key_id(),
        ak.opus_id(),
        ak.octave_id(),
        cantus_core::SecretBytes::from_vec(ak.as_bytes().to_vec()),
    )
    .map_err(|_| "invalid AppKey bytes")?;

    // Temporarily take the CadenceEngine out of the map so we can borrow `BlindRelayHub` immutably
    // without any unsafe code, then unconditionally reinsert it before returning.
    let Some(mut cadence_obj) = map.remove(&cadence_handle) else {
        return Err("invalid CadenceEngine handle");
    };
    let result = match (&mut cadence_obj, map.get(&relay_handle)) {
        (ManagedObject::CadenceEngine(eng), Some(ManagedObject::BlindRelay(relay))) => {
            Ok(f(eng, relay, &app_key_copy))
        }
        (ManagedObject::CadenceEngine(_), _) => Err("invalid or wrong-type BlindRelay handle"),
        _ => Err("invalid or wrong-type CadenceEngine handle"),
    };
    map.insert(cadence_handle, cadence_obj);
    result
}

/// Borrows an immutable reference to a [`BrokerClient`] behind `handle`.
#[cfg(not(target_arch = "wasm32"))]
pub fn with_broker_client<R>(
    handle: CantusHandle,
    f: impl FnOnce(&BrokerClient) -> R,
) -> Result<R, &'static str> {
    let map = arena()
        .objects
        .read()
        .map_err(|_| "handle arena lock poisoned")?;
    match map.get(&handle) {
        Some(ManagedObject::BrokerClient(client)) => Ok(f(client)),
        _ => Err("invalid or wrong-type BrokerClient handle"),
    }
}

/// Runs a `CadenceEngine::sync_with` call borrowing `cadence`, `broker_client`, and `app_key` safely.
#[cfg(not(target_arch = "wasm32"))]
pub fn with_cadence_broker_and_app_key<R>(
    cadence_handle: CantusHandle,
    broker_client_handle: CantusHandle,
    app_key_handle: CantusHandle,
    f: impl FnOnce(&mut CadenceHandleState, &BrokerClient, &AppKey) -> R,
) -> Result<R, &'static str> {
    if cadence_handle == broker_client_handle || cadence_handle == app_key_handle {
        return Err("handles must be distinct");
    }
    let mut map = arena()
        .objects
        .write()
        .map_err(|_| "handle arena lock poisoned")?;
    let Some(ManagedObject::AppKey(ak)) = map.get(&app_key_handle) else {
        return Err("invalid or wrong-type AppKey handle");
    };
    let app_key_copy = cantus_fermata::AppKey::from_bytes(
        ak.key_id(),
        ak.opus_id(),
        ak.octave_id(),
        cantus_core::SecretBytes::from_vec(ak.as_bytes().to_vec()),
    )
    .map_err(|_| "invalid AppKey bytes")?;

    let Some(mut cadence_obj) = map.remove(&cadence_handle) else {
        return Err("invalid CadenceEngine handle");
    };
    let result = match (&mut cadence_obj, map.get(&broker_client_handle)) {
        (ManagedObject::CadenceEngine(eng), Some(ManagedObject::BrokerClient(client))) => {
            Ok(f(eng, client, &app_key_copy))
        }
        (ManagedObject::CadenceEngine(_), _) => Err("invalid or wrong-type BrokerClient handle"),
        _ => Err("invalid or wrong-type CadenceEngine handle"),
    };
    map.insert(cadence_handle, cadence_obj);
    result
}

/// Borrows an immutable reference to a [`LocalIpcServer`] behind `handle`.
#[cfg(not(target_arch = "wasm32"))]
pub fn with_ipc_server<R>(
    handle: CantusHandle,
    f: impl FnOnce(&LocalIpcServer) -> R,
) -> Result<R, &'static str> {
    let map = arena()
        .objects
        .read()
        .map_err(|_| "handle arena lock poisoned")?;
    match map.get(&handle) {
        Some(ManagedObject::LocalIpcServer(server)) => Ok(f(server)),
        _ => Err("invalid or wrong-type LocalIpcServer handle"),
    }
}

/// Borrows an immutable reference to a [`LocalIpcClient`] behind `handle`.
#[cfg(not(target_arch = "wasm32"))]
pub fn with_ipc_client<R>(
    handle: CantusHandle,
    f: impl FnOnce(&LocalIpcClient) -> R,
) -> Result<R, &'static str> {
    let map = arena()
        .objects
        .read()
        .map_err(|_| "handle arena lock poisoned")?;
    match map.get(&handle) {
        Some(ManagedObject::LocalIpcClient(client)) => Ok(f(client)),
        _ => Err("invalid or wrong-type LocalIpcClient handle"),
    }
}
