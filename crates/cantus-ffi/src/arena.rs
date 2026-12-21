//! Thread-safe opaque handle arena keeping long-lived secret keys and stateful engines inside
//! Rust memory.
//!
//! Every arena slot stores an `Arc<...>` so lookups clone the reference under a brief read lock
//! and drop the global arena lock **before** executing Argon2id, network I/O, IPC, or CRDT work.
//! On native targets the global map lock recovers from poisoning so a caught panic in one FFI
//! call never wedges or loses unrelated handles, and [`remove`] always works. The per-object
//! locks of stateful handles (`StreamSession`, `CadenceEngine`, `PolicyEngine`) instead fail
//! closed: once a panic has unwound through a call on such a handle, its ratchet, store or policy
//! set may be half-updated, so every later call on it returns an error until the handle is freed
//! and recreated. On WebAssembly panics do not unwind: a panic traps the instance, which must be
//! discarded along with every handle in it.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

#[cfg(not(target_arch = "wasm32"))]
use cantus_cadence::SqliteCadenceStore;
use cantus_cadence::{BlindRelayHub, CadenceEngine, MemoryCadenceStore};
use cantus_clef::{ClefService, MemoryClefStore};
#[cfg(not(target_arch = "wasm32"))]
use cantus_clef::{LocalIpcClient, LocalIpcServer, SqliteClefStore};
#[cfg(not(target_arch = "wasm32"))]
use cantus_echo::{EchoClient, EchoServer};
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
    /// When `true` (only reachable with Cargo feature `fast-test-kdf`), client password login
    /// accepts the fast test Argon2id floor instead of `Argon2Params::MIN_PRODUCTION`.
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
    MasterKey(Arc<UserMasterKey>),
    /// Per-app HKDF-isolated `AppKey`.
    AppKey(Arc<AppKey>),
    /// Continuous forward-secret Hybrid PQ `Stream` (`0x02`) session.
    StreamSession(Arc<Mutex<StreamSession>>),
    /// Offline dynamic RBAC/ABAC/`ReBAC` policy engine.
    PolicyEngine(Arc<RwLock<PolicyEngine>>),
    /// `Clef` identity service (`Memory` or `SQLite`).
    ClefService(Arc<ClefHandleState>),
    /// `Cadence` offline-first CRDT sync engine (`Memory` or `SQLite`).
    CadenceEngine(Arc<Mutex<CadenceHandleState>>),
    /// Blind in-memory `Cadence` relay hub.
    BlindRelay(Arc<BlindRelayHub>),
    /// Live TCP `cantus-echo` server (native targets only).
    #[cfg(not(target_arch = "wasm32"))]
    EchoServer(Arc<EchoServer>),
    /// Live encrypted TCP `EchoClient` session (native targets only).
    #[cfg(not(target_arch = "wasm32"))]
    EchoClient(Arc<EchoClient>),
    /// Mode 2 cross-process local OS IPC vault server (native targets only).
    #[cfg(not(target_arch = "wasm32"))]
    LocalIpcServer(Arc<LocalIpcServer>),
    /// Mode 2 cross-process local OS IPC client (native targets only).
    #[cfg(not(target_arch = "wasm32"))]
    LocalIpcClient(Arc<LocalIpcClient>),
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

fn read_map() -> RwLockReadGuard<'static, BTreeMap<CantusHandle, ManagedObject>> {
    arena()
        .objects
        .read()
        .unwrap_or_else(PoisonError::into_inner)
}

fn write_map() -> RwLockWriteGuard<'static, BTreeMap<CantusHandle, ManagedObject>> {
    arena()
        .objects
        .write()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Error returned for a stateful handle whose per-object lock was poisoned by an earlier panic.
const POISONED_HANDLE: &str = "handle poisoned by an earlier panic; free it and create a new one";

/// Inserts an object into the global arena and returns its non-zero opaque handle.
pub fn insert(obj: ManagedObject) -> CantusHandle {
    let id = arena().next_id.fetch_add(1, Ordering::Relaxed);
    let mut map = write_map();
    map.insert(id, obj);
    id
}

/// Removes and drops (zeroizing any key material once in-flight calls finish) the object
/// associated with `handle`.
///
/// If another thread is mid-call on the handle it holds its own `Arc` clone, so the object is
/// dropped (and its secrets zeroized) when that call returns. Works on poisoned handles too.
pub fn remove(handle: CantusHandle) -> bool {
    if handle == 0 {
        return false;
    }
    let removed = {
        let mut map = write_map();
        map.remove(&handle)
    };
    // Drop outside the global arena lock (e.g., EchoServer/LocalIpcServer shutdown joins threads).
    removed.is_some()
}

/// Borrows an immutable reference to a [`UserMasterKey`] behind `handle` without holding the
/// global arena lock during `f`.
pub fn with_master_key<R>(
    handle: CantusHandle,
    f: impl FnOnce(&UserMasterKey) -> R,
) -> Result<R, &'static str> {
    let mk = {
        let map = read_map();
        match map.get(&handle) {
            Some(ManagedObject::MasterKey(mk)) => Arc::clone(mk),
            _ => return Err("invalid or wrong-type MasterKey handle"),
        }
    };
    Ok(f(&mk))
}

/// Borrows an immutable reference to an [`AppKey`] behind `handle` without holding the global
/// arena lock during `f`.
pub fn with_app_key<R>(
    handle: CantusHandle,
    f: impl FnOnce(&AppKey) -> R,
) -> Result<R, &'static str> {
    let ak = {
        let map = read_map();
        match map.get(&handle) {
            Some(ManagedObject::AppKey(ak)) => Arc::clone(ak),
            _ => return Err("invalid or wrong-type AppKey handle"),
        }
    };
    Ok(f(&ak))
}

/// Borrows a mutable reference to a [`StreamSession`] behind `handle` without holding the global
/// arena lock during `f`.
///
/// Fails closed if an earlier call panicked while holding this session: the ratchet may be
/// half-advanced, so the handle must be freed and recreated.
pub fn with_stream_mut<R>(
    handle: CantusHandle,
    f: impl FnOnce(&mut StreamSession) -> R,
) -> Result<R, &'static str> {
    let sess = {
        let map = read_map();
        match map.get(&handle) {
            Some(ManagedObject::StreamSession(sess)) => Arc::clone(sess),
            _ => return Err("invalid or wrong-type StreamSession handle"),
        }
    };
    let Ok(mut guard) = sess.lock() else {
        return Err(POISONED_HANDLE);
    };
    Ok(f(&mut guard))
}

/// Borrows an immutable reference to a [`PolicyEngine`] behind `handle` without holding the global
/// arena lock during `f`.
///
/// Fails closed if an earlier call panicked while mutating this engine: its policy set may be
/// half-updated, so the handle must be freed and recreated.
pub fn with_policy_engine<R>(
    handle: CantusHandle,
    f: impl FnOnce(&PolicyEngine) -> R,
) -> Result<R, &'static str> {
    let eng = {
        let map = read_map();
        match map.get(&handle) {
            Some(ManagedObject::PolicyEngine(eng)) => Arc::clone(eng),
            _ => return Err("invalid or wrong-type PolicyEngine handle"),
        }
    };
    let Ok(guard) = eng.read() else {
        return Err(POISONED_HANDLE);
    };
    Ok(f(&guard))
}

/// Borrows a mutable reference to a [`PolicyEngine`] behind `handle` without holding the global
/// arena lock during `f`.
///
/// Fails closed on a poisoned engine, like [`with_policy_engine`].
pub fn with_policy_engine_mut<R>(
    handle: CantusHandle,
    f: impl FnOnce(&mut PolicyEngine) -> R,
) -> Result<R, &'static str> {
    let eng = {
        let map = read_map();
        match map.get(&handle) {
            Some(ManagedObject::PolicyEngine(eng)) => Arc::clone(eng),
            _ => return Err("invalid or wrong-type PolicyEngine handle"),
        }
    };
    let Ok(mut guard) = eng.write() else {
        return Err(POISONED_HANDLE);
    };
    Ok(f(&mut guard))
}

/// Borrows an immutable reference to a [`ClefHandleState`] behind `handle` without holding the
/// global arena lock during Argon2id or SQLite work.
pub fn with_clef<R>(
    handle: CantusHandle,
    f: impl FnOnce(&ClefHandleState) -> R,
) -> Result<R, &'static str> {
    let svc = {
        let map = read_map();
        match map.get(&handle) {
            Some(ManagedObject::ClefService(svc)) => Arc::clone(svc),
            _ => return Err("invalid or wrong-type ClefService handle"),
        }
    };
    Ok(f(&svc))
}

/// Borrows a mutable `CadenceHandleState` AND an immutable `AppKey` simultaneously without holding
/// the global arena lock during CRDT or SQLite work.
///
/// Like every `with_cadence_*` accessor, fails closed if an earlier call panicked while holding
/// this engine (its store may be half-applied); the handle must be freed and recreated.
pub fn with_cadence_and_app_key<R>(
    cadence_handle: CantusHandle,
    app_key_handle: CantusHandle,
    f: impl FnOnce(&mut CadenceHandleState, &AppKey) -> R,
) -> Result<R, &'static str> {
    if cadence_handle == app_key_handle {
        return Err("cadence_handle and app_key_handle must be distinct");
    }
    let (cadence, app_key) = {
        let map = read_map();
        let Some(ManagedObject::CadenceEngine(eng)) = map.get(&cadence_handle) else {
            return Err("invalid or wrong-type CadenceEngine handle");
        };
        let Some(ManagedObject::AppKey(ak)) = map.get(&app_key_handle) else {
            return Err("invalid or wrong-type AppKey handle");
        };
        (Arc::clone(eng), Arc::clone(ak))
    };
    let Ok(mut guard) = cadence.lock() else {
        return Err(POISONED_HANDLE);
    };
    Ok(f(&mut guard, &app_key))
}

/// Runs a `CadenceEngine::sync_with` call borrowing `cadence`, `relay`, and `app_key` completely
/// outside the global arena lock (never removing handles from the map).
pub fn with_cadence_relay_and_app_key<R>(
    cadence_handle: CantusHandle,
    relay_handle: CantusHandle,
    app_key_handle: CantusHandle,
    f: impl FnOnce(&mut CadenceHandleState, &BlindRelayHub, &AppKey) -> R,
) -> Result<R, &'static str> {
    if cadence_handle == relay_handle || cadence_handle == app_key_handle {
        return Err("handles must be distinct");
    }
    let (cadence, relay, app_key) = {
        let map = read_map();
        let Some(ManagedObject::CadenceEngine(eng)) = map.get(&cadence_handle) else {
            return Err("invalid or wrong-type CadenceEngine handle");
        };
        let Some(ManagedObject::BlindRelay(rel)) = map.get(&relay_handle) else {
            return Err("invalid or wrong-type BlindRelay handle");
        };
        let Some(ManagedObject::AppKey(ak)) = map.get(&app_key_handle) else {
            return Err("invalid or wrong-type AppKey handle");
        };
        (Arc::clone(eng), Arc::clone(rel), Arc::clone(ak))
    };
    let Ok(mut guard) = cadence.lock() else {
        return Err(POISONED_HANDLE);
    };
    Ok(f(&mut guard, &relay, &app_key))
}

/// Borrows an immutable reference to a [`EchoClient`] behind `handle` without holding the global
/// arena lock during network I/O or Argon2id work.
#[cfg(not(target_arch = "wasm32"))]
pub fn with_echo_client<R>(
    handle: CantusHandle,
    f: impl FnOnce(&EchoClient) -> R,
) -> Result<R, &'static str> {
    let client = {
        let map = read_map();
        match map.get(&handle) {
            Some(ManagedObject::EchoClient(client)) => Arc::clone(client),
            _ => return Err("invalid or wrong-type EchoClient handle"),
        }
    };
    Ok(f(&client))
}

/// Borrows an immutable reference to the [`EchoServer`] behind `handle` without holding the
/// global arena lock.
#[cfg(not(target_arch = "wasm32"))]
pub fn with_echo_server<R>(
    handle: CantusHandle,
    f: impl FnOnce(&EchoServer) -> R,
) -> Result<R, &'static str> {
    let server = {
        let map = read_map();
        match map.get(&handle) {
            Some(ManagedObject::EchoServer(server)) => Arc::clone(server),
            _ => return Err("invalid or wrong-type EchoServer handle"),
        }
    };
    Ok(f(&server))
}

/// Runs a `CadenceEngine::sync_with` call borrowing `cadence`, `echo_client`, and `app_key`
/// completely outside the global arena lock (never removing handles from the map).
#[cfg(not(target_arch = "wasm32"))]
pub fn with_cadence_echo_and_app_key<R>(
    cadence_handle: CantusHandle,
    echo_client_handle: CantusHandle,
    app_key_handle: CantusHandle,
    f: impl FnOnce(&mut CadenceHandleState, &EchoClient, &AppKey) -> R,
) -> Result<R, &'static str> {
    if cadence_handle == echo_client_handle || cadence_handle == app_key_handle {
        return Err("handles must be distinct");
    }
    let (cadence, client, app_key) = {
        let map = read_map();
        let Some(ManagedObject::CadenceEngine(eng)) = map.get(&cadence_handle) else {
            return Err("invalid or wrong-type CadenceEngine handle");
        };
        let Some(ManagedObject::EchoClient(cli)) = map.get(&echo_client_handle) else {
            return Err("invalid or wrong-type EchoClient handle");
        };
        let Some(ManagedObject::AppKey(ak)) = map.get(&app_key_handle) else {
            return Err("invalid or wrong-type AppKey handle");
        };
        (Arc::clone(eng), Arc::clone(cli), Arc::clone(ak))
    };
    let Ok(mut guard) = cadence.lock() else {
        return Err(POISONED_HANDLE);
    };
    Ok(f(&mut guard, &client, &app_key))
}

/// Borrows an immutable reference to a [`LocalIpcServer`] behind `handle` without holding the
/// global arena lock during `f`.
#[cfg(not(target_arch = "wasm32"))]
pub fn with_ipc_server<R>(
    handle: CantusHandle,
    f: impl FnOnce(&LocalIpcServer) -> R,
) -> Result<R, &'static str> {
    let server = {
        let map = read_map();
        match map.get(&handle) {
            Some(ManagedObject::LocalIpcServer(server)) => Arc::clone(server),
            _ => return Err("invalid or wrong-type LocalIpcServer handle"),
        }
    };
    Ok(f(&server))
}

/// Borrows an immutable reference to a [`LocalIpcClient`] behind `handle` without holding the
/// global arena lock during IPC round-trips.
#[cfg(not(target_arch = "wasm32"))]
pub fn with_ipc_client<R>(
    handle: CantusHandle,
    f: impl FnOnce(&LocalIpcClient) -> R,
) -> Result<R, &'static str> {
    let client = {
        let map = read_map();
        match map.get(&handle) {
            Some(ManagedObject::LocalIpcClient(client)) => Arc::clone(client),
            _ => return Err("invalid or wrong-type LocalIpcClient handle"),
        }
    };
    Ok(f(&client))
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
    use std::sync::mpsc;
    use std::time::Duration;

    use cantus_fermata::{FermataError, HybridKeyPair, SigningKeyPair, StreamMember};
    use cantus_tonic::{DeviceId, OctaveId, OpusId};

    use super::*;

    fn new_stream_handle() -> Result<CantusHandle, FermataError> {
        let enc = HybridKeyPair::generate()?;
        let sig = SigningKeyPair::generate()?;
        let member = StreamMember {
            leaf_index: 0,
            encryption_key: enc.public_key().clone(),
            signing_key: sig.verifying_key(),
        };
        let (session, _genesis) = StreamSession::create(
            OpusId::DEFAULT,
            OctaveId::DEFAULT,
            [0x5Au8; 16],
            0,
            &sig,
            vec![member],
        )?;
        Ok(insert(ManagedObject::StreamSession(Arc::new(Mutex::new(
            session,
        )))))
    }

    fn new_cadence_handle() -> CantusHandle {
        let engine = CadenceEngine::new(
            MemoryCadenceStore::new(),
            OpusId::DEFAULT,
            OctaveId::DEFAULT,
            DeviceId::from_bytes([0x01u8; 16]),
            1_768_500_000_000,
        );
        insert(ManagedObject::CadenceEngine(Arc::new(Mutex::new(
            CadenceHandleState::Memory(engine),
        ))))
    }

    #[test]
    fn poisoned_stateful_handles_fail_closed_while_free_and_other_handles_still_work()
    -> Result<(), FermataError> {
        let poisoned_stream = new_stream_handle()?;
        let healthy_stream = new_stream_handle()?;
        let poisoned_cadence = new_cadence_handle();
        let new_policy_handle = || {
            insert(ManagedObject::PolicyEngine(Arc::new(RwLock::new(
                PolicyEngine::new(),
            ))))
        };
        let poisoned_policy = new_policy_handle();
        let healthy_policy = new_policy_handle();
        let app_key = insert(ManagedObject::AppKey(Arc::new(
            UserMasterKey::generate()?.derive_app_key(
                OpusId::DEFAULT,
                OctaveId::DEFAULT,
                "arena-test",
            )?,
        )));

        // A panic unwinding through a call poisons only that handle's own lock.
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            with_stream_mut(poisoned_stream, |_| {
                resume_unwind(Box::new("simulated panic mid-ratchet"));
            })
        }));
        assert!(unwound.is_err());
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            with_cadence_and_app_key(poisoned_cadence, app_key, |_, _| {
                resume_unwind(Box::new("simulated panic mid-apply"));
            })
        }));
        assert!(unwound.is_err());
        let unwound = catch_unwind(AssertUnwindSafe(|| {
            with_policy_engine_mut(poisoned_policy, |_| {
                resume_unwind(Box::new("simulated panic mid-policy-update"));
            })
        }));
        assert!(unwound.is_err());

        // Later calls on the poisoned handles fail closed instead of reusing the state.
        assert_eq!(
            with_policy_engine(poisoned_policy, |_| ()),
            Err(POISONED_HANDLE)
        );
        assert_eq!(
            with_policy_engine_mut(poisoned_policy, |_| ()),
            Err(POISONED_HANDLE)
        );
        assert_eq!(with_policy_engine(healthy_policy, |_| ()), Ok(()));
        assert_eq!(with_policy_engine_mut(healthy_policy, |_| ()), Ok(()));
        assert_eq!(
            with_stream_mut(poisoned_stream, |s| s.epoch()),
            Err(POISONED_HANDLE)
        );
        assert_eq!(
            with_cadence_and_app_key(poisoned_cadence, app_key, |_, _| ()),
            Err(POISONED_HANDLE)
        );

        // Unrelated handles are unaffected, and new handles can still be created and used.
        assert_eq!(with_stream_mut(healthy_stream, |s| s.epoch()), Ok(1));
        let fresh_stream = new_stream_handle()?;
        assert_eq!(with_stream_mut(fresh_stream, |s| s.epoch()), Ok(1));
        let fresh_cadence = new_cadence_handle();
        assert_eq!(
            with_cadence_and_app_key(fresh_cadence, app_key, |_, _| ()),
            Ok(())
        );

        // Freeing a poisoned handle still succeeds exactly once.
        assert!(remove(poisoned_stream));
        assert!(!remove(poisoned_stream));
        assert!(remove(poisoned_cadence));
        assert!(remove(poisoned_policy));
        assert!(remove(healthy_policy));
        assert_eq!(
            with_stream_mut(poisoned_stream, |s| s.epoch()),
            Err("invalid or wrong-type StreamSession handle")
        );

        for handle in [healthy_stream, fresh_stream, fresh_cadence, app_key] {
            assert!(remove(handle));
        }
        Ok(())
    }

    #[test]
    fn global_map_lock_is_not_held_while_a_handle_is_in_use() -> Result<(), FermataError> {
        let busy = new_stream_handle()?;
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();

        // Thread A parks inside a `with_*` closure, holding only `busy`'s own lock.
        let blocker = std::thread::spawn(move || {
            with_stream_mut(busy, |s| {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(30));
                s.epoch()
            })
        });
        assert!(entered_rx.recv_timeout(Duration::from_secs(30)).is_ok());

        // Thread B inserts, uses and frees a different handle, then frees the busy one, all
        // while A is still inside its closure. A watchdog timeout turns a deadlock into a failure.
        let (done_tx, done_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let outcome = new_stream_handle().map(|other| {
                let used = with_stream_mut(other, |s| s.epoch());
                (used, remove(other), remove(busy))
            });
            let _ = done_tx.send(outcome);
        });
        let outcome = done_rx.recv_timeout(Duration::from_secs(30));
        let _ = release_tx.send(());
        assert!(
            matches!(outcome, Ok(Ok((Ok(1), true, true)))),
            "arena map was blocked by an in-flight call"
        );
        assert!(worker.join().is_ok());

        // The in-flight call finishes normally on its own `Arc` even though `busy` was freed.
        assert!(matches!(blocker.join(), Ok(Ok(1))));
        assert_eq!(
            with_stream_mut(busy, |s| s.epoch()),
            Err("invalid or wrong-type StreamSession handle")
        );
        Ok(())
    }
}
