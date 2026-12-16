//! Thread-safe opaque handle arena keeping all secret keys strictly inside Rust memory.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};

use cantus_fermata::{AppKey, UserMasterKey};
use cantus_keysig::PolicyEngine;

/// Opaque numeric handle handed across FFI boundaries (0 is always invalid/null).
pub type CantusHandle = u64;

/// Managed object trapped inside Rust memory behind an opaque handle.
pub enum ManagedObject {
    /// Root `UserMasterKey` (never leaves Rust locked memory).
    MasterKey(UserMasterKey),
    /// Per-app HKDF-isolated `AppKey`.
    AppKey(AppKey),
    /// Offline dynamic RBAC/ABAC/`ReBAC` policy engine.
    PolicyEngine(PolicyEngine),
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
