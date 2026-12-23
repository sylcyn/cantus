//! `extern "C"` ABI boundary for `.NET`, Python, Go, Java 22+ FFM, and Node/TypeScript.
//!
//! On native targets every entry point catches a Rust panic and reports it as
//! [`CantusStatus::InternalPanic`]. On `wasm32-unknown-unknown` panics abort, so a panic traps the
//! WebAssembly instance instead: the host must discard that instance, because a locked handle or
//! an unwiped copy of a secret may remain in its linear memory.

#![allow(unsafe_code)]

use core::slice;
use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, RwLock};

use cantus_fermata::{
    EnvelopeContext, FermataError, PaddingProfile, RecoveryKit, UserMasterKey, VaultEnvelope,
};
use cantus_keysig::{Condition, PolicyEngine, PolicyStatement, PrincipalContext, ResourceContext};
use cantus_tonic::{OctaveId, OpusId, RecordId, UserId};

use crate::abi_version;
use crate::arena::{self, CantusHandle, ManagedObject};

/// Structured FFI status codes returned by every `extern "C"` entrypoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum CantusStatus {
    /// Operation succeeded.
    Ok = 0,
    /// Caller supplied a null pointer, invalid UTF-8, or out-of-range enum value.
    InvalidArgument = 1,
    /// Handle was `0`, already freed, or pointed to a different handle type.
    InvalidHandle = 2,
    /// Cryptographic or key operation failed.
    CryptoError = 3,
    /// Authenticated decryption or AAD verification failed (wrong key, tampered data, or swap).
    DecryptionFailed = 4,
    /// Requested key slot or entity was not found.
    NotFound = 5,
    /// The relay may or may not have created the account. Keep the saved recovery file.
    OutcomeUnknown = 6,
    /// Unexpected internal panic was caught at the FFI boundary (native targets only; on
    /// WebAssembly a panic traps the instance instead).
    InternalPanic = 99,
}

/// Rust-allocated byte buffer returned across FFI; MUST be freed via [`cantus_buffer_free`].
#[repr(C)]
pub struct CantusBuffer {
    /// Pointer to heap-allocated bytes (or null when `len == 0 && cap == 0`).
    pub ptr: *mut u8,
    /// Byte length of valid data.
    pub len: usize,
    /// Original Rust `Vec` capacity.
    pub cap: usize,
}

impl CantusBuffer {
    pub(crate) const fn empty() -> Self {
        Self {
            ptr: core::ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    pub(crate) fn from_vec(mut vec: Vec<u8>) -> Self {
        let ptr = vec.as_mut_ptr();
        let len = vec.len();
        let cap = vec.capacity();
        core::mem::forget(vec);
        Self { ptr, len, cap }
    }
}

thread_local! {
    static LAST_ERROR: RefCell<String> = const { RefCell::new(String::new()) };
}

fn set_last_error(msg: impl Into<String>) {
    let text = msg.into();
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = text;
    });
}

fn clear_last_error() {
    LAST_ERROR.with(|slot| {
        slot.borrow_mut().clear();
    });
}

pub(crate) fn run_ffi(f: impl FnOnce() -> Result<(), (CantusStatus, String)>) -> i32 {
    clear_last_error();
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => CantusStatus::Ok as i32,
        Ok(Err((status, msg))) => {
            set_last_error(msg);
            status as i32
        }
        Err(_) => {
            set_last_error("internal panic caught at FFI boundary");
            CantusStatus::InternalPanic as i32
        }
    }
}

#[allow(clippy::needless_pass_by_value)]
pub(crate) fn map_fermata_err(err: FermataError) -> (CantusStatus, String) {
    let status = match err {
        FermataError::DecryptionFailed => CantusStatus::DecryptionFailed,
        FermataError::RecipientNotFound => CantusStatus::NotFound,
        FermataError::InvalidRecoveryKit | FermataError::InvalidEnvelope => {
            CantusStatus::InvalidArgument
        }
        _ => CantusStatus::CryptoError,
    };
    (status, err.to_string())
}

pub(crate) fn read_bytes<'a>(
    ptr: *const u8,
    len: usize,
) -> Result<&'a [u8], (CantusStatus, String)> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err((
            CantusStatus::InvalidArgument,
            "null input buffer pointer with non-zero length".to_owned(),
        ));
    }
    if isize::try_from(len).is_err() {
        return Err((
            CantusStatus::InvalidArgument,
            "input buffer length exceeds isize::MAX".to_owned(),
        ));
    }
    // SAFETY: Caller guarantees `ptr` is valid for `len` bytes during this FFI call, and `len <= isize::MAX`.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

pub(crate) fn read_str<'a>(ptr: *const u8, len: usize) -> Result<&'a str, (CantusStatus, String)> {
    let raw = read_bytes(ptr, len)?;
    core::str::from_utf8(raw).map_err(|_| {
        (
            CantusStatus::InvalidArgument,
            "input was not valid UTF-8".to_owned(),
        )
    })
}

pub(crate) fn read_id16(ptr: *const u8) -> Result<[u8; 16], (CantusStatus, String)> {
    let raw = read_bytes(ptr, 16)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(raw);
    Ok(out)
}

pub(crate) fn ensure_out_ptr<T>(out: *mut T) -> Result<(), (CantusStatus, String)> {
    if out.is_null() {
        return Err((
            CantusStatus::InvalidArgument,
            "null output pointer".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn write_out<T>(out: *mut T, value: T) -> Result<(), (CantusStatus, String)> {
    ensure_out_ptr(out)?;
    // SAFETY: Caller guarantees `out` points to valid writable storage for `T`.
    unsafe {
        *out = value;
    }
    Ok(())
}

pub(crate) fn decode_padding(code: u8) -> Result<PaddingProfile, (CantusStatus, String)> {
    match code {
        0 => Ok(PaddingProfile::Exact),
        1 => Ok(PaddingProfile::Bucket256),
        2 => Ok(PaddingProfile::Bucket4K),
        other => Err((
            CantusStatus::InvalidArgument,
            format!("invalid padding profile code {other}"),
        )),
    }
}

/// Returns the compiled C-ABI version for startup compatibility checks.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_abi_version() -> u32 {
    abi_version()
}

/// Writes the four-part build version string (e.g., `"0.1.0.6"`) as UTF-8 bytes into `out_buf`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_version_four_part(out_buf: *mut CantusBuffer) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_buf)?;
        let info = cantus_tonic::version_info();
        write_out(
            out_buf,
            CantusBuffer::from_vec(info.four_part.as_bytes().to_vec()),
        )
    })
}

/// Suffix appended to the version display string by builds compiled with the `fast-test-kdf`
/// Cargo feature, so a deployment can detect (and refuse to ship) a test build.
pub const FAST_TEST_KDF_MARKER: &str = " [fast-test-kdf]";

fn version_display_string() -> String {
    let mut text = cantus_tonic::version_info().to_string();
    if cfg!(feature = "fast-test-kdf") {
        text.push_str(FAST_TEST_KDF_MARKER);
    }
    text
}

/// Writes the full version display string (e.g., `"0.1.0.6 (115ae693ba28)"`) into `out_buf`.
///
/// A library compiled with the test-only `fast-test-kdf` Cargo feature (which lets callers opt
/// into weak `Argon2id` parameters) appends `" [fast-test-kdf]"`; production builds never do.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_version_info_string(out_buf: *mut CantusBuffer) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_buf)?;
        write_out(
            out_buf,
            CantusBuffer::from_vec(version_display_string().into_bytes()),
        )
    })
}

/// Copies the calling thread's last error message (UTF-8) into `out_buf`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_last_error(out_buf: *mut CantusBuffer) -> i32 {
    match catch_unwind(AssertUnwindSafe(|| {
        ensure_out_ptr(out_buf)?;
        let msg = LAST_ERROR.with(|slot| slot.borrow().clone());
        write_out(out_buf, CantusBuffer::from_vec(msg.into_bytes()))
    })) {
        Ok(Ok(())) => CantusStatus::Ok as i32,
        Ok(Err((s, _))) => s as i32,
        Err(_) => CantusStatus::InternalPanic as i32,
    }
}

fn take_buffer(buf: *mut CantusBuffer) -> Option<CantusBuffer> {
    if buf.is_null() {
        return None;
    }
    // SAFETY: Caller guarantees `buf` points to a valid `CantusBuffer` from this library.
    Some(unsafe { core::ptr::replace(buf, CantusBuffer::empty()) })
}

/// Zeroizes the entire allocated capacity (`0..cap`) and frees a [`CantusBuffer`] previously
/// allocated by `cantus-ffi`, resetting its fields to zero.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_buffer_free(buf: *mut CantusBuffer) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(taken) = take_buffer(buf)
            && !taken.ptr.is_null()
            && taken.cap > 0
        {
            // SAFETY: `taken` originated from `CantusBuffer::from_vec` in this library, so
            // `taken.ptr` owns `taken.cap` writable bytes; volatile-zeroing the full capacity
            // wipes both live bytes and any spare buffer bytes before deallocation.
            unsafe {
                for idx in 0..taken.cap {
                    core::ptr::write_volatile(taken.ptr.add(idx), 0u8);
                }
                core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                drop(Vec::from_raw_parts(taken.ptr, 0, taken.cap));
            }
        }
    }));
}

/// Drops and zeroizes the Rust object owned by `handle`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_handle_free(handle: CantusHandle) -> i32 {
    run_ffi(|| {
        if !arena::remove(handle) {
            return Err((
                CantusStatus::InvalidHandle,
                "handle was null or already freed".to_owned(),
            ));
        }
        Ok(())
    })
}

/// Generates a fresh 256-bit `UserMasterKey` trapped inside Rust memory, returning its handle.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_master_key_generate(out_handle: *mut CantusHandle) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_handle)?;
        let umk = UserMasterKey::generate().map_err(map_fermata_err)?;
        let handle = arena::insert(ManagedObject::MasterKey(Arc::new(umk)));
        write_out(out_handle, handle)
    })
}

/// Derives an application-isolated `AppKey` handle scoped strictly to `(opus_id, octave_id, app_id)`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_master_key_derive_app_key(
    master_handle: CantusHandle,
    opus_id_16: *const u8,
    octave_id_16: *const u8,
    app_id_ptr: *const u8,
    app_id_len: usize,
    out_app_handle: *mut CantusHandle,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_app_handle)?;
        let opus = OpusId::from_bytes(read_id16(opus_id_16)?);
        let octave = OctaveId::from_bytes(read_id16(octave_id_16)?);
        let app_id = read_str(app_id_ptr, app_id_len)?;

        let app_key = arena::with_master_key(master_handle, |umk| {
            umk.derive_app_key(opus, octave, app_id)
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
        .map_err(map_fermata_err)?;

        let handle = arena::insert(ManagedObject::AppKey(Arc::new(app_key)));
        write_out(out_app_handle, handle)
    })
}

/// Seals `plaintext` into an AAD-bound `Fermata` Vault envelope under `app_handle`.
///
/// `padding_profile`: `0` = `Exact`, `1` = `Bucket256`, `2` = `Bucket4K`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_vault_seal_for_app(
    app_handle: CantusHandle,
    opus_id_16: *const u8,
    octave_id_16: *const u8,
    record_id_16: *const u8,
    version: u64,
    plaintext_ptr: *const u8,
    plaintext_len: usize,
    padding_profile: u8,
    out_envelope: *mut CantusBuffer,
) -> i32 {
    run_ffi(|| {
        write_out(out_envelope, CantusBuffer::empty())?;
        let ctx = EnvelopeContext {
            opus_id: OpusId::from_bytes(read_id16(opus_id_16)?),
            octave_id: OctaveId::from_bytes(read_id16(octave_id_16)?),
            record_id: RecordId::from_bytes(read_id16(record_id_16)?),
            version,
        };
        let plaintext = read_bytes(plaintext_ptr, plaintext_len)?;
        let padding = decode_padding(padding_profile)?;

        let sealed = arena::with_app_key(app_handle, |ak| {
            VaultEnvelope::seal_for_app(&ctx, plaintext, ak, padding)
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
        .map_err(map_fermata_err)?;

        write_out(out_envelope, CantusBuffer::from_vec(sealed))
    })
}

/// Opens and authenticates a `Fermata` Vault envelope under `app_handle` with strict AAD verification.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_vault_open_for_app(
    app_handle: CantusHandle,
    opus_id_16: *const u8,
    octave_id_16: *const u8,
    record_id_16: *const u8,
    version: u64,
    envelope_ptr: *const u8,
    envelope_len: usize,
    out_plaintext: *mut CantusBuffer,
) -> i32 {
    run_ffi(|| {
        write_out(out_plaintext, CantusBuffer::empty())?;
        let ctx = EnvelopeContext {
            opus_id: OpusId::from_bytes(read_id16(opus_id_16)?),
            octave_id: OctaveId::from_bytes(read_id16(octave_id_16)?),
            record_id: RecordId::from_bytes(read_id16(record_id_16)?),
            version,
        };
        let envelope = read_bytes(envelope_ptr, envelope_len)?;

        let opened = arena::with_app_key(app_handle, |ak| {
            VaultEnvelope::open_with_app(&ctx, envelope, ak)
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
        .map_err(map_fermata_err)?;

        write_out(out_plaintext, CantusBuffer::from_vec(opened))
    })
}

/// Generates a Crockford Base32 checksummed Personal Recovery Kit and wraps `master_handle`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_recovery_kit_create_and_wrap(
    master_handle: CantusHandle,
    out_printable_utf8: *mut CantusBuffer,
    out_wrapped: *mut CantusBuffer,
) -> i32 {
    run_ffi(|| {
        write_out(out_printable_utf8, CantusBuffer::empty())?;
        write_out(out_wrapped, CantusBuffer::empty())?;

        let kit = RecoveryKit::generate().map_err(map_fermata_err)?;
        let printable = kit.to_printable_secret();
        let wrapped = arena::with_master_key(master_handle, |umk| kit.wrap_master_key(umk))
            .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
            .map_err(map_fermata_err)?;

        write_out(
            out_printable_utf8,
            CantusBuffer::from_vec(printable.as_slice().to_vec()),
        )?;
        write_out(out_wrapped, CantusBuffer::from_vec(wrapped))
    })
}

/// Restores a `UserMasterKey` handle from a printable Recovery Kit string and wrapped blob.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_recovery_kit_unwrap(
    printable_ptr: *const u8,
    printable_len: usize,
    wrapped_ptr: *const u8,
    wrapped_len: usize,
    out_master_handle: *mut CantusHandle,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_master_handle)?;
        let printable = read_str(printable_ptr, printable_len)?;
        let wrapped = read_bytes(wrapped_ptr, wrapped_len)?;
        let kit = RecoveryKit::from_printable(printable).map_err(map_fermata_err)?;
        let umk = kit.unwrap_master_key(wrapped).map_err(map_fermata_err)?;

        let handle = arena::insert(ManagedObject::MasterKey(Arc::new(umk)));
        write_out(out_master_handle, handle)
    })
}

/// Creates a new default-deny `Keysig` `PolicyEngine` inside Rust memory.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_keysig_new(out_engine_handle: *mut CantusHandle) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_engine_handle)?;
        let handle = arena::insert(ManagedObject::PolicyEngine(Arc::new(RwLock::new(
            PolicyEngine::new(),
        ))));
        write_out(out_engine_handle, handle)
    })
}

/// Dynamically assigns an RBAC `role` to `user_id_16` inside `engine_handle`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_keysig_assign_user_role(
    engine_handle: CantusHandle,
    user_id_16: *const u8,
    role_ptr: *const u8,
    role_len: usize,
) -> i32 {
    run_ffi(|| {
        let uid = UserId::from_bytes(read_id16(user_id_16)?);
        let role = read_str(role_ptr, role_len)?;
        arena::with_policy_engine_mut(engine_handle, |eng| {
            eng.assign_role_to_user(uid, role);
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))
    })
}

/// Dynamically drops an RBAC `role` from `user_id_16` inside `engine_handle`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_keysig_revoke_user_role(
    engine_handle: CantusHandle,
    user_id_16: *const u8,
    role_ptr: *const u8,
    role_len: usize,
) -> i32 {
    run_ffi(|| {
        let uid = UserId::from_bytes(read_id16(user_id_16)?);
        let role = read_str(role_ptr, role_len)?;
        arena::with_policy_engine_mut(engine_handle, |eng| {
            let _ = eng.revoke_role_from_user(uid, role);
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))
    })
}

/// Adds a dynamic RBAC/ABAC policy statement scoped to `role`, `action`, and `resource_type`.
///
/// `allow`: `1` = `Effect::Allow`, `0` = `Effect::Deny` (Explicit Deny always wins).
///
/// Fails with `InvalidArgument`, leaving the engine unchanged, when a policy with the same
/// `policy_id` is already present; an existing policy is never replaced.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cantus_keysig_add_role_policy(
    engine_handle: CantusHandle,
    policy_id_ptr: *const u8,
    policy_id_len: usize,
    allow: u8,
    role_ptr: *const u8,
    role_len: usize,
    action_ptr: *const u8,
    action_len: usize,
    resource_type_ptr: *const u8,
    resource_type_len: usize,
    require_same_octave: u8,
) -> i32 {
    run_ffi(|| {
        let policy_id = read_str(policy_id_ptr, policy_id_len)?;
        let role = read_str(role_ptr, role_len)?;
        let action = read_str(action_ptr, action_len)?;
        let resource_type = read_str(resource_type_ptr, resource_type_len)?;

        let mut stmt = if allow != 0 {
            PolicyStatement::allow(policy_id)
        } else {
            PolicyStatement::deny(policy_id)
        }
        .for_role(role)
        .actions(&[action])
        .on_resource_type(resource_type)
        .when(Condition::OpusMatchesResource);

        if require_same_octave != 0 {
            stmt = stmt.when(Condition::OctaveMatchesResource);
        }

        arena::with_policy_engine_mut(engine_handle, |eng| eng.try_add_policy(stmt))
            .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
            .map_err(|e| (CantusStatus::InvalidArgument, e.to_string()))
    })
}

/// Evaluates `(user, opus, principal_octave, action, resource_type, resource_id, resource_octave)`
/// offline, writing `1` (`Allow`) or `0` (`Deny`) to `out_allowed`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cantus_keysig_evaluate(
    engine_handle: CantusHandle,
    user_id_16: *const u8,
    opus_id_16: *const u8,
    principal_octave_16: *const u8,
    action_ptr: *const u8,
    action_len: usize,
    resource_type_ptr: *const u8,
    resource_type_len: usize,
    resource_id_ptr: *const u8,
    resource_id_len: usize,
    resource_octave_16: *const u8,
    out_allowed: *mut u8,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_allowed)?;
        let user_id = UserId::from_bytes(read_id16(user_id_16)?);
        let opus_id = OpusId::from_bytes(read_id16(opus_id_16)?);
        let principal_octave = OctaveId::from_bytes(read_id16(principal_octave_16)?);
        let resource_octave = OctaveId::from_bytes(read_id16(resource_octave_16)?);
        let action = read_str(action_ptr, action_len)?;
        let resource_type = read_str(resource_type_ptr, resource_type_len)?;
        let resource_id = read_str(resource_id_ptr, resource_id_len)?;

        let principal = PrincipalContext::new(user_id, opus_id, principal_octave, Vec::new());
        let resource = ResourceContext::new(opus_id, resource_octave, resource_type, resource_id);

        let allowed = arena::with_policy_engine(engine_handle, |eng| {
            eng.evaluate(&principal, action, &resource).is_allowed()
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?;

        write_out(out_allowed, u8::from(allowed))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_v3_matches_the_public_header() {
        let header = include_str!("../include/cantus.h");
        let version = cantus_abi_version();
        assert_eq!(version, 3);
        let declaration = format!("#define CANTUS_ABI_VERSION {version}");
        assert!(header.lines().any(|line| line == declaration));
        let unknown = CantusStatus::OutcomeUnknown as i32;
        let declaration = format!("    CANTUS_OUTCOME_UNKNOWN = {unknown},");
        assert!(header.lines().any(|line| line == declaration));
    }

    #[test]
    fn version_string_marks_fast_test_kdf_builds_and_only_those() {
        let text = version_display_string();
        assert!(text.starts_with(&cantus_tonic::version_info().to_string()));
        assert_eq!(
            text.ends_with(FAST_TEST_KDF_MARKER),
            cfg!(feature = "fast-test-kdf")
        );
        assert_eq!(
            text.contains("fast-test-kdf"),
            cfg!(feature = "fast-test-kdf")
        );

        let mut buf = CantusBuffer::empty();
        assert_eq!(cantus_version_info_string(&raw mut buf), 0);
        assert_eq!(buf.len, text.len());
        cantus_buffer_free(&raw mut buf);
    }

    #[test]
    fn keysig_add_role_policy_rejects_a_duplicate_policy_id() {
        let add = |engine, allow| {
            cantus_keysig_add_role_policy(
                engine,
                b"rule-1".as_ptr(),
                6,
                allow,
                b"editor".as_ptr(),
                6,
                b"docs:edit".as_ptr(),
                9,
                b"document".as_ptr(),
                8,
                0,
            )
        };
        let evaluate = |engine| {
            let id = [0x11u8; 16];
            let mut allowed = 0xffu8;
            let status = cantus_keysig_evaluate(
                engine,
                id.as_ptr(),
                id.as_ptr(),
                id.as_ptr(),
                b"docs:edit".as_ptr(),
                9,
                b"document".as_ptr(),
                8,
                b"doc-1".as_ptr(),
                5,
                id.as_ptr(),
                &raw mut allowed,
            );
            (status, allowed)
        };

        let mut engine = 0;
        assert_eq!(cantus_keysig_new(&raw mut engine), 0);
        let user = [0x11u8; 16];
        assert_eq!(
            cantus_keysig_assign_user_role(engine, user.as_ptr(), b"editor".as_ptr(), 6),
            0
        );
        assert_eq!(add(engine, 0), 0);
        assert_eq!(evaluate(engine), (0, 0));

        // Reusing the id must not turn the stored Deny into an Allow.
        assert_eq!(add(engine, 1), CantusStatus::InvalidArgument as i32);
        assert_eq!(evaluate(engine), (0, 0));
        assert_eq!(cantus_handle_free(engine), 0);
    }

    #[test]
    fn metadata_and_last_error_reject_null_out_buf_without_allocating() {
        assert_eq!(
            cantus_version_four_part(core::ptr::null_mut()),
            CantusStatus::InvalidArgument as i32
        );
        assert_eq!(
            cantus_version_info_string(core::ptr::null_mut()),
            CantusStatus::InvalidArgument as i32
        );
        assert_eq!(
            cantus_last_error(core::ptr::null_mut()),
            CantusStatus::InvalidArgument as i32
        );
    }
}
