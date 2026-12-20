//! Extended `extern "C"` ABI surface for `Fermata::Stream` (`0x02`), `Clef` zero-knowledge
//! identity, and `Cadence` offline-first CRDT synchronization (native & WebAssembly).

#![allow(unsafe_code)]

use std::sync::{Arc, Mutex};

#[cfg(not(target_arch = "wasm32"))]
use cantus_cadence::SqliteCadenceStore;
use cantus_cadence::{
    BlindRelayHub, CadenceEngine, CadenceError, CadenceStore, ConflictPolicy, FieldValue,
    MemoryCadenceStore, SyncSummary,
};
#[cfg(not(target_arch = "wasm32"))]
use cantus_clef::SqliteClefStore;
use cantus_clef::{
    ClefError, ClefService, ClefStore, IdentityToken, MemoryClefStore, PendingPasswordLogin,
    RegisterUserRequest, UserProfile, Username,
};
#[cfg(feature = "fast-test-kdf")]
use cantus_fermata::Argon2Params;
use cantus_fermata::{EpochKey, HybridKeyPair, SigningKeyPair, StreamMember, StreamSession};
use cantus_tonic::secret::zeroize_slice;
use cantus_tonic::{DeviceId, OctaveId, OpusId, RecordId, SecretBytes, UserId};

use crate::arena::{
    self, CadenceHandleState, CantusHandle, ClefBackend, ClefHandleState, ManagedObject,
};
use crate::c_api::{
    CantusBuffer, CantusStatus, decode_padding, ensure_out_ptr, map_fermata_err, read_bytes,
    read_id16, read_str, run_ffi, write_out,
};

#[cfg(feature = "fast-test-kdf")]
const FAST_TEST_ARGON2: Argon2Params = Argon2Params {
    memory_kib: 1_024,
    iterations: 1,
    lanes: 1,
};

#[cfg(feature = "fast-test-kdf")]
#[allow(clippy::unnecessary_wraps)]
const fn validate_fast_test_kdf(fast_test_kdf: u8) -> Result<bool, (CantusStatus, String)> {
    Ok(fast_test_kdf != 0)
}

#[cfg(not(feature = "fast-test-kdf"))]
fn validate_fast_test_kdf(fast_test_kdf: u8) -> Result<bool, (CantusStatus, String)> {
    if fast_test_kdf == 0 {
        Ok(false)
    } else {
        Err((
            CantusStatus::InvalidArgument,
            "fast_test_kdf is disabled in production builds (enable Cargo feature `fast-test-kdf` only for synthetic tests)".to_owned(),
        ))
    }
}

#[allow(clippy::needless_pass_by_value)]
pub(crate) fn map_clef_err(err: ClefError) -> (CantusStatus, String) {
    let status = match err {
        ClefError::NotFound => CantusStatus::NotFound,
        ClefError::InvalidUsername | ClefError::PasswordPolicyViolation(_) => {
            CantusStatus::InvalidArgument
        }
        ClefError::AuthenticationFailed
        | ClefError::TokenInvalid
        | ClefError::TokenExpired
        | ClefError::InvalidTotpCode
        | ClefError::TotpReplayDetected
        | ClefError::TotpRequired
        | ClefError::Unauthorized
        | ClefError::RateLimited => CantusStatus::DecryptionFailed,
        _ => CantusStatus::CryptoError,
    };
    (status, err.to_string())
}

#[allow(clippy::needless_pass_by_value)]
pub(crate) fn map_cadence_err(err: CadenceError) -> (CantusStatus, String) {
    let status = match err {
        CadenceError::NotFound => CantusStatus::NotFound,
        CadenceError::Fermata(e) => return map_fermata_err(e),
        CadenceError::InvalidOperation
        | CadenceError::FieldTypeMismatch
        | CadenceError::OpTooLarge { .. }
        | CadenceError::RecordTooLarge { .. } => CantusStatus::InvalidArgument,
        _ => CantusStatus::CryptoError,
    };
    (status, err.to_string())
}

fn write_id16(out: *mut u8, id: &[u8; 16]) -> Result<(), (CantusStatus, String)> {
    if out.is_null() {
        return Err((
            CantusStatus::InvalidArgument,
            "null 16-byte ID output pointer".to_owned(),
        ));
    }
    // SAFETY: Caller guarantees `out` points to 16 writable bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(id.as_ptr(), out, 16);
    }
    Ok(())
}

// =========================================================================
// Fermata Stream (`0x02`) Hybrid PQ Continuous Ratchet
// =========================================================================

/// Creates a paired `epoch = 1` Hybrid PQ (`X25519 + ML-KEM-768`) ratcheting `StreamSession` pair
/// (leaf 0 and leaf 1) for immediate forward-secret bidirectional messaging.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_stream_create_pair(
    opus_id_16: *const u8,
    octave_id_16: *const u8,
    group_id_16: *const u8,
    out_leaf0_handle: *mut CantusHandle,
    out_leaf1_handle: *mut CantusHandle,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_leaf0_handle)?;
        ensure_out_ptr(out_leaf1_handle)?;
        let opus = OpusId::from_bytes(read_id16(opus_id_16)?);
        let octave = OctaveId::from_bytes(read_id16(octave_id_16)?);
        let group_id = read_id16(group_id_16)?;

        let enc0 = HybridKeyPair::generate().map_err(map_fermata_err)?;
        let sig0 = SigningKeyPair::generate().map_err(map_fermata_err)?;
        let enc1 = HybridKeyPair::generate().map_err(map_fermata_err)?;
        let sig1 = SigningKeyPair::generate().map_err(map_fermata_err)?;

        let m0 = StreamMember {
            leaf_index: 0,
            encryption_key: enc0.public_key().clone(),
            signing_key: sig0.verifying_key(),
        };
        let m1 = StreamMember {
            leaf_index: 1,
            encryption_key: enc1.public_key().clone(),
            signing_key: sig1.verifying_key(),
        };

        let (sess0, genesis) =
            StreamSession::create(opus, octave, group_id, 0, &sig0, vec![m0, m1])
                .map_err(map_fermata_err)?;
        let sess1 = StreamSession::join_from_commit_expecting(
            &genesis,
            1,
            &enc1,
            &sig1,
            &sig0.verifying_key(),
            Some((opus, octave, group_id)),
            1,
        )
        .map_err(map_fermata_err)?;

        let h0 = arena::insert(ManagedObject::StreamSession(Arc::new(Mutex::new(sess0))));
        let h1 = arena::insert(ManagedObject::StreamSession(Arc::new(Mutex::new(sess1))));
        write_out(out_leaf0_handle, h0)?;
        write_out(out_leaf1_handle, h1)
    })
}

/// Seals `plaintext` into a forward-secret `Stream` (`0x02`) envelope, advancing the sender ratchet.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_stream_seal(
    stream_handle: CantusHandle,
    plaintext_ptr: *const u8,
    plaintext_len: usize,
    padding_profile: u8,
    out_envelope: *mut CantusBuffer,
) -> i32 {
    run_ffi(|| {
        write_out(out_envelope, CantusBuffer::empty())?;
        let plaintext = read_bytes(plaintext_ptr, plaintext_len)?;
        let padding = decode_padding(padding_profile)?;
        let env = arena::with_stream_mut(stream_handle, |s| s.seal_message(plaintext, padding))
            .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
            .map_err(map_fermata_err)?;
        write_out(out_envelope, CantusBuffer::from_vec(env))
    })
}

/// Opens a `Stream` (`0x02`) envelope (supporting out-of-order delivery while rejecting replays).
#[unsafe(no_mangle)]
pub extern "C" fn cantus_stream_open(
    stream_handle: CantusHandle,
    envelope_ptr: *const u8,
    envelope_len: usize,
    out_plaintext: *mut CantusBuffer,
) -> i32 {
    run_ffi(|| {
        write_out(out_plaintext, CantusBuffer::empty())?;
        let envelope = read_bytes(envelope_ptr, envelope_len)?;
        let (_hdr, pt) = arena::with_stream_mut(stream_handle, |s| s.open_message(envelope))
            .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
            .map_err(map_fermata_err)?;
        write_out(out_plaintext, CantusBuffer::from_vec(pt))
    })
}

// =========================================================================
// Clef Zero-Knowledge Identity Service
// =========================================================================

fn apply_optional_fast_kdf<S: ClefStore>(svc: ClefService<S>, fast_kdf: bool) -> ClefService<S> {
    #[cfg(feature = "fast-test-kdf")]
    {
        if fast_kdf {
            return svc.with_argon2_params(FAST_TEST_ARGON2);
        }
    }
    #[cfg(not(feature = "fast-test-kdf"))]
    let _ = fast_kdf;
    svc
}

fn make_clef_service<S: ClefStore>(
    store: S,
    fast_kdf: bool,
) -> Result<ClefService<S>, (CantusStatus, String)> {
    let auth_kp = SigningKeyPair::generate().map_err(map_fermata_err)?;
    let totp_key = EpochKey::generate(1).map_err(map_fermata_err)?;
    let svc = apply_optional_fast_kdf(ClefService::new(store, auth_kp, totp_key), fast_kdf);
    svc.bootstrap_default_workspace(0).map_err(map_clef_err)?;
    Ok(svc)
}

/// Creates a new in-memory `Clef` identity service handle (bootstrapped with default Opus/Octave).
///
/// Passing `fast_test_kdf != 0` requires the opt-in Cargo feature `fast-test-kdf` (disabled by
/// default in production builds).
#[unsafe(no_mangle)]
pub extern "C" fn cantus_clef_new_memory(
    fast_test_kdf: u8,
    out_clef_handle: *mut CantusHandle,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_clef_handle)?;
        let fast_kdf = validate_fast_test_kdf(fast_test_kdf)?;
        let svc = make_clef_service(MemoryClefStore::new(), fast_kdf)?;
        let h = arena::insert(ManagedObject::ClefService(Arc::new(ClefHandleState {
            backend: ClefBackend::Memory(Box::new(svc)),
            fast_test_kdf: fast_kdf,
        })));
        write_out(out_clef_handle, h)
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn insert_sqlite_clef(
    store: SqliteClefStore,
    bundle: cantus_echo::EchoKeyBundle,
    fast_kdf: bool,
) -> Result<CantusHandle, (CantusStatus, String)> {
    let svc = apply_optional_fast_kdf(
        ClefService::new(store, bundle.authority_keypair, bundle.totp_seal_key)
            .with_opaque_setup(bundle.opaque_setup),
        fast_kdf,
    );
    svc.bootstrap_default_workspace(0).map_err(map_clef_err)?;
    Ok(arena::insert(ManagedObject::ClefService(Arc::new(
        ClefHandleState {
            backend: ClefBackend::Sqlite(Box::new(svc)),
            fast_test_kdf: fast_kdf,
        },
    ))))
}

/// Opens a persistent SQLite-backed `Clef` identity service handle at `db_path` (native only).
///
/// Persists and reloads the service's authority signing keypair, TOTP sealing key, and `OPAQUE`
/// server setup in a sidecar key bundle (`<db_path>.keys`) so existing users and issued tokens
/// remain valid across restarts. The sidecar is written in PLAINTEXT, protected only by
/// owner-only file permissions; use [`cantus_clef_open_sqlite_sealed`] to keep it encrypted under
/// a passphrase instead. Passing `fast_test_kdf != 0` requires the opt-in Cargo feature
/// `fast-test-kdf` (disabled by default in production builds).
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub extern "C" fn cantus_clef_open_sqlite(
    db_path_ptr: *const u8,
    db_path_len: usize,
    fast_test_kdf: u8,
    out_clef_handle: *mut CantusHandle,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_clef_handle)?;
        let fast_kdf = validate_fast_test_kdf(fast_test_kdf)?;
        let path = read_str(db_path_ptr, db_path_len)?;
        let store = SqliteClefStore::open_file(path).map_err(map_clef_err)?;
        let key_path = std::path::PathBuf::from(format!("{path}.keys"));
        let bundle = cantus_echo::EchoKeyBundle::load_or_create_unsealed(&key_path)
            .map_err(|e| (CantusStatus::CryptoError, e.to_string()))?;
        let h = insert_sqlite_clef(store, bundle, fast_kdf)?;
        write_out(out_clef_handle, h)
    })
}

/// Opens a persistent SQLite-backed `Clef` identity service handle at `db_path` whose sidecar key
/// bundle (`<db_path>.keys`) is sealed under `passphrase` (native only).
///
/// Like [`cantus_clef_open_sqlite`], but the authority signing keypair, TOTP sealing key, and
/// `OPAQUE` server setup are stored encrypted (`Argon2id` + a `Fermata` Vault envelope) instead of
/// in plaintext. A missing sidecar is created sealed with `Argon2Params::MIN_PRODUCTION`; an
/// existing one must unseal with the same passphrase, so a wrong passphrase or a plaintext sidecar
/// written by [`cantus_clef_open_sqlite`] fails and no handle is created. The passphrase is read
/// in place from the caller's buffer (which the caller should wipe afterwards), never copied, and
/// must not be empty. Passing `fast_test_kdf != 0` requires the opt-in Cargo feature
/// `fast-test-kdf` and also seals a newly created sidecar with the weak test parameters.
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub extern "C" fn cantus_clef_open_sqlite_sealed(
    db_path_ptr: *const u8,
    db_path_len: usize,
    passphrase_ptr: *const u8,
    passphrase_len: usize,
    fast_test_kdf: u8,
    out_clef_handle: *mut CantusHandle,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_clef_handle)?;
        let fast_kdf = validate_fast_test_kdf(fast_test_kdf)?;
        let path = read_str(db_path_ptr, db_path_len)?;
        let passphrase = read_bytes(passphrase_ptr, passphrase_len)?;
        if passphrase.is_empty() {
            return Err((
                CantusStatus::InvalidArgument,
                "key bundle passphrase must not be empty".to_owned(),
            ));
        }
        #[cfg(feature = "fast-test-kdf")]
        let params = if fast_kdf {
            FAST_TEST_ARGON2
        } else {
            Argon2Params::MIN_PRODUCTION
        };
        #[cfg(not(feature = "fast-test-kdf"))]
        let params = cantus_fermata::Argon2Params::MIN_PRODUCTION;

        // Unseal (or create) the key bundle before touching the database so a wrong passphrase
        // leaves no new database file behind.
        let key_path = std::path::PathBuf::from(format!("{path}.keys"));
        let bundle =
            cantus_echo::EchoKeyBundle::load_or_create_sealed(&key_path, passphrase, params)
                .map_err(|e| (CantusStatus::CryptoError, e.to_string()))?;
        let store = SqliteClefStore::open_file(path).map_err(map_clef_err)?;
        let h = insert_sqlite_clef(store, bundle, fast_kdf)?;
        write_out(out_clef_handle, h)
    })
}

/// Wipes a string's bytes in place (its length and allocation are left unchanged).
pub(crate) fn wipe_string(text: &mut str) {
    // SAFETY: Every byte is overwritten with `0`, and an all-NUL buffer is valid UTF-8, so the
    // `str` invariant holds when the mutable byte borrow ends.
    zeroize_slice(unsafe { text.as_bytes_mut() });
}

/// Owns a registration request and wipes its plaintext password copy when dropped, so the copy
/// is cleared on normal return, on early error returns, and when a panic unwinds through the
/// registration call.
pub(crate) struct WipedRegisterRequest(pub(crate) RegisterUserRequest);

impl Drop for WipedRegisterRequest {
    fn drop(&mut self) {
        wipe_string(&mut self.0.password);
    }
}

fn clef_register_impl<S: ClefStore>(
    svc: &ClefService<S>,
    opus: OpusId,
    octave: OctaveId,
    username_str: &str,
    password_str: &str,
    now_ms: u64,
) -> Result<(UserId, cantus_fermata::UserMasterKey, SecretBytes), (CantusStatus, String)> {
    let username = Username::parse(username_str).map_err(map_clef_err)?;
    let profile = UserProfile::new(&username);
    let req = WipedRegisterRequest(RegisterUserRequest {
        opus_id: opus,
        octave_id: octave,
        username,
        password: password_str.to_owned(),
        profile,
    });
    let reg = svc.register_user(&req.0, now_ms).map_err(map_clef_err)?;
    let kit = reg.recovery_kit.to_printable_secret();
    Ok((reg.user_id, reg.master_key, kit))
}

/// Registers a user with password policy enforcement, returning `out_user_id_16`, a trapped
/// `MasterKey` handle, and the printable Personal Recovery Kit UTF-8 string.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_clef_register_user(
    clef_handle: CantusHandle,
    opus_id_16: *const u8,
    octave_id_16: *const u8,
    username_ptr: *const u8,
    username_len: usize,
    password_ptr: *const u8,
    password_len: usize,
    now_ms: u64,
    out_user_id_16: *mut u8,
    out_master_handle: *mut CantusHandle,
    out_recovery_kit_utf8: *mut CantusBuffer,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_user_id_16)?;
        ensure_out_ptr(out_master_handle)?;
        write_out(out_recovery_kit_utf8, CantusBuffer::empty())?;
        let opus = OpusId::from_bytes(read_id16(opus_id_16)?);
        let octave = OctaveId::from_bytes(read_id16(octave_id_16)?);
        let username = read_str(username_ptr, username_len)?;
        let password = read_str(password_ptr, password_len)?;

        let (user_id, master_key, kit) =
            arena::with_clef(clef_handle, |state| match &state.backend {
                ClefBackend::Memory(svc) => {
                    clef_register_impl(svc, opus, octave, username, password, now_ms)
                }
                #[cfg(not(target_arch = "wasm32"))]
                ClefBackend::Sqlite(svc) => {
                    clef_register_impl(svc, opus, octave, username, password, now_ms)
                }
            })
            .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))??;

        let mk_handle = arena::insert(ManagedObject::MasterKey(Arc::new(master_key)));
        write_id16(out_user_id_16, user_id.as_bytes())?;
        write_out(out_master_handle, mk_handle)?;
        write_out(
            out_recovery_kit_utf8,
            CantusBuffer::from_vec(kit.as_slice().to_vec()),
        )
    })
}

fn clef_login_impl<S: ClefStore>(
    svc: &ClefService<S>,
    opus: OpusId,
    username_str: &str,
    password_str: &str,
    totp_code: Option<u32>,
    fast_test_kdf: bool,
    now_ms: u64,
) -> Result<(Vec<u8>, cantus_fermata::UserMasterKey), (CantusStatus, String)> {
    let username = Username::parse(username_str).map_err(map_clef_err)?;
    let (pending, ke1) =
        PendingPasswordLogin::start(password_str.as_bytes()).map_err(map_clef_err)?;
    let challenge = svc
        .begin_login(opus, &username, &ke1, now_ms)
        .map_err(map_clef_err)?;
    let (proof, vault_kek) = finish_clef_login(pending, &challenge, totp_code, fast_test_kdf)?;
    let session = svc
        .finish_password_login(&proof, now_ms)
        .map_err(map_clef_err)?;
    let umk =
        ClefService::<S>::unwrap_session_master_key(&session, &vault_kek).map_err(map_clef_err)?;
    let token_bytes = session.token.to_bytes().map_err(map_clef_err)?;
    Ok((token_bytes, umk))
}

fn finish_clef_login(
    pending: PendingPasswordLogin,
    challenge: &cantus_clef::OpaqueLoginChallenge,
    totp_code: Option<u32>,
    fast_test_kdf: bool,
) -> Result<(cantus_clef::LoginProof, EpochKey), (CantusStatus, String)> {
    #[cfg(feature = "fast-test-kdf")]
    if fast_test_kdf {
        return pending
            .finish_with_floor(challenge, totp_code, FAST_TEST_ARGON2)
            .map_err(map_clef_err);
    }
    #[cfg(not(feature = "fast-test-kdf"))]
    let _ = fast_test_kdf;
    pending.finish(challenge, totp_code).map_err(map_clef_err)
}

/// Runs full two-step zero-knowledge password login (plus optional TOTP if `totp_code_i64 >= 0`),
/// returning the signed `IdentityToken` bytes and the unlocked `MasterKey` handle.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_clef_login_password(
    clef_handle: CantusHandle,
    opus_id_16: *const u8,
    username_ptr: *const u8,
    username_len: usize,
    password_ptr: *const u8,
    password_len: usize,
    totp_code_i64: i64,
    now_ms: u64,
    out_token_bytes: *mut CantusBuffer,
    out_master_handle: *mut CantusHandle,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_master_handle)?;
        write_out(out_token_bytes, CantusBuffer::empty())?;
        let opus = OpusId::from_bytes(read_id16(opus_id_16)?);
        let username = read_str(username_ptr, username_len)?;
        let password = read_str(password_ptr, password_len)?;
        let totp_code = if totp_code_i64 < 0 {
            None
        } else {
            Some(u32::try_from(totp_code_i64).map_err(|_| {
                (
                    CantusStatus::InvalidArgument,
                    "TOTP code out of u32 range".to_owned(),
                )
            })?)
        };

        let (token_bytes, umk) = arena::with_clef(clef_handle, |state| match &state.backend {
            ClefBackend::Memory(svc) => clef_login_impl(
                svc,
                opus,
                username,
                password,
                totp_code,
                state.fast_test_kdf,
                now_ms,
            ),
            #[cfg(not(target_arch = "wasm32"))]
            ClefBackend::Sqlite(svc) => clef_login_impl(
                svc,
                opus,
                username,
                password,
                totp_code,
                state.fast_test_kdf,
                now_ms,
            ),
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))??;

        let mk_handle = arena::insert(ManagedObject::MasterKey(Arc::new(umk)));
        write_out(out_token_bytes, CantusBuffer::from_vec(token_bytes))?;
        write_out(out_master_handle, mk_handle)
    })
}

/// Verifies a signed `IdentityToken` against `clef_handle` (signature, expiry, future-`iat`,
/// disabled user, and `min_token_issued_at_ms` revocation) and writes the authenticated `UserId`
/// into `out_user_id_16`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_clef_verify_token(
    clef_handle: CantusHandle,
    token_ptr: *const u8,
    token_len: usize,
    now_ms: u64,
    out_user_id_16: *mut u8,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_user_id_16)?;
        let token_raw = read_bytes(token_ptr, token_len)?;
        let token = IdentityToken::from_bytes(token_raw).map_err(map_clef_err)?;
        arena::with_clef(clef_handle, |state| match &state.backend {
            ClefBackend::Memory(svc) => svc.verify_session_token(&token, now_ms),
            #[cfg(not(target_arch = "wasm32"))]
            ClefBackend::Sqlite(svc) => svc.verify_session_token(&token, now_ms),
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
        .map_err(map_clef_err)?;
        write_id16(out_user_id_16, token.claims.user_id.as_bytes())
    })
}

// =========================================================================
// Cadence Offline-First CRDT Engine & Blind Relay Sync
// =========================================================================

/// Creates an in-memory `Cadence` offline-first CRDT sync engine handle.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_cadence_new_memory(
    opus_id_16: *const u8,
    octave_id_16: *const u8,
    device_id_16: *const u8,
    now_ms: u64,
    out_cadence_handle: *mut CantusHandle,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_cadence_handle)?;
        let opus = OpusId::from_bytes(read_id16(opus_id_16)?);
        let octave = OctaveId::from_bytes(read_id16(octave_id_16)?);
        let device = DeviceId::from_bytes(read_id16(device_id_16)?);
        let eng = CadenceEngine::new(MemoryCadenceStore::new(), opus, octave, device, now_ms);
        let h = arena::insert(ManagedObject::CadenceEngine(Arc::new(Mutex::new(
            CadenceHandleState::Memory(eng),
        ))));
        write_out(out_cadence_handle, h)
    })
}

/// Opens a persistent SQLite-backed `Cadence` CRDT sync engine at `db_path` (native only).
#[cfg(not(target_arch = "wasm32"))]
#[unsafe(no_mangle)]
pub extern "C" fn cantus_cadence_open_sqlite(
    db_path_ptr: *const u8,
    db_path_len: usize,
    opus_id_16: *const u8,
    octave_id_16: *const u8,
    device_id_16: *const u8,
    now_ms: u64,
    out_cadence_handle: *mut CantusHandle,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_cadence_handle)?;
        let path = read_str(db_path_ptr, db_path_len)?;
        let opus = OpusId::from_bytes(read_id16(opus_id_16)?);
        let octave = OctaveId::from_bytes(read_id16(octave_id_16)?);
        let device = DeviceId::from_bytes(read_id16(device_id_16)?);
        let store = SqliteCadenceStore::open_file(path).map_err(map_cadence_err)?;
        let eng = CadenceEngine::new(store, opus, octave, device, now_ms);
        let h = arena::insert(ManagedObject::CadenceEngine(Arc::new(Mutex::new(
            CadenceHandleState::Sqlite(eng),
        ))));
        write_out(out_cadence_handle, h)
    })
}

/// Creates a new in-memory blind `Cadence` relay hub handle for multi-engine sync across FFI.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_cadence_relay_new(out_relay_handle: *mut CantusHandle) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_relay_handle)?;
        let h = arena::insert(ManagedObject::BlindRelay(Arc::new(BlindRelayHub::new())));
        write_out(out_relay_handle, h)
    })
}

macro_rules! with_cadence_engine {
    ($state:expr, |$eng:ident| $body:expr) => {
        match $state {
            CadenceHandleState::Memory($eng) => $body,
            #[cfg(not(target_arch = "wasm32"))]
            CadenceHandleState::Sqlite($eng) => $body,
        }
    };
}

/// Sets a UTF-8 scalar text field on `record_id_16` encrypted under `app_key_handle`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_cadence_set_text_field(
    cadence_handle: CantusHandle,
    app_key_handle: CantusHandle,
    record_id_16: *const u8,
    collection_ptr: *const u8,
    collection_len: usize,
    field_ptr: *const u8,
    field_len: usize,
    value_ptr: *const u8,
    value_len: usize,
    now_ms: u64,
) -> i32 {
    run_ffi(|| {
        let rec_id = RecordId::from_bytes(read_id16(record_id_16)?);
        let collection = read_str(collection_ptr, collection_len)?;
        let field = read_str(field_ptr, field_len)?;
        let value = read_str(value_ptr, value_len)?;

        arena::with_cadence_and_app_key(cadence_handle, app_key_handle, |state, ak| {
            let epoch = ak.as_epoch_key().map_err(map_fermata_err)?;
            with_cadence_engine!(state, |eng| {
                eng.set_field(
                    rec_id,
                    collection,
                    field,
                    FieldValue::Text(value.to_owned()),
                    ConflictPolicy::LastWriteWins,
                    &epoch,
                    now_ms,
                )
                .map_err(map_cadence_err)
            })
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))??;
        Ok(())
    })
}

fn read_text_field_impl<S: CadenceStore>(
    eng: &CadenceEngine<S>,
    rec_id: RecordId,
    field: &str,
    epoch: &EpochKey,
) -> Result<String, (CantusStatus, String)> {
    let rec = eng
        .get_record(rec_id, epoch)
        .map_err(map_cadence_err)?
        .ok_or_else(|| (CantusStatus::NotFound, "record not found".to_owned()))?;
    let cell = rec
        .fields
        .get(field)
        .ok_or_else(|| (CantusStatus::NotFound, "field not found".to_owned()))?;
    match &cell.value {
        FieldValue::Text(s) => Ok(s.clone()),
        FieldValue::CollaborativeText(crdt) => Ok(crdt.render_string()),
        _ => Err((
            CantusStatus::InvalidArgument,
            "field is not text or collaborative text".to_owned(),
        )),
    }
}

/// Reads a decrypted UTF-8 scalar or collaborative text field from `record_id_16`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_cadence_get_text_field(
    cadence_handle: CantusHandle,
    app_key_handle: CantusHandle,
    record_id_16: *const u8,
    field_ptr: *const u8,
    field_len: usize,
    out_value_utf8: *mut CantusBuffer,
) -> i32 {
    run_ffi(|| {
        write_out(out_value_utf8, CantusBuffer::empty())?;
        let rec_id = RecordId::from_bytes(read_id16(record_id_16)?);
        let field = read_str(field_ptr, field_len)?;

        let text = arena::with_cadence_and_app_key(cadence_handle, app_key_handle, |state, ak| {
            let epoch = ak.as_epoch_key().map_err(map_fermata_err)?;
            with_cadence_engine!(state, |eng| {
                read_text_field_impl(eng, rec_id, field, &epoch)
            })
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))??;

        write_out(out_value_utf8, CantusBuffer::from_vec(text.into_bytes()))
    })
}

/// Inserts UTF-8 text into a causal RGA collaborative text field at `visible_pos`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_cadence_insert_collab_text(
    cadence_handle: CantusHandle,
    app_key_handle: CantusHandle,
    record_id_16: *const u8,
    collection_ptr: *const u8,
    collection_len: usize,
    field_ptr: *const u8,
    field_len: usize,
    visible_pos: usize,
    text_ptr: *const u8,
    text_len: usize,
    now_ms: u64,
) -> i32 {
    run_ffi(|| {
        let rec_id = RecordId::from_bytes(read_id16(record_id_16)?);
        let collection = read_str(collection_ptr, collection_len)?;
        let field = read_str(field_ptr, field_len)?;
        let text = read_str(text_ptr, text_len)?;

        arena::with_cadence_and_app_key(cadence_handle, app_key_handle, |state, ak| {
            let epoch = ak.as_epoch_key().map_err(map_fermata_err)?;
            with_cadence_engine!(state, |eng| {
                eng.insert_text(rec_id, collection, field, visible_pos, text, &epoch, now_ms)
                    .map_err(map_cadence_err)
            })
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))??;
        Ok(())
    })
}

/// Moves `record_id_16` into Trash (soft-delete) while preserving concurrent offline edits.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_cadence_soft_delete(
    cadence_handle: CantusHandle,
    app_key_handle: CantusHandle,
    record_id_16: *const u8,
    collection_ptr: *const u8,
    collection_len: usize,
    now_ms: u64,
) -> i32 {
    run_ffi(|| {
        let rec_id = RecordId::from_bytes(read_id16(record_id_16)?);
        let collection = read_str(collection_ptr, collection_len)?;

        arena::with_cadence_and_app_key(cadence_handle, app_key_handle, |state, ak| {
            let epoch = ak.as_epoch_key().map_err(map_fermata_err)?;
            with_cadence_engine!(state, |eng| {
                eng.soft_delete(rec_id, collection, &epoch, now_ms)
                    .map_err(map_cadence_err)
            })
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))??;
        Ok(())
    })
}

/// Restores a previously soft-deleted record from Trash.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_cadence_restore(
    cadence_handle: CantusHandle,
    app_key_handle: CantusHandle,
    record_id_16: *const u8,
    collection_ptr: *const u8,
    collection_len: usize,
    now_ms: u64,
) -> i32 {
    run_ffi(|| {
        let rec_id = RecordId::from_bytes(read_id16(record_id_16)?);
        let collection = read_str(collection_ptr, collection_len)?;

        arena::with_cadence_and_app_key(cadence_handle, app_key_handle, |state, ak| {
            let epoch = ak.as_epoch_key().map_err(map_fermata_err)?;
            with_cadence_engine!(state, |eng| {
                eng.restore_from_trash(rec_id, collection, &epoch, now_ms)
                    .map_err(map_cadence_err)
            })
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))??;
        Ok(())
    })
}

/// Permanently hard-deletes and crypto-shreds `record_id_16`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_cadence_shred(
    cadence_handle: CantusHandle,
    app_key_handle: CantusHandle,
    record_id_16: *const u8,
    collection_ptr: *const u8,
    collection_len: usize,
    now_ms: u64,
) -> i32 {
    run_ffi(|| {
        let rec_id = RecordId::from_bytes(read_id16(record_id_16)?);
        let collection = read_str(collection_ptr, collection_len)?;

        arena::with_cadence_and_app_key(cadence_handle, app_key_handle, |state, ak| {
            let epoch = ak.as_epoch_key().map_err(map_fermata_err)?;
            with_cadence_engine!(state, |eng| {
                eng.shred_record(rec_id, collection, &epoch, now_ms)
                    .map_err(map_cadence_err)
            })
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))??;
        Ok(())
    })
}

/// Writes record lifecycle status into `out_status`: `0`=Missing, `1`=Active, `2`=Trashed, `3`=Shredded.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_cadence_record_status(
    cadence_handle: CantusHandle,
    app_key_handle: CantusHandle,
    record_id_16: *const u8,
    out_status: *mut u8,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_status)?;
        let rec_id = RecordId::from_bytes(read_id16(record_id_16)?);
        let code = arena::with_cadence_and_app_key(cadence_handle, app_key_handle, |state, ak| {
            let epoch = ak.as_epoch_key().map_err(map_fermata_err)?;
            let maybe = with_cadence_engine!(state, |eng| {
                eng.get_record(rec_id, &epoch).map_err(map_cadence_err)
            })?;
            Ok::<u8, (CantusStatus, String)>(match maybe {
                None => 0,
                Some(r) if r.is_shredded() => 3,
                Some(r) if r.is_trashed() => 2,
                Some(_) => 1,
            })
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))??;
        write_out(out_status, code)
    })
}

/// Most back-to-back `sync_with` rounds one FFI sync call runs while the relay still has more
/// ops than a single round pulls.
const MAX_SYNC_ROUNDS: usize = 64;

/// Calls `sync_once` until it reports nothing more pending (at most [`MAX_SYNC_ROUNDS`] times) and
/// returns the summed `(pushed, applied)` op counts, so FFI callers get a complete sync from one
/// call. An error in a later round is returned as-is; the rounds before it stay applied.
pub(crate) fn sync_until_drained(
    mut sync_once: impl FnMut() -> Result<SyncSummary, (CantusStatus, String)>,
) -> Result<(u64, u64), (CantusStatus, String)> {
    let (mut pushed, mut applied) = (0u64, 0u64);
    for _ in 0..MAX_SYNC_ROUNDS {
        let summary = sync_once()?;
        pushed = pushed.saturating_add(summary.pushed_ops as u64);
        applied = applied.saturating_add(summary.applied_remote_ops as u64);
        if !summary.more_pending {
            break;
        }
    }
    Ok((pushed, applied))
}

/// Synchronizes `cadence_handle` with `relay_handle` (pushing local encrypted ops and merging
/// remote encrypted ops), writing counts into `out_pushed` and `out_applied`.
///
/// Repeats the sync while the engine reports more remote ops pending (at most 64 rounds) and
/// reports the summed counts.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_cadence_sync_with_relay(
    cadence_handle: CantusHandle,
    relay_handle: CantusHandle,
    cursor_ptr: *const u8,
    cursor_len: usize,
    app_key_handle: CantusHandle,
    now_ms: u64,
    out_pushed: *mut u64,
    out_applied: *mut u64,
) -> i32 {
    run_ffi(|| {
        // Validate both out-pointers BEFORE syncing so a bad pointer cannot leave a completed
        // (pushed + applied) sync reported as a failure.
        ensure_out_ptr(out_pushed)?;
        ensure_out_ptr(out_applied)?;
        let cursor = read_str(cursor_ptr, cursor_len)?;
        let (pushed, applied) = arena::with_cadence_relay_and_app_key(
            cadence_handle,
            relay_handle,
            app_key_handle,
            |state, relay, ak| {
                let epoch = ak.as_epoch_key().map_err(map_fermata_err)?;
                sync_until_drained(|| {
                    with_cadence_engine!(&mut *state, |eng| {
                        eng.sync_with(relay, cursor, &epoch, now_ms)
                            .map_err(map_cadence_err)
                    })
                })
            },
        )
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))??;
        write_out(out_pushed, pushed)?;
        write_out(out_applied, applied)
    })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::c_api::{cantus_buffer_free, cantus_handle_free};

    #[test]
    fn sync_until_drained_sums_rounds_and_stops_at_the_round_bound() {
        let round = |more_pending| SyncSummary {
            pushed_ops: 2,
            applied_remote_ops: 3,
            more_pending,
            ..SyncSummary::default()
        };
        let mut calls = 0usize;
        let drained = sync_until_drained(|| {
            calls += 1;
            Ok(round(calls < 3))
        });
        assert_eq!((drained, calls), (Ok((6, 9)), 3));

        let mut calls = 0usize;
        let bounded = sync_until_drained(|| {
            calls += 1;
            Ok(round(true))
        });
        assert_eq!(calls, MAX_SYNC_ROUNDS);
        assert_eq!(bounded, Ok((2 * 64, 3 * 64)));

        let mut calls = 0usize;
        let failed = sync_until_drained(|| {
            calls += 1;
            if calls == 2 {
                Err((CantusStatus::CryptoError, "transport".to_owned()))
            } else {
                Ok(round(true))
            }
        });
        assert_eq!(
            failed,
            Err((CantusStatus::CryptoError, "transport".to_owned()))
        );
    }

    #[test]
    fn sqlite_clef_persists_opaque_and_authority_keys_across_reopen() {
        let suffix = u64::from_be_bytes(cantus_fermata::random_array::<8>().unwrap_or([0; 8]));
        let db_path = std::env::temp_dir().join(format!("cantus_ffi_clef_{suffix:016x}.db"));
        let key_path = std::path::PathBuf::from(format!("{}.keys", db_path.display()));
        let db_str = db_path.to_string_lossy().into_owned();
        let default_id = *OpusId::DEFAULT.as_bytes();
        let t0 = 1_768_500_000_000_u64;

        // Session 1: open SQLite Clef (production Argon2id), register user, login, close handle.
        let mut clef1: CantusHandle = 0;
        assert_eq!(
            cantus_clef_open_sqlite(db_str.as_ptr(), db_str.len(), 0, &raw mut clef1),
            0
        );
        let mut uid = [0u8; 16];
        let mut reg_mk: CantusHandle = 0;
        let mut kit_buf = CantusBuffer::empty();
        assert_eq!(
            cantus_clef_register_user(
                clef1,
                default_id.as_ptr(),
                default_id.as_ptr(),
                b"reopen_alice".as_ptr(),
                12,
                b"Strong!Pass99#Reopen".as_ptr(),
                20,
                t0,
                uid.as_mut_ptr(),
                &raw mut reg_mk,
                &raw mut kit_buf,
            ),
            0
        );
        cantus_buffer_free(&raw mut kit_buf);

        let mut tok1_buf = CantusBuffer::empty();
        let mut mk1: CantusHandle = 0;
        assert_eq!(
            cantus_clef_login_password(
                clef1,
                default_id.as_ptr(),
                b"reopen_alice".as_ptr(),
                12,
                b"Strong!Pass99#Reopen".as_ptr(),
                20,
                -1,
                t0 + 100,
                &raw mut tok1_buf,
                &raw mut mk1,
            ),
            0
        );
        let tok1_bytes = if tok1_buf.ptr.is_null() || tok1_buf.len == 0 {
            Vec::new()
        } else {
            // SAFETY: Valid Rust-allocated CantusBuffer.
            unsafe { core::slice::from_raw_parts(tok1_buf.ptr, tok1_buf.len).to_vec() }
        };
        cantus_buffer_free(&raw mut tok1_buf);
        for h in [mk1, reg_mk, clef1] {
            assert_eq!(cantus_handle_free(h), 0);
        }

        // Session 2: reopen SAME SQLite path -> persisted OPAQUE setup & authority keypair MUST
        // authenticate the existing user AND verify the pre-restart token!
        let mut clef2: CantusHandle = 0;
        assert_eq!(
            cantus_clef_open_sqlite(db_str.as_ptr(), db_str.len(), 0, &raw mut clef2),
            0
        );
        let mut verified_uid = [0u8; 16];
        assert_eq!(
            cantus_clef_verify_token(
                clef2,
                tok1_bytes.as_ptr(),
                tok1_bytes.len(),
                t0 + 200,
                verified_uid.as_mut_ptr(),
            ),
            0
        );
        assert_eq!(verified_uid, uid);

        let mut tok2_buf = CantusBuffer::empty();
        let mut mk2: CantusHandle = 0;
        assert_eq!(
            cantus_clef_login_password(
                clef2,
                default_id.as_ptr(),
                b"reopen_alice".as_ptr(),
                12,
                b"Strong!Pass99#Reopen".as_ptr(),
                20,
                -1,
                t0 + 300,
                &raw mut tok2_buf,
                &raw mut mk2,
            ),
            0
        );
        cantus_buffer_free(&raw mut tok2_buf);
        for h in [mk2, clef2] {
            assert_eq!(cantus_handle_free(h), 0);
        }

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(&key_path);
    }

    #[test]
    fn wipe_string_zeroes_the_password_copy_in_place() {
        let mut text = "Strong!Pass99#Wipe".to_owned();
        let (ptr, len) = (text.as_ptr(), text.len());
        wipe_string(&mut text);
        assert_eq!((text.as_ptr(), text.len()), (ptr, len));
        assert!(text.bytes().all(|b| b == 0));
    }

    #[test]
    fn sealed_sqlite_clef_requires_the_passphrase_and_never_writes_a_plaintext_bundle() {
        let suffix = u64::from_be_bytes(cantus_fermata::random_array::<8>().unwrap_or([0; 8]));
        let db_path = std::env::temp_dir().join(format!("cantus_ffi_sealed_{suffix:016x}.db"));
        let key_path = std::path::PathBuf::from(format!("{}.keys", db_path.display()));
        let db_str = db_path.to_string_lossy().into_owned();
        let fast = u8::from(cfg!(feature = "fast-test-kdf"));
        let open = |passphrase: &[u8], out: *mut CantusHandle| {
            cantus_clef_open_sqlite_sealed(
                db_str.as_ptr(),
                db_str.len(),
                passphrase.as_ptr(),
                passphrase.len(),
                fast,
                out,
            )
        };

        // Bad arguments are rejected before any file is created.
        let mut h: CantusHandle = 0;
        assert_eq!(
            open(b"pass", core::ptr::null_mut()),
            CantusStatus::InvalidArgument as i32
        );
        assert_eq!(open(b"", &raw mut h), CantusStatus::InvalidArgument as i32);
        assert_eq!(h, 0);
        assert!(!key_path.exists());
        assert!(!db_path.exists());

        // First open creates a sealed sidecar; the same passphrase reopens it.
        assert_eq!(open(b"correct horse battery", &raw mut h), 0);
        assert_ne!(h, 0);
        assert_eq!(cantus_handle_free(h), 0);
        let sealed = std::fs::read(&key_path).unwrap_or_default();
        assert_ne!(sealed.len(), 0);
        assert!(cantus_echo::EchoKeyBundle::from_canonical_bytes(&sealed).is_err());
        let mut h2: CantusHandle = 0;
        assert_eq!(open(b"correct horse battery", &raw mut h2), 0);
        assert_eq!(cantus_handle_free(h2), 0);

        // A wrong passphrase, and the unsealed opener, both fail closed on the sealed sidecar.
        let mut h3: CantusHandle = 0;
        assert_ne!(open(b"wrong passphrase", &raw mut h3), 0);
        assert_eq!(h3, 0);
        assert_ne!(
            cantus_clef_open_sqlite(db_str.as_ptr(), db_str.len(), 0, &raw mut h3),
            0
        );
        assert_eq!(h3, 0);
        assert_eq!(std::fs::read(&key_path).unwrap_or_default(), sealed);

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(&key_path);
    }

    #[cfg(not(feature = "fast-test-kdf"))]
    #[test]
    fn production_ffi_rejects_fast_test_kdf_and_null_out_pointers() {
        let mut h: CantusHandle = 0;
        assert_eq!(
            cantus_clef_new_memory(1, &raw mut h),
            CantusStatus::InvalidArgument as i32
        );
        assert_eq!(h, 0);

        let p = b"ignored.db";
        assert_eq!(
            cantus_clef_open_sqlite(p.as_ptr(), p.len(), 1, &raw mut h),
            CantusStatus::InvalidArgument as i32
        );
        assert_eq!(h, 0);

        // Null output handle pointer fails BEFORE arena insertion.
        assert_eq!(
            crate::c_api::cantus_master_key_generate(core::ptr::null_mut()),
            CantusStatus::InvalidArgument as i32
        );
    }

    #[test]
    fn sync_with_relay_validates_out_pointers_before_touching_handles() {
        // Handles are deliberately invalid: an `InvalidArgument` (not `InvalidHandle`) status
        // proves the null out-pointers are rejected before any handle lookup or sync work.
        let cursor = b"relay";
        let mut count = 0u64;
        assert_eq!(
            cantus_cadence_sync_with_relay(
                0,
                0,
                cursor.as_ptr(),
                cursor.len(),
                0,
                0,
                core::ptr::null_mut(),
                &raw mut count,
            ),
            CantusStatus::InvalidArgument as i32
        );
        assert_eq!(
            cantus_cadence_sync_with_relay(
                0,
                0,
                cursor.as_ptr(),
                cursor.len(),
                0,
                0,
                &raw mut count,
                core::ptr::null_mut(),
            ),
            CantusStatus::InvalidArgument as i32
        );
        assert_eq!(
            cantus_cadence_sync_with_relay(
                0,
                0,
                cursor.as_ptr(),
                cursor.len(),
                0,
                0,
                &raw mut count,
                &raw mut count,
            ),
            CantusStatus::InvalidHandle as i32
        );
    }
}
