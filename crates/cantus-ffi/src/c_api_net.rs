//! Native networking & cross-process IPC `extern "C"` ABI boundary (`cantus-echo` TCP +
//! `cantus-clef` Mode 2 OS IPC).
//!
//! Strictly gated to non-`wasm32` targets so `cantus_ffi.wasm` stays dependency-free and compact.

#![allow(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cantus_clef::{
    ClefService, IdentityClaims, IdentityToken, LocalIdentityBroker, LocalIpcClient,
    LocalIpcDescriptor, LocalIpcServer, MemoryClefStore, PasswordPolicy, PendingPasswordLogin,
    RegisterUserRequest, UserProfile, Username,
};
use cantus_echo::{EchoClient, EchoError, EchoKitFile, EchoServer, NewPassword};
use cantus_fermata::{SigningKeyPair, UserMasterKey, VerifyingKey, random_array};
use cantus_tonic::{OctaveId, OpusId, SecretBytes, UserId};

use crate::arena::{self, CadenceHandleState, CantusHandle, ManagedObject};
use crate::c_api::{
    CantusBuffer, CantusStatus, ensure_out_ptr, map_fermata_err, read_bytes, read_id16, read_str,
    run_ffi, write_out,
};
use crate::c_api_ext::{WipedRegisterRequest, map_cadence_err, map_clef_err, sync_until_drained};

#[allow(clippy::needless_pass_by_value)]
fn map_echo_err(err: EchoError) -> (CantusStatus, String) {
    match err {
        EchoError::Fermata(e) => map_fermata_err(e),
        EchoError::Clef(e) => map_clef_err(e),
        EchoError::Cadence(e) => map_cadence_err(e),
        EchoError::Config(msg) => (CantusStatus::InvalidArgument, msg),
        EchoError::OutcomeUnknown => (CantusStatus::OutcomeUnknown, err.to_string()),
        other => (CantusStatus::CryptoError, other.to_string()),
    }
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

fn write_bytes32(out: *mut u8, bytes: &[u8; 32]) -> Result<(), (CantusStatus, String)> {
    if out.is_null() {
        return Err((
            CantusStatus::InvalidArgument,
            "null 32-byte key output pointer".to_owned(),
        ));
    }
    // SAFETY: Caller guarantees `out` points to 32 writable bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, 32);
    }
    Ok(())
}

// =========================================================================
// Live Encrypted TCP Echo (`cantus-echo`)
// =========================================================================

/// Starts an in-memory encrypted TCP [`EchoServer`] bound to `bind_ptr` (e.g., `"127.0.0.1:0"`)
/// with session authentication enabled by default and open self-registration into an `Opus`
/// that does not exist yet. The default `Opus` and `Octave` (`OpusId::DEFAULT` /
/// `OctaveId::DEFAULT`) are never open: only an invite can create them. Registering a further
/// user into an existing `Octave` needs an invite from [`cantus_echo_issue_registration_invite`].
///
/// Writes the opaque server handle into `out_echo_handle`, the bound TCP socket address UTF-8
/// string into `out_addr_utf8`, and the server's 32-byte `Ed25519` transport key into
/// `out_node_vk_32` for client MITM pinning.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_echo_start_in_memory(
    bind_ptr: *const u8,
    bind_len: usize,
    out_echo_handle: *mut CantusHandle,
    out_addr_utf8: *mut CantusBuffer,
    out_node_vk_32: *mut u8,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_echo_handle)?;
        ensure_out_ptr(out_node_vk_32)?;
        write_out(out_addr_utf8, CantusBuffer::empty())?;
        let bind_addr = read_str(bind_ptr, bind_len)?;
        let server = EchoServer::builder()
            .bind(bind_addr)
            .with_registration_policy(cantus_echo::RegistrationPolicy::OpenIsolatedOpus)
            .start()
            .map_err(map_echo_err)?;

        let addr_str = server.local_addr().to_string();
        let node_vk = *server.node_verifying_key().as_bytes();
        let handle = arena::insert(ManagedObject::EchoServer(Arc::new(server)));

        write_out(out_echo_handle, handle)?;
        write_out(out_addr_utf8, CantusBuffer::from_vec(addr_str.into_bytes()))?;
        write_bytes32(out_node_vk_32, &node_vk)
    })
}

/// Connects a [`EchoClient`] over mutually-authenticated `cantus-fermata::channel` TCP to
/// `addr_ptr` (e.g., `"127.0.0.1:7443"`), optionally pinning `expected_node_vk_32_nullable`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_echo_connect(
    addr_ptr: *const u8,
    addr_len: usize,
    expected_node_vk_32_nullable: *const u8,
    out_client_handle: *mut CantusHandle,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_client_handle)?;
        let target_text = read_str(addr_ptr, addr_len)?;
        let addr: SocketAddr = target_text.parse().map_err(|_| {
            (
                CantusStatus::InvalidArgument,
                format!("invalid echo relay socket address: {target_text}"),
            )
        })?;

        let mut builder = EchoClient::builder().connect_to(addr);
        if !expected_node_vk_32_nullable.is_null() {
            let vk_slice = read_bytes(expected_node_vk_32_nullable, 32)?;
            let vk_arr: [u8; 32] = vk_slice.try_into().map_err(|_| {
                (
                    CantusStatus::InvalidArgument,
                    "expected 32-byte verifying key".to_owned(),
                )
            })?;
            builder = builder.expect_server_key(VerifyingKey::from_bytes(vk_arr));
        }

        let client = builder.connect().map_err(map_echo_err)?;
        let handle = arena::insert(ManagedObject::EchoClient(Arc::new(client)));
        write_out(out_client_handle, handle)
    })
}

/// Queries the connected Echo relay over encrypted TCP and writes its four-part version UTF-8 string
/// into `out_version_utf8`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_echo_client_server_version(
    client_handle: CantusHandle,
    out_version_utf8: *mut CantusBuffer,
) -> i32 {
    run_ffi(|| {
        write_out(out_version_utf8, CantusBuffer::empty())?;
        let info = arena::with_echo_client(client_handle, EchoClient::server_info)
            .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
            .map_err(map_echo_err)?;
        write_out(
            out_version_utf8,
            CantusBuffer::from_vec(info.four_part_version.into_bytes()),
        )
    })
}

/// Mints a single-use registration invite on the in-process [`EchoServer`] behind `echo_handle`,
/// bound to `(opus_id, octave_id)` and valid for `ttl_ms`, writing the 32-byte token to
/// `out_invite_32`. Pass it to [`cantus_echo_client_register_user_with_invite`].
#[unsafe(no_mangle)]
pub extern "C" fn cantus_echo_issue_registration_invite(
    echo_handle: CantusHandle,
    opus_id_16: *const u8,
    octave_id_16: *const u8,
    ttl_ms: u64,
    out_invite_32: *mut u8,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_invite_32)?;
        let opus_id = OpusId::from_bytes(read_id16(opus_id_16)?);
        let octave_id = OctaveId::from_bytes(read_id16(octave_id_16)?);
        let invite = arena::with_echo_server(echo_handle, |server| {
            server.issue_registration_invite(opus_id, octave_id, ttl_ms)
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
        .map_err(map_echo_err)?;
        write_bytes32(out_invite_32, &invite)
    })
}

/// Registers a user blindly over encrypted TCP using two-step `OPAQUE` registration while
/// enforcing `Argon2Params::MIN_PRODUCTION`, returning `out_user_id_16` and a trapped `MasterKey`
/// handle.
///
/// `kit_path_ptr` is the UTF-8 path of a new file. The private recovery file is saved there and
/// read back before the account is created. An existing file is refused. Anyone holding the file
/// can take over the account.
///
/// Presents no invite, so it succeeds only where the relay admits the registration without one
/// (open self-registration into a new `Opus`, or member registration when the relay allows it).
/// Use [`cantus_echo_client_register_user_with_invite`] for an invite-only relay.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_echo_client_register_user(
    client_handle: CantusHandle,
    opus_id_16: *const u8,
    octave_id_16: *const u8,
    username_ptr: *const u8,
    username_len: usize,
    password_ptr: *const u8,
    password_len: usize,
    kit_path_ptr: *const u8,
    kit_path_len: usize,
    now_ms: u64,
    out_user_id_16: *mut u8,
    out_master_handle: *mut CantusHandle,
) -> i32 {
    cantus_echo_client_register_user_with_invite(
        client_handle,
        opus_id_16,
        octave_id_16,
        username_ptr,
        username_len,
        password_ptr,
        password_len,
        core::ptr::null(),
        kit_path_ptr,
        kit_path_len,
        now_ms,
        out_user_id_16,
        out_master_handle,
    )
}

/// Same as [`cantus_echo_client_register_user`], presenting the single-use 32-byte registration
/// invite at `invite_32_nullable` (null presents none). An invite is how a user joins an
/// existing `Octave`, and how any user registers on an invite-only relay.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cantus_echo_client_register_user_with_invite(
    client_handle: CantusHandle,
    opus_id_16: *const u8,
    octave_id_16: *const u8,
    username_ptr: *const u8,
    username_len: usize,
    password_ptr: *const u8,
    password_len: usize,
    invite_32_nullable: *const u8,
    kit_path_ptr: *const u8,
    kit_path_len: usize,
    now_ms: u64,
    out_user_id_16: *mut u8,
    out_master_handle: *mut CantusHandle,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_user_id_16)?;
        ensure_out_ptr(out_master_handle)?;
        let invite: Option<[u8; 32]> = if invite_32_nullable.is_null() {
            None
        } else {
            Some(
                read_bytes(invite_32_nullable, 32)?
                    .try_into()
                    .map_err(|_| {
                        (
                            CantusStatus::InvalidArgument,
                            "expected 32-byte registration invite".to_owned(),
                        )
                    })?,
            )
        };
        let kit_path = read_str(kit_path_ptr, kit_path_len)?;
        let opus_id = OpusId::from_bytes(read_id16(opus_id_16)?);
        let octave_id = OctaveId::from_bytes(read_id16(octave_id_16)?);
        let user_text = read_str(username_ptr, username_len)?;
        let secret_text = read_str(password_ptr, password_len)?;
        let username = Username::parse(user_text).map_err(map_clef_err)?;
        let profile = UserProfile::new(&username);
        let req = WipedRegisterRequest(RegisterUserRequest {
            opus_id,
            octave_id,
            username,
            password: secret_text.to_owned(),
            profile,
        });
        let policy = PasswordPolicy::standard();

        let registered = arena::with_echo_client(client_handle, |client| {
            let mut kit = EchoKitFile::reserve(kit_path).map_err(|_| EchoError::KitStorage)?;
            client.enrol_account(&req.0, &NewPassword::new(&policy), invite, now_ms, &mut kit)
        });
        drop(req);
        let registered = registered
            .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
            .map_err(map_echo_err)?;

        let mk_handle = arena::insert(ManagedObject::MasterKey(Arc::new(registered.master_key)));
        write_id16(out_user_id_16, registered.user_id.as_bytes())?;
        write_out(out_master_handle, mk_handle)
    })
}

/// Runs full two-step blind `OPAQUE` password login over encrypted TCP (plus optional TOTP when
/// `totp_code_i64 >= 0`), enforcing `Argon2Params::MIN_PRODUCTION`, binding this TCP session on
/// the Echo relay, and returning the signed `IdentityToken` bytes + unlocked `MasterKey` handle.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_echo_client_login_password(
    client_handle: CantusHandle,
    opus_id_16: *const u8,
    username_ptr: *const u8,
    username_len: usize,
    password_ptr: *const u8,
    password_len: usize,
    totp_code_i64: i64,
    out_token_bytes: *mut CantusBuffer,
    out_master_handle: *mut CantusHandle,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_master_handle)?;
        write_out(out_token_bytes, CantusBuffer::empty())?;
        let opus_id = OpusId::from_bytes(read_id16(opus_id_16)?);
        let user_text = read_str(username_ptr, username_len)?;
        let secret_text = read_str(password_ptr, password_len)?;
        let username = Username::parse(user_text).map_err(map_clef_err)?;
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

        let (token_bytes, umk) = arena::with_echo_client(client_handle, |client| {
            let (pending, ke1) =
                PendingPasswordLogin::start(secret_text.as_bytes()).map_err(map_clef_err)?;
            let challenge = client
                .begin_password_login(opus_id, &username, &ke1)
                .map_err(map_echo_err)?;
            let (proof, vault_kek) = pending
                .finish(&challenge, totp_code)
                .map_err(map_clef_err)?;
            let session = client.finish_password_login(&proof).map_err(map_echo_err)?;
            let umk =
                ClefService::<MemoryClefStore>::unwrap_session_master_key(&session, &vault_kek)
                    .map_err(map_clef_err)?;
            let token_bytes = session.token.to_bytes().map_err(map_clef_err)?;
            Ok::<(Vec<u8>, UserMasterKey), (CantusStatus, String)>((token_bytes, umk))
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))??;

        let mk_handle = arena::insert(ManagedObject::MasterKey(Arc::new(umk)));
        write_out(out_token_bytes, CantusBuffer::from_vec(token_bytes))?;
        write_out(out_master_handle, mk_handle)
    })
}

/// Authenticates an existing connected [`EchoClient`] handle using signed `IdentityToken` bytes.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_echo_client_authenticate(
    client_handle: CantusHandle,
    token_ptr: *const u8,
    token_len: usize,
) -> i32 {
    run_ffi(|| {
        let raw = read_bytes(token_ptr, token_len)?;
        let token = IdentityToken::from_bytes(raw).map_err(map_clef_err)?;
        arena::with_echo_client(client_handle, |client| client.authenticate_session(&token))
            .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
            .map_err(map_echo_err)
    })
}

/// Synchronizes a `CadenceEngine` (`Memory` or `SQLite`) directly with a live encrypted TCP
/// [`EchoClient`], writing pushed and applied op counts into `out_pushed` and `out_applied`.
///
/// Repeats the sync while the engine reports more remote ops pending (at most 64 rounds) and
/// reports the summed counts.
///
/// Always sign in to the same account for one engine. Another account's log has its own sequence,
/// so switching would skip ops without an error.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_cadence_sync_with_echo(
    cadence_handle: CantusHandle,
    echo_client_handle: CantusHandle,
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
        let (pushed, applied) = arena::with_cadence_echo_and_app_key(
            cadence_handle,
            echo_client_handle,
            app_key_handle,
            |state, client, ak| {
                let epoch = ak.as_epoch_key().map_err(map_fermata_err)?;
                sync_until_drained(|| match &mut *state {
                    CadenceHandleState::Memory(eng) => eng
                        .sync_with(client, cursor, &epoch, now_ms)
                        .map_err(map_cadence_err),
                    CadenceHandleState::Sqlite(eng) => eng
                        .sync_with(client, cursor, &epoch, now_ms)
                        .map_err(map_cadence_err),
                })
            },
        )
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))??;
        write_out(out_pushed, pushed)?;
        write_out(out_applied, applied)
    })
}

// =========================================================================
// Mode 2 Cross-Process Local OS IPC (`cantus-clef`)
// =========================================================================

/// Starts a Mode 2 [`LocalIpcServer`] holding an unlocked [`LocalIdentityBroker`] inside Rust
/// memory (the [`UserMasterKey`] never crosses FFI), returning the server handle and canonical
/// [`LocalIpcDescriptor`] bytes for sibling OS apps.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_ipc_server_start_unlocked(
    master_key_handle: CantusHandle,
    opus_id_16: *const u8,
    octave_id_16: *const u8,
    user_id_16: *const u8,
    now_ms: u64,
    ttl_ms: u64,
    out_server_handle: *mut CantusHandle,
    out_descriptor_bytes: *mut CantusBuffer,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_server_handle)?;
        write_out(out_descriptor_bytes, CantusBuffer::empty())?;
        let opus_id = OpusId::from_bytes(read_id16(opus_id_16)?);
        let octave_id = OctaveId::from_bytes(read_id16(octave_id_16)?);
        let user_id = UserId::from_bytes(read_id16(user_id_16)?);

        // Clone UMK strictly inside Rust memory without holding any arena lock during insertion.
        let mk_copy = arena::with_master_key(master_key_handle, |mk| {
            UserMasterKey::from_bytes(SecretBytes::from_vec(mk.as_bytes().to_vec()))
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
        .map_err(map_fermata_err)?;

        let authority = SigningKeyPair::generate().map_err(map_fermata_err)?;
        let token_id = random_array::<16>().map_err(map_fermata_err)?;
        let claims = IdentityClaims {
            token_id,
            user_id,
            opus_id,
            octave_id,
            groups: Vec::new(),
            issued_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl_ms),
            session_generation: 0,
            audience: None,
        };
        let token = IdentityToken::sign(claims, &authority).map_err(map_clef_err)?;

        let mut broker = LocalIdentityBroker::new(authority.verifying_key());
        broker
            .unlock(token, mk_copy, now_ms)
            .map_err(map_clef_err)?;

        let started = Instant::now();
        let server = LocalIpcServer::builder(broker)
            .with_clock(move || {
                let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                now_ms.saturating_add(elapsed)
            })
            .start()
            .map_err(map_clef_err)?;
        let desc_bytes = server.descriptor().to_bytes().map_err(map_clef_err)?;

        let handle = arena::insert(ManagedObject::LocalIpcServer(Arc::new(server)));
        write_out(out_server_handle, handle)?;
        write_out(out_descriptor_bytes, CantusBuffer::from_vec(desc_bytes))
    })
}

/// Issues a per-app [`LocalIpcDescriptor`] strictly scoped to `app_id` so the target app process
/// can only fetch its own HKDF-isolated `AppKey` and cannot request sibling apps' keys or lock
/// the daemon.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_ipc_server_issue_app_descriptor(
    server_handle: CantusHandle,
    app_id_ptr: *const u8,
    app_id_len: usize,
    out_descriptor_bytes: *mut CantusBuffer,
) -> i32 {
    run_ffi(|| {
        write_out(out_descriptor_bytes, CantusBuffer::empty())?;
        let app_id = read_str(app_id_ptr, app_id_len)?;
        let desc_bytes = arena::with_ipc_server(server_handle, |srv| {
            srv.issue_app_descriptor(app_id).and_then(|d| d.to_bytes())
        })
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
        .map_err(map_clef_err)?;
        write_out(out_descriptor_bytes, CantusBuffer::from_vec(desc_bytes))
    })
}

/// Revokes the active per-app bearer token bound to `app_id` on `server_handle`, immediately
/// denying subsequent IPC requests from that application (`out_revoked`: `1` if revoked, `0` if
/// no active token existed for `app_id`).
#[unsafe(no_mangle)]
pub extern "C" fn cantus_ipc_server_revoke_app_token(
    server_handle: CantusHandle,
    app_id_ptr: *const u8,
    app_id_len: usize,
    out_revoked: *mut u8,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_revoked)?;
        let app_id = read_str(app_id_ptr, app_id_len)?;
        let revoked = arena::with_ipc_server(server_handle, |srv| srv.revoke_app_token(app_id))
            .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
            .map_err(map_clef_err)?;
        write_out(out_revoked, u8::from(revoked))
    })
}

/// Connects a [`LocalIpcClient`] to a running Mode 2 [`LocalIpcServer`] using serialized
/// [`LocalIpcDescriptor`] bytes, completing the pinned `cantus-fermata::channel` handshake.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_ipc_client_connect(
    descriptor_ptr: *const u8,
    descriptor_len: usize,
    out_client_handle: *mut CantusHandle,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_client_handle)?;
        let desc_bytes = read_bytes(descriptor_ptr, descriptor_len)?;
        let desc = LocalIpcDescriptor::from_bytes(desc_bytes).map_err(map_clef_err)?;
        let client =
            LocalIpcClient::connect(&desc, Duration::from_secs(5)).map_err(map_clef_err)?;
        let handle = arena::insert(ManagedObject::LocalIpcClient(Arc::new(client)));
        write_out(out_client_handle, handle)
    })
}

/// Requests an HKDF-isolated `AppKey` handle and signed `IdentityToken` bytes for `app_id` over
/// encrypted Mode 2 local OS IPC.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_ipc_client_request_app_key(
    client_handle: CantusHandle,
    app_id_ptr: *const u8,
    app_id_len: usize,
    _now_ms: u64,
    out_app_key_handle: *mut CantusHandle,
    out_token_bytes: *mut CantusBuffer,
) -> i32 {
    run_ffi(|| {
        ensure_out_ptr(out_app_key_handle)?;
        write_out(out_token_bytes, CantusBuffer::empty())?;
        let app_id = read_str(app_id_ptr, app_id_len)?;

        // Token expiry is enforced strictly against the IPC daemon's server-side clock.
        let grant = arena::with_ipc_client(client_handle, |c| c.request_app_session(app_id))
            .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
            .map_err(map_clef_err)?;

        let token_bytes = grant.token.to_bytes().map_err(map_clef_err)?;
        let ak_handle = arena::insert(ManagedObject::AppKey(Arc::new(grant.app_key)));
        write_out(out_app_key_handle, ak_handle)?;
        write_out(out_token_bytes, CantusBuffer::from_vec(token_bytes))
    })
}

/// Locks the Mode 2 local vault daemon immediately over encrypted IPC, wiping its `UserMasterKey`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_ipc_client_lock(client_handle: CantusHandle) -> i32 {
    run_ffi(|| {
        arena::with_ipc_client(client_handle, LocalIpcClient::lock)
            .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
            .map_err(map_clef_err)
    })
}

#[cfg(test)]
#[allow(clippy::too_many_lines)]
mod tests {
    use super::*;
    use crate::c_api::{
        cantus_buffer_free, cantus_handle_free, cantus_master_key_derive_app_key,
        cantus_master_key_generate, cantus_vault_open_for_app, cantus_vault_seal_for_app,
    };
    use crate::c_api_ext::{
        cantus_cadence_get_text_field, cantus_cadence_new_memory, cantus_cadence_set_text_field,
    };

    fn take_buf(mut buf: CantusBuffer) -> Vec<u8> {
        let out = if buf.ptr.is_null() || buf.len == 0 {
            Vec::new()
        } else {
            // SAFETY: Valid Rust-allocated CantusBuffer.
            unsafe { core::slice::from_raw_parts(buf.ptr, buf.len).to_vec() }
        };
        cantus_buffer_free(&raw mut buf);
        out
    }

    fn connection_error() -> String {
        let mut error = CantusBuffer::empty();
        assert_eq!(crate::c_api::cantus_last_error(&raw mut error), 0);
        String::from_utf8_lossy(&take_buf(error)).into_owned()
    }

    #[test]
    fn c_abi_live_tcp_echo_sync_works_end_to_end() {
        // Open self-registration refuses the default workspace, so use a fresh one.
        let opus = [0x31u8; 16];
        let octave = [0x32u8; 16];
        let alice_name = b"ffi_echo_alice";
        let rec = [0x44u8; 16];
        let dev_a = [0xA1u8; 16];
        let dev_b = [0xB2u8; 16];
        let t0: u64 = 1_766_300_000_000;

        let bind = b"127.0.0.1:0";
        let mut echo_h: CantusHandle = 0;
        let mut addr_buf = CantusBuffer::empty();
        let mut node_vk = [0u8; 32];
        assert_eq!(
            cantus_echo_start_in_memory(
                bind.as_ptr(),
                bind.len(),
                &raw mut echo_h,
                &raw mut addr_buf,
                node_vk.as_mut_ptr(),
            ),
            0
        );
        let addr_bytes = take_buf(addr_buf);

        let mut client_a: CantusHandle = 0;
        assert_eq!(
            cantus_echo_connect(
                addr_bytes.as_ptr(),
                addr_bytes.len(),
                node_vk.as_ptr(),
                &raw mut client_a,
            ),
            0,
            "Echo connect failed: {}",
            connection_error()
        );
        let mut client_b: CantusHandle = 0;
        assert_eq!(
            cantus_echo_connect(
                addr_bytes.as_ptr(),
                addr_bytes.len(),
                node_vk.as_ptr(),
                &raw mut client_b,
            ),
            0
        );

        let mut ver_buf = CantusBuffer::empty();
        assert_eq!(
            cantus_echo_client_server_version(client_a, &raw mut ver_buf),
            0
        );
        assert_eq!(
            String::from_utf8(take_buf(ver_buf)).ok().as_deref(),
            Some(cantus_tonic::version_info().four_part)
        );

        let mut unauth_master: CantusHandle = 0;
        assert_eq!(cantus_master_key_generate(&raw mut unauth_master), 0);
        let mut unauth_app_key: CantusHandle = 0;
        assert_eq!(
            cantus_master_key_derive_app_key(
                unauth_master,
                opus.as_ptr(),
                octave.as_ptr(),
                b"todo".as_ptr(),
                4,
                &raw mut unauth_app_key,
            ),
            0
        );
        let (mut cad_a, mut cad_b) = (0u64, 0u64);
        assert_eq!(
            cantus_cadence_new_memory(
                opus.as_ptr(),
                octave.as_ptr(),
                dev_a.as_ptr(),
                t0,
                &raw mut cad_a
            ),
            0
        );
        assert_eq!(
            cantus_cadence_new_memory(
                opus.as_ptr(),
                octave.as_ptr(),
                dev_b.as_ptr(),
                t0,
                &raw mut cad_b
            ),
            0
        );

        // Unauthenticated relay sync MUST fail closed by default!
        let (mut pushed_unauth, mut applied_unauth) = (0u64, 0u64);
        assert_ne!(
            cantus_cadence_sync_with_echo(
                cad_a,
                client_a,
                b"broker".as_ptr(),
                6,
                unauth_app_key,
                t0 + 5,
                &raw mut pushed_unauth,
                &raw mut applied_unauth,
            ),
            0
        );

        // Blind OPAQUE register + login over TCP (enforcing MIN_PRODUCTION) authenticates client_a!
        let mut uid = [0u8; 16];
        let mut reg_mk: CantusHandle = 0;
        let kit_dir = std::env::temp_dir().join(format!("cantus-ffi-{}", std::process::id()));
        assert!(std::fs::create_dir_all(&kit_dir).is_ok());
        let kit_path = |name: &str| kit_dir.join(name).to_string_lossy().into_owned();
        let alice_kit = kit_path("alice");
        assert_eq!(
            cantus_echo_client_register_user(
                client_a,
                opus.as_ptr(),
                octave.as_ptr(),
                alice_name.as_ptr(),
                alice_name.len(),
                b"Strong!Pass99#Broker".as_ptr(),
                20,
                alice_kit.as_ptr(),
                alice_kit.len(),
                t0,
                uid.as_mut_ptr(),
                &raw mut reg_mk,
            ),
            0
        );
        let kit = cantus_echo::EchoRecoveryKit::read_private(&alice_kit);
        assert!(kit.is_ok_and(|kit| kit.user_id().as_bytes() == &uid));

        let mut tok_buf = CantusBuffer::empty();
        let mut login_mk: CantusHandle = 0;
        assert_eq!(
            cantus_echo_client_login_password(
                client_a,
                opus.as_ptr(),
                alice_name.as_ptr(),
                alice_name.len(),
                b"Strong!Pass99#Broker".as_ptr(),
                20,
                -1,
                &raw mut tok_buf,
                &raw mut login_mk,
            ),
            0
        );
        let tok_bytes = take_buf(tok_buf);
        assert_ne!(tok_bytes.len(), 0);

        // Authenticate sibling connection `client_b` using the issued IdentityToken!
        assert_eq!(
            cantus_echo_client_authenticate(client_b, tok_bytes.as_ptr(), tok_bytes.len()),
            0
        );

        let mut ak_h: CantusHandle = 0;
        assert_eq!(
            cantus_master_key_derive_app_key(
                login_mk,
                opus.as_ptr(),
                octave.as_ptr(),
                b"todo".as_ptr(),
                4,
                &raw mut ak_h,
            ),
            0
        );

        let val = b"Ship Cantus 1.4 over authenticated TCP";
        assert_eq!(
            cantus_cadence_set_text_field(
                cad_a,
                ak_h,
                rec.as_ptr(),
                b"tasks".as_ptr(),
                5,
                b"title".as_ptr(),
                5,
                val.as_ptr(),
                val.len(),
                t0 + 10,
            ),
            0
        );

        let (mut pushed_a, mut applied_a) = (0u64, 0u64);
        assert_eq!(
            cantus_cadence_sync_with_echo(
                cad_a,
                client_a,
                b"broker".as_ptr(),
                6,
                ak_h,
                t0 + 20,
                &raw mut pushed_a,
                &raw mut applied_a,
            ),
            0
        );
        assert_eq!(pushed_a, 1);

        let (mut pushed_b, mut applied_b) = (0u64, 0u64);
        assert_eq!(
            cantus_cadence_sync_with_echo(
                cad_b,
                client_b,
                b"broker".as_ptr(),
                6,
                ak_h,
                t0 + 30,
                &raw mut pushed_b,
                &raw mut applied_b,
            ),
            0
        );
        assert_eq!(applied_b, 1);

        let mut got_buf = CantusBuffer::empty();
        assert_eq!(
            cantus_cadence_get_text_field(
                cad_b,
                ak_h,
                rec.as_ptr(),
                b"title".as_ptr(),
                5,
                &raw mut got_buf
            ),
            0
        );
        assert_eq!(take_buf(got_buf), val);

        // A second user joins the now-existing Octave only with a single-use invite.
        let register_bob = |invite: *const u8, file: &str| {
            let bob_kit = kit_path(file);
            let mut bob_id = [0u8; 16];
            let mut bob_mk: CantusHandle = 0;
            let status = cantus_echo_client_register_user_with_invite(
                client_b,
                opus.as_ptr(),
                octave.as_ptr(),
                b"ffi_echo_bob".as_ptr(),
                12,
                b"Strong!Pass99#Bob".as_ptr(),
                17,
                invite,
                bob_kit.as_ptr(),
                bob_kit.len(),
                t0 + 30,
                bob_id.as_mut_ptr(),
                &raw mut bob_mk,
            );
            (status, bob_mk)
        };
        assert_ne!(register_bob(core::ptr::null(), "bob-1").0, 0);
        let mut invite = [0u8; 32];
        assert_eq!(
            cantus_echo_issue_registration_invite(
                echo_h,
                opus.as_ptr(),
                octave.as_ptr(),
                60_000,
                invite.as_mut_ptr()
            ),
            0
        );
        let wrong_invite = [0x5au8; 32];
        assert_ne!(register_bob(wrong_invite.as_ptr(), "bob-2").0, 0);
        // An existing file is never replaced, and trying does not use up the invite.
        assert_ne!(register_bob(invite.as_ptr(), "alice").0, 0);
        let (status, bob_mk) = register_bob(invite.as_ptr(), "bob-3");
        assert_eq!(status, 0);
        assert_ne!(register_bob(invite.as_ptr(), "bob-4").0, 0);
        assert!(std::fs::remove_dir_all(&kit_dir).is_ok());

        for h in [
            bob_mk,
            cad_b,
            cad_a,
            ak_h,
            login_mk,
            reg_mk,
            unauth_app_key,
            unauth_master,
            client_b,
            client_a,
            echo_h,
        ] {
            assert_eq!(cantus_handle_free(h), 0);
        }
    }

    #[test]
    fn c_abi_mode2_ipc_isolation_and_lock_work_end_to_end() {
        let opus = [0x11u8; 16];
        let octave = [0x22u8; 16];
        let user = [0x33u8; 16];
        let rec = [0x44u8; 16];
        let t0: u64 = 1_766_300_000_000;

        let mut mk_h: CantusHandle = 0;
        assert_eq!(cantus_master_key_generate(&raw mut mk_h), 0);
        let mut ak_direct: CantusHandle = 0;
        assert_eq!(
            cantus_master_key_derive_app_key(
                mk_h,
                opus.as_ptr(),
                octave.as_ptr(),
                b"todo".as_ptr(),
                4,
                &raw mut ak_direct,
            ),
            0
        );

        let mut ipc_srv: CantusHandle = 0;
        let mut ctrl_desc_buf = CantusBuffer::empty();
        assert_eq!(
            cantus_ipc_server_start_unlocked(
                mk_h,
                opus.as_ptr(),
                octave.as_ptr(),
                user.as_ptr(),
                t0,
                60_000,
                &raw mut ipc_srv,
                &raw mut ctrl_desc_buf,
            ),
            0
        );
        let ctrl_desc = take_buf(ctrl_desc_buf);

        // Issue strictly per-app scoped descriptors for "todo" and "contacts".
        let mut todo_desc_buf = CantusBuffer::empty();
        assert_eq!(
            cantus_ipc_server_issue_app_descriptor(
                ipc_srv,
                b"todo".as_ptr(),
                4,
                &raw mut todo_desc_buf,
            ),
            0
        );
        let todo_desc = take_buf(todo_desc_buf);

        let mut contacts_desc_buf = CantusBuffer::empty();
        assert_eq!(
            cantus_ipc_server_issue_app_descriptor(
                ipc_srv,
                b"contacts".as_ptr(),
                8,
                &raw mut contacts_desc_buf,
            ),
            0
        );
        let contacts_desc = take_buf(contacts_desc_buf);

        let (mut ctrl_cli, mut todo_cli, mut contacts_cli) = (0u64, 0u64, 0u64);
        assert_eq!(
            cantus_ipc_client_connect(ctrl_desc.as_ptr(), ctrl_desc.len(), &raw mut ctrl_cli),
            0,
            "IPC connect failed: {}",
            connection_error()
        );
        assert_eq!(
            cantus_ipc_client_connect(todo_desc.as_ptr(), todo_desc.len(), &raw mut todo_cli),
            0
        );
        assert_eq!(
            cantus_ipc_client_connect(
                contacts_desc.as_ptr(),
                contacts_desc.len(),
                &raw mut contacts_cli,
            ),
            0
        );

        // Controller descriptor cannot fetch app keys by default (strict per-app isolation)!
        let mut denied_ctrl_ak: CantusHandle = 0;
        let mut denied_ctrl_tok = CantusBuffer::empty();
        assert_eq!(
            cantus_ipc_client_request_app_key(
                ctrl_cli,
                b"todo".as_ptr(),
                4,
                t0 + 100,
                &raw mut denied_ctrl_ak,
                &raw mut denied_ctrl_tok,
            ),
            CantusStatus::DecryptionFailed as i32
        );
        cantus_buffer_free(&raw mut denied_ctrl_tok);

        // "todo" descriptor can ONLY fetch "todo", NOT "contacts" and NOT lock()!
        let mut cross_ak: CantusHandle = 0;
        let mut cross_tok = CantusBuffer::empty();
        assert_eq!(
            cantus_ipc_client_request_app_key(
                todo_cli,
                b"contacts".as_ptr(),
                8,
                t0 + 100,
                &raw mut cross_ak,
                &raw mut cross_tok,
            ),
            CantusStatus::DecryptionFailed as i32
        );
        cantus_buffer_free(&raw mut cross_tok);
        assert_eq!(
            cantus_ipc_client_lock(todo_cli),
            CantusStatus::DecryptionFailed as i32
        );

        let (mut todo_ak, mut contacts_ak) = (0u64, 0u64);
        let (mut tok1, mut tok2) = (CantusBuffer::empty(), CantusBuffer::empty());
        assert_eq!(
            cantus_ipc_client_request_app_key(
                todo_cli,
                b"todo".as_ptr(),
                4,
                t0 + 100,
                &raw mut todo_ak,
                &raw mut tok1,
            ),
            0
        );
        assert_ne!(take_buf(tok1).len(), 0);
        assert_eq!(
            cantus_ipc_client_request_app_key(
                contacts_cli,
                b"contacts".as_ptr(),
                8,
                t0 + 100,
                &raw mut contacts_ak,
                &raw mut tok2,
            ),
            0
        );
        assert_ne!(take_buf(tok2).len(), 0);

        let mut env_buf = CantusBuffer::empty();
        let msg = b"mode2 isolated secret";
        assert_eq!(
            cantus_vault_seal_for_app(
                todo_ak,
                opus.as_ptr(),
                octave.as_ptr(),
                rec.as_ptr(),
                1,
                msg.as_ptr(),
                msg.len(),
                1,
                &raw mut env_buf,
            ),
            0
        );
        let env = take_buf(env_buf);

        let mut pt_ok = CantusBuffer::empty();
        assert_eq!(
            cantus_vault_open_for_app(
                ak_direct,
                opus.as_ptr(),
                octave.as_ptr(),
                rec.as_ptr(),
                1,
                env.as_ptr(),
                env.len(),
                &raw mut pt_ok,
            ),
            0
        );
        assert_eq!(take_buf(pt_ok), msg);

        let mut pt_bad = CantusBuffer::empty();
        assert_eq!(
            cantus_vault_open_for_app(
                contacts_ak,
                opus.as_ptr(),
                octave.as_ptr(),
                rec.as_ptr(),
                1,
                env.as_ptr(),
                env.len(),
                &raw mut pt_bad,
            ),
            CantusStatus::NotFound as i32
        );
        cantus_buffer_free(&raw mut pt_bad);

        // Revoking "contacts" token immediately rejects subsequent IPC requests from contacts_cli!
        let mut revoked: u8 = 0;
        assert_eq!(
            cantus_ipc_server_revoke_app_token(ipc_srv, b"contacts".as_ptr(), 8, &raw mut revoked),
            0
        );
        assert_eq!(revoked, 1);
        let mut revoked_again: u8 = 1;
        assert_eq!(
            cantus_ipc_server_revoke_app_token(
                ipc_srv,
                b"contacts".as_ptr(),
                8,
                &raw mut revoked_again
            ),
            0
        );
        assert_eq!(revoked_again, 0);
        let mut revoked_ak: CantusHandle = 0;
        let mut revoked_tok = CantusBuffer::empty();
        assert_eq!(
            cantus_ipc_client_request_app_key(
                contacts_cli,
                b"contacts".as_ptr(),
                8,
                t0 + 150,
                &raw mut revoked_ak,
                &raw mut revoked_tok,
            ),
            CantusStatus::DecryptionFailed as i32
        );
        cantus_buffer_free(&raw mut revoked_tok);

        // Only controller can lock the daemon; afterward app grants fail closed.
        assert_eq!(cantus_ipc_client_lock(ctrl_cli), 0);
        let mut denied_ak: CantusHandle = 0;
        let mut denied_tok = CantusBuffer::empty();
        assert_eq!(
            cantus_ipc_client_request_app_key(
                todo_cli,
                b"todo".as_ptr(),
                4,
                t0 + 200,
                &raw mut denied_ak,
                &raw mut denied_tok,
            ),
            CantusStatus::DecryptionFailed as i32
        );
        cantus_buffer_free(&raw mut denied_tok);

        for h in [
            contacts_ak,
            todo_ak,
            contacts_cli,
            todo_cli,
            ctrl_cli,
            ipc_srv,
            ak_direct,
            mk_h,
        ] {
            assert_eq!(cantus_handle_free(h), 0);
        }
    }

    #[test]
    fn sync_with_echo_validates_out_pointers_before_touching_handles() {
        // Handles are deliberately invalid: an `InvalidArgument` (not `InvalidHandle`) status
        // proves the null out-pointers are rejected before any handle lookup or network sync.
        let cursor = b"broker";
        let mut count = 0u64;
        assert_eq!(
            cantus_cadence_sync_with_echo(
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
            cantus_cadence_sync_with_echo(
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
            cantus_cadence_sync_with_echo(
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
