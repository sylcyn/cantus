//! Native networking & cross-process IPC `extern "C"` ABI boundary (`cantus-broker` TCP +
//! `cantus-clef` Mode 2 OS IPC).
//!
//! Strictly gated to non-`wasm32` targets so `cantus_ffi.wasm` stays dependency-free and compact.

#![allow(unsafe_code)]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use cantus_broker::{BrokerClient, BrokerError, BrokerServer};
use cantus_clef::{
    IdentityClaims, IdentityToken, LocalIdentityBroker, LocalIpcClient, LocalIpcDescriptor,
    LocalIpcServer,
};
use cantus_core::{OctaveId, OpusId, SecretBytes, UserId};
use cantus_fermata::{SigningKeyPair, UserMasterKey, VerifyingKey, random_array};

use crate::arena::{self, CadenceHandleState, CantusHandle, ManagedObject};
use crate::c_api::{
    CantusBuffer, CantusStatus, map_fermata_err, read_bytes, read_id16, read_str, run_ffi,
    write_out,
};
use crate::c_api_ext::{map_cadence_err, map_clef_err};

#[allow(clippy::needless_pass_by_value)]
fn map_broker_err(err: BrokerError) -> (CantusStatus, String) {
    match err {
        BrokerError::Fermata(e) => map_fermata_err(e),
        BrokerError::Clef(e) => map_clef_err(e),
        BrokerError::Cadence(e) => map_cadence_err(e),
        BrokerError::Config(msg) => (CantusStatus::InvalidArgument, msg),
        other => (CantusStatus::CryptoError, other.to_string()),
    }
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
// Live Encrypted TCP Broker (`cantus-broker`)
// =========================================================================

/// Starts an in-memory encrypted TCP [`BrokerServer`] bound to `bind_ptr` (e.g., `"127.0.0.1:0"`).
///
/// Writes the opaque server handle into `out_broker_handle`, the bound TCP socket address UTF-8
/// string into `out_addr_utf8`, and the server's 32-byte `Ed25519` transport key into
/// `out_node_vk_32` for client MITM pinning.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_broker_start_in_memory(
    bind_ptr: *const u8,
    bind_len: usize,
    out_broker_handle: *mut CantusHandle,
    out_addr_utf8: *mut CantusBuffer,
    out_node_vk_32: *mut u8,
) -> i32 {
    run_ffi(|| {
        write_out(out_addr_utf8, CantusBuffer::empty())?;
        let bind_addr = read_str(bind_ptr, bind_len)?;
        let server = BrokerServer::builder()
            .bind(bind_addr)
            .allow_unauthenticated_relay_dev(true)
            .start()
            .map_err(map_broker_err)?;

        let addr_str = server.local_addr().to_string();
        let node_vk = *server.node_verifying_key().as_bytes();
        let handle = arena::insert(ManagedObject::BrokerServer(server))
            .map_err(|e| (CantusStatus::CryptoError, e.to_owned()))?;

        write_out(out_broker_handle, handle)?;
        write_out(out_addr_utf8, CantusBuffer::from_vec(addr_str.into_bytes()))?;
        write_bytes32(out_node_vk_32, &node_vk)
    })
}

/// Connects a [`BrokerClient`] over mutually-authenticated `cantus-fermata::channel` TCP to
/// `addr_ptr` (e.g., `"127.0.0.1:7443"`), optionally pinning `expected_node_vk_32_nullable`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_broker_connect(
    addr_ptr: *const u8,
    addr_len: usize,
    expected_node_vk_32_nullable: *const u8,
    out_client_handle: *mut CantusHandle,
) -> i32 {
    run_ffi(|| {
        let target_text = read_str(addr_ptr, addr_len)?;
        let addr: SocketAddr = target_text.parse().map_err(|_| {
            (
                CantusStatus::InvalidArgument,
                format!("invalid broker socket address: {target_text}"),
            )
        })?;

        let mut builder = BrokerClient::builder().connect_to(addr);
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

        let client = builder.connect().map_err(map_broker_err)?;
        let handle = arena::insert(ManagedObject::BrokerClient(client))
            .map_err(|e| (CantusStatus::CryptoError, e.to_owned()))?;
        write_out(out_client_handle, handle)
    })
}

/// Queries the connected broker over encrypted TCP and writes its four-part version UTF-8 string
/// into `out_version_utf8`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_broker_client_server_version(
    client_handle: CantusHandle,
    out_version_utf8: *mut CantusBuffer,
) -> i32 {
    run_ffi(|| {
        write_out(out_version_utf8, CantusBuffer::empty())?;
        let info = arena::with_broker_client(client_handle, BrokerClient::server_info)
            .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
            .map_err(map_broker_err)?;
        write_out(
            out_version_utf8,
            CantusBuffer::from_vec(info.four_part_version.into_bytes()),
        )
    })
}

/// Synchronizes a `CadenceEngine` (`Memory` or `SQLite`) directly with a live encrypted TCP
/// [`BrokerClient`], writing pushed and applied op counts into `out_pushed` and `out_applied`.
#[unsafe(no_mangle)]
pub extern "C" fn cantus_cadence_sync_with_broker(
    cadence_handle: CantusHandle,
    broker_client_handle: CantusHandle,
    cursor_ptr: *const u8,
    cursor_len: usize,
    app_key_handle: CantusHandle,
    now_ms: u64,
    out_pushed: *mut u64,
    out_applied: *mut u64,
) -> i32 {
    run_ffi(|| {
        let cursor = read_str(cursor_ptr, cursor_len)?;
        let summary = arena::with_cadence_broker_and_app_key(
            cadence_handle,
            broker_client_handle,
            app_key_handle,
            |state, client, ak| {
                let epoch = ak.as_epoch_key().map_err(map_fermata_err)?;
                match state {
                    CadenceHandleState::Memory(eng) => eng
                        .sync_with(client, cursor, &epoch, now_ms)
                        .map_err(map_cadence_err),
                    CadenceHandleState::Sqlite(eng) => eng
                        .sync_with(client, cursor, &epoch, now_ms)
                        .map_err(map_cadence_err),
                }
            },
        )
        .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))??;
        write_out(out_pushed, summary.pushed_ops as u64)?;
        write_out(out_applied, summary.applied_remote_ops as u64)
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
        };
        let token = IdentityToken::sign(claims, &authority).map_err(map_clef_err)?;

        let mut broker = LocalIdentityBroker::new(authority.verifying_key());
        broker
            .unlock(token, mk_copy, now_ms)
            .map_err(map_clef_err)?;

        let started = Instant::now();
        let server = LocalIpcServer::builder(broker)
            .allow_controller_app_grants(true)
            .with_clock(move || {
                let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                now_ms.saturating_add(elapsed)
            })
            .start()
            .map_err(map_clef_err)?;
        let desc_bytes = server.descriptor().to_bytes().map_err(map_clef_err)?;

        let handle = arena::insert(ManagedObject::LocalIpcServer(server))
            .map_err(|e| (CantusStatus::CryptoError, e.to_owned()))?;
        write_out(out_server_handle, handle)?;
        write_out(out_descriptor_bytes, CantusBuffer::from_vec(desc_bytes))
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
        let desc_bytes = read_bytes(descriptor_ptr, descriptor_len)?;
        let desc = LocalIpcDescriptor::from_bytes(desc_bytes).map_err(map_clef_err)?;
        let client =
            LocalIpcClient::connect(&desc, Duration::from_secs(5)).map_err(map_clef_err)?;
        let handle = arena::insert(ManagedObject::LocalIpcClient(client))
            .map_err(|e| (CantusStatus::CryptoError, e.to_owned()))?;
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
        write_out(out_token_bytes, CantusBuffer::empty())?;
        let app_id = read_str(app_id_ptr, app_id_len)?;

        // Never insert into the arena while holding the read lock!
        // Token expiry is enforced strictly against the IPC daemon's server-side clock.
        let grant = arena::with_ipc_client(client_handle, |c| c.request_app_session(app_id))
            .map_err(|e| (CantusStatus::InvalidHandle, e.to_owned()))?
            .map_err(map_clef_err)?;

        let token_bytes = grant.token.to_bytes().map_err(map_clef_err)?;
        let ak_handle = arena::insert(ManagedObject::AppKey(grant.app_key))
            .map_err(|e| (CantusStatus::CryptoError, e.to_owned()))?;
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

    #[test]
    fn c_abi_live_tcp_broker_sync_works_end_to_end() {
        let opus = [0x11u8; 16];
        let octave = [0x22u8; 16];
        let rec = [0x44u8; 16];
        let dev_a = [0xA1u8; 16];
        let dev_b = [0xB2u8; 16];
        let t0: u64 = 1_766_300_000_000;

        let bind = b"127.0.0.1:0";
        let mut broker_h: CantusHandle = 0;
        let mut addr_buf = CantusBuffer::empty();
        let mut node_vk = [0u8; 32];
        assert_eq!(
            cantus_broker_start_in_memory(
                bind.as_ptr(),
                bind.len(),
                &raw mut broker_h,
                &raw mut addr_buf,
                node_vk.as_mut_ptr(),
            ),
            0
        );
        let addr_bytes = take_buf(addr_buf);

        let mut client_h: CantusHandle = 0;
        assert_eq!(
            cantus_broker_connect(
                addr_bytes.as_ptr(),
                addr_bytes.len(),
                node_vk.as_ptr(),
                &raw mut client_h,
            ),
            0
        );

        let mut ver_buf = CantusBuffer::empty();
        assert_eq!(
            cantus_broker_client_server_version(client_h, &raw mut ver_buf),
            0
        );
        assert_eq!(
            String::from_utf8(take_buf(ver_buf)).ok().as_deref(),
            Some(cantus_core::version_info().four_part)
        );

        let mut mk_h: CantusHandle = 0;
        assert_eq!(cantus_master_key_generate(&raw mut mk_h), 0);
        let mut ak_h: CantusHandle = 0;
        assert_eq!(
            cantus_master_key_derive_app_key(
                mk_h,
                opus.as_ptr(),
                octave.as_ptr(),
                b"todo".as_ptr(),
                4,
                &raw mut ak_h,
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

        let val = b"Ship Cantus 1.1 over TCP";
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
            cantus_cadence_sync_with_broker(
                cad_a,
                client_h,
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
            cantus_cadence_sync_with_broker(
                cad_b,
                client_h,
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

        for h in [cad_b, cad_a, ak_h, mk_h, client_h, broker_h] {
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
        let mut desc_buf = CantusBuffer::empty();
        assert_eq!(
            cantus_ipc_server_start_unlocked(
                mk_h,
                opus.as_ptr(),
                octave.as_ptr(),
                user.as_ptr(),
                t0,
                60_000,
                &raw mut ipc_srv,
                &raw mut desc_buf,
            ),
            0
        );
        let desc_bytes = take_buf(desc_buf);

        let mut ipc_cli: CantusHandle = 0;
        assert_eq!(
            cantus_ipc_client_connect(desc_bytes.as_ptr(), desc_bytes.len(), &raw mut ipc_cli),
            0
        );

        let (mut todo_ak, mut contacts_ak) = (0u64, 0u64);
        let (mut tok1, mut tok2) = (CantusBuffer::empty(), CantusBuffer::empty());
        assert_eq!(
            cantus_ipc_client_request_app_key(
                ipc_cli,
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
                ipc_cli,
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

        assert_eq!(cantus_ipc_client_lock(ipc_cli), 0);
        let mut denied_ak: CantusHandle = 0;
        let mut denied_tok = CantusBuffer::empty();
        assert_eq!(
            cantus_ipc_client_request_app_key(
                ipc_cli,
                b"todo".as_ptr(),
                4,
                t0 + 200,
                &raw mut denied_ak,
                &raw mut denied_tok,
            ),
            CantusStatus::DecryptionFailed as i32
        );
        cantus_buffer_free(&raw mut denied_tok);

        for h in [contacts_ak, todo_ak, ipc_cli, ipc_srv, ak_direct, mk_h] {
            assert_eq!(cantus_handle_free(h), 0);
        }
    }
}
