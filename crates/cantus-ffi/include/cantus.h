/*
 * Cantus Unified Native C-ABI Header (`cantus-ffi`)
 *
 * Long-lived keys stay inside Rust zeroizing memory behind opaque uint64_t
 * handles. Values the caller asks for (decrypted plaintext, recovery kits,
 * IPC controller descriptors) are copied out into CantusBuffers that the
 * caller must release via cantus_buffer_free(), which zeroes them first.
 * The `os-mlock` feature attempts to pin Rust secret pages within OS limits.
 * Returned buffers and host copies are outside that protection.
 *
 * On native targets a Rust panic is caught and reported as
 * CANTUS_INTERNAL_PANIC. On WebAssembly a panic traps instead: discard the
 * instance, since a locked handle or an unwiped copy of a secret may remain
 * in its memory.
 */

#ifndef CANTUS_H
#define CANTUS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Check cantus_abi_version() before using any other entry point. */
#define CANTUS_ABI_VERSION 3

typedef enum CantusStatus {
    CANTUS_OK = 0,
    CANTUS_INVALID_ARGUMENT = 1,
    CANTUS_INVALID_HANDLE = 2,
    CANTUS_CRYPTO_ERROR = 3,
    CANTUS_DECRYPTION_FAILED = 4,
    CANTUS_NOT_FOUND = 5,
    CANTUS_OUTCOME_UNKNOWN = 6,
    CANTUS_INTERNAL_PANIC = 99
} CantusStatus;

typedef enum CantusPaddingProfile {
    CANTUS_PADDING_EXACT = 0,
    CANTUS_PADDING_BUCKET_256 = 1,
    CANTUS_PADDING_BUCKET_4K = 2
} CantusPaddingProfile;

/* Check len, not ptr: an empty result can have a non-null ptr that must not be read. */
typedef struct CantusBuffer {
    uint8_t *ptr;
    size_t len;
    size_t cap;
} CantusBuffer;

/* Diagnostics & memory ownership */
uint32_t cantus_abi_version(void);
#if defined(__wasm32__) || defined(__wasm__)
/* Linear-memory staging only. Release returned CantusBuffers with cantus_buffer_free. */
uint8_t *cantus_wasm_alloc(size_t size);
void cantus_wasm_dealloc(uint8_t *ptr, size_t size);
#endif
int32_t cantus_version_four_part(CantusBuffer *out_buf);
/* Full version display string. A library compiled with the test-only `fast-test-kdf` Cargo
 * feature appends " [fast-test-kdf]"; production builds never do, so a deployment can check for
 * that marker and refuse to run a test build. */
int32_t cantus_version_info_string(CantusBuffer *out_buf);
int32_t cantus_last_error(CantusBuffer *out_buf);
void cantus_buffer_free(CantusBuffer *buf);
/* Releases `handle`: it becomes invalid immediately and later calls using it fail with
 * CANTUS_INVALID_HANDLE. The underlying object is dropped and its secrets are zeroized as soon
 * as no call is using it. If another thread is in the middle of a call on this handle, that call
 * runs to completion on the still-live object, and the object (including the zeroization of its
 * secret key material) is released when that call returns, not when cantus_handle_free returns.
 * Also valid for (and the only remedy for) a handle that reports it was poisoned by a panic. */
int32_t cantus_handle_free(uint64_t handle);

/* Fermata E2EE Vault & Per-App HKDF Isolation */
int32_t cantus_master_key_generate(uint64_t *out_handle);
int32_t cantus_master_key_derive_app_key(
    uint64_t master_handle,
    const uint8_t *opus_id_16,
    const uint8_t *octave_id_16,
    const uint8_t *app_id_ptr,
    size_t app_id_len,
    uint64_t *out_app_handle
);
int32_t cantus_vault_seal_for_app(
    uint64_t app_handle,
    const uint8_t *opus_id_16,
    const uint8_t *octave_id_16,
    const uint8_t *record_id_16,
    uint64_t version,
    const uint8_t *plaintext_ptr,
    size_t plaintext_len,
    uint8_t padding_profile,
    CantusBuffer *out_envelope
);
int32_t cantus_vault_open_for_app(
    uint64_t app_handle,
    const uint8_t *opus_id_16,
    const uint8_t *octave_id_16,
    const uint8_t *record_id_16,
    uint64_t version,
    const uint8_t *envelope_ptr,
    size_t envelope_len,
    CantusBuffer *out_plaintext
);
int32_t cantus_recovery_kit_create_and_wrap(
    uint64_t master_handle,
    CantusBuffer *out_printable_utf8,
    CantusBuffer *out_wrapped
);
int32_t cantus_recovery_kit_unwrap(
    const uint8_t *printable_ptr,
    size_t printable_len,
    const uint8_t *wrapped_ptr,
    size_t wrapped_len,
    uint64_t *out_master_handle
);

/* Keysig Offline RBAC / ABAC Policy Engine */
int32_t cantus_keysig_new(uint64_t *out_engine_handle);
int32_t cantus_keysig_assign_user_role(
    uint64_t engine_handle,
    const uint8_t *user_id_16,
    const uint8_t *role_ptr,
    size_t role_len
);
int32_t cantus_keysig_revoke_user_role(
    uint64_t engine_handle,
    const uint8_t *user_id_16,
    const uint8_t *role_ptr,
    size_t role_len
);
/* Fails with CANTUS_INVALID_ARGUMENT, leaving the engine unchanged, when policy_id is
 * already in use; an existing policy is never replaced. */
int32_t cantus_keysig_add_role_policy(
    uint64_t engine_handle,
    const uint8_t *policy_id_ptr,
    size_t policy_id_len,
    uint8_t allow,
    const uint8_t *role_ptr,
    size_t role_len,
    const uint8_t *action_ptr,
    size_t action_len,
    const uint8_t *resource_type_ptr,
    size_t resource_type_len,
    uint8_t require_same_octave
);
int32_t cantus_keysig_evaluate(
    uint64_t engine_handle,
    const uint8_t *user_id_16,
    const uint8_t *opus_id_16,
    const uint8_t *principal_octave_16,
    const uint8_t *action_ptr,
    size_t action_len,
    const uint8_t *resource_type_ptr,
    size_t resource_type_len,
    const uint8_t *resource_id_ptr,
    size_t resource_id_len,
    const uint8_t *resource_octave_16,
    uint8_t *out_allowed
);

/* Fermata Stream (0x02) Hybrid PQ Continuous Ratchet */
int32_t cantus_stream_create_pair(
    const uint8_t *opus_id_16,
    const uint8_t *octave_id_16,
    const uint8_t *group_id_16,
    uint64_t *out_leaf0_handle,
    uint64_t *out_leaf1_handle
);
int32_t cantus_stream_seal(
    uint64_t stream_handle,
    const uint8_t *plaintext_ptr,
    size_t plaintext_len,
    uint8_t padding_profile,
    CantusBuffer *out_envelope
);
int32_t cantus_stream_open(
    uint64_t stream_handle,
    const uint8_t *envelope_ptr,
    size_t envelope_len,
    CantusBuffer *out_plaintext
);

/* Clef Zero-Knowledge Identity Service */
int32_t cantus_clef_new_memory(uint8_t fast_test_kdf, uint64_t *out_clef_handle);
#if !defined(__wasm32__) && !defined(__wasm__)
/* Persists the authority signing key, TOTP sealing key and OPAQUE server setup in the sidecar
 * file `<db_path>.keys`. That file is PLAINTEXT, protected only by owner-only file permissions;
 * use cantus_clef_open_sqlite_sealed to keep it encrypted. */
int32_t cantus_clef_open_sqlite(
    const uint8_t *db_path_ptr,
    size_t db_path_len,
    uint8_t fast_test_kdf,
    uint64_t *out_clef_handle
);
/* Like cantus_clef_open_sqlite, but `<db_path>.keys` is sealed under `passphrase` (Argon2id +
 * Fermata Vault envelope). A missing sidecar is created sealed; an existing one must unseal with
 * the same non-empty passphrase, so a wrong passphrase or a plaintext sidecar fails and no handle
 * is created. The passphrase is read in place and never copied; wipe your buffer afterwards. */
int32_t cantus_clef_open_sqlite_sealed(
    const uint8_t *db_path_ptr,
    size_t db_path_len,
    const uint8_t *passphrase_ptr,
    size_t passphrase_len,
    uint8_t fast_test_kdf,
    uint64_t *out_clef_handle
);
#endif

/* A Clef handle holds one organisation and tenant, the default workspace. Pass these 16 bytes as
 * both opus_id and octave_id, or registration fails with CANTUS_NOT_FOUND:
 * 00 00 00 00 00 00 40 00 80 00 00 00 00 00 00 01 */
int32_t cantus_clef_register_user(
    uint64_t clef_handle,
    const uint8_t *opus_id_16,
    const uint8_t *octave_id_16,
    const uint8_t *username_ptr,
    size_t username_len,
    const uint8_t *password_ptr,
    size_t password_len,
    uint64_t now_ms,
    uint8_t *out_user_id_16,
    uint64_t *out_master_handle,
    CantusBuffer *out_recovery_kit_utf8
);
int32_t cantus_clef_login_password(
    uint64_t clef_handle,
    const uint8_t *opus_id_16,
    const uint8_t *username_ptr,
    size_t username_len,
    const uint8_t *password_ptr,
    size_t password_len,
    int64_t totp_code_i64,
    uint64_t now_ms,
    CantusBuffer *out_token_bytes,
    uint64_t *out_master_handle
);
int32_t cantus_clef_verify_token(
    uint64_t clef_handle,
    const uint8_t *token_ptr,
    size_t token_len,
    uint64_t now_ms,
    uint8_t *out_user_id_16
);

/* Cadence Offline-First CRDT Sync Engine */
int32_t cantus_cadence_new_memory(
    const uint8_t *opus_id_16,
    const uint8_t *octave_id_16,
    const uint8_t *device_id_16,
    uint64_t now_ms,
    uint64_t *out_cadence_handle
);
#if !defined(__wasm32__) && !defined(__wasm__)
int32_t cantus_cadence_open_sqlite(
    const uint8_t *db_path_ptr,
    size_t db_path_len,
    const uint8_t *opus_id_16,
    const uint8_t *octave_id_16,
    const uint8_t *device_id_16,
    uint64_t now_ms,
    uint64_t *out_cadence_handle
);
#endif

int32_t cantus_cadence_relay_new(uint64_t *out_relay_handle);
int32_t cantus_cadence_set_text_field(
    uint64_t cadence_handle,
    uint64_t app_key_handle,
    const uint8_t *record_id_16,
    const uint8_t *collection_ptr,
    size_t collection_len,
    const uint8_t *field_ptr,
    size_t field_len,
    const uint8_t *value_ptr,
    size_t value_len,
    uint64_t now_ms
);
int32_t cantus_cadence_get_text_field(
    uint64_t cadence_handle,
    uint64_t app_key_handle,
    const uint8_t *record_id_16,
    const uint8_t *field_ptr,
    size_t field_len,
    CantusBuffer *out_value_utf8
);
int32_t cantus_cadence_insert_collab_text(
    uint64_t cadence_handle,
    uint64_t app_key_handle,
    const uint8_t *record_id_16,
    const uint8_t *collection_ptr,
    size_t collection_len,
    const uint8_t *field_ptr,
    size_t field_len,
    size_t visible_pos,
    const uint8_t *text_ptr,
    size_t text_len,
    uint64_t now_ms
);
int32_t cantus_cadence_soft_delete(
    uint64_t cadence_handle,
    uint64_t app_key_handle,
    const uint8_t *record_id_16,
    const uint8_t *collection_ptr,
    size_t collection_len,
    uint64_t now_ms
);
int32_t cantus_cadence_restore(
    uint64_t cadence_handle,
    uint64_t app_key_handle,
    const uint8_t *record_id_16,
    const uint8_t *collection_ptr,
    size_t collection_len,
    uint64_t now_ms
);
int32_t cantus_cadence_shred(
    uint64_t cadence_handle,
    uint64_t app_key_handle,
    const uint8_t *record_id_16,
    const uint8_t *collection_ptr,
    size_t collection_len,
    uint64_t now_ms
);
int32_t cantus_cadence_record_status(
    uint64_t cadence_handle,
    uint64_t app_key_handle,
    const uint8_t *record_id_16,
    uint8_t *out_status
);
/* Both sync calls repeat while more remote ops are pending (at most 64 rounds) and report the
 * summed pushed / applied counts. */
int32_t cantus_cadence_sync_with_relay(
    uint64_t cadence_handle,
    uint64_t relay_handle,
    const uint8_t *cursor_ptr,
    size_t cursor_len,
    uint64_t app_key_handle,
    uint64_t now_ms,
    uint64_t *out_pushed,
    uint64_t *out_applied
);

#if !defined(__wasm32__) && !defined(__wasm__)
/* Live Encrypted TCP Echo & Mode 2 Cross-Process Local IPC (Native Targets Only) */
int32_t cantus_echo_start_in_memory(
    const uint8_t *bind_ptr,
    size_t bind_len,
    uint64_t *out_echo_handle,
    CantusBuffer *out_addr_utf8,
    uint8_t *out_node_vk_32
);
int32_t cantus_echo_connect(
    const uint8_t *addr_ptr,
    size_t addr_len,
    const uint8_t *expected_node_vk_32_nullable,
    uint64_t *out_client_handle
);
int32_t cantus_echo_client_server_version(
    uint64_t client_handle,
    CantusBuffer *out_version_utf8
);
/* Mints a single-use 32-byte registration invite on an in-process Echo server, bound to
 * (opus, octave) and valid for ttl_ms. */
int32_t cantus_echo_issue_registration_invite(
    uint64_t echo_handle,
    const uint8_t *opus_id_16,
    const uint8_t *octave_id_16,
    uint64_t ttl_ms,
    uint8_t *out_invite_32
);
/* Presents no invite: succeeds only where the relay admits the registration without one.
 * kit_path_ptr is the UTF-8 path of a new file. The private recovery file is saved there and read
 * back before the account is created. An existing file is refused. Anyone holding the file can
 * take over the account. After CANTUS_OUTCOME_UNKNOWN keep the file and try to log in. If that
 * works, the account exists and the file belongs to it. */
int32_t cantus_echo_client_register_user(
    uint64_t client_handle,
    const uint8_t *opus_id_16,
    const uint8_t *octave_id_16,
    const uint8_t *username_ptr,
    size_t username_len,
    const uint8_t *password_ptr,
    size_t password_len,
    const uint8_t *kit_path_ptr,
    size_t kit_path_len,
    uint64_t now_ms,
    uint8_t *out_user_id_16,
    uint64_t *out_master_handle
);
/* Same, presenting the single-use invite at invite_32_nullable (NULL presents none). An invite is
 * required by an invite-only relay and is the only way to join an existing Octave. */
int32_t cantus_echo_client_register_user_with_invite(
    uint64_t client_handle,
    const uint8_t *opus_id_16,
    const uint8_t *octave_id_16,
    const uint8_t *username_ptr,
    size_t username_len,
    const uint8_t *password_ptr,
    size_t password_len,
    const uint8_t *invite_32_nullable,
    const uint8_t *kit_path_ptr,
    size_t kit_path_len,
    uint64_t now_ms,
    uint8_t *out_user_id_16,
    uint64_t *out_master_handle
);
int32_t cantus_echo_client_login_password(
    uint64_t client_handle,
    const uint8_t *opus_id_16,
    const uint8_t *username_ptr,
    size_t username_len,
    const uint8_t *password_ptr,
    size_t password_len,
    int64_t totp_code_i64,
    CantusBuffer *out_token_bytes,
    uint64_t *out_master_handle
);
int32_t cantus_echo_client_authenticate(
    uint64_t client_handle,
    const uint8_t *token_ptr,
    size_t token_len
);
int32_t cantus_cadence_sync_with_echo(
    uint64_t cadence_handle,
    uint64_t echo_client_handle,
    const uint8_t *cursor_ptr,
    size_t cursor_len,
    uint64_t app_key_handle,
    uint64_t now_ms,
    uint64_t *out_pushed,
    uint64_t *out_applied
);
int32_t cantus_ipc_server_start_unlocked(
    uint64_t master_key_handle,
    const uint8_t *opus_id_16,
    const uint8_t *octave_id_16,
    const uint8_t *user_id_16,
    uint64_t now_ms,
    uint64_t ttl_ms,
    uint64_t *out_server_handle,
    CantusBuffer *out_descriptor_bytes
);
int32_t cantus_ipc_server_issue_app_descriptor(
    uint64_t server_handle,
    const uint8_t *app_id_ptr,
    size_t app_id_len,
    CantusBuffer *out_descriptor_bytes
);
int32_t cantus_ipc_server_revoke_app_token(
    uint64_t server_handle,
    const uint8_t *app_id_ptr,
    size_t app_id_len,
    uint8_t *out_revoked
);
int32_t cantus_ipc_client_connect(
    const uint8_t *descriptor_ptr,
    size_t descriptor_len,
    uint64_t *out_client_handle
);
int32_t cantus_ipc_client_request_app_key(
    uint64_t client_handle,
    const uint8_t *app_id_ptr,
    size_t app_id_len,
    uint64_t now_ms,
    uint64_t *out_app_key_handle,
    CantusBuffer *out_token_bytes
);
int32_t cantus_ipc_client_lock(uint64_t client_handle);
#endif

#ifdef __cplusplus
}
#endif

#endif /* CANTUS_H */
