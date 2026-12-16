/*
 * Cantus Unified Native C-ABI Header (`cantus-ffi`)
 *
 * All cryptographic secrets remain trapped inside Rust locked/zeroizing memory
 * behind opaque uint64_t handles. Every CantusBuffer returned by this library
 * must be released via cantus_buffer_free().
 */

#ifndef CANTUS_H
#define CANTUS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CANTUS_ABI_VERSION 1

typedef enum CantusStatus {
    CANTUS_OK = 0,
    CANTUS_INVALID_ARGUMENT = 1,
    CANTUS_INVALID_HANDLE = 2,
    CANTUS_CRYPTO_ERROR = 3,
    CANTUS_DECRYPTION_FAILED = 4,
    CANTUS_NOT_FOUND = 5,
    CANTUS_INTERNAL_PANIC = 99
} CantusStatus;

typedef enum CantusPaddingProfile {
    CANTUS_PADDING_EXACT = 0,
    CANTUS_PADDING_BUCKET_256 = 1,
    CANTUS_PADDING_BUCKET_4K = 2
} CantusPaddingProfile;

typedef struct CantusBuffer {
    uint8_t *ptr;
    size_t len;
    size_t cap;
} CantusBuffer;

/* Diagnostics & memory ownership */
uint32_t cantus_abi_version(void);
int32_t cantus_version_four_part(CantusBuffer *out_buf);
int32_t cantus_version_info_string(CantusBuffer *out_buf);
int32_t cantus_last_error(CantusBuffer *out_buf);
void cantus_buffer_free(CantusBuffer *buf);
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

#ifdef __cplusplus
}
#endif

#endif /* CANTUS_H */
