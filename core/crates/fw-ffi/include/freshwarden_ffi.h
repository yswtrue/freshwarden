#ifndef FRESHWARDEN_FFI_H
#define FRESHWARDEN_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque handle owning a read-only WAL SQLite store and optional unlocked session. */
typedef struct FwFfiHandle FwFfiHandle;

/** Status codes returned by all fallible FreshWarden C ABI entrypoints. */
typedef enum FwFfiResult {
    FW_FFI_OK = 0,
    FW_FFI_LOCKED = 1,
    FW_FFI_INVALID_ARG = 2,
    FW_FFI_NOT_FOUND = 3,
    FW_FFI_SIGNATURE_INVALID = 4,
    FW_FFI_STORAGE_ERROR = 5,
    FW_FFI_INTERNAL_ERROR = 6,
} FwFfiResult;

/**
 * Opens an existing WAL-mode SQLite mirror strictly in read-only mode
 * (`PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;`).
 *
 * Does not create files, run migrations, or alter file permissions.
 * Free `*out_handle` with `fw_ffi_lock_and_free`.
 */
FwFfiResult fw_ffi_open_readonly(const char* db_path, FwFfiHandle** out_handle);

/**
 * Unlocks the handle strictly from a pre-unwrapped UserKey (zero Argon2id,
 * zero network I/O, zero SQLite writes). Copies `user_key` into a zeroizing buffer.
 * On any failure (including invalid arguments), any previously unlocked session on
 * `handle` is cleared.
 */
FwFfiResult fw_ffi_unlock_with_wrapped_key(
    FwFfiHandle* handle,
    const char* account_id,
    const uint8_t* user_key,
    size_t user_key_len
);

/**
 * Writes a JSON status object describing lock state, read-only mode, account ID,
 * active item count, and encryption profile into `*out_json`.
 * Free `*out_json` with `fw_ffi_string_free`.
 */
FwFfiResult fw_ffi_session_status(FwFfiHandle* handle, char** out_json);

/**
 * Matches active login items for `url` using Bitwarden URI match rules and writes
 * a JSON array of item summaries into `*out_json`.
 * Items whose signature failed verification are excluded.
 * Free `*out_json` with `fw_ffi_string_free`.
 */
FwFfiResult fw_ffi_match_domain(
    FwFfiHandle* handle,
    const char* url,
    char** out_json
);

/**
 * Decrypts and returns a single active vault item as JSON into `*out_json`.
 * Returns `FW_FFI_SIGNATURE_INVALID` if the item's signature failed verification.
 * Private passkey keys (`fido2_credentials[].key_value`), SSH private keys
 * (`data.private_key`), and attachment decryption keys (`attachments[].key`) are omitted.
 * Free `*out_json` with `fw_ffi_string_free`.
 */
FwFfiResult fw_ffi_get_credential(
    FwFfiHandle* handle,
    const char* cipher_id,
    char** out_json
);

/**
 * Lists non-secret metadata for active passkeys matching `rp_id` directly via
 * `fido2_credentials[].rp_id` and writes a JSON array of passkey summaries into `*out_json`.
 * Deleted items and items whose signature failed verification are excluded; private
 * `key_value` material is omitted.
 * Free `*out_json` with `fw_ffi_string_free`.
 */
FwFfiResult fw_ffi_list_passkeys(
    FwFfiHandle* handle,
    const char* rp_id,
    char** out_json
);

/**
 * Signs a WebAuthn ES256 assertion from `req_json` and writes the JSON assertion
 * response into `*out_json`.
 *
 * `user_verification` accepts "required", "preferred", or "discouraged" (optional).
 * If `user_verification` is "required" and `uv_verified` is false/omitted, returns
 * `FW_FFI_INVALID_ARG`. The UV bit in `authenticator_data` strictly reflects `uv_verified`.
 * Free `*out_json` with `fw_ffi_string_free`.
 */
FwFfiResult fw_ffi_passkey_assert(
    FwFfiHandle* handle,
    const char* req_json,
    char** out_json
);

/**
 * Signs a WebAuthn ES256 assertion over a host-provided 32-byte `clientDataHash`
 * from `req_json` and writes the JSON assertion response into `*out_json`.
 *
 * `req_json` accepts strictly `{ rp_id, client_data_hash, credential_id?,
 * user_verification?, uv_verified? }`, where `client_data_hash` is base64url
 * (no padding) decoding to exactly 32 bytes. `user_verification` accepts
 * "required", "preferred", or "discouraged" (optional); if "required" and
 * `uv_verified` is false/omitted, returns `FW_FFI_INVALID_ARG`.
 * `client_data_json` in the response is empty because the host owns it.
 * Free `*out_json` with `fw_ffi_string_free`.
 */
FwFfiResult fw_ffi_passkey_assert_client_data_hash(
    FwFfiHandle* handle,
    const char* req_json,
    char** out_json
);

/**
 * Locks (zeroizing all in-memory keys and decrypted secrets) and frees `handle`.
 * Safe no-op if `handle` is NULL.
 */
void fw_ffi_lock_and_free(FwFfiHandle* handle);

/**
 * Zeroizes the UTF-8 string bytes in place and frees a string returned by `fw-ffi`.
 * Safe no-op if `ptr` is NULL.
 */
void fw_ffi_string_free(char* ptr);

#ifdef __cplusplus
}
#endif

#endif /* FRESHWARDEN_FFI_H */
