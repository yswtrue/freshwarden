#ifndef FW_IOS_SECRET_STORE_H
#define FW_IOS_SECRET_STORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes returned by FwIosSecret*Fn callbacks. */
#define FW_IOS_SECRET_STORE_OK        0
#define FW_IOS_SECRET_STORE_NOT_FOUND 1
#define FW_IOS_SECRET_STORE_ERROR    -1

/* Reads the secret for (account, key).
 * On FW_IOS_SECRET_STORE_OK, populates *out_data_ptr and *out_data_len;
 * Rust copies the bytes, zeroes *out_data_ptr in place, and invokes free_buf.
 */
typedef int32_t (*FwIosSecretGetFn)(
    void *ctx,
    const uint8_t *account_ptr,
    size_t account_len,
    const uint8_t *key_ptr,
    size_t key_len,
    uint8_t **out_data_ptr,
    size_t *out_data_len
);

/* Persists the secret value for (account, key). */
typedef int32_t (*FwIosSecretSetFn)(
    void *ctx,
    const uint8_t *account_ptr,
    size_t account_len,
    const uint8_t *key_ptr,
    size_t key_len,
    const uint8_t *val_ptr,
    size_t val_len
);

/* Deletes the secret for (account, key). Missing entries should return OK. */
typedef int32_t (*FwIosSecretDeleteFn)(
    void *ctx,
    const uint8_t *account_ptr,
    size_t account_len,
    const uint8_t *key_ptr,
    size_t key_len
);

/* Releases a buffer returned by get_secret (already zeroed by Rust). */
typedef void (*FwIosSecretFreeFn)(
    void *ctx,
    uint8_t *ptr,
    size_t len
);

typedef struct FwIosSecretStoreCallbacks {
    void *ctx;
    FwIosSecretGetFn get_secret;
    FwIosSecretSetFn set_secret;
    FwIosSecretDeleteFn delete_secret;
    FwIosSecretFreeFn free_buf;
} FwIosSecretStoreCallbacks;

/* Registers the Swift Keychain callbacks as fw-frb's synchronous mobile SecretStore.
 * Returns false if any required callback pointer is NULL.
 *
 * Safety / lifetime contract:
 * - `callbacks.ctx` must remain valid for the lifetime of the process ('static) and be
 *   safe to access concurrently from arbitrary native or blocking worker threads (Send + Sync).
 * - `get_secret` must return at most 1 MiB (1048576 bytes) per secret entry.
 */
bool fw_ios_register_secret_store(FwIosSecretStoreCallbacks callbacks);

#ifdef __cplusplus
}
#endif

#endif /* FW_IOS_SECRET_STORE_H */
