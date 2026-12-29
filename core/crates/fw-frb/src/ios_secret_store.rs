//! iOS C ABI callback bridge registering Swift `IosKeychainSecretStore` as
//! `fw-frb`'s synchronous [`fw_storage::CallbackSecretStore`].
//!
//! Secrets stay strictly inside native Rust / iOS Keychain memory and never
//! cross the Dart isolate.

use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use fw_storage::{AccountId, CallbackSecretStore, StorageError};
use zeroize::Zeroize;

const STATUS_OK: i32 = 0;
const STATUS_NOT_FOUND: i32 = 1;
const MAX_IOS_SECRET_LEN: usize = 1024 * 1024;

fn validate_out_len(out_len: usize) -> Result<(), StorageError> {
    if out_len > isize::MAX as usize || out_len > MAX_IOS_SECRET_LEN {
        return Err(StorageError::SecretStore(format!(
            "iOS Keychain callback returned invalid secret length ({out_len} bytes)"
        )));
    }
    Ok(())
}

pub type FwIosSecretGetFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    account_ptr: *const u8,
    account_len: usize,
    key_ptr: *const u8,
    key_len: usize,
    out_data_ptr: *mut *mut u8,
    out_data_len: *mut usize,
) -> i32;

pub type FwIosSecretSetFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    account_ptr: *const u8,
    account_len: usize,
    key_ptr: *const u8,
    key_len: usize,
    val_ptr: *const u8,
    val_len: usize,
) -> i32;

pub type FwIosSecretDeleteFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    account_ptr: *const u8,
    account_len: usize,
    key_ptr: *const u8,
    key_len: usize,
) -> i32;

pub type FwIosSecretFreeFn = unsafe extern "C" fn(ctx: *mut c_void, ptr: *mut u8, len: usize);

/// C ABI callback table matching `include/fw_ios_secret_store.h`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwIosSecretStoreCallbacks {
    pub ctx: *mut c_void,
    pub get_secret: Option<FwIosSecretGetFn>,
    pub set_secret: Option<FwIosSecretSetFn>,
    pub delete_secret: Option<FwIosSecretDeleteFn>,
    pub free_buf: Option<FwIosSecretFreeFn>,
}

#[derive(Clone, Copy)]
struct IosCallbacks {
    ctx_addr: usize,
    get_secret: FwIosSecretGetFn,
    set_secret: FwIosSecretSetFn,
    delete_secret: FwIosSecretDeleteFn,
    free_buf: FwIosSecretFreeFn,
}

impl IosCallbacks {
    fn from_raw(raw: FwIosSecretStoreCallbacks) -> Option<Self> {
        Some(Self {
            ctx_addr: raw.ctx as usize,
            get_secret: raw.get_secret?,
            set_secret: raw.set_secret?,
            delete_secret: raw.delete_secret?,
            free_buf: raw.free_buf?,
        })
    }

    #[inline]
    fn ctx_ptr(&self) -> *mut c_void {
        self.ctx_addr as *mut c_void
    }

    fn build_store(self) -> CallbackSecretStore {
        let get_cb = self;
        let set_cb = self;
        let del_cb = self;

        CallbackSecretStore::new(
            move |account_id: &AccountId, key: &str| -> Result<Option<Vec<u8>>, StorageError> {
                let account_bytes = account_id.0.as_bytes();
                let key_bytes = key.as_bytes();
                let mut out_ptr: *mut u8 = std::ptr::null_mut();
                let mut out_len: usize = 0;

                // SAFETY: Validated non-null callback supplied by the iOS host process.
                // Input slices remain valid for the duration of the synchronous call.
                let status = unsafe {
                    (get_cb.get_secret)(
                        get_cb.ctx_ptr(),
                        account_bytes.as_ptr(),
                        account_bytes.len(),
                        key_bytes.as_ptr(),
                        key_bytes.len(),
                        &mut out_ptr,
                        &mut out_len,
                    )
                };

                match status {
                    STATUS_OK => {
                        if out_len == 0 {
                            if !out_ptr.is_null() {
                                // SAFETY: Host returned non-null empty buffer owned by free_buf.
                                unsafe {
                                    (get_cb.free_buf)(get_cb.ctx_ptr(), out_ptr, 0);
                                }
                            }
                            return Ok(Some(Vec::new()));
                        }
                        if out_ptr.is_null() {
                            return Err(StorageError::SecretStore(
                                "iOS Keychain callback returned NULL data pointer with non-zero length"
                                    .to_string(),
                            ));
                        }
                        if let Err(err) = validate_out_len(out_len) {
                            // SAFETY: Release host-allocated buffer without creating a Rust slice
                            // over an invalid or oversized length.
                            unsafe {
                                (get_cb.free_buf)(get_cb.ctx_ptr(), out_ptr, out_len);
                            }
                            return Err(err);
                        }
                        // SAFETY: Host returned out_ptr valid for out_len writable bytes.
                        // We copy the bytes out, wipe the host buffer in place, and free it.
                        let bytes = unsafe {
                            let slice = std::slice::from_raw_parts_mut(out_ptr, out_len);
                            let copied = slice.to_vec();
                            slice.zeroize();
                            (get_cb.free_buf)(get_cb.ctx_ptr(), out_ptr, out_len);
                            copied
                        };
                        Ok(Some(bytes))
                    }
                    STATUS_NOT_FOUND => {
                        if !out_ptr.is_null() {
                            // SAFETY: Clean up any buffer unexpectedly allocated on not-found.
                            unsafe {
                                if out_len > 0 && validate_out_len(out_len).is_ok() {
                                    std::slice::from_raw_parts_mut(out_ptr, out_len).zeroize();
                                }
                                (get_cb.free_buf)(get_cb.ctx_ptr(), out_ptr, out_len);
                            }
                        }
                        Ok(None)
                    }
                    code => {
                        if !out_ptr.is_null() {
                            // SAFETY: Clean up any buffer unexpectedly allocated on error.
                            unsafe {
                                if out_len > 0 && validate_out_len(out_len).is_ok() {
                                    std::slice::from_raw_parts_mut(out_ptr, out_len).zeroize();
                                }
                                (get_cb.free_buf)(get_cb.ctx_ptr(), out_ptr, out_len);
                            }
                        }
                        Err(StorageError::SecretStore(format!(
                            "iOS Keychain get_secret failed (status {code})"
                        )))
                    }
                }
            },
            move |account_id: &AccountId, key: &str, value: &[u8]| -> Result<(), StorageError> {
                let account_bytes = account_id.0.as_bytes();
                let key_bytes = key.as_bytes();
                // SAFETY: Validated non-null callback; input slices remain valid during call.
                let status = unsafe {
                    (set_cb.set_secret)(
                        set_cb.ctx_ptr(),
                        account_bytes.as_ptr(),
                        account_bytes.len(),
                        key_bytes.as_ptr(),
                        key_bytes.len(),
                        value.as_ptr(),
                        value.len(),
                    )
                };
                if status == STATUS_OK {
                    Ok(())
                } else {
                    Err(StorageError::SecretStore(format!(
                        "iOS Keychain set_secret failed (status {status})"
                    )))
                }
            },
            move |account_id: &AccountId, key: &str| -> Result<(), StorageError> {
                let account_bytes = account_id.0.as_bytes();
                let key_bytes = key.as_bytes();
                // SAFETY: Validated non-null callback; input slices remain valid during call.
                let status = unsafe {
                    (del_cb.delete_secret)(
                        del_cb.ctx_ptr(),
                        account_bytes.as_ptr(),
                        account_bytes.len(),
                        key_bytes.as_ptr(),
                        key_bytes.len(),
                    )
                };
                if status == STATUS_OK {
                    Ok(())
                } else {
                    Err(StorageError::SecretStore(format!(
                        "iOS Keychain delete_secret failed (status {status})"
                    )))
                }
            },
        )
    }
}

/// Registers Swift `IosKeychainSecretStore` callbacks with `embedded_core`.
///
/// Must be called from `AppDelegate.application(_:didFinishLaunchingWithOptions:)`
/// before Dart invokes `configureEmbeddedClient`.
///
/// # Safety contract
/// - `callbacks.ctx` must remain valid for the entire process lifetime (`'static`) and be safe to
///   pass and invoke concurrently from any native or blocking worker thread (`Send + Sync`).
#[no_mangle]
pub extern "C" fn fw_ios_register_secret_store(callbacks: FwIosSecretStoreCallbacks) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(validated) = IosCallbacks::from_raw(callbacks) else {
            return false;
        };
        let store = validated.build_store();
        crate::embedded_core::register_mobile_secret_store(Arc::new(store));
        true
    }))
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use fw_storage::SecretStore;

    use super::*;

    const STATUS_ERR: i32 = -1;

    type SecretEntryMap = HashMap<(Vec<u8>, Vec<u8>), Vec<u8>>;

    struct FakeState {
        entries: Mutex<SecretEntryMap>,
        fail_next: Mutex<bool>,
        freed_all_zero: Mutex<Vec<bool>>,
    }

    impl FakeState {
        fn new() -> Self {
            Self {
                entries: Mutex::new(HashMap::new()),
                fail_next: Mutex::new(false),
                freed_all_zero: Mutex::new(Vec::new()),
            }
        }
    }

    unsafe extern "C" fn fake_get(
        ctx: *mut c_void,
        account_ptr: *const u8,
        account_len: usize,
        key_ptr: *const u8,
        key_len: usize,
        out_data_ptr: *mut *mut u8,
        out_data_len: *mut usize,
    ) -> i32 {
        let state = &*(ctx as *const FakeState);
        if *state.fail_next.lock().expect("lock") {
            *state.fail_next.lock().expect("lock") = false;
            return STATUS_ERR;
        }
        let account = std::slice::from_raw_parts(account_ptr, account_len).to_vec();
        let key = std::slice::from_raw_parts(key_ptr, key_len).to_vec();
        let Some(val) = state
            .entries
            .lock()
            .expect("lock")
            .get(&(account, key))
            .cloned()
        else {
            return STATUS_NOT_FOUND;
        };
        let len = val.len();
        let mut boxed = val.into_boxed_slice();
        let ptr = boxed.as_mut_ptr();
        std::mem::forget(boxed);
        *out_data_ptr = ptr;
        *out_data_len = len;
        STATUS_OK
    }

    unsafe extern "C" fn fake_set(
        ctx: *mut c_void,
        account_ptr: *const u8,
        account_len: usize,
        key_ptr: *const u8,
        key_len: usize,
        val_ptr: *const u8,
        val_len: usize,
    ) -> i32 {
        let state = &*(ctx as *const FakeState);
        if *state.fail_next.lock().expect("lock") {
            *state.fail_next.lock().expect("lock") = false;
            return STATUS_ERR;
        }
        let account = std::slice::from_raw_parts(account_ptr, account_len).to_vec();
        let key = std::slice::from_raw_parts(key_ptr, key_len).to_vec();
        let val = std::slice::from_raw_parts(val_ptr, val_len).to_vec();
        state
            .entries
            .lock()
            .expect("lock")
            .insert((account, key), val);
        STATUS_OK
    }

    unsafe extern "C" fn fake_delete(
        ctx: *mut c_void,
        account_ptr: *const u8,
        account_len: usize,
        key_ptr: *const u8,
        key_len: usize,
    ) -> i32 {
        let state = &*(ctx as *const FakeState);
        if *state.fail_next.lock().expect("lock") {
            *state.fail_next.lock().expect("lock") = false;
            return STATUS_ERR;
        }
        let account = std::slice::from_raw_parts(account_ptr, account_len).to_vec();
        let key = std::slice::from_raw_parts(key_ptr, key_len).to_vec();
        state.entries.lock().expect("lock").remove(&(account, key));
        STATUS_OK
    }

    unsafe extern "C" fn fake_free(ctx: *mut c_void, ptr: *mut u8, len: usize) {
        let state = &*(ctx as *const FakeState);
        let slice = std::slice::from_raw_parts(ptr, len);
        let all_zero = slice.iter().all(|&b| b == 0);
        state.freed_all_zero.lock().expect("lock").push(all_zero);
        let _ = Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len));
    }

    fn make_callbacks(state: &FakeState) -> FwIosSecretStoreCallbacks {
        FwIosSecretStoreCallbacks {
            ctx: state as *const FakeState as *mut c_void,
            get_secret: Some(fake_get),
            set_secret: Some(fake_set),
            delete_secret: Some(fake_delete),
            free_buf: Some(fake_free),
        }
    }

    #[test]
    fn test_ios_register_rejects_null_callbacks() {
        let state = FakeState::new();
        let mut cbs = make_callbacks(&state);
        cbs.get_secret = None;
        assert!(!fw_ios_register_secret_store(cbs));

        let mut cbs = make_callbacks(&state);
        cbs.set_secret = None;
        assert!(!fw_ios_register_secret_store(cbs));

        let mut cbs = make_callbacks(&state);
        cbs.delete_secret = None;
        assert!(!fw_ios_register_secret_store(cbs));

        let mut cbs = make_callbacks(&state);
        cbs.free_buf = None;
        assert!(!fw_ios_register_secret_store(cbs));
    }

    #[test]
    fn test_ios_callback_store_roundtrip_zeroizes_and_maps_errors() {
        let state = FakeState::new();
        let cbs = make_callbacks(&state);
        assert!(IosCallbacks::from_raw(cbs).is_some());
        let store = IosCallbacks::from_raw(cbs).expect("valid").build_store();

        let acct = AccountId("acct-123".to_string());
        let binary_secret = b"\x00key\xff\x01secret\x00";

        assert!(store
            .get_secret(&acct, "biometric_user_key")
            .unwrap()
            .is_none());

        store
            .set_secret(&acct, "biometric_user_key", binary_secret)
            .expect("set_secret");
        let got = store
            .get_secret(&acct, "biometric_user_key")
            .expect("get_secret");
        assert_eq!(
            got.as_deref().map(Vec::as_slice),
            Some(binary_secret.as_slice())
        );
        assert_eq!(
            *state.freed_all_zero.lock().expect("lock"),
            vec![true],
            "returned buffer must be zeroized before calling free_buf"
        );

        *state.fail_next.lock().expect("lock") = true;
        assert!(matches!(
            store.get_secret(&acct, "biometric_user_key"),
            Err(StorageError::SecretStore(_))
        ));
        *state.fail_next.lock().expect("lock") = true;
        assert!(matches!(
            store.set_secret(&acct, "biometric_user_key", b"x"),
            Err(StorageError::SecretStore(_))
        ));
        *state.fail_next.lock().expect("lock") = true;
        assert!(matches!(
            store.delete_secret(&acct, "biometric_user_key"),
            Err(StorageError::SecretStore(_))
        ));

        store
            .delete_secret(&acct, "biometric_user_key")
            .expect("delete_secret");
        assert!(store
            .get_secret(&acct, "biometric_user_key")
            .unwrap()
            .is_none());
        assert!(fw_ios_register_secret_store(cbs));
    }

    #[test]
    fn test_ios_validate_out_len_rejects_excessive_and_ub_lengths() {
        assert!(validate_out_len(0).is_ok());
        assert!(validate_out_len(MAX_IOS_SECRET_LEN).is_ok());
        assert!(validate_out_len(MAX_IOS_SECRET_LEN + 1).is_err());
        assert!(validate_out_len(isize::MAX as usize + 1).is_err());
    }

    #[test]
    fn test_ios_status_ok_with_invalid_out_len_still_calls_free_buf() {
        struct InvalidLenState {
            freed: Mutex<Vec<usize>>,
        }
        unsafe extern "C" fn get_oversized(
            _ctx: *mut c_void,
            _account_ptr: *const u8,
            _account_len: usize,
            _key_ptr: *const u8,
            _key_len: usize,
            out_data_ptr: *mut *mut u8,
            out_data_len: *mut usize,
        ) -> i32 {
            let mut b = vec![0xAAu8; 8].into_boxed_slice();
            let p = b.as_mut_ptr();
            std::mem::forget(b);
            *out_data_ptr = p;
            *out_data_len = MAX_IOS_SECRET_LEN + 1;
            STATUS_OK
        }
        unsafe extern "C" fn noop_set(
            _ctx: *mut c_void,
            _a: *const u8,
            _al: usize,
            _k: *const u8,
            _kl: usize,
            _v: *const u8,
            _vl: usize,
        ) -> i32 {
            STATUS_OK
        }
        unsafe extern "C" fn noop_del(
            _ctx: *mut c_void,
            _a: *const u8,
            _al: usize,
            _k: *const u8,
            _kl: usize,
        ) -> i32 {
            STATUS_OK
        }
        unsafe extern "C" fn free_tracked(ctx: *mut c_void, ptr: *mut u8, len: usize) {
            let state = &*(ctx as *const InvalidLenState);
            state.freed.lock().expect("lock").push(len);
            // Reclaim the real 8-byte test allocation.
            let _ = Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, 8));
        }

        let state = InvalidLenState {
            freed: Mutex::new(Vec::new()),
        };
        let cbs = FwIosSecretStoreCallbacks {
            ctx: &state as *const InvalidLenState as *mut c_void,
            get_secret: Some(get_oversized),
            set_secret: Some(noop_set),
            delete_secret: Some(noop_del),
            free_buf: Some(free_tracked),
        };
        let store = IosCallbacks::from_raw(cbs).expect("valid").build_store();
        let err = store.get_secret(&AccountId("acct".to_string()), "k");
        assert!(matches!(err, Err(StorageError::SecretStore(_))));
        assert_eq!(
            *state.freed.lock().expect("lock"),
            vec![MAX_IOS_SECRET_LEN + 1],
            "free_buf must be called even when STATUS_OK returns an invalid out_len"
        );
    }
}
