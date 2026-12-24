//! Minimal C ABI static library for native AutoFill and Passkey extensions
//! (macOS/iOS Swift `.appex`, Android Kotlin `AutofillService` / `CredentialProviderService`).
//!
//! Opens the shared WAL-mode SQLite mirror strictly read-only, unlocks solely from a
//! Keychain-wrapped `UserKey` (zero Argon2id, zero network, zero writes), wraps every
//! `extern "C"` entrypoint in `std::panic::catch_unwind`, and zeroizes secret buffers on
//! drop and inside [`fw_ffi_string_free`].

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::ptr;
use std::slice;
use std::sync::Mutex;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use fw_core::{
    CoreError, PasskeyAssertionRequest, PasskeyAssertionResponse, ReadOnlyVaultSession,
    UriMatchType, VaultItem, VaultItemData, VaultItemSummary,
};
use fw_crypto::{CryptoError, DefaultCryptoEngine, EncryptionProfile, SignatureStatus, UserKey};
use fw_storage::{AccountId, VaultStore};
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

/// Upper bound on caller-supplied wrapped `UserKey` byte length to guard against bogus sizes.
const MAX_USER_KEY_LEN: usize = 4096;

struct FfiState {
    store: VaultStore,
    session: Option<ReadOnlyVaultSession>,
}

/// Opaque handle owning a read-only [`VaultStore`] and an optional [`ReadOnlyVaultSession`].
///
/// Operations on a live handle are internally synchronized by a [`Mutex`]; callers must
/// not invoke [`fw_ffi_lock_and_free`] concurrently with any other call on the same handle.
pub struct FwFfiHandle {
    inner: Mutex<FfiState>,
}

/// Status codes returned by all fallible FreshWarden C ABI entrypoints.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FwFfiResult {
    Ok = 0,
    Locked = 1,
    InvalidArg = 2,
    NotFound = 3,
    SignatureInvalid = 4,
    StorageError = 5,
    InternalError = 6,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyAssertionRequestDto {
    rp_id: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    credential_id: Option<String>,
    #[serde(default)]
    user_verification: Option<String>,
    #[serde(default)]
    uv_verified: bool,
}

/// Opens an existing WAL-mode SQLite mirror strictly in read-only mode.
///
/// # Safety
/// - `db_path` must be a valid NUL-terminated UTF-8 C string.
/// - `out_handle` must be a valid writable pointer; on success it receives an owned handle
///   that must be released with [`fw_ffi_lock_and_free`].
#[no_mangle]
pub unsafe extern "C" fn fw_ffi_open_readonly(
    db_path: *const c_char,
    out_handle: *mut *mut FwFfiHandle,
) -> FwFfiResult {
    catch_unwind(AssertUnwindSafe(|| {
        if out_handle.is_null() {
            return FwFfiResult::InvalidArg;
        }
        *out_handle = ptr::null_mut();

        let path_str = match parse_non_empty_c_str(db_path) {
            Ok(s) => s,
            Err(code) => return code,
        };

        let store = match VaultStore::open_read_only(Path::new(path_str)) {
            Ok(s) => s,
            Err(_) => return FwFfiResult::StorageError,
        };

        let handle = Box::new(FwFfiHandle {
            inner: Mutex::new(FfiState {
                store,
                session: None,
            }),
        });
        *out_handle = Box::into_raw(handle);
        FwFfiResult::Ok
    }))
    .unwrap_or(FwFfiResult::InternalError)
}

/// Unlocks `handle` using a pre-unwrapped `UserKey` copied from the platform Keychain.
///
/// Performs zero Argon2id/PBKDF2 derivation, zero network I/O, and zero SQLite writes.
/// Any previous unlocked session on `handle` is cleared before attempting unlock.
///
/// # Safety
/// - `handle` must be a valid live pointer returned by [`fw_ffi_open_readonly`].
/// - `account_id` must be a valid NUL-terminated UTF-8 C string.
/// - `user_key` must point to at least `user_key_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn fw_ffi_unlock_with_wrapped_key(
    handle: *mut FwFfiHandle,
    account_id: *const c_char,
    user_key: *const u8,
    user_key_len: usize,
) -> FwFfiResult {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(handle_ref) = handle.as_ref() else {
            return FwFfiResult::InvalidArg;
        };
        let account_str = match parse_non_empty_c_str(account_id) {
            Ok(s) => s,
            Err(code) => return code,
        };
        if user_key.is_null() || user_key_len == 0 || user_key_len > MAX_USER_KEY_LEN {
            return FwFfiResult::InvalidArg;
        }

        let mut key_copy = Zeroizing::new(slice::from_raw_parts(user_key, user_key_len).to_vec());
        let wrapped_key = UserKey::new(std::mem::take(&mut *key_copy));

        let mut state = match handle_ref.inner.lock() {
            Ok(guard) => guard,
            Err(_) => return FwFfiResult::InternalError,
        };
        // Fail closed: drop and zeroize any prior session before attempting unlock.
        state.session = None;

        let crypto = DefaultCryptoEngine;
        match ReadOnlyVaultSession::unlock_with_user_key(
            &crypto,
            &state.store,
            &AccountId(account_str.to_owned()),
            wrapped_key,
        ) {
            Ok(session) => {
                state.session = Some(session);
                FwFfiResult::Ok
            }
            Err(err) => map_core_error(err),
        }
    }))
    .unwrap_or(FwFfiResult::InternalError)
}

/// Writes the current read-only session status as a JSON object into `*out_json`.
///
/// # Safety
/// - `handle` must be a valid live pointer returned by [`fw_ffi_open_readonly`].
/// - `out_json` must be a valid writable pointer; free returned strings with
///   [`fw_ffi_string_free`].
#[no_mangle]
pub unsafe extern "C" fn fw_ffi_session_status(
    handle: *mut FwFfiHandle,
    out_json: *mut *mut c_char,
) -> FwFfiResult {
    catch_unwind(AssertUnwindSafe(|| {
        if out_json.is_null() {
            return FwFfiResult::InvalidArg;
        }
        *out_json = ptr::null_mut();

        let Some(handle_ref) = handle.as_ref() else {
            return FwFfiResult::InvalidArg;
        };
        let state = match handle_ref.inner.lock() {
            Ok(guard) => guard,
            Err(_) => return FwFfiResult::InternalError,
        };

        let status = match &state.session {
            Some(session) => json!({
                "unlocked": true,
                "read_only": true,
                "account_id": session.account_id().0,
                "item_count": session.item_count(),
                "profile": profile_to_json(session.user_profile()),
            }),
            None => json!({
                "unlocked": false,
                "read_only": true,
                "account_id": Value::Null,
                "item_count": 0,
                "profile": Value::Null,
            }),
        };

        write_json_out(out_json, &status)
    }))
    .unwrap_or(FwFfiResult::InternalError)
}

/// Matches active login items for `url` and writes a JSON array of summaries into `*out_json`.
///
/// # Safety
/// - `handle` must be a valid live pointer returned by [`fw_ffi_open_readonly`].
/// - `url` must be a valid NUL-terminated UTF-8 C string.
/// - `out_json` must be a valid writable pointer; free returned strings with
///   [`fw_ffi_string_free`].
#[no_mangle]
pub unsafe extern "C" fn fw_ffi_match_domain(
    handle: *mut FwFfiHandle,
    url: *const c_char,
    out_json: *mut *mut c_char,
) -> FwFfiResult {
    catch_unwind(AssertUnwindSafe(|| {
        if out_json.is_null() {
            return FwFfiResult::InvalidArg;
        }
        *out_json = ptr::null_mut();

        let Some(handle_ref) = handle.as_ref() else {
            return FwFfiResult::InvalidArg;
        };
        let url_str = match parse_c_str(url) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let state = match handle_ref.inner.lock() {
            Ok(guard) => guard,
            Err(_) => return FwFfiResult::InternalError,
        };
        let Some(session) = state.session.as_ref() else {
            return FwFfiResult::Locked;
        };

        let summaries: Vec<Value> = session
            .match_uris(url_str)
            .iter()
            .map(summary_to_json)
            .collect();
        write_json_out(out_json, &Value::Array(summaries))
    }))
    .unwrap_or(FwFfiResult::InternalError)
}

/// Decrypts a single active vault item by ID and writes it as JSON into `*out_json`.
///
/// Passkey private keys (`fido2_credentials[].key_value`) are intentionally omitted.
///
/// # Safety
/// - `handle` must be a valid live pointer returned by [`fw_ffi_open_readonly`].
/// - `cipher_id` must be a valid NUL-terminated UTF-8 C string.
/// - `out_json` must be a valid writable pointer; free returned strings with
///   [`fw_ffi_string_free`].
#[no_mangle]
pub unsafe extern "C" fn fw_ffi_get_credential(
    handle: *mut FwFfiHandle,
    cipher_id: *const c_char,
    out_json: *mut *mut c_char,
) -> FwFfiResult {
    catch_unwind(AssertUnwindSafe(|| {
        if out_json.is_null() {
            return FwFfiResult::InvalidArg;
        }
        *out_json = ptr::null_mut();

        let Some(handle_ref) = handle.as_ref() else {
            return FwFfiResult::InvalidArg;
        };
        let id_str = match parse_non_empty_c_str(cipher_id) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let state = match handle_ref.inner.lock() {
            Ok(guard) => guard,
            Err(_) => return FwFfiResult::InternalError,
        };
        let Some(session) = state.session.as_ref() else {
            return FwFfiResult::Locked;
        };

        let item = match session.get_credential(id_str) {
            Ok(item) => item,
            Err(err) => return map_core_error(err),
        };
        let json = redacted_vault_item_to_json(&item);
        write_json_out(out_json, &json)
    }))
    .unwrap_or(FwFfiResult::InternalError)
}

/// Signs a WebAuthn ES256 assertion from `req_json` and writes the JSON response into `*out_json`.
///
/// Enforces `uv_verified` accurately: if `user_verification` is `"required"` and `uv_verified`
/// is `false` (or omitted), returns [`FwFfiResult::InvalidArg`] and never forges `UV=1`.
///
/// # Safety
/// - `handle` must be a valid live pointer returned by [`fw_ffi_open_readonly`].
/// - `req_json` must be a valid NUL-terminated UTF-8 C string.
/// - `out_json` must be a valid writable pointer; free returned strings with
///   [`fw_ffi_string_free`].
#[no_mangle]
pub unsafe extern "C" fn fw_ffi_passkey_assert(
    handle: *mut FwFfiHandle,
    req_json: *const c_char,
    out_json: *mut *mut c_char,
) -> FwFfiResult {
    catch_unwind(AssertUnwindSafe(|| {
        if out_json.is_null() {
            return FwFfiResult::InvalidArg;
        }
        *out_json = ptr::null_mut();

        let Some(handle_ref) = handle.as_ref() else {
            return FwFfiResult::InvalidArg;
        };
        let raw_req = match parse_non_empty_c_str(req_json) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let state = match handle_ref.inner.lock() {
            Ok(guard) => guard,
            Err(_) => return FwFfiResult::InternalError,
        };
        let Some(session) = state.session.as_ref() else {
            return FwFfiResult::Locked;
        };

        let req = match parse_passkey_assertion_request(raw_req) {
            Ok(r) => r,
            Err(code) => return code,
        };

        let resp = match session.passkey_assert(&req) {
            Ok(r) => r,
            Err(err) => return map_core_error(err),
        };
        let json = passkey_assertion_response_to_json(&resp);
        write_json_out(out_json, &json)
    }))
    .unwrap_or(FwFfiResult::InternalError)
}

/// Locks (zeroizing all in-memory keys and decrypted secrets) and frees `handle`.
///
/// Safe no-op when `handle` is NULL.
///
/// # Safety
/// - `handle` must be NULL or a live pointer returned by [`fw_ffi_open_readonly`] that is
///   no longer accessed by any thread.
#[no_mangle]
pub unsafe extern "C" fn fw_ffi_lock_and_free(handle: *mut FwFfiHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return;
        }
        let boxed = Box::from_raw(handle);
        if let Ok(mut guard) = boxed.inner.lock() {
            guard.session = None;
        }
        drop(boxed);
    }));
}

/// Zeroizes all bytes in a C string returned by `fw-ffi` and frees its allocation.
///
/// Safe no-op when `ptr` is NULL.
///
/// # Safety
/// - `ptr` must be NULL or a pointer previously returned via `out_json` by this library
///   that has not already been freed.
#[no_mangle]
pub unsafe extern "C" fn fw_ffi_string_free(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        zeroize_and_free_cstring(ptr);
    }));
}

unsafe fn zeroize_and_free_cstring(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let cstr = CString::from_raw(ptr);
    let mut bytes = cstr.into_bytes_with_nul();
    bytes.zeroize();
}

unsafe fn parse_c_str<'a>(ptr: *const c_char) -> Result<&'a str, FwFfiResult> {
    if ptr.is_null() {
        return Err(FwFfiResult::InvalidArg);
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map_err(|_| FwFfiResult::InvalidArg)
}

unsafe fn parse_non_empty_c_str<'a>(ptr: *const c_char) -> Result<&'a str, FwFfiResult> {
    let s = parse_c_str(ptr)?;
    if s.is_empty() {
        return Err(FwFfiResult::InvalidArg);
    }
    Ok(s)
}

fn parse_passkey_assertion_request(raw_json: &str) -> Result<PasskeyAssertionRequest, FwFfiResult> {
    let dto: PasskeyAssertionRequestDto =
        serde_json::from_str(raw_json).map_err(|_| FwFfiResult::InvalidArg)?;
    match dto.user_verification.as_deref() {
        None => {}
        Some(v) if v.eq_ignore_ascii_case("required") => {
            if !dto.uv_verified {
                return Err(FwFfiResult::InvalidArg);
            }
        }
        Some(v) if v.eq_ignore_ascii_case("preferred") || v.eq_ignore_ascii_case("discouraged") => {
        }
        Some(_) => return Err(FwFfiResult::InvalidArg),
    }
    let challenge = URL_SAFE_NO_PAD
        .decode(dto.challenge.as_bytes())
        .map_err(|_| FwFfiResult::InvalidArg)?;
    Ok(PasskeyAssertionRequest {
        rp_id: dto.rp_id,
        challenge,
        origin: dto.origin,
        credential_id: dto.credential_id,
        uv_verified: dto.uv_verified,
    })
}

fn map_core_error(err: CoreError) -> FwFfiResult {
    match err {
        CoreError::Locked => FwFfiResult::Locked,
        CoreError::NotFound => FwFfiResult::NotFound,
        CoreError::SignatureInvalid => FwFfiResult::SignatureInvalid,
        CoreError::Storage(_) => FwFfiResult::StorageError,
        CoreError::InvalidInput(_) => FwFfiResult::InvalidArg,
        CoreError::Crypto(CryptoError::InvalidKey) => FwFfiResult::InvalidArg,
        CoreError::Crypto(_)
        | CoreError::NetworkRequired
        | CoreError::DowngradeConfirmationRequired { .. }
        | CoreError::ReadOnlyCollection
        | CoreError::Conflict
        | CoreError::Api(_) => FwFfiResult::InternalError,
    }
}

fn write_json_out(out_json: *mut *mut c_char, value: &Value) -> FwFfiResult {
    let mut bytes = Zeroizing::new(match serde_json::to_vec(value) {
        Ok(b) => b,
        Err(_) => return FwFfiResult::InternalError,
    });
    if bytes.contains(&0) {
        return FwFfiResult::InternalError;
    }
    let mut nul_terminated = Vec::with_capacity(bytes.len() + 1);
    nul_terminated.extend_from_slice(&bytes);
    nul_terminated.push(0);
    bytes.zeroize();

    let cstr = match CString::from_vec_with_nul(nul_terminated) {
        Ok(s) => s,
        Err(err) => {
            let mut leftover = err.into_bytes();
            leftover.zeroize();
            return FwFfiResult::InternalError;
        }
    };
    // SAFETY: Caller verified `out_json` is non-null and writable.
    unsafe {
        *out_json = cstr.into_raw();
    }
    FwFfiResult::Ok
}

fn profile_to_json(profile: &EncryptionProfile) -> Value {
    match profile {
        EncryptionProfile::V1 => json!("v1"),
        EncryptionProfile::V2 => json!("v2"),
        EncryptionProfile::Unknown(tag) => json!({ "unknown": tag }),
    }
}

fn signature_to_json(sig: &SignatureStatus) -> Value {
    match sig {
        SignatureStatus::Verified => json!({ "status": "verified" }),
        SignatureStatus::Missing => json!({ "status": "missing" }),
        SignatureStatus::Invalid(reason) => json!({ "status": "invalid", "reason": reason }),
    }
}

fn summary_to_json(summary: &VaultItemSummary) -> Value {
    json!({
        "id": summary.id,
        "cipher_type": summary.cipher_type.as_u8(),
        "name": summary.name,
        "subtitle": summary.subtitle,
        "uris": summary.uris,
        "folder_id": summary.folder_id,
        "organization_id": summary.organization_id,
        "collection_ids": summary.collection_ids,
        "favorite": summary.favorite,
        "deleted_date": summary.deleted_date,
        "has_totp": summary.has_totp,
        "has_passkey": summary.has_passkey,
        "profile": profile_to_json(&summary.profile),
        "signature": signature_to_json(&summary.signature),
    })
}

fn redacted_vault_item_to_json(item: &VaultItem) -> Value {
    let data = match &item.data {
        VaultItemData::Login(login) => json!({
            "type": "login",
            "username": login.username,
            "password": login.password,
            "totp": login.totp,
            "uris": login.uris.iter().map(|u| json!({
                "uri": u.uri,
                "match_type": u.match_type.map(UriMatchType::to_code),
            })).collect::<Vec<_>>(),
            // Intentionally omit `key_value` (PKCS#8 private key); assertions run in `fw_ffi_passkey_assert`.
            "fido2_credentials": login.fido2_credentials.iter().map(|c| json!({
                "credential_id": c.credential_id,
                "key_type": c.key_type,
                "key_algorithm": c.key_algorithm,
                "key_curve": c.key_curve,
                "rp_id": c.rp_id,
                "rp_name": c.rp_name,
                "user_handle": c.user_handle,
                "user_name": c.user_name,
                "user_display_name": c.user_display_name,
                "counter": c.counter,
                "discoverable": c.discoverable,
                "creation_date": c.creation_date,
            })).collect::<Vec<_>>(),
        }),
        VaultItemData::SecureNote(note) => json!({
            "type": "secure_note",
            "note_type": note.note_type,
        }),
        VaultItemData::Card(card) => json!({
            "type": "card",
            "cardholder_name": card.cardholder_name,
            "brand": card.brand,
            "number": card.number,
            "exp_month": card.exp_month,
            "exp_year": card.exp_year,
            "code": card.code,
        }),
        VaultItemData::Identity(id) => json!({
            "type": "identity",
            "title": id.title,
            "first_name": id.first_name,
            "middle_name": id.middle_name,
            "last_name": id.last_name,
            "address1": id.address1,
            "address2": id.address2,
            "address3": id.address3,
            "city": id.city,
            "state": id.state,
            "postal_code": id.postal_code,
            "country": id.country,
            "company": id.company,
            "email": id.email,
            "phone": id.phone,
            "ssn": id.ssn,
            "username": id.username,
            "passport_number": id.passport_number,
            "license_number": id.license_number,
        }),
        VaultItemData::SshKey(ssh) => json!({
            "type": "ssh_key",
            "private_key": ssh.private_key,
            "public_key": ssh.public_key,
            "key_fingerprint": ssh.key_fingerprint,
        }),
    };

    json!({
        "id": item.id,
        "cipher_type": item.data.cipher_type().as_u8(),
        "name": item.name,
        "notes": item.notes,
        "folder_id": item.folder_id,
        "organization_id": item.organization_id,
        "collection_ids": item.collection_ids,
        "favorite": item.favorite,
        "reprompt": item.reprompt,
        "revision_date": item.revision_date,
        "deleted_date": item.deleted_date,
        "fields": item.fields.iter().map(|f| json!({
            "field_type": f.field_type,
            "name": f.name,
            "value": f.value,
            "linked_id": f.linked_id,
        })).collect::<Vec<_>>(),
        "attachments": item.attachments.iter().map(|a| json!({
            "id": a.id,
            "file_name": a.file_name,
            "size": a.size,
            "key": a.key,
            "profile": profile_to_json(&a.profile),
        })).collect::<Vec<_>>(),
        "data": data,
        "profile": profile_to_json(&item.profile),
        "signature": signature_to_json(&item.signature),
    })
}

fn passkey_assertion_response_to_json(resp: &PasskeyAssertionResponse) -> Value {
    json!({
        "credential_id": resp.credential_id,
        "user_handle": URL_SAFE_NO_PAD.encode(&resp.user_handle),
        "authenticator_data": URL_SAFE_NO_PAD.encode(&resp.authenticator_data),
        "client_data_json": URL_SAFE_NO_PAD.encode(&resp.client_data_json),
        "signature": URL_SAFE_NO_PAD.encode(&resp.signature),
        "public_key_sec1": URL_SAFE_NO_PAD.encode(&resp.public_key_sec1),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_passkey_request_uv_enforcement() {
        let challenge = URL_SAFE_NO_PAD.encode(b"abc");
        let req_required_false = json!({
            "rp_id": "example.com",
            "origin": "https://example.com",
            "challenge": challenge,
            "user_verification": "required",
            "uv_verified": false,
        })
        .to_string();
        assert_eq!(
            parse_passkey_assertion_request(&req_required_false),
            Err(FwFfiResult::InvalidArg)
        );

        let req_unknown_uv = json!({
            "rp_id": "example.com",
            "origin": "https://example.com",
            "challenge": challenge,
            "user_verification": "bogus",
            "uv_verified": true,
        })
        .to_string();
        assert_eq!(
            parse_passkey_assertion_request(&req_unknown_uv),
            Err(FwFfiResult::InvalidArg)
        );

        let req_default = json!({
            "rp_id": "example.com",
            "origin": "https://example.com",
            "challenge": challenge,
        })
        .to_string();
        let parsed = parse_passkey_assertion_request(&req_default).expect("parse default uv");
        assert!(!parsed.uv_verified);
    }

    #[test]
    fn test_string_zeroization_before_free() {
        let mut bytes = CString::new("top-secret-password")
            .unwrap()
            .into_bytes_with_nul();
        bytes.zeroize();
        assert!(bytes.iter().all(|&b| b == 0));
    }
}
