//! Minimal C ABI static library for native AutoFill and Passkey extensions
//! (macOS/iOS Swift `.appex`, Android Kotlin `AutofillService` / `CredentialProviderService`).
//!
//! Opens the shared WAL-mode SQLite mirror strictly read-only, unlocks solely from a
//! Keychain-wrapped `UserKey` (zero Argon2id, zero network, zero writes), wraps every
//! `extern "C"` entrypoint in `std::panic::catch_unwind`, serializes responses directly
//! into zeroizing byte buffers without intermediate `serde_json::Value` allocations, and
//! zeroizes secret buffers on drop and inside [`fw_ffi_string_free`].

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
    AttachmentMeta, CoreError, CustomField, Fido2Credential, LoginUri, PasskeyAssertionRequest,
    PasskeyAssertionResponse, PasskeySummary, ReadOnlyVaultSession, UriMatchType, VaultItem,
    VaultItemData, VaultItemSummary,
};
use fw_crypto::{CryptoError, DefaultCryptoEngine, EncryptionProfile, SignatureStatus, UserKey};
use fw_storage::{AccountId, VaultStore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// Upper bound on caller-supplied wrapped `UserKey` byte length to guard against bogus sizes.
const MAX_USER_KEY_LEN: usize = 4096;
/// Minimum pre-allocated buffer size for direct JSON serialization into `Zeroizing<Vec<u8>>`.
const MIN_JSON_BUF_CAPACITY: usize = 4096;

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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyAssertionHashRequestDto {
    rp_id: String,
    client_data_hash: String,
    #[serde(default)]
    credential_id: Option<String>,
    #[serde(default)]
    user_verification: Option<String>,
    #[serde(default)]
    uv_verified: bool,
}

struct ParsedPasskeyAssertionHashRequest {
    rp_id: String,
    client_data_hash: [u8; 32],
    credential_id: Option<String>,
    uv_verified: bool,
}

#[derive(Serialize)]
struct SessionStatusPayload<'a> {
    unlocked: bool,
    read_only: bool,
    account_id: Option<&'a str>,
    item_count: usize,
    profile: Option<ProfileRef<'a>>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum ProfileRef<'a> {
    Known(&'static str),
    Unknown { unknown: &'a str },
}

impl<'a> From<&'a EncryptionProfile> for ProfileRef<'a> {
    fn from(profile: &'a EncryptionProfile) -> Self {
        match profile {
            EncryptionProfile::V1 => Self::Known("v1"),
            EncryptionProfile::V2 => Self::Known("v2"),
            EncryptionProfile::Unknown(tag) => Self::Unknown {
                unknown: tag.as_str(),
            },
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum SignatureRef<'a> {
    Verified,
    Missing,
    Invalid { reason: &'a str },
}

impl<'a> From<&'a SignatureStatus> for SignatureRef<'a> {
    fn from(sig: &'a SignatureStatus) -> Self {
        match sig {
            SignatureStatus::Verified => Self::Verified,
            SignatureStatus::Missing => Self::Missing,
            SignatureStatus::Invalid(reason) => Self::Invalid {
                reason: reason.as_str(),
            },
        }
    }
}

#[derive(Serialize)]
struct SummaryPayload<'a> {
    id: &'a str,
    cipher_type: u8,
    name: &'a str,
    subtitle: Option<&'a str>,
    uris: &'a [String],
    folder_id: Option<&'a str>,
    organization_id: Option<&'a str>,
    collection_ids: &'a [String],
    favorite: bool,
    revision_date: Option<&'a str>,
    deleted_date: Option<&'a str>,
    last_used_utc: Option<i64>,
    has_totp: bool,
    has_passkey: bool,
    profile: ProfileRef<'a>,
    signature: SignatureRef<'a>,
}

impl<'a> From<&'a VaultItemSummary> for SummaryPayload<'a> {
    fn from(summary: &'a VaultItemSummary) -> Self {
        Self {
            id: summary.id.as_str(),
            cipher_type: summary.cipher_type.as_u8(),
            name: summary.name.as_str(),
            subtitle: summary.subtitle.as_deref(),
            uris: summary.uris.as_slice(),
            folder_id: summary.folder_id.as_deref(),
            organization_id: summary.organization_id.as_deref(),
            collection_ids: summary.collection_ids.as_slice(),
            favorite: summary.favorite,
            revision_date: summary.revision_date.as_deref(),
            deleted_date: summary.deleted_date.as_deref(),
            last_used_utc: summary.last_used_utc,
            has_totp: summary.has_totp,
            has_passkey: summary.has_passkey,
            profile: ProfileRef::from(&summary.profile),
            signature: SignatureRef::from(&summary.signature),
        }
    }
}

#[derive(Serialize)]
struct LoginUriPayload<'a> {
    uri: &'a str,
    match_type: Option<u8>,
}

impl<'a> From<&'a LoginUri> for LoginUriPayload<'a> {
    fn from(u: &'a LoginUri) -> Self {
        Self {
            uri: u.uri.as_str(),
            match_type: u.match_type.map(UriMatchType::to_code),
        }
    }
}

/// Public passkey metadata; intentionally omits `key_value` (PKCS#8 private key).
#[derive(Serialize)]
struct Fido2MetadataPayload<'a> {
    credential_id: &'a str,
    key_type: &'a str,
    key_algorithm: &'a str,
    key_curve: &'a str,
    rp_id: &'a str,
    rp_name: Option<&'a str>,
    user_handle: &'a str,
    user_name: Option<&'a str>,
    user_display_name: Option<&'a str>,
    counter: u32,
    discoverable: bool,
    creation_date: &'a str,
}

impl<'a> From<&'a Fido2Credential> for Fido2MetadataPayload<'a> {
    fn from(c: &'a Fido2Credential) -> Self {
        Self {
            credential_id: c.credential_id.as_str(),
            key_type: c.key_type.as_str(),
            key_algorithm: c.key_algorithm.as_str(),
            key_curve: c.key_curve.as_str(),
            rp_id: c.rp_id.as_str(),
            rp_name: c.rp_name.as_deref(),
            user_handle: c.user_handle.as_str(),
            user_name: c.user_name.as_deref(),
            user_display_name: c.user_display_name.as_deref(),
            counter: c.counter,
            discoverable: c.discoverable,
            creation_date: c.creation_date.as_str(),
        }
    }
}

#[derive(Serialize)]
struct CustomFieldPayload<'a> {
    field_type: u8,
    name: Option<&'a str>,
    value: Option<&'a str>,
    linked_id: Option<u32>,
}

impl<'a> From<&'a CustomField> for CustomFieldPayload<'a> {
    fn from(f: &'a CustomField) -> Self {
        Self {
            field_type: f.field_type,
            name: f.name.as_deref(),
            value: f.value.as_deref(),
            linked_id: f.linked_id,
        }
    }
}

/// Attachment metadata; intentionally omits `key` (attachment decryption key).
#[derive(Serialize)]
struct AttachmentPayload<'a> {
    id: &'a str,
    file_name: &'a str,
    size: Option<u64>,
    profile: ProfileRef<'a>,
}

impl<'a> From<&'a AttachmentMeta> for AttachmentPayload<'a> {
    fn from(a: &'a AttachmentMeta) -> Self {
        Self {
            id: a.id.as_str(),
            file_name: a.file_name.as_str(),
            size: a.size,
            profile: ProfileRef::from(&a.profile),
        }
    }
}

/// Redacted credential payload borrowing directly from [`VaultItem`]; omits passkey
/// `key_value`, SSH `private_key`, and attachment `key`.
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum CredentialDataPayload<'a> {
    Login {
        username: Option<&'a str>,
        password: Option<&'a str>,
        totp: Option<&'a str>,
        uris: Vec<LoginUriPayload<'a>>,
        fido2_credentials: Vec<Fido2MetadataPayload<'a>>,
    },
    SecureNote {
        note_type: u8,
    },
    Card {
        cardholder_name: Option<&'a str>,
        brand: Option<&'a str>,
        number: Option<&'a str>,
        exp_month: Option<&'a str>,
        exp_year: Option<&'a str>,
        code: Option<&'a str>,
    },
    Identity {
        title: Option<&'a str>,
        first_name: Option<&'a str>,
        middle_name: Option<&'a str>,
        last_name: Option<&'a str>,
        address1: Option<&'a str>,
        address2: Option<&'a str>,
        address3: Option<&'a str>,
        city: Option<&'a str>,
        state: Option<&'a str>,
        postal_code: Option<&'a str>,
        country: Option<&'a str>,
        company: Option<&'a str>,
        email: Option<&'a str>,
        phone: Option<&'a str>,
        ssn: Option<&'a str>,
        username: Option<&'a str>,
        passport_number: Option<&'a str>,
        license_number: Option<&'a str>,
    },
    SshKey {
        public_key: Option<&'a str>,
        key_fingerprint: Option<&'a str>,
    },
    BankAccount {
        bank_name: Option<&'a str>,
        name_on_account: Option<&'a str>,
        account_type: Option<&'a str>,
        account_number: Option<&'a str>,
        routing_number: Option<&'a str>,
        branch_number: Option<&'a str>,
        pin: Option<&'a str>,
        swift_code: Option<&'a str>,
        iban: Option<&'a str>,
        bank_contact_phone: Option<&'a str>,
    },
    DriversLicense {
        first_name: Option<&'a str>,
        middle_name: Option<&'a str>,
        last_name: Option<&'a str>,
        date_of_birth: Option<&'a str>,
        license_number: Option<&'a str>,
        issuing_country: Option<&'a str>,
        issuing_state: Option<&'a str>,
        issue_date: Option<&'a str>,
        expiration_date: Option<&'a str>,
        issuing_authority: Option<&'a str>,
        license_class: Option<&'a str>,
    },
    Passport {
        surname: Option<&'a str>,
        given_name: Option<&'a str>,
        date_of_birth: Option<&'a str>,
        sex: Option<&'a str>,
        birth_place: Option<&'a str>,
        nationality: Option<&'a str>,
        issuing_country: Option<&'a str>,
        passport_number: Option<&'a str>,
        passport_type: Option<&'a str>,
        national_identification_number: Option<&'a str>,
        issuing_authority: Option<&'a str>,
        issue_date: Option<&'a str>,
        expiration_date: Option<&'a str>,
    },
}

#[derive(Serialize)]
struct CredentialPayload<'a> {
    id: &'a str,
    cipher_type: u8,
    name: &'a str,
    notes: Option<&'a str>,
    folder_id: Option<&'a str>,
    organization_id: Option<&'a str>,
    collection_ids: &'a [String],
    favorite: bool,
    reprompt: u8,
    revision_date: Option<&'a str>,
    deleted_date: Option<&'a str>,
    fields: Vec<CustomFieldPayload<'a>>,
    attachments: Vec<AttachmentPayload<'a>>,
    data: CredentialDataPayload<'a>,
    profile: ProfileRef<'a>,
    signature: SignatureRef<'a>,
}

impl<'a> From<&'a VaultItem> for CredentialPayload<'a> {
    fn from(item: &'a VaultItem) -> Self {
        let data = match &item.data {
            VaultItemData::Login(login) => CredentialDataPayload::Login {
                username: login.username.as_deref(),
                password: login.password.as_deref(),
                totp: login.totp.as_deref(),
                uris: login.uris.iter().map(LoginUriPayload::from).collect(),
                fido2_credentials: login
                    .fido2_credentials
                    .iter()
                    .map(Fido2MetadataPayload::from)
                    .collect(),
            },
            VaultItemData::SecureNote(note) => CredentialDataPayload::SecureNote {
                note_type: note.note_type,
            },
            VaultItemData::Card(card) => CredentialDataPayload::Card {
                cardholder_name: card.cardholder_name.as_deref(),
                brand: card.brand.as_deref(),
                number: card.number.as_deref(),
                exp_month: card.exp_month.as_deref(),
                exp_year: card.exp_year.as_deref(),
                code: card.code.as_deref(),
            },
            VaultItemData::Identity(id) => CredentialDataPayload::Identity {
                title: id.title.as_deref(),
                first_name: id.first_name.as_deref(),
                middle_name: id.middle_name.as_deref(),
                last_name: id.last_name.as_deref(),
                address1: id.address1.as_deref(),
                address2: id.address2.as_deref(),
                address3: id.address3.as_deref(),
                city: id.city.as_deref(),
                state: id.state.as_deref(),
                postal_code: id.postal_code.as_deref(),
                country: id.country.as_deref(),
                company: id.company.as_deref(),
                email: id.email.as_deref(),
                phone: id.phone.as_deref(),
                ssn: id.ssn.as_deref(),
                username: id.username.as_deref(),
                passport_number: id.passport_number.as_deref(),
                license_number: id.license_number.as_deref(),
            },
            // Intentionally omit `private_key`; native AutoFill/Passkey extensions do not need it.
            VaultItemData::SshKey(ssh) => CredentialDataPayload::SshKey {
                public_key: ssh.public_key.as_deref(),
                key_fingerprint: ssh.key_fingerprint.as_deref(),
            },
            VaultItemData::BankAccount(bank) => CredentialDataPayload::BankAccount {
                bank_name: bank.bank_name.as_deref(),
                name_on_account: bank.name_on_account.as_deref(),
                account_type: bank.account_type.as_deref(),
                account_number: bank.account_number.as_deref(),
                routing_number: bank.routing_number.as_deref(),
                branch_number: bank.branch_number.as_deref(),
                pin: bank.pin.as_deref(),
                swift_code: bank.swift_code.as_deref(),
                iban: bank.iban.as_deref(),
                bank_contact_phone: bank.bank_contact_phone.as_deref(),
            },
            VaultItemData::DriversLicense(dl) => CredentialDataPayload::DriversLicense {
                first_name: dl.first_name.as_deref(),
                middle_name: dl.middle_name.as_deref(),
                last_name: dl.last_name.as_deref(),
                date_of_birth: dl.date_of_birth.as_deref(),
                license_number: dl.license_number.as_deref(),
                issuing_country: dl.issuing_country.as_deref(),
                issuing_state: dl.issuing_state.as_deref(),
                issue_date: dl.issue_date.as_deref(),
                expiration_date: dl.expiration_date.as_deref(),
                issuing_authority: dl.issuing_authority.as_deref(),
                license_class: dl.license_class.as_deref(),
            },
            VaultItemData::Passport(passport) => CredentialDataPayload::Passport {
                surname: passport.surname.as_deref(),
                given_name: passport.given_name.as_deref(),
                date_of_birth: passport.date_of_birth.as_deref(),
                sex: passport.sex.as_deref(),
                birth_place: passport.birth_place.as_deref(),
                nationality: passport.nationality.as_deref(),
                issuing_country: passport.issuing_country.as_deref(),
                passport_number: passport.passport_number.as_deref(),
                passport_type: passport.passport_type.as_deref(),
                national_identification_number: passport.national_identification_number.as_deref(),
                issuing_authority: passport.issuing_authority.as_deref(),
                issue_date: passport.issue_date.as_deref(),
                expiration_date: passport.expiration_date.as_deref(),
            },
        };

        Self {
            id: item.id.as_str(),
            cipher_type: item.data.cipher_type().as_u8(),
            name: item.name.as_str(),
            notes: item.notes.as_deref(),
            folder_id: item.folder_id.as_deref(),
            organization_id: item.organization_id.as_deref(),
            collection_ids: item.collection_ids.as_slice(),
            favorite: item.favorite,
            reprompt: item.reprompt,
            revision_date: item.revision_date.as_deref(),
            deleted_date: item.deleted_date.as_deref(),
            fields: item.fields.iter().map(CustomFieldPayload::from).collect(),
            attachments: item
                .attachments
                .iter()
                .map(AttachmentPayload::from)
                .collect(),
            data,
            profile: ProfileRef::from(&item.profile),
            signature: SignatureRef::from(&item.signature),
        }
    }
}

#[derive(Serialize)]
struct PasskeySummaryPayload<'a> {
    credential_id: &'a str,
    rp_id: &'a str,
    rp_name: Option<&'a str>,
    user_name: Option<&'a str>,
    user_display_name: Option<&'a str>,
    item_id: Option<&'a str>,
    item_name: Option<&'a str>,
    creation_date: &'a str,
}

impl<'a> From<&'a PasskeySummary> for PasskeySummaryPayload<'a> {
    fn from(summary: &'a PasskeySummary) -> Self {
        Self {
            credential_id: summary.credential_id.as_str(),
            rp_id: summary.rp_id.as_str(),
            rp_name: summary.rp_name.as_deref(),
            user_name: summary.user_name.as_deref(),
            user_display_name: summary.user_display_name.as_deref(),
            item_id: summary.item_id.as_deref(),
            item_name: summary.item_name.as_deref(),
            creation_date: summary.creation_date.as_str(),
        }
    }
}

#[derive(Serialize)]
struct PasskeyAssertionPayload<'a> {
    credential_id: &'a str,
    user_handle: String,
    authenticator_data: String,
    client_data_json: String,
    signature: String,
    public_key_sec1: String,
}

impl<'a> From<&'a PasskeyAssertionResponse> for PasskeyAssertionPayload<'a> {
    fn from(resp: &'a PasskeyAssertionResponse) -> Self {
        Self {
            credential_id: resp.credential_id.as_str(),
            user_handle: URL_SAFE_NO_PAD.encode(&resp.user_handle),
            authenticator_data: URL_SAFE_NO_PAD.encode(&resp.authenticator_data),
            client_data_json: URL_SAFE_NO_PAD.encode(&resp.client_data_json),
            signature: URL_SAFE_NO_PAD.encode(&resp.signature),
            public_key_sec1: URL_SAFE_NO_PAD.encode(&resp.public_key_sec1),
        }
    }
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
/// Any previous unlocked session on `handle` is cleared immediately, even on early
/// [`FwFfiResult::InvalidArg`] validation failures.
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

        let mut state = match handle_ref.inner.lock() {
            Ok(guard) => guard,
            Err(_) => return FwFfiResult::InternalError,
        };
        // Fail closed: drop and zeroize any prior session even on early InvalidArg failures.
        state.session = None;

        let account_str = match parse_non_empty_c_str(account_id) {
            Ok(s) => s,
            Err(code) => return code,
        };
        if user_key.is_null() || user_key_len == 0 || user_key_len > MAX_USER_KEY_LEN {
            return FwFfiResult::InvalidArg;
        }

        let mut key_copy = Zeroizing::new(slice::from_raw_parts(user_key, user_key_len).to_vec());
        let wrapped_key = UserKey::new(std::mem::take(&mut *key_copy));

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
            Some(session) => SessionStatusPayload {
                unlocked: true,
                read_only: true,
                account_id: Some(session.account_id().0.as_str()),
                item_count: session.item_count(),
                profile: Some(ProfileRef::from(session.user_profile())),
            },
            None => SessionStatusPayload {
                unlocked: false,
                read_only: true,
                account_id: None,
                item_count: 0,
                profile: None,
            },
        };

        write_serialized_out(out_json, &status, 256)
    }))
    .unwrap_or(FwFfiResult::InternalError)
}

/// Matches active login items for `url` and writes a JSON array of summaries into `*out_json`.
///
/// Tampered-signature items are excluded.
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

        let summaries = session.match_uris(url_str);
        let payload: Vec<SummaryPayload<'_>> = summaries.iter().map(SummaryPayload::from).collect();
        write_serialized_out(out_json, &payload, MIN_JSON_BUF_CAPACITY)
    }))
    .unwrap_or(FwFfiResult::InternalError)
}

/// Decrypts a single active vault item by ID and writes it as JSON into `*out_json`.
///
/// Returns [`FwFfiResult::SignatureInvalid`] if the item's signature failed verification.
/// Passkey private keys (`fido2_credentials[].key_value`), SSH private keys
/// (`data.private_key`), and attachment decryption keys (`attachments[].key`) are omitted.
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
        let capacity = estimate_item_json_capacity(&item);
        let payload = CredentialPayload::from(&item);
        write_serialized_out(out_json, &payload, capacity)
    }))
    .unwrap_or(FwFfiResult::InternalError)
}

/// Lists non-secret metadata for active passkeys matching `rp_id` directly via
/// `fido2_credentials[].rp_id` and writes a JSON array into `*out_json`.
///
/// Deleted items and tampered-signature items are excluded, and private `key_value`
/// material is never exposed.
///
/// # Safety
/// - `handle` must be a valid live pointer returned by [`fw_ffi_open_readonly`].
/// - `rp_id` must be a valid non-empty NUL-terminated UTF-8 C string.
/// - `out_json` must be a valid writable pointer; free returned strings with
///   [`fw_ffi_string_free`].
#[no_mangle]
pub unsafe extern "C" fn fw_ffi_list_passkeys(
    handle: *mut FwFfiHandle,
    rp_id: *const c_char,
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
        let rp_id_str = match parse_non_empty_c_str(rp_id) {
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

        let passkeys = session.list_passkeys(rp_id_str);
        let payload: Vec<PasskeySummaryPayload<'_>> =
            passkeys.iter().map(PasskeySummaryPayload::from).collect();
        write_serialized_out(out_json, &payload, MIN_JSON_BUF_CAPACITY)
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
        let payload = PasskeyAssertionPayload::from(&resp);
        write_serialized_out(out_json, &payload, 1024)
    }))
    .unwrap_or(FwFfiResult::InternalError)
}

/// Signs a WebAuthn ES256 assertion over a host-provided 32-byte `clientDataHash`.
///
/// `req_json` accepts strictly `{ rp_id, client_data_hash, credential_id?, user_verification?,
/// uv_verified? }`, where `client_data_hash` is base64url (no padding) decoding to exactly
/// 32 bytes. Enforces `uv_verified` accurately: if `user_verification` is `"required"` and
/// `uv_verified` is `false` (or omitted), returns [`FwFfiResult::InvalidArg`].
///
/// # Safety
/// - `handle` must be a valid live pointer returned by [`fw_ffi_open_readonly`].
/// - `req_json` must be a valid NUL-terminated UTF-8 C string.
/// - `out_json` must be a valid writable pointer; free returned strings with
///   [`fw_ffi_string_free`].
#[no_mangle]
pub unsafe extern "C" fn fw_ffi_passkey_assert_client_data_hash(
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

        let req = match parse_passkey_assertion_hash_request(raw_req) {
            Ok(r) => r,
            Err(code) => return code,
        };

        let resp = match session.passkey_assert_client_data_hash(
            &req.rp_id,
            &req.client_data_hash,
            req.credential_id.as_deref(),
            req.uv_verified,
        ) {
            Ok(r) => r,
            Err(err) => return map_core_error(err),
        };
        let payload = PasskeyAssertionPayload::from(&resp);
        write_serialized_out(out_json, &payload, 1024)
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

fn validate_user_verification_policy(
    user_verification: Option<&str>,
    uv_verified: bool,
) -> Result<(), FwFfiResult> {
    match user_verification {
        None => Ok(()),
        Some(v) if v.eq_ignore_ascii_case("required") => {
            if uv_verified {
                Ok(())
            } else {
                Err(FwFfiResult::InvalidArg)
            }
        }
        Some(v) if v.eq_ignore_ascii_case("preferred") || v.eq_ignore_ascii_case("discouraged") => {
            Ok(())
        }
        Some(_) => Err(FwFfiResult::InvalidArg),
    }
}

fn parse_passkey_assertion_request(raw_json: &str) -> Result<PasskeyAssertionRequest, FwFfiResult> {
    let dto: PasskeyAssertionRequestDto =
        serde_json::from_str(raw_json).map_err(|_| FwFfiResult::InvalidArg)?;
    validate_user_verification_policy(dto.user_verification.as_deref(), dto.uv_verified)?;
    let challenge = URL_SAFE_NO_PAD
        .decode(dto.challenge.as_bytes())
        .map_err(|_| FwFfiResult::InvalidArg)?;
    Ok(PasskeyAssertionRequest {
        rp_id: dto.rp_id,
        challenge,
        origin: dto.origin,
        credential_id: dto.credential_id,
        uv_verified: dto.uv_verified,
        allow_credential_ids: Vec::new(),
    })
}

fn parse_passkey_assertion_hash_request(
    raw_json: &str,
) -> Result<ParsedPasskeyAssertionHashRequest, FwFfiResult> {
    let dto: PasskeyAssertionHashRequestDto =
        serde_json::from_str(raw_json).map_err(|_| FwFfiResult::InvalidArg)?;
    validate_user_verification_policy(dto.user_verification.as_deref(), dto.uv_verified)?;
    let decoded = URL_SAFE_NO_PAD
        .decode(dto.client_data_hash.as_bytes())
        .map_err(|_| FwFfiResult::InvalidArg)?;
    let client_data_hash: [u8; 32] = decoded.try_into().map_err(|_| FwFfiResult::InvalidArg)?;
    Ok(ParsedPasskeyAssertionHashRequest {
        rp_id: dto.rp_id,
        client_data_hash,
        credential_id: dto.credential_id,
        uv_verified: dto.uv_verified,
    })
}

fn map_core_error(err: CoreError) -> FwFfiResult {
    match err {
        CoreError::Locked => FwFfiResult::Locked,
        CoreError::NotFound => FwFfiResult::NotFound,
        CoreError::SignatureInvalid | CoreError::Crypto(CryptoError::InvalidSignature(_)) => {
            FwFfiResult::SignatureInvalid
        }
        CoreError::Storage(_) => FwFfiResult::StorageError,
        CoreError::InvalidInput(_) | CoreError::CredentialExcluded => FwFfiResult::InvalidArg,
        CoreError::Crypto(CryptoError::InvalidKey) => FwFfiResult::InvalidArg,
        CoreError::Crypto(_)
        | CoreError::NetworkRequired
        | CoreError::DowngradeConfirmationRequired { .. }
        | CoreError::ReadOnlyCollection
        | CoreError::Conflict
        | CoreError::Api(_) => FwFfiResult::InternalError,
    }
}

fn estimate_item_json_capacity(item: &VaultItem) -> usize {
    let opt_len = |s: &Option<String>| s.as_ref().map_or(0, String::len);
    let mut approx = 512usize;
    approx = approx.saturating_add(item.id.len());
    approx = approx.saturating_add(item.name.len().saturating_mul(2));
    approx = approx.saturating_add(opt_len(&item.notes).saturating_mul(2));
    for f in &item.fields {
        approx = approx
            .saturating_add(opt_len(&f.name).saturating_mul(2))
            .saturating_add(opt_len(&f.value).saturating_mul(2))
            .saturating_add(64);
    }
    for a in &item.attachments {
        approx = approx
            .saturating_add(a.id.len())
            .saturating_add(a.file_name.len().saturating_mul(2))
            .saturating_add(64);
    }
    match &item.data {
        VaultItemData::Login(login) => {
            approx = approx
                .saturating_add(opt_len(&login.username).saturating_mul(2))
                .saturating_add(opt_len(&login.password).saturating_mul(2))
                .saturating_add(opt_len(&login.totp).saturating_mul(2));
            for u in &login.uris {
                approx = approx
                    .saturating_add(u.uri.len().saturating_mul(2))
                    .saturating_add(48);
            }
            for c in &login.fido2_credentials {
                approx = approx
                    .saturating_add(c.credential_id.len())
                    .saturating_add(c.rp_id.len())
                    .saturating_add(c.user_handle.len())
                    .saturating_add(opt_len(&c.user_name).saturating_mul(2))
                    .saturating_add(opt_len(&c.user_display_name).saturating_mul(2))
                    .saturating_add(256);
            }
        }
        VaultItemData::Card(card) => {
            approx = approx
                .saturating_add(opt_len(&card.cardholder_name).saturating_mul(2))
                .saturating_add(opt_len(&card.brand).saturating_mul(2))
                .saturating_add(opt_len(&card.number).saturating_mul(2))
                .saturating_add(opt_len(&card.code).saturating_mul(2));
        }
        VaultItemData::Identity(id) => {
            approx = approx
                .saturating_add(opt_len(&id.email).saturating_mul(2))
                .saturating_add(opt_len(&id.phone).saturating_mul(2))
                .saturating_add(opt_len(&id.ssn).saturating_mul(2))
                .saturating_add(opt_len(&id.address1).saturating_mul(2))
                .saturating_add(512);
        }
        VaultItemData::SshKey(ssh) => {
            approx = approx
                .saturating_add(opt_len(&ssh.public_key).saturating_mul(2))
                .saturating_add(opt_len(&ssh.key_fingerprint));
        }
        VaultItemData::BankAccount(bank) => {
            approx = approx
                .saturating_add(opt_len(&bank.bank_name).saturating_mul(2))
                .saturating_add(opt_len(&bank.account_number).saturating_mul(2))
                .saturating_add(opt_len(&bank.iban).saturating_mul(2))
                .saturating_add(256);
        }
        VaultItemData::DriversLicense(dl) => {
            approx = approx
                .saturating_add(opt_len(&dl.first_name).saturating_mul(2))
                .saturating_add(opt_len(&dl.last_name).saturating_mul(2))
                .saturating_add(opt_len(&dl.license_number).saturating_mul(2))
                .saturating_add(256);
        }
        VaultItemData::Passport(passport) => {
            approx = approx
                .saturating_add(opt_len(&passport.surname).saturating_mul(2))
                .saturating_add(opt_len(&passport.given_name).saturating_mul(2))
                .saturating_add(opt_len(&passport.passport_number).saturating_mul(2))
                .saturating_add(opt_len(&passport.national_identification_number).saturating_mul(2))
                .saturating_add(256);
        }
        VaultItemData::SecureNote(_) => {}
    }
    approx.max(MIN_JSON_BUF_CAPACITY)
}

fn write_serialized_out<T: Serialize>(
    out_json: *mut *mut c_char,
    value: &T,
    initial_capacity: usize,
) -> FwFfiResult {
    let mut buf = Zeroizing::new(Vec::with_capacity(initial_capacity.max(256)));
    if serde_json::to_writer(&mut *buf, value).is_err() || buf.contains(&0) {
        return FwFfiResult::InternalError;
    }

    // Always copy into an exact-capacity Vec so CString::from_vec_with_nul -> into_boxed_slice
    // never reallocates/shrinks and leaves unzeroized plaintext in a freed heap buffer.
    let mut raw = Vec::with_capacity(buf.len() + 1);
    raw.extend_from_slice(&buf);
    raw.push(0);
    buf.zeroize();

    let cstr = match CString::from_vec_with_nul(raw) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_parse_passkey_request_uv_enforcement_and_strict_fields() {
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

        let req_unknown_field = json!({
            "rp_id": "example.com",
            "origin": "https://example.com",
            "challenge": challenge,
            "extra_field": true,
        })
        .to_string();
        assert_eq!(
            parse_passkey_assertion_request(&req_unknown_field),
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
    fn test_map_core_error_invalid_signature() {
        assert_eq!(
            map_core_error(CoreError::SignatureInvalid),
            FwFfiResult::SignatureInvalid
        );
        assert_eq!(
            map_core_error(CoreError::Crypto(CryptoError::InvalidSignature(
                "bad sig".into()
            ))),
            FwFfiResult::SignatureInvalid
        );
    }

    #[test]
    fn test_string_zeroization_before_free() {
        let mut bytes = CString::new("top-secret-password")
            .expect("valid CString")
            .into_bytes_with_nul();
        bytes.zeroize();
        assert!(bytes.iter().all(|&b| b == 0));
    }
}
