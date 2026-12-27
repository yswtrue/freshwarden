//! Bridge DTOs exposed across `fw-frb` and `flutter_rust_bridge` v2.
//!
//! All FRB-exported structs and enums remain declared in this file so `frb_generated.rs` and
//! `app/lib/bridge/generated/` require zero changes.

mod error;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod wire;

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) use wire::*;

/// Structured bridge error surfaced across `fw-frb` and mapped to Dart error codes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FrbError {
    #[error("locked: {message}")]
    Locked { message: String },
    #[error("network required: {message}")]
    NetworkRequired { message: String },
    #[error("downgrade confirmation required: {message}")]
    DowngradeConfirmationRequired {
        message: String,
        downgrade_from: Option<EncryptionProfileDto>,
        downgrade_to: Option<EncryptionProfileDto>,
    },
    #[error("read-only collection: {message}")]
    ReadOnlyCollection { message: String },
    #[error("signature invalid: {message}")]
    SignatureInvalid { message: String },
    #[error("two-factor required: {message}")]
    TwoFactorRequired { message: String },
    #[error("new device verification required: {message}")]
    NewDeviceVerificationRequired { message: String },
    #[error("unauthorized: {message}")]
    Unauthorized { message: String },
    #[error("version mismatch: {message}")]
    VersionMismatch { message: String },
    #[error("platform unavailable: {message}")]
    PlatformUnavailable { message: String },
    #[error("invalid input: {message}")]
    InvalidInput { message: String },
    #[error("not found: {message}")]
    NotFound { message: String },
    #[error("conflict: {message}")]
    Conflict { message: String },
    #[error("internal error: {message}")]
    Internal { message: String },
}

/// Encryption profile detected for an item, attachment, or organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptionProfileDto {
    V1,
    V2,
    Unknown { tag: String },
}

/// Cryptographic signature verification status on a decrypted vault item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureStatusDto {
    Verified,
    Missing,
    Invalid { reason: String },
}

/// Bitwarden cipher type discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CipherTypeDto {
    Login,
    SecureNote,
    Card,
    Identity,
    SshKey,
    BankAccount,
    DriversLicense,
    Passport,
}

impl CipherTypeDto {
    pub fn from_code(code: u8) -> Result<Self, FrbError> {
        match code {
            1 => Ok(Self::Login),
            2 => Ok(Self::SecureNote),
            3 => Ok(Self::Card),
            4 => Ok(Self::Identity),
            5 => Ok(Self::SshKey),
            6 => Ok(Self::BankAccount),
            7 => Ok(Self::DriversLicense),
            8 => Ok(Self::Passport),
            other => Err(FrbError::InvalidInput {
                message: format!("unknown cipher_type code: {other}"),
            }),
        }
    }

    pub fn to_code(self) -> u8 {
        match self {
            Self::Login => 1,
            Self::SecureNote => 2,
            Self::Card => 3,
            Self::Identity => 4,
            Self::SshKey => 5,
            Self::BankAccount => 6,
            Self::DriversLicense => 7,
            Self::Passport => 8,
        }
    }
}

/// URI matching strategy mirroring Bitwarden's `UriMatchType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UriMatchTypeDto {
    BaseDomain,
    Host,
    StartsWith,
    Exact,
    Regex,
    Never,
}

impl UriMatchTypeDto {
    pub fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Host,
            2 => Self::StartsWith,
            3 => Self::Exact,
            4 => Self::Regex,
            5 => Self::Never,
            _ => Self::BaseDomain,
        }
    }

    pub fn to_code(self) -> u8 {
        match self {
            Self::BaseDomain => 0,
            Self::Host => 1,
            Self::StartsWith => 2,
            Self::Exact => 3,
            Self::Regex => 4,
            Self::Never => 5,
        }
    }
}

/// Hash algorithm used for HOTP / TOTP generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OtpAlgorithmDto {
    Sha1,
    Sha256,
    Sha512,
}

/// Parsed OTP provisioning specification returned by [`crate::decode_otpauth_qr_png`].
#[derive(Clone, PartialEq, Eq)]
pub struct OtpAuthSpecDto {
    pub raw_uri: Zeroizing<String>,
    pub secret: Zeroizing<String>,
    pub issuer: Option<String>,
    pub account_name: Option<String>,
    pub algorithm: OtpAlgorithmDto,
    pub digits: u32,
    pub period: u64,
    pub is_hotp: bool,
    pub counter: Option<u64>,
}

impl fmt::Debug for OtpAuthSpecDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpAuthSpecDto")
            .field("raw_uri", &"[REDACTED]")
            .field("secret", &"[REDACTED]")
            .field("issuer", &self.issuer)
            .field("account_name", &self.account_name)
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("is_hotp", &self.is_hotp)
            .field("counter", &self.counter)
            .finish()
    }
}

/// Computed RFC 6238 TOTP code paired with interval metadata.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpCodeDto {
    pub code: Zeroizing<String>,
    pub period: u64,
    pub remaining_secs: u64,
}

impl fmt::Debug for TotpCodeDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCodeDto")
            .field("code", &"[REDACTED]")
            .field("period", &self.period)
            .field("remaining_secs", &self.remaining_secs)
            .finish()
    }
}

/// Supported vault export serialization formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExportFormatDto {
    Json,
    Csv,
    EncryptedJson,
}

impl ExportFormatDto {
    /// Returns the canonical wire format string used by `fw-agent` and `fw-core`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
            Self::EncryptedJson => "encrypted_json",
        }
    }
}

/// Exported vault payload held in zeroizing memory with redacted `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct ExportVaultResultDto {
    pub format: String,
    pub data: Zeroizing<String>,
}

impl fmt::Debug for ExportVaultResultDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportVaultResultDto")
            .field("format", &self.format)
            .field("data", &"[REDACTED]")
            .finish()
    }
}

/// Two-factor verification payload submitted during password login.
#[derive(Clone, PartialEq, Eq)]
pub struct TwoFactorSubmissionDto {
    pub provider: u8,
    pub token: Zeroizing<String>,
    pub remember: bool,
}

impl fmt::Debug for TwoFactorSubmissionDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TwoFactorSubmissionDto")
            .field("provider", &self.provider)
            .field("token", &"[REDACTED]")
            .field("remember", &self.remember)
            .finish()
    }
}

/// Input parameters for master-password login.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginPasswordRequest {
    pub server_url: String,
    pub custom_ca_pem: Option<String>,
    pub email: String,
    pub password: Zeroizing<String>,
    pub two_factor: Option<TwoFactorSubmissionDto>,
    pub new_device_otp: Option<Zeroizing<String>>,
}

impl fmt::Debug for LoginPasswordRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginPasswordRequest")
            .field("server_url", &self.server_url)
            .field(
                "custom_ca_pem",
                &self.custom_ca_pem.as_ref().map(|_| "[PRESENT]"),
            )
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("two_factor", &self.two_factor)
            .field(
                "new_device_otp",
                &self.new_device_otp.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Input parameters for API-key login.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginApiKeyRequest {
    pub server_url: String,
    pub custom_ca_pem: Option<String>,
    pub client_id: String,
    pub client_secret: Zeroizing<String>,
}

impl fmt::Debug for LoginApiKeyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginApiKeyRequest")
            .field("server_url", &self.server_url)
            .field(
                "custom_ca_pem",
                &self.custom_ca_pem.as_ref().map(|_| "[PRESENT]"),
            )
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .finish()
    }
}

/// Input parameters for unlocking a local account with its master password.
#[derive(Clone, PartialEq, Eq)]
pub struct UnlockRequest {
    pub account_id: String,
    pub password: Zeroizing<String>,
}

impl fmt::Debug for UnlockRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockRequest")
            .field("account_id", &self.account_id)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Input parameters for uploading an encrypted attachment.
#[derive(Clone, PartialEq, Eq)]
pub struct UploadAttachmentRequest {
    pub cipher_id: String,
    pub file_name: String,
    pub bytes: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for UploadAttachmentRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadAttachmentRequest")
            .field("cipher_id", &self.cipher_id)
            .field("file_name", &self.file_name)
            .field("bytes_len", &self.bytes.len())
            .finish()
    }
}

/// Decrypted attachment bytes returned by [`crate::CoreClient::download_attachment`].
#[derive(Clone, PartialEq, Eq)]
pub struct DownloadedAttachmentDto {
    pub cipher_id: String,
    pub attachment_id: String,
    pub bytes: Zeroizing<Vec<u8>>,
    pub size: usize,
}

impl fmt::Debug for DownloadedAttachmentDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DownloadedAttachmentDto")
            .field("cipher_id", &self.cipher_id)
            .field("attachment_id", &self.attachment_id)
            .field("size", &self.size)
            .finish()
    }
}

/// Current agent session status snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStatusDto {
    pub unlocked: bool,
    pub online: bool,
    pub protocol_version: u32,
    pub account_id: Option<String>,
    pub email: Option<String>,
    pub server_url: Option<String>,
    pub encryption_profile: Option<EncryptionProfileDto>,
    pub last_sync_utc: Option<i64>,
}

/// Snapshot of runtime diagnostic logs and debug mode status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugLogsDto {
    pub debug_mode: bool,
    pub log_file_path: Option<String>,
    pub entries: Vec<String>,
}

/// Status of a single browser's Native Messaging host manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeMessagingBrowserStatusDto {
    pub browser: String,
    pub installed: bool,
    pub manifest_path: String,
    pub host_path: Option<String>,
    pub host_executable_exists: bool,
    pub allowed_ids: Vec<String>,
}

/// Overall desktop Native Messaging host status reported to Settings UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeMessagingStatusDto {
    pub fw_binary_path: Option<String>,
    pub browsers: Vec<NativeMessagingBrowserStatusDto>,
}

/// A single saved URI entry on a login cipher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginUriDto {
    pub uri: String,
    pub match_type: Option<UriMatchTypeDto>,
}

impl Zeroize for LoginUriDto {
    fn zeroize(&mut self) {
        self.uri.zeroize();
    }
}

/// Stored WebAuthn / FIDO2 passkey credential attached to a login cipher.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fido2CredentialDto {
    pub credential_id: String,
    pub key_type: String,
    pub key_algorithm: String,
    pub key_curve: String,
    pub key_value: String,
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_handle: String,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub counter: u32,
    pub discoverable: bool,
    pub creation_date: String,
}

impl Zeroize for Fido2CredentialDto {
    fn zeroize(&mut self) {
        self.key_value.zeroize();
        self.user_handle.zeroize();
        self.user_name.zeroize();
        self.user_display_name.zeroize();
    }
}

impl Drop for Fido2CredentialDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for Fido2CredentialDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fido2CredentialDto")
            .field("credential_id", &self.credential_id)
            .field("rp_id", &self.rp_id)
            .field("key_value", &"[REDACTED]")
            .field("user_handle", &"[REDACTED]")
            .field("counter", &self.counter)
            .finish()
    }
}

/// Decrypted login payload.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LoginDataDto {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    pub uris: Vec<LoginUriDto>,
    pub fido2_credentials: Vec<Fido2CredentialDto>,
}

impl Zeroize for LoginDataDto {
    fn zeroize(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
        self.totp.zeroize();
        self.uris.zeroize();
        self.fido2_credentials.zeroize();
    }
}

impl Drop for LoginDataDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for LoginDataDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginDataDto")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("totp", &self.totp.as_ref().map(|_| "[REDACTED]"))
            .field("uris", &self.uris)
            .field("fido2_credentials", &self.fido2_credentials)
            .finish()
    }
}

/// Decrypted secure note payload.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SecureNoteDataDto {
    pub note_type: u8,
}

/// Decrypted payment card payload.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CardDataDto {
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<String>,
}

impl Zeroize for CardDataDto {
    fn zeroize(&mut self) {
        self.cardholder_name.zeroize();
        self.brand.zeroize();
        self.number.zeroize();
        self.exp_month.zeroize();
        self.exp_year.zeroize();
        self.code.zeroize();
    }
}

impl Drop for CardDataDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for CardDataDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CardDataDto")
            .field("cardholder_name", &self.cardholder_name)
            .field("brand", &self.brand)
            .field("number", &self.number.as_ref().map(|_| "[REDACTED]"))
            .field("exp_month", &self.exp_month)
            .field("exp_year", &self.exp_year)
            .field("code", &self.code.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Decrypted identity payload.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct IdentityDataDto {
    pub title: Option<String>,
    pub first_name: Option<String>,
    pub middle_name: Option<String>,
    pub last_name: Option<String>,
    pub address1: Option<String>,
    pub address2: Option<String>,
    pub address3: Option<String>,
    pub city: Option<String>,
    pub state: Option<String>,
    pub postal_code: Option<String>,
    pub country: Option<String>,
    pub company: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub ssn: Option<String>,
    pub username: Option<String>,
    pub passport_number: Option<String>,
    pub license_number: Option<String>,
}

impl Zeroize for IdentityDataDto {
    fn zeroize(&mut self) {
        self.title.zeroize();
        self.first_name.zeroize();
        self.middle_name.zeroize();
        self.last_name.zeroize();
        self.address1.zeroize();
        self.address2.zeroize();
        self.address3.zeroize();
        self.city.zeroize();
        self.state.zeroize();
        self.postal_code.zeroize();
        self.country.zeroize();
        self.company.zeroize();
        self.email.zeroize();
        self.phone.zeroize();
        self.ssn.zeroize();
        self.username.zeroize();
        self.passport_number.zeroize();
        self.license_number.zeroize();
    }
}

impl Drop for IdentityDataDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for IdentityDataDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityDataDto")
            .field("first_name", &self.first_name)
            .field("last_name", &self.last_name)
            .field("email", &self.email)
            .field("ssn", &self.ssn.as_ref().map(|_| "[REDACTED]"))
            .field(
                "passport_number",
                &self.passport_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "license_number",
                &self.license_number.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Decrypted SSH key payload.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SshKeyDataDto {
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    pub key_fingerprint: Option<String>,
}

impl Zeroize for SshKeyDataDto {
    fn zeroize(&mut self) {
        self.private_key.zeroize();
        self.public_key.zeroize();
        self.key_fingerprint.zeroize();
    }
}

impl Drop for SshKeyDataDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for SshKeyDataDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshKeyDataDto")
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("public_key", &self.public_key)
            .field("key_fingerprint", &self.key_fingerprint)
            .finish()
    }
}

/// Decrypted bank account payload (`CipherType = 6`).
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BankAccountDataDto {
    pub bank_name: Option<String>,
    pub name_on_account: Option<String>,
    pub account_type: Option<String>,
    pub account_number: Option<String>,
    pub routing_number: Option<String>,
    pub branch_number: Option<String>,
    pub pin: Option<String>,
    pub swift_code: Option<String>,
    pub iban: Option<String>,
    pub bank_contact_phone: Option<String>,
}

impl Zeroize for BankAccountDataDto {
    fn zeroize(&mut self) {
        self.bank_name.zeroize();
        self.name_on_account.zeroize();
        self.account_type.zeroize();
        self.account_number.zeroize();
        self.routing_number.zeroize();
        self.branch_number.zeroize();
        self.pin.zeroize();
        self.swift_code.zeroize();
        self.iban.zeroize();
        self.bank_contact_phone.zeroize();
    }
}

impl Drop for BankAccountDataDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for BankAccountDataDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BankAccountDataDto")
            .field("bank_name", &self.bank_name)
            .field("name_on_account", &self.name_on_account)
            .field("account_type", &self.account_type)
            .field(
                "account_number",
                &self.account_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "routing_number",
                &self.routing_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field("branch_number", &self.branch_number)
            .field("pin", &self.pin.as_ref().map(|_| "[REDACTED]"))
            .field("swift_code", &self.swift_code)
            .field("iban", &self.iban.as_ref().map(|_| "[REDACTED]"))
            .field("bank_contact_phone", &self.bank_contact_phone)
            .finish()
    }
}

/// Decrypted driver's license payload (`CipherType = 7`).
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DriversLicenseDataDto {
    pub first_name: Option<String>,
    pub middle_name: Option<String>,
    pub last_name: Option<String>,
    pub date_of_birth: Option<String>,
    pub license_number: Option<String>,
    pub issuing_country: Option<String>,
    pub issuing_state: Option<String>,
    pub issue_date: Option<String>,
    pub expiration_date: Option<String>,
    pub issuing_authority: Option<String>,
    pub license_class: Option<String>,
}

impl Zeroize for DriversLicenseDataDto {
    fn zeroize(&mut self) {
        self.first_name.zeroize();
        self.middle_name.zeroize();
        self.last_name.zeroize();
        self.date_of_birth.zeroize();
        self.license_number.zeroize();
        self.issuing_country.zeroize();
        self.issuing_state.zeroize();
        self.issue_date.zeroize();
        self.expiration_date.zeroize();
        self.issuing_authority.zeroize();
        self.license_class.zeroize();
    }
}

impl Drop for DriversLicenseDataDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for DriversLicenseDataDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DriversLicenseDataDto")
            .field("first_name", &self.first_name)
            .field("middle_name", &self.middle_name)
            .field("last_name", &self.last_name)
            .field("date_of_birth", &self.date_of_birth)
            .field(
                "license_number",
                &self.license_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field("issuing_country", &self.issuing_country)
            .field("issuing_state", &self.issuing_state)
            .field("issue_date", &self.issue_date)
            .field("expiration_date", &self.expiration_date)
            .field("issuing_authority", &self.issuing_authority)
            .field("license_class", &self.license_class)
            .finish()
    }
}

/// Decrypted passport payload (`CipherType = 8`).
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PassportDataDto {
    pub surname: Option<String>,
    pub given_name: Option<String>,
    pub date_of_birth: Option<String>,
    pub sex: Option<String>,
    pub birth_place: Option<String>,
    pub nationality: Option<String>,
    pub issuing_country: Option<String>,
    pub passport_number: Option<String>,
    pub passport_type: Option<String>,
    pub national_identification_number: Option<String>,
    pub issuing_authority: Option<String>,
    pub issue_date: Option<String>,
    pub expiration_date: Option<String>,
}

impl Zeroize for PassportDataDto {
    fn zeroize(&mut self) {
        self.surname.zeroize();
        self.given_name.zeroize();
        self.date_of_birth.zeroize();
        self.sex.zeroize();
        self.birth_place.zeroize();
        self.nationality.zeroize();
        self.issuing_country.zeroize();
        self.passport_number.zeroize();
        self.passport_type.zeroize();
        self.national_identification_number.zeroize();
        self.issuing_authority.zeroize();
        self.issue_date.zeroize();
        self.expiration_date.zeroize();
    }
}

impl Drop for PassportDataDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for PassportDataDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PassportDataDto")
            .field("surname", &self.surname)
            .field("given_name", &self.given_name)
            .field("date_of_birth", &self.date_of_birth)
            .field("sex", &self.sex)
            .field("birth_place", &self.birth_place)
            .field("nationality", &self.nationality)
            .field("issuing_country", &self.issuing_country)
            .field(
                "passport_number",
                &self.passport_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field("passport_type", &self.passport_type)
            .field(
                "national_identification_number",
                &self
                    .national_identification_number
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("issuing_authority", &self.issuing_authority)
            .field("issue_date", &self.issue_date)
            .field("expiration_date", &self.expiration_date)
            .finish()
    }
}

/// Custom field on a vault item.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomFieldDto {
    pub field_type: u8,
    pub name: Option<String>,
    pub value: Option<String>,
    pub linked_id: Option<u32>,
}

impl Zeroize for CustomFieldDto {
    fn zeroize(&mut self) {
        self.name.zeroize();
        self.value.zeroize();
    }
}

impl Drop for CustomFieldDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for CustomFieldDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = if self.field_type == 1 {
            self.value.as_ref().map(|_| "[REDACTED]")
        } else {
            self.value.as_deref()
        };
        f.debug_struct("CustomFieldDto")
            .field("field_type", &self.field_type)
            .field("name", &self.name)
            .field("value", &value)
            .field("linked_id", &self.linked_id)
            .finish()
    }
}

/// Decrypted metadata for an attachment on a vault item.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMetaDto {
    pub id: String,
    pub file_name: String,
    pub size: Option<u64>,
    pub key: Option<String>,
    pub profile: EncryptionProfileDto,
}

impl Zeroize for AttachmentMetaDto {
    fn zeroize(&mut self) {
        self.key.zeroize();
    }
}

impl Drop for AttachmentMetaDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for AttachmentMetaDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentMetaDto")
            .field("id", &self.id)
            .field("file_name", &self.file_name)
            .field("size", &self.size)
            .field("key", &self.key.as_ref().map(|_| "[REDACTED]"))
            .field("profile", &self.profile)
            .finish()
    }
}

/// Type-specific decrypted vault item payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum VaultItemDataDto {
    Login(LoginDataDto),
    SecureNote(SecureNoteDataDto),
    Card(CardDataDto),
    Identity(IdentityDataDto),
    SshKey(SshKeyDataDto),
    BankAccount(BankAccountDataDto),
    DriversLicense(DriversLicenseDataDto),
    Passport(PassportDataDto),
}

impl Zeroize for VaultItemDataDto {
    fn zeroize(&mut self) {
        match self {
            Self::Login(login) => login.zeroize(),
            Self::SecureNote(_) => {}
            Self::Card(card) => card.zeroize(),
            Self::Identity(id) => id.zeroize(),
            Self::SshKey(ssh) => ssh.zeroize(),
            Self::BankAccount(bank) => bank.zeroize(),
            Self::DriversLicense(dl) => dl.zeroize(),
            Self::Passport(passport) => passport.zeroize(),
        }
    }
}

impl VaultItemDataDto {
    pub fn cipher_type(&self) -> CipherTypeDto {
        match self {
            Self::Login(_) => CipherTypeDto::Login,
            Self::SecureNote(_) => CipherTypeDto::SecureNote,
            Self::Card(_) => CipherTypeDto::Card,
            Self::Identity(_) => CipherTypeDto::Identity,
            Self::SshKey(_) => CipherTypeDto::SshKey,
            Self::BankAccount(_) => CipherTypeDto::BankAccount,
            Self::DriversLicense(_) => CipherTypeDto::DriversLicense,
            Self::Passport(_) => CipherTypeDto::Passport,
        }
    }
}

/// Non-secret vault item summary for listing, search, and URI matching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItemSummaryDto {
    pub id: String,
    pub cipher_type: CipherTypeDto,
    pub name: String,
    pub subtitle: Option<String>,
    pub uris: Vec<String>,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub collection_ids: Vec<String>,
    pub favorite: bool,
    pub revision_date: Option<String>,
    pub deleted_date: Option<String>,
    pub last_used_utc: Option<i64>,
    pub has_totp: bool,
    pub has_passkey: bool,
    pub profile: EncryptionProfileDto,
    pub signature: SignatureStatusDto,
}

/// Full decrypted vault item representation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItemDto {
    pub id: String,
    pub name: String,
    pub notes: Option<String>,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub collection_ids: Vec<String>,
    pub favorite: bool,
    pub reprompt: u8,
    pub revision_date: Option<String>,
    pub deleted_date: Option<String>,
    pub fields: Vec<CustomFieldDto>,
    pub attachments: Vec<AttachmentMetaDto>,
    pub data: VaultItemDataDto,
    pub profile: EncryptionProfileDto,
    pub signature: SignatureStatusDto,
}

impl Zeroize for VaultItemDto {
    fn zeroize(&mut self) {
        self.notes.zeroize();
        self.fields.zeroize();
        self.attachments.zeroize();
        self.data.zeroize();
    }
}

impl Drop for VaultItemDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for VaultItemDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultItemDto")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("notes", &self.notes.as_ref().map(|_| "[REDACTED]"))
            .field("folder_id", &self.folder_id)
            .field("organization_id", &self.organization_id)
            .field("collection_ids", &self.collection_ids)
            .field("favorite", &self.favorite)
            .field("deleted_date", &self.deleted_date)
            .field("profile", &self.profile)
            .field("signature", &self.signature)
            .field("data", &self.data)
            .finish()
    }
}

/// Payload for creating a new vault item.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewVaultItemDto {
    pub name: String,
    pub notes: Option<String>,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub collection_ids: Vec<String>,
    pub favorite: bool,
    pub reprompt: u8,
    pub fields: Vec<CustomFieldDto>,
    pub data: VaultItemDataDto,
}

impl Zeroize for NewVaultItemDto {
    fn zeroize(&mut self) {
        self.notes.zeroize();
        self.fields.zeroize();
        self.data.zeroize();
    }
}

impl Drop for NewVaultItemDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for NewVaultItemDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewVaultItemDto")
            .field("name", &self.name)
            .field("notes", &self.notes.as_ref().map(|_| "[REDACTED]"))
            .field("folder_id", &self.folder_id)
            .field("organization_id", &self.organization_id)
            .field("collection_ids", &self.collection_ids)
            .field("favorite", &self.favorite)
            .field("reprompt", &self.reprompt)
            .field("data", &self.data)
            .finish()
    }
}

/// Vault folder metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderDto {
    pub id: String,
    pub name: String,
    pub revision_date: Option<String>,
}

/// Organization collection metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionDto {
    pub id: String,
    pub organization_id: String,
    pub name: String,
    pub read_only: bool,
    pub hide_passwords: bool,
    pub manage: bool,
}

/// Organization metadata with encryption profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationDto {
    pub id: String,
    pub name: String,
    pub profile: EncryptionProfileDto,
    pub enabled: bool,
}

/// Biometric quick-unlock opt-in state reported by `fw-agent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BiometricStatusDto {
    pub available: bool,
    pub enabled_by_user: bool,
    pub account_id: Option<String>,
}

/// Built-in SSH Agent runtime status reported by `fw-agent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshAgentStatusDto {
    pub running: bool,
    pub socket_path: Option<String>,
    pub using_fallback: bool,
    pub key_count: u64,
    pub notice: Option<String>,
}

/// Options controlling random password generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordGenOptionsDto {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub numbers: bool,
    pub special: bool,
    pub min_numbers: usize,
    pub min_special: usize,
    pub avoid_ambiguous: bool,
}

impl Default for PasswordGenOptionsDto {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            numbers: true,
            special: true,
            min_numbers: 1,
            min_special: 1,
            avoid_ambiguous: false,
        }
    }
}

/// Options controlling Diceware-style passphrase generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassphraseGenOptionsDto {
    pub num_words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PassphraseGenOptionsDto {
    fn default() -> Self {
        Self {
            num_words: 4,
            separator: "-".to_string(),
            capitalize: false,
            include_number: false,
        }
    }
}

/// Strategy for offline username generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UsernameGenOptionsDto {
    PlusAddressedEmail { base_email: String },
    CatchAllEmail { domain: String },
    RandomWord { include_number: bool },
}

/// Request payload for WebAuthn passkey creation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCreateRequestDto {
    pub rp_id: String,
    pub rp_name: String,
    pub user_id: String,
    pub user_name: String,
    pub user_display_name: String,
    pub challenge: String,
    pub origin: String,
    pub cipher_id: Option<String>,
}

/// Response returned after creating a passkey (never contains the private key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCreateResponseDto {
    pub credential_id: String,
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_handle: String,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub counter: u32,
    pub discoverable: bool,
    pub creation_date: String,
    pub public_key_sec1: String,
    pub public_key_cose: String,
    pub authenticator_data: String,
    pub attestation_object: String,
    pub client_data_json: String,
}

/// Request payload for signing a WebAuthn passkey assertion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAssertionRequestDto {
    pub rp_id: String,
    pub challenge: String,
    pub origin: String,
    pub credential_id: Option<String>,
}

/// WebAuthn passkey assertion output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAssertionResponseDto {
    pub credential_id: String,
    pub user_handle: String,
    pub authenticator_data: String,
    pub client_data_json: String,
    pub signature: String,
    pub public_key_sec1: String,
}
