use std::fmt;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use fw_agent::AgentError;
use fw_api::ApiError;
use fw_core::CoreError;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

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

impl FrbError {
    /// Stable PascalCase error code aligned with `FreshWardenErrorCode` on the Dart side.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Locked { .. } => "Locked",
            Self::NetworkRequired { .. } => "NetworkRequired",
            Self::DowngradeConfirmationRequired { .. } => "DowngradeConfirmationRequired",
            Self::ReadOnlyCollection { .. } => "ReadOnlyCollection",
            Self::SignatureInvalid { .. } => "SignatureInvalid",
            Self::TwoFactorRequired { .. } => "TwoFactorRequired",
            Self::NewDeviceVerificationRequired { .. } => "NewDeviceVerificationRequired",
            Self::Unauthorized { .. } => "Unauthorized",
            Self::VersionMismatch { .. } => "VersionMismatch",
            Self::PlatformUnavailable { .. } => "PlatformUnavailable",
            Self::InvalidInput { .. } => "InvalidInput",
            Self::NotFound { .. } => "NotFound",
            Self::Conflict { .. } => "Conflict",
            Self::Internal { .. } => "Internal",
        }
    }

    /// Returns the human-readable error message.
    pub fn message(&self) -> &str {
        match self {
            Self::Locked { message }
            | Self::NetworkRequired { message }
            | Self::DowngradeConfirmationRequired { message, .. }
            | Self::ReadOnlyCollection { message }
            | Self::SignatureInvalid { message }
            | Self::TwoFactorRequired { message }
            | Self::NewDeviceVerificationRequired { message }
            | Self::Unauthorized { message }
            | Self::VersionMismatch { message }
            | Self::PlatformUnavailable { message }
            | Self::InvalidInput { message }
            | Self::NotFound { message }
            | Self::Conflict { message }
            | Self::Internal { message } => message,
        }
    }

    /// Maps an `fw-agent` wire error code and message into a typed [`FrbError`].
    pub fn from_agent_error_code(code: &str, message: String) -> Self {
        match code {
            "LOCKED" => Self::Locked { message },
            "NETWORK_REQUIRED" => Self::NetworkRequired { message },
            "DOWNGRADE_CONFIRMATION_REQUIRED" => {
                let (downgrade_from, downgrade_to) =
                    parse_downgrade_profiles_from_message(&message);
                Self::DowngradeConfirmationRequired {
                    message,
                    downgrade_from,
                    downgrade_to,
                }
            }
            "READ_ONLY_COLLECTION" => Self::ReadOnlyCollection { message },
            "SIGNATURE_INVALID" => Self::SignatureInvalid { message },
            "TWO_FACTOR_REQUIRED" => Self::TwoFactorRequired { message },
            "NEW_DEVICE_OTP_REQUIRED" => Self::NewDeviceVerificationRequired { message },
            "UNAUTHORIZED" | "AUTH_REQUIRED" | "INVALID_MASTER_PASSWORD" => {
                Self::Unauthorized { message }
            }
            "API_ERROR" if message.trim().eq_ignore_ascii_case("unauthorized") => {
                Self::Unauthorized { message }
            }
            "VERSION_MISMATCH" => Self::VersionMismatch { message },
            "INVALID_INPUT" | "INVALID_REQUEST" => Self::InvalidInput { message },
            "NOT_FOUND" => Self::NotFound { message },
            "CONFLICT" => Self::Conflict { message },
            "NOT_IMPLEMENTED" | "PLATFORM_UNAVAILABLE" => Self::PlatformUnavailable { message },
            other => Self::Internal {
                message: format!("{other}: {message}"),
            },
        }
    }
}

fn parse_profile_token(token: &str) -> Option<EncryptionProfileDto> {
    let trimmed = token
        .trim()
        .trim_matches(|c: char| matches!(c, '.' | ',' | ';' | ')'));
    if trimmed.eq_ignore_ascii_case("v1") {
        Some(EncryptionProfileDto::V1)
    } else if trimmed.eq_ignore_ascii_case("v2") {
        Some(EncryptionProfileDto::V2)
    } else if let Some(rest) = trimmed.strip_prefix("Unknown(") {
        let tag = rest
            .trim_matches('"')
            .trim_end_matches(')')
            .trim_matches('"');
        if tag.is_empty() {
            None
        } else {
            Some(EncryptionProfileDto::Unknown {
                tag: tag.to_string(),
            })
        }
    } else {
        None
    }
}

fn parse_downgrade_profiles_from_message(
    message: &str,
) -> (Option<EncryptionProfileDto>, Option<EncryptionProfileDto>) {
    let lower = message.to_ascii_lowercase();
    let Some(from_idx) = lower.find("from ") else {
        return (None, None);
    };
    let after_from = &message[from_idx + "from ".len()..];
    let after_from_lower = after_from.to_ascii_lowercase();
    let Some(to_rel) = after_from_lower.find(" to ") else {
        return (None, None);
    };
    let from_raw = after_from[..to_rel].trim();
    let to_raw = after_from[to_rel + " to ".len()..]
        .split_whitespace()
        .next()
        .unwrap_or("");
    (parse_profile_token(from_raw), parse_profile_token(to_raw))
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl From<AgentError> for FrbError {
    fn from(err: AgentError) -> Self {
        match err {
            AgentError::ProtocolVersionMismatch { expected, got } => Self::VersionMismatch {
                message: format!("protocol version mismatch: expected {expected}, got {got}"),
            },
            AgentError::Remote { code, message } => Self::from_agent_error_code(&code, message),
            AgentError::InvalidFrame(msg) => Self::InvalidInput { message: msg },
            AgentError::FrameTooLarge { len, max } => Self::InvalidInput {
                message: format!("frame length {len} exceeds maximum {max} bytes"),
            },
            AgentError::Io(io_err) => Self::PlatformUnavailable {
                message: format!("agent IPC unavailable: {io_err}"),
            },
            AgentError::ConnectionClosed => Self::PlatformUnavailable {
                message: "agent IPC connection closed".to_string(),
            },
            AgentError::InsecureEndpoint(msg) => Self::PlatformUnavailable { message: msg },
            AgentError::PeerVerificationFailed(msg) => Self::PlatformUnavailable { message: msg },
            AgentError::Json(e) => Self::Internal {
                message: format!("invalid agent JSON payload: {e}"),
            },
        }
    }
}

impl From<CoreError> for FrbError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::Locked => Self::Locked {
                message: "vault is locked".to_string(),
            },
            CoreError::NetworkRequired => Self::NetworkRequired {
                message: "network connection required".to_string(),
            },
            CoreError::DowngradeConfirmationRequired { from, to } => {
                let downgrade_from = match &from {
                    fw_crypto::EncryptionProfile::V1 => Some(EncryptionProfileDto::V1),
                    fw_crypto::EncryptionProfile::V2 => Some(EncryptionProfileDto::V2),
                    fw_crypto::EncryptionProfile::Unknown(tag) => {
                        Some(EncryptionProfileDto::Unknown { tag: tag.clone() })
                    }
                };
                let downgrade_to = match &to {
                    fw_crypto::EncryptionProfile::V1 => Some(EncryptionProfileDto::V1),
                    fw_crypto::EncryptionProfile::V2 => Some(EncryptionProfileDto::V2),
                    fw_crypto::EncryptionProfile::Unknown(tag) => {
                        Some(EncryptionProfileDto::Unknown { tag: tag.clone() })
                    }
                };
                Self::DowngradeConfirmationRequired {
                    message: format!(
                        "explicit confirmation required to downgrade encryption from {from:?} to {to:?}"
                    ),
                    downgrade_from,
                    downgrade_to,
                }
            }
            CoreError::ReadOnlyCollection => Self::ReadOnlyCollection {
                message: "collection is read-only".to_string(),
            },
            CoreError::SignatureInvalid => Self::SignatureInvalid {
                message: "item signature is invalid".to_string(),
            },
            CoreError::NotFound => Self::NotFound {
                message: "item not found".to_string(),
            },
            CoreError::Conflict => Self::Conflict {
                message: "revision conflict".to_string(),
            },
            CoreError::InvalidInput(message) => Self::InvalidInput { message },
            CoreError::Api(ApiError::TwoFactorRequired(providers)) => {
                let names: Vec<String> = providers
                    .iter()
                    .map(|p| format!("{p:?} ({})", *p as u8))
                    .collect();
                let message = if names.is_empty() {
                    "two-factor authentication required".to_string()
                } else {
                    format!(
                        "two-factor authentication required; providers: {}",
                        names.join(", ")
                    )
                };
                Self::TwoFactorRequired { message }
            }
            CoreError::Api(ApiError::NewDeviceVerificationRequired) => {
                Self::NewDeviceVerificationRequired {
                    message: "new device verification required; supply a new-device OTP"
                        .to_string(),
                }
            }
            CoreError::Api(ApiError::Unauthorized) => Self::Unauthorized {
                message: "unauthorized".to_string(),
            },
            other => Self::Internal {
                message: other.to_string(),
            },
        }
    }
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

// ---------- Wire JSON conversion helpers matching fw-agent/src/protocol.rs ----------

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod wire {
    use super::*;
    use serde_json::{json, Value};

    pub(crate) fn profile_to_wire(profile: &EncryptionProfileDto) -> Value {
        match profile {
            EncryptionProfileDto::V1 => json!("v1"),
            EncryptionProfileDto::V2 => json!("v2"),
            EncryptionProfileDto::Unknown { tag } => json!({ "unknown": tag }),
        }
    }

    pub(crate) fn profile_from_wire(value: &Value) -> Result<EncryptionProfileDto, FrbError> {
        match value {
            Value::String(s) if s == "v1" || s == "V1" => Ok(EncryptionProfileDto::V1),
            Value::String(s) if s == "v2" || s == "V2" => Ok(EncryptionProfileDto::V2),
            Value::Object(map) => match map.get("unknown").and_then(Value::as_str) {
                Some(tag) => Ok(EncryptionProfileDto::Unknown {
                    tag: tag.to_string(),
                }),
                None => Err(invalid_wire("invalid encryption profile object")),
            },
            _ => Err(invalid_wire("invalid encryption profile value")),
        }
    }

    pub(crate) fn signature_to_wire(sig: &SignatureStatusDto) -> Value {
        match sig {
            SignatureStatusDto::Verified => json!({ "status": "verified" }),
            SignatureStatusDto::Missing => json!({ "status": "missing" }),
            SignatureStatusDto::Invalid { reason } => {
                json!({ "status": "invalid", "reason": reason })
            }
        }
    }

    pub(crate) fn signature_from_wire(value: &Value) -> Result<SignatureStatusDto, FrbError> {
        let status = value
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid_wire("signature missing status field"))?;
        match status {
            "verified" => Ok(SignatureStatusDto::Verified),
            "missing" => Ok(SignatureStatusDto::Missing),
            "invalid" => Ok(SignatureStatusDto::Invalid {
                reason: value
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string(),
            }),
            other => Err(invalid_wire(&format!("unknown signature status: {other}"))),
        }
    }

    fn data_to_wire(data: &VaultItemDataDto) -> Value {
        match data {
            VaultItemDataDto::Login(login) => json!({
                "type": "login",
                "username": login.username,
                "password": login.password,
                "totp": login.totp,
                "uris": login.uris.iter().map(|u| json!({
                    "uri": u.uri,
                    "match_type": u.match_type.map(UriMatchTypeDto::to_code),
                })).collect::<Vec<_>>(),
                "fido2_credentials": login.fido2_credentials.iter().map(|c| json!({
                    "credential_id": c.credential_id,
                    "key_type": c.key_type,
                    "key_algorithm": c.key_algorithm,
                    "key_curve": c.key_curve,
                    "key_value": c.key_value,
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
            VaultItemDataDto::SecureNote(note) => json!({
                "type": "secure_note",
                "note_type": note.note_type,
            }),
            VaultItemDataDto::Card(card) => json!({
                "type": "card",
                "cardholder_name": card.cardholder_name,
                "brand": card.brand,
                "number": card.number,
                "exp_month": card.exp_month,
                "exp_year": card.exp_year,
                "code": card.code,
            }),
            VaultItemDataDto::Identity(id) => json!({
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
            VaultItemDataDto::SshKey(ssh) => json!({
                "type": "ssh_key",
                "private_key": ssh.private_key,
                "public_key": ssh.public_key,
                "key_fingerprint": ssh.key_fingerprint,
            }),
            VaultItemDataDto::BankAccount(bank) => json!({
                "type": "bank_account",
                "bank_name": bank.bank_name,
                "name_on_account": bank.name_on_account,
                "account_type": bank.account_type,
                "account_number": bank.account_number,
                "routing_number": bank.routing_number,
                "branch_number": bank.branch_number,
                "pin": bank.pin,
                "swift_code": bank.swift_code,
                "iban": bank.iban,
                "bank_contact_phone": bank.bank_contact_phone,
            }),
            VaultItemDataDto::DriversLicense(dl) => json!({
                "type": "drivers_license",
                "first_name": dl.first_name,
                "middle_name": dl.middle_name,
                "last_name": dl.last_name,
                "date_of_birth": dl.date_of_birth,
                "license_number": dl.license_number,
                "issuing_country": dl.issuing_country,
                "issuing_state": dl.issuing_state,
                "issue_date": dl.issue_date,
                "expiration_date": dl.expiration_date,
                "issuing_authority": dl.issuing_authority,
                "license_class": dl.license_class,
            }),
            VaultItemDataDto::Passport(passport) => json!({
                "type": "passport",
                "surname": passport.surname,
                "given_name": passport.given_name,
                "date_of_birth": passport.date_of_birth,
                "sex": passport.sex,
                "birth_place": passport.birth_place,
                "nationality": passport.nationality,
                "issuing_country": passport.issuing_country,
                "passport_number": passport.passport_number,
                "passport_type": passport.passport_type,
                "national_identification_number": passport.national_identification_number,
                "issuing_authority": passport.issuing_authority,
                "issue_date": passport.issue_date,
                "expiration_date": passport.expiration_date,
            }),
        }
    }

    fn opt_str(v: &Value, key: &str) -> Option<String> {
        v.get(key).and_then(Value::as_str).map(ToString::to_string)
    }

    fn req_str(v: &Value, key: &str) -> Result<String, FrbError> {
        v.get(key)
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .ok_or_else(|| invalid_wire(&format!("missing string field `{key}`")))
    }

    fn req_bool(v: &Value, key: &str) -> Result<bool, FrbError> {
        v.get(key)
            .and_then(Value::as_bool)
            .ok_or_else(|| invalid_wire(&format!("missing bool field `{key}`")))
    }

    fn opt_str_vec(v: &Value, key: &str) -> Vec<String> {
        v.get(key)
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default()
    }

    fn invalid_wire(msg: &str) -> FrbError {
        FrbError::Internal {
            message: format!("invalid agent response payload: {msg}"),
        }
    }

    fn data_from_wire(value: &Value) -> Result<VaultItemDataDto, FrbError> {
        let kind = req_str(value, "type")?;
        match kind.as_str() {
            "login" => {
                let uris = value
                    .get("uris")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|u| {
                                let uri = u.get("uri").and_then(Value::as_str)?.to_string();
                                let match_type = u
                                    .get("match_type")
                                    .and_then(Value::as_u64)
                                    .map(|c| UriMatchTypeDto::from_code(c as u8));
                                Some(LoginUriDto { uri, match_type })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let mut fido2_credentials = Vec::new();
                if let Some(arr) = value.get("fido2_credentials").and_then(Value::as_array) {
                    for c in arr {
                        fido2_credentials.push(Fido2CredentialDto {
                            credential_id: req_str(c, "credential_id")?,
                            key_type: req_str(c, "key_type")?,
                            key_algorithm: req_str(c, "key_algorithm")?,
                            key_curve: req_str(c, "key_curve")?,
                            key_value: req_str(c, "key_value")?,
                            rp_id: req_str(c, "rp_id")?,
                            rp_name: opt_str(c, "rp_name"),
                            user_handle: req_str(c, "user_handle")?,
                            user_name: opt_str(c, "user_name"),
                            user_display_name: opt_str(c, "user_display_name"),
                            counter: c.get("counter").and_then(Value::as_u64).unwrap_or(0) as u32,
                            discoverable: c
                                .get("discoverable")
                                .and_then(Value::as_bool)
                                .unwrap_or(true),
                            creation_date: req_str(c, "creation_date")?,
                        });
                    }
                }
                Ok(VaultItemDataDto::Login(LoginDataDto {
                    username: opt_str(value, "username"),
                    password: opt_str(value, "password"),
                    totp: opt_str(value, "totp"),
                    uris,
                    fido2_credentials,
                }))
            }
            "secure_note" => Ok(VaultItemDataDto::SecureNote(SecureNoteDataDto {
                note_type: value.get("note_type").and_then(Value::as_u64).unwrap_or(0) as u8,
            })),
            "card" => Ok(VaultItemDataDto::Card(CardDataDto {
                cardholder_name: opt_str(value, "cardholder_name"),
                brand: opt_str(value, "brand"),
                number: opt_str(value, "number"),
                exp_month: opt_str(value, "exp_month"),
                exp_year: opt_str(value, "exp_year"),
                code: opt_str(value, "code"),
            })),
            "identity" => Ok(VaultItemDataDto::Identity(IdentityDataDto {
                title: opt_str(value, "title"),
                first_name: opt_str(value, "first_name"),
                middle_name: opt_str(value, "middle_name"),
                last_name: opt_str(value, "last_name"),
                address1: opt_str(value, "address1"),
                address2: opt_str(value, "address2"),
                address3: opt_str(value, "address3"),
                city: opt_str(value, "city"),
                state: opt_str(value, "state"),
                postal_code: opt_str(value, "postal_code"),
                country: opt_str(value, "country"),
                company: opt_str(value, "company"),
                email: opt_str(value, "email"),
                phone: opt_str(value, "phone"),
                ssn: opt_str(value, "ssn"),
                username: opt_str(value, "username"),
                passport_number: opt_str(value, "passport_number"),
                license_number: opt_str(value, "license_number"),
            })),
            "ssh_key" => Ok(VaultItemDataDto::SshKey(SshKeyDataDto {
                private_key: opt_str(value, "private_key"),
                public_key: opt_str(value, "public_key"),
                key_fingerprint: opt_str(value, "key_fingerprint"),
            })),
            "bank_account" => Ok(VaultItemDataDto::BankAccount(BankAccountDataDto {
                bank_name: opt_str(value, "bank_name"),
                name_on_account: opt_str(value, "name_on_account"),
                account_type: opt_str(value, "account_type"),
                account_number: opt_str(value, "account_number"),
                routing_number: opt_str(value, "routing_number"),
                branch_number: opt_str(value, "branch_number"),
                pin: opt_str(value, "pin"),
                swift_code: opt_str(value, "swift_code"),
                iban: opt_str(value, "iban"),
                bank_contact_phone: opt_str(value, "bank_contact_phone"),
            })),
            "drivers_license" => Ok(VaultItemDataDto::DriversLicense(DriversLicenseDataDto {
                first_name: opt_str(value, "first_name"),
                middle_name: opt_str(value, "middle_name"),
                last_name: opt_str(value, "last_name"),
                date_of_birth: opt_str(value, "date_of_birth"),
                license_number: opt_str(value, "license_number"),
                issuing_country: opt_str(value, "issuing_country"),
                issuing_state: opt_str(value, "issuing_state"),
                issue_date: opt_str(value, "issue_date"),
                expiration_date: opt_str(value, "expiration_date"),
                issuing_authority: opt_str(value, "issuing_authority"),
                license_class: opt_str(value, "license_class"),
            })),
            "passport" => Ok(VaultItemDataDto::Passport(PassportDataDto {
                surname: opt_str(value, "surname"),
                given_name: opt_str(value, "given_name"),
                date_of_birth: opt_str(value, "date_of_birth"),
                sex: opt_str(value, "sex"),
                birth_place: opt_str(value, "birth_place"),
                nationality: opt_str(value, "nationality"),
                issuing_country: opt_str(value, "issuing_country"),
                passport_number: opt_str(value, "passport_number"),
                passport_type: opt_str(value, "passport_type"),
                national_identification_number: opt_str(value, "national_identification_number"),
                issuing_authority: opt_str(value, "issuing_authority"),
                issue_date: opt_str(value, "issue_date"),
                expiration_date: opt_str(value, "expiration_date"),
            })),
            other => Err(invalid_wire(&format!("unknown item data type: {other}"))),
        }
    }

    pub(crate) fn new_item_to_wire(item: &NewVaultItemDto) -> Value {
        json!({
            "name": item.name,
            "notes": item.notes,
            "folder_id": item.folder_id,
            "organization_id": item.organization_id,
            "collection_ids": item.collection_ids,
            "favorite": item.favorite,
            "reprompt": item.reprompt,
            "fields": item.fields.iter().map(|f| json!({
                "field_type": f.field_type,
                "name": f.name,
                "value": f.value,
                "linked_id": f.linked_id,
            })).collect::<Vec<_>>(),
            "data": data_to_wire(&item.data),
        })
    }

    pub(crate) fn item_to_wire(item: &VaultItemDto) -> Value {
        json!({
            "id": item.id,
            "cipher_type": item.data.cipher_type().to_code(),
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
                "profile": profile_to_wire(&a.profile),
            })).collect::<Vec<_>>(),
            "data": data_to_wire(&item.data),
            "profile": profile_to_wire(&item.profile),
            "signature": signature_to_wire(&item.signature),
        })
    }

    pub(crate) fn item_from_wire(value: &Value) -> Result<VaultItemDto, FrbError> {
        let mut fields = Vec::new();
        if let Some(arr) = value.get("fields").and_then(Value::as_array) {
            for f in arr {
                fields.push(CustomFieldDto {
                    field_type: f.get("field_type").and_then(Value::as_u64).unwrap_or(0) as u8,
                    name: opt_str(f, "name"),
                    value: opt_str(f, "value"),
                    linked_id: f
                        .get("linked_id")
                        .and_then(Value::as_u64)
                        .map(|id| id as u32),
                });
            }
        }

        let mut attachments = Vec::new();
        if let Some(arr) = value.get("attachments").and_then(Value::as_array) {
            for a in arr {
                attachments.push(AttachmentMetaDto {
                    id: req_str(a, "id")?,
                    file_name: req_str(a, "file_name")?,
                    size: a.get("size").and_then(Value::as_u64),
                    key: opt_str(a, "key"),
                    profile: profile_from_wire(
                        a.get("profile")
                            .ok_or_else(|| invalid_wire("attachment missing profile"))?,
                    )?,
                });
            }
        }

        let data = data_from_wire(
            value
                .get("data")
                .ok_or_else(|| invalid_wire("item missing data"))?,
        )?;
        let profile = profile_from_wire(
            value
                .get("profile")
                .ok_or_else(|| invalid_wire("item missing profile"))?,
        )?;
        let signature = value
            .get("signature")
            .map(signature_from_wire)
            .transpose()?
            .unwrap_or(SignatureStatusDto::Missing);

        Ok(VaultItemDto {
            id: req_str(value, "id")?,
            name: req_str(value, "name")?,
            notes: opt_str(value, "notes"),
            folder_id: opt_str(value, "folder_id"),
            organization_id: opt_str(value, "organization_id"),
            collection_ids: opt_str_vec(value, "collection_ids"),
            favorite: value
                .get("favorite")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            reprompt: value.get("reprompt").and_then(Value::as_u64).unwrap_or(0) as u8,
            revision_date: opt_str(value, "revision_date"),
            deleted_date: opt_str(value, "deleted_date"),
            fields,
            attachments,
            data,
            profile,
            signature,
        })
    }

    pub(crate) fn summary_from_wire(value: &Value) -> Result<VaultItemSummaryDto, FrbError> {
        let cipher_code = value
            .get("cipher_type")
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid_wire("summary missing cipher_type"))?
            as u8;
        Ok(VaultItemSummaryDto {
            id: req_str(value, "id")?,
            cipher_type: CipherTypeDto::from_code(cipher_code)?,
            name: req_str(value, "name")?,
            subtitle: opt_str(value, "subtitle"),
            uris: opt_str_vec(value, "uris"),
            folder_id: opt_str(value, "folder_id"),
            organization_id: opt_str(value, "organization_id"),
            collection_ids: opt_str_vec(value, "collection_ids"),
            favorite: value
                .get("favorite")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            revision_date: opt_str(value, "revision_date"),
            deleted_date: opt_str(value, "deleted_date"),
            last_used_utc: value.get("last_used_utc").and_then(Value::as_i64),
            has_totp: value
                .get("has_totp")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            has_passkey: value
                .get("has_passkey")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            profile: profile_from_wire(
                value
                    .get("profile")
                    .ok_or_else(|| invalid_wire("summary missing profile"))?,
            )?,
            signature: value
                .get("signature")
                .map(signature_from_wire)
                .transpose()?
                .unwrap_or(SignatureStatusDto::Missing),
        })
    }

    pub(crate) fn folder_from_wire(value: &Value) -> Result<FolderDto, FrbError> {
        Ok(FolderDto {
            id: req_str(value, "id")?,
            name: req_str(value, "name")?,
            revision_date: opt_str(value, "revision_date"),
        })
    }

    pub(crate) fn collection_from_wire(value: &Value) -> Result<CollectionDto, FrbError> {
        Ok(CollectionDto {
            id: req_str(value, "id")?,
            organization_id: req_str(value, "organization_id")?,
            name: req_str(value, "name")?,
            read_only: req_bool(value, "read_only")?,
            hide_passwords: req_bool(value, "hide_passwords")?,
            manage: req_bool(value, "manage")?,
        })
    }

    pub(crate) fn organization_from_wire(value: &Value) -> Result<OrganizationDto, FrbError> {
        Ok(OrganizationDto {
            id: req_str(value, "id")?,
            name: req_str(value, "name")?,
            profile: profile_from_wire(
                value
                    .get("profile")
                    .ok_or_else(|| invalid_wire("organization missing profile"))?,
            )?,
            enabled: req_bool(value, "enabled")?,
        })
    }

    pub(crate) fn biometric_status_from_wire(
        value: &Value,
    ) -> Result<BiometricStatusDto, FrbError> {
        Ok(BiometricStatusDto {
            available: req_bool(value, "available")?,
            enabled_by_user: req_bool(value, "enabled_by_user")?,
            account_id: opt_str(value, "account_id"),
        })
    }

    pub(crate) fn ssh_agent_status_from_wire(value: &Value) -> Result<SshAgentStatusDto, FrbError> {
        let running = req_bool(value, "running")?;
        let socket_path = opt_str(value, "socket_path");
        let using_fallback = value
            .get("using_fallback")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let key_count = value
            .get("keys_count")
            .or_else(|| value.get("key_count"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let notice = opt_str(value, "notice").or_else(|| {
        if using_fallback {
            Some(
                "Default SSH agent socket or pipe is already in use; FreshWarden is using a fallback endpoint."
                    .to_string(),
            )
        } else {
            None
        }
    });
        Ok(SshAgentStatusDto {
            running,
            socket_path,
            using_fallback,
            key_count,
            notice,
        })
    }

    pub(crate) fn totp_from_wire(value: &Value) -> Result<TotpCodeDto, FrbError> {
        Ok(TotpCodeDto {
            code: Zeroizing::new(req_str(value, "code")?),
            period: value
                .get("period")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid_wire("totp missing period"))?,
            remaining_secs: value
                .get("remaining_secs")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid_wire("totp missing remaining_secs"))?,
        })
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) use wire::*;
