//! Core domain services and orchestration layer for FreshWarden.

mod clock;
mod crud;
mod error;
mod export;
mod generator;
mod lock_policy;
mod models;
pub mod passkey;
pub mod readonly_unlock;
mod session;
mod totp;
mod uri_match;

pub use clock::{Clock, MockClock, SystemClock};
pub use error::CoreError;
pub use export::ExportFormat;
pub use fw_storage::write_atomic_0600;
pub use generator::{PassphraseGenOptions, PasswordGenOptions, UsernameGenOptions, WORDLIST};
pub use lock_policy::LockPolicy;
pub use models::{
    AccountMetadata, AttachmentMeta, BankAccountData, BiometricStatus, CardData, CipherType,
    CollectionSummary, CustomField, DriversLicenseData, Fido2Credential, FolderItem, IdentityData,
    LoginData, LoginUri, NewVaultItem, OrganizationSummary, PassportData, SecureNoteData,
    SshKeyData, UriMatchType, VaultActivityState, VaultItem, VaultItemData, VaultItemSummary,
};
pub use passkey::{
    PasskeyAssertionRequest, PasskeyAssertionResponse, PasskeyCreateCandidate,
    PasskeyCreateContext, PasskeyCreateRequest, PasskeyCreateResponse, PasskeySummary,
};
pub use readonly_unlock::ReadOnlyVaultSession;
pub use session::VaultCore;
pub use totp::{
    compute_totp, parse_otpauth_migration_uri, parse_otpauth_uri, OtpAlgorithm, OtpAuthSpec,
    TotpCode,
};
pub use uri_match::{extract_base_domain, uris_match};
