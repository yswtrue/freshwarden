//! Flutter/Rust bridge crate for FreshWarden desktop clients.
//!
//! Exposes a clean [`CoreClient`] abstraction, [`DesktopAgentClient`] IPC implementation,
//! [`VaultUiEvent`] push stream, pure-Rust PNG QR decoder [`decode_otpauth_qr_png`], desktop
//! platform adapters in [`platform`], and `flutter_rust_bridge` v2 top-level entry points in
//! [`api`].

mod frb_generated; /* AUTO INJECTED BY flutter_rust_bridge. This line may not be accurate, and you can change it according to your needs. */

#[cfg(target_os = "android")]
mod android_secret_store;
pub mod api;
pub mod client;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod desktop_agent;
pub mod dto;
pub mod embedded_core;
pub mod events;
pub mod ffi_types;
#[cfg(any(target_os = "ios", test))]
mod ios_secret_store;
pub mod nm_host;
pub mod platform;
pub mod qr;

pub use client::CoreClient;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use desktop_agent::{
    default_nm_endpoint, default_primary_endpoint, DesktopAgentClient, DesktopAgentConfig,
};
pub use dto::{
    AttachmentMetaDto, BankAccountDataDto, BiometricStatusDto, CardDataDto, CipherTypeDto,
    CollectionDto, CustomFieldDto, DebugLogsDto, DownloadedAttachmentDto, DriversLicenseDataDto,
    EncryptionProfileDto, ExportFormatDto, ExportVaultResultDto, Fido2CredentialDto, FolderDto,
    FrbError, IdentityDataDto, LoginApiKeyRequest, LoginDataDto, LoginPasswordRequest, LoginUriDto,
    NativeMessagingBrowserStatusDto, NativeMessagingStatusDto, NewVaultItemDto, OrganizationDto,
    OtpAlgorithmDto, OtpAuthSpecDto, PasskeyAssertionRequestDto, PasskeyAssertionResponseDto,
    PasskeyCreateRequestDto, PasskeyCreateResponseDto, PassphraseGenOptionsDto, PassportDataDto,
    PasswordGenOptionsDto, SecureNoteDataDto, SessionStatusDto, SignatureStatusDto,
    SshAgentStatusDto, SshKeyDataDto, TotpCodeDto, TwoFactorSubmissionDto, UnlockRequest,
    UploadAttachmentRequest, UriMatchTypeDto, UsernameGenOptionsDto, VaultItemDataDto,
    VaultItemDto, VaultItemSummaryDto,
};
pub use embedded_core::{EmbeddedCoreClient, EmbeddedCoreConfig};
pub use events::{VaultEventStream, VaultUiEvent};
pub use platform::{
    build_linux_pkcheck_process_arg, classify_linux_pkcheck_output, is_wl_paste_empty_stderr,
    parse_linux_proc_stat_start_time, parse_linux_proc_status_uid, resolve_linux_polkit_action,
    scan_qr_from_screenshot, validate_linux_polkit_uid, AutoTypeError, AutoTypeProvider,
    AutoTypeStatus, BiometricAssurance, BiometricCapability, BiometricProvider, ClipboardGuard,
    ClipboardProvider, LinuxAutoTypeBackend, LinuxAutoTypeProvider, LinuxSessionType,
    ScreenshotProvider, SystemAutoTypeProvider, SystemBiometricProvider, SystemClipboardProvider,
    SystemScreenshotProvider, DEFAULT_CLIPBOARD_CLEAR_SECS, LINUX_POLKIT_ACTION_ID,
    LINUX_POLKIT_FALLBACK_ACTION_ID, LINUX_SOFTWARE_GATED_NOTICE,
};
pub use qr::{decode_otpauth_qr_png, MAX_QR_DIMENSION, MAX_QR_PIXELS, MAX_QR_PNG_BYTES};
