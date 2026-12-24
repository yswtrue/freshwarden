//! Flutter/Rust bridge crate for FreshWarden desktop clients.
//!
//! Exposes a clean [`CoreClient`] abstraction, [`DesktopAgentClient`] IPC implementation,
//! [`VaultUiEvent`] push stream, pure-Rust PNG QR decoder [`decode_otpauth_qr_png`], and
//! `flutter_rust_bridge` v2 top-level entry points in [`api`].

pub mod api;
pub mod client;
pub mod desktop_agent;
pub mod dto;
pub mod events;
pub mod qr;

pub use client::CoreClient;
pub use desktop_agent::{
    default_nm_endpoint, default_primary_endpoint, DesktopAgentClient, DesktopAgentConfig,
};
pub use dto::{
    AttachmentMetaDto, BiometricStatusDto, CardDataDto, CipherTypeDto, CollectionDto,
    CustomFieldDto, DownloadedAttachmentDto, EncryptionProfileDto, Fido2CredentialDto, FolderDto,
    FrbError, IdentityDataDto, LoginApiKeyRequest, LoginDataDto, LoginPasswordRequest, LoginUriDto,
    NewVaultItemDto, OrganizationDto, OtpAlgorithmDto, OtpAuthSpecDto, PasskeyAssertionRequestDto,
    PasskeyAssertionResponseDto, PasskeyCreateRequestDto, PasskeyCreateResponseDto,
    PassphraseGenOptionsDto, PasswordGenOptionsDto, SecureNoteDataDto, SessionStatusDto,
    SignatureStatusDto, SshKeyDataDto, TotpCodeDto, TwoFactorSubmissionDto, UnlockRequest,
    UploadAttachmentRequest, UriMatchTypeDto, UsernameGenOptionsDto, VaultItemDataDto,
    VaultItemDto, VaultItemSummaryDto,
};
pub use events::{VaultEventStream, VaultUiEvent};
pub use qr::{decode_otpauth_qr_png, MAX_QR_DIMENSION, MAX_QR_PIXELS, MAX_QR_PNG_BYTES};
