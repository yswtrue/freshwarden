//! Concise top-level `flutter_rust_bridge` v2 API surface.
//!
//! Functions in this module accept and return plain FRB-friendly types (wrapping secrets
//! immediately in `Zeroizing<String>` internally) so `flutter_rust_bridge_codegen` can generate
//! bindings cleanly without foreign `zeroize::Zeroizing` type mappings.

use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use flutter_rust_bridge::frb;
use tokio::sync::RwLock;
use zeroize::{Zeroize, Zeroizing};

use crate::client::{generate_passphrase_local, generate_username_local, CoreClient};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::desktop_agent::DesktopAgentClient;
use crate::dto::{
    BiometricStatusDto, CollectionDto, DebugLogsDto, ExportFormatDto, ExportVaultResultDto,
    FolderDto, FrbError, LoginApiKeyRequest, LoginPasswordRequest, NativeMessagingStatusDto,
    NewVaultItemDto, OrganizationDto, OtpAlgorithmDto, OtpAuthSpecDto, PasskeyAssertionRequestDto,
    PasskeyAssertionResponseDto, PasskeyCreateRequestDto, PasskeyCreateResponseDto,
    PassphraseGenOptionsDto, PasswordGenOptionsDto, SessionStatusDto, SshAgentStatusDto,
    TotpCodeDto, TwoFactorSubmissionDto, UnlockRequest, UploadAttachmentRequest,
    UsernameGenOptionsDto, VaultItemDto, VaultItemSummaryDto,
};
use crate::embedded_core::EmbeddedCoreClient;
use crate::events::VaultEventStream;
use crate::ffi_types::{NewVaultItemFfi, VaultItemFfi};
use crate::platform::{
    AutoTypeProvider, AutoTypeStatus, BiometricCapability, BiometricProvider, ClipboardGuard,
    SystemAutoTypeProvider, SystemBiometricProvider, SystemClipboardProvider,
    SystemScreenshotProvider,
};

static CORE_CLIENT: OnceLock<RwLock<Option<Arc<dyn CoreClient>>>> = OnceLock::new();
static CLIPBOARD_GUARD: OnceLock<Arc<ClipboardGuard>> = OnceLock::new();

fn client_slot() -> &'static RwLock<Option<Arc<dyn CoreClient>>> {
    CORE_CLIENT.get_or_init(|| RwLock::new(None))
}

fn clipboard_guard() -> &'static Arc<ClipboardGuard> {
    CLIPBOARD_GUARD.get_or_init(|| Arc::new(ClipboardGuard::new(Arc::new(SystemClipboardProvider))))
}

async fn get_client() -> Result<Arc<dyn CoreClient>, FrbError> {
    {
        let guard = client_slot().read().await;
        if let Some(client) = guard.as_ref() {
            return Ok(Arc::clone(client));
        }
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let mut guard = client_slot().write().await;
        if let Some(client) = guard.as_ref() {
            return Ok(Arc::clone(client));
        }
        let client: Arc<dyn CoreClient> = Arc::new(DesktopAgentClient::default_local()?);
        *guard = Some(Arc::clone(&client));
        Ok(client)
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let guard = client_slot().write().await;
        if let Some(client) = guard.as_ref() {
            return Ok(Arc::clone(client));
        }
        Err(FrbError::PlatformUnavailable {
            message: "embedded client is not configured; call configure_embedded_client first"
                .to_string(),
        })
    }
}

/// Non-`Drop` FRB v2 wire view for OTP specs with `Zeroize` impl and redacted `Debug`.
///
/// FRB v2 moves fields out of wire structs during serialization, which forbids `Drop`;
/// callers should explicitly call `.zeroize()` when done or convert into `Zeroizing`.
#[derive(Clone, PartialEq, Eq)]
pub struct OtpAuthSpecFfi {
    pub raw_uri: String,
    pub secret: String,
    pub issuer: Option<String>,
    pub account_name: Option<String>,
    pub algorithm: OtpAlgorithmDto,
    pub digits: u32,
    pub period: u64,
    pub is_hotp: bool,
    pub counter: Option<u64>,
}

impl Zeroize for OtpAuthSpecFfi {
    fn zeroize(&mut self) {
        self.raw_uri.zeroize();
        self.secret.zeroize();
    }
}

impl fmt::Debug for OtpAuthSpecFfi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpAuthSpecFfi")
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

impl From<OtpAuthSpecDto> for OtpAuthSpecFfi {
    fn from(spec: OtpAuthSpecDto) -> Self {
        Self {
            raw_uri: spec.raw_uri.as_str().to_string(),
            secret: spec.secret.as_str().to_string(),
            issuer: spec.issuer,
            account_name: spec.account_name,
            algorithm: spec.algorithm,
            digits: spec.digits,
            period: spec.period,
            is_hotp: spec.is_hotp,
            counter: spec.counter,
        }
    }
}

/// Non-`Drop` FRB v2 wire view for TOTP codes with `Zeroize` impl and redacted `Debug`.
///
/// FRB v2 moves fields out of wire structs during serialization, which forbids `Drop`;
/// internal `TotpCodeDto` retains `Zeroizing<String>` `Drop`-time zeroization.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpCodeFfi {
    pub code: String,
    pub period: u64,
    pub remaining_secs: u64,
}

impl Zeroize for TotpCodeFfi {
    fn zeroize(&mut self) {
        self.code.zeroize();
    }
}

impl fmt::Debug for TotpCodeFfi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCodeFfi")
            .field("code", &"[REDACTED]")
            .field("period", &self.period)
            .field("remaining_secs", &self.remaining_secs)
            .finish()
    }
}

impl From<TotpCodeDto> for TotpCodeFfi {
    fn from(totp: TotpCodeDto) -> Self {
        Self {
            code: totp.code.as_str().to_string(),
            period: totp.period,
            remaining_secs: totp.remaining_secs,
        }
    }
}

/// Non-`Drop` FRB v2 wire input for 2FA verification with `Zeroize` impl and redacted `Debug`.
///
/// FRB v2 forbids `Drop` on wire structs; `login_password` immediately moves `token` out
/// via `std::mem::take` into `Zeroizing<String>` before calling `CoreClient`.
#[derive(Clone, PartialEq, Eq)]
pub struct TwoFactorFfi {
    pub provider: u8,
    pub token: String,
    pub remember: bool,
}

impl Zeroize for TwoFactorFfi {
    fn zeroize(&mut self) {
        self.token.zeroize();
    }
}

impl fmt::Debug for TwoFactorFfi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TwoFactorFfi")
            .field("provider", &self.provider)
            .field("token", &"[REDACTED]")
            .field("remember", &self.remember)
            .finish()
    }
}

/// Initializes or reconfigures the global `DesktopAgentClient` used by desktop FRB calls.
pub async fn init_desktop_agent(endpoint: Option<String>) -> Result<(), FrbError> {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let client: Arc<dyn CoreClient> = match endpoint {
            Some(path) => Arc::new(DesktopAgentClient::with_endpoint(path)),
            None => Arc::new(DesktopAgentClient::default_local()?),
        };
        let mut guard = client_slot().write().await;
        *guard = Some(client);
        Ok(())
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = endpoint;
        Err(FrbError::PlatformUnavailable {
            message: "desktop fw-agent IPC is unavailable on mobile platforms".to_string(),
        })
    }
}

/// Configures the global [`CoreClient`] slot to run an in-process [`EmbeddedCoreClient`]
/// directly over `fw-core` (used by Android/iOS mobile builds).
pub async fn configure_embedded_client(
    db_path: String,
    server_url: Option<String>,
    idle_timeout_secs: u64,
) -> Result<(), FrbError> {
    if db_path.trim().is_empty() {
        return Err(FrbError::InvalidInput {
            message: "db_path must not be empty".to_string(),
        });
    }
    let db_path = PathBuf::from(db_path);
    let embedded = tokio::task::spawn_blocking(move || {
        EmbeddedCoreClient::open_default(db_path, server_url, idle_timeout_secs)
    })
    .await
    .map_err(|err| FrbError::Internal {
        message: format!("failed to initialize embedded client: {err}"),
    })??;
    // `spawn_blocking` runs without a current Tokio runtime handle, so arm the idle watcher here.
    embedded.ensure_idle_watcher();
    let client: Arc<dyn CoreClient> = Arc::new(embedded);
    let mut guard = client_slot().write().await;
    *guard = Some(client);
    Ok(())
}

pub async fn get_status() -> Result<SessionStatusDto, FrbError> {
    get_client().await?.status().await
}

pub async fn login_password(
    server_url: String,
    custom_ca_pem: Option<String>,
    email: String,
    password: String,
    two_factor: Option<TwoFactorFfi>,
    new_device_otp: Option<String>,
) -> Result<SessionStatusDto, FrbError> {
    let password = Zeroizing::new(password);
    let two_factor = two_factor.map(|mut tf| TwoFactorSubmissionDto {
        provider: tf.provider,
        token: Zeroizing::new(std::mem::take(&mut tf.token)),
        remember: tf.remember,
    });
    let new_device_otp = new_device_otp.map(Zeroizing::new);
    get_client()
        .await?
        .login_password(LoginPasswordRequest {
            server_url,
            custom_ca_pem,
            email,
            password,
            two_factor,
            new_device_otp,
        })
        .await
}

pub async fn login_api_key(
    server_url: String,
    custom_ca_pem: Option<String>,
    client_id: String,
    client_secret: String,
) -> Result<SessionStatusDto, FrbError> {
    let client_secret = Zeroizing::new(client_secret);
    get_client()
        .await?
        .login_api_key(LoginApiKeyRequest {
            server_url,
            custom_ca_pem,
            client_id,
            client_secret,
        })
        .await
}

pub async fn logout() -> Result<(), FrbError> {
    get_client().await?.logout().await
}

pub async fn unlock_with_password(
    account_id: String,
    password: String,
) -> Result<SessionStatusDto, FrbError> {
    let password = Zeroizing::new(password);
    get_client()
        .await?
        .unlock(UnlockRequest {
            account_id,
            password,
        })
        .await
}

/// Gates biometric unlock behind OS capability, user opt-in, and interactive OS verification.
///
/// Fails closed and never invokes `client.unlock_with_biometrics` unless the combined capability
/// is `available && enabled_by_user` and `bio_provider.authenticate(reason)` returns `Ok(true)`.
#[frb(ignore)]
pub async fn unlock_with_biometrics_gated(
    client: &dyn CoreClient,
    bio_provider: Arc<dyn BiometricProvider>,
    account_id: &str,
    reason: &str,
) -> Result<SessionStatusDto, FrbError> {
    let status = client.biometric_status().await?;
    let capability = bio_provider.capability_with_status(&status);
    if !capability.available {
        return Err(FrbError::PlatformUnavailable {
            message: capability
                .notice
                .unwrap_or_else(|| "biometric unlock is unavailable on this device".to_string()),
        });
    }
    if !capability.enabled_by_user {
        return Err(FrbError::InvalidInput {
            message: "biometric unlock is not enabled for this account".to_string(),
        });
    }

    let reason_owned = reason.to_string();
    let verified = tokio::task::spawn_blocking(move || bio_provider.authenticate(&reason_owned))
        .await
        .map_err(|err| FrbError::Internal {
            message: format!("biometric verification task failed: {err}"),
        })??;
    if !verified {
        return Err(FrbError::PlatformUnavailable {
            message: "biometric verification was not approved".to_string(),
        });
    }

    client.unlock_with_biometrics_fast(account_id).await
}

/// Unlocks with biometrics after verifying OS capability, user opt-in, and live OS biometrics.
pub async fn unlock_with_biometrics(account_id: String) -> Result<SessionStatusDto, FrbError> {
    let client = get_client().await?;
    let bio_provider: Arc<dyn BiometricProvider> = Arc::new(SystemBiometricProvider);
    unlock_with_biometrics_gated(
        client.as_ref(),
        bio_provider,
        &account_id,
        "Unlock FreshWarden vault",
    )
    .await
}

/// Unlocks after the native mobile/macOS host confirms OS system authentication (`BiometricPrompt`
/// / `LAContext`), still enforcing `available && enabled_by_user` inside Rust.
#[frb(ignore)]
pub async fn unlock_with_host_verified_biometrics_with_client(
    client: &dyn CoreClient,
    account_id: &str,
) -> Result<SessionStatusDto, FrbError> {
    let status = client.biometric_status().await?;
    if !status.available {
        return Err(FrbError::PlatformUnavailable {
            message: "system authentication storage is unavailable on this device".to_string(),
        });
    }
    if !status.enabled_by_user {
        return Err(FrbError::InvalidInput {
            message: "system authentication unlock is not enabled for this account".to_string(),
        });
    }
    client.unlock_with_biometrics_fast(account_id).await
}

/// Host-verified system authentication unlock entry point for Android, iOS, and macOS.
///
/// Always fails closed with [`FrbError::PlatformUnavailable`] on Linux and Windows, where OS
/// verification runs inside Rust via [`unlock_with_biometrics`].
pub async fn unlock_with_host_verified_biometrics(
    account_id: String,
) -> Result<SessionStatusDto, FrbError> {
    #[cfg(any(target_os = "android", target_os = "ios", target_os = "macos"))]
    {
        let client = get_client().await?;
        unlock_with_host_verified_biometrics_with_client(client.as_ref(), &account_id).await
    }
    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "macos")))]
    {
        let _ = account_id;
        Err(FrbError::PlatformUnavailable {
            message:
                "host-verified system authentication unlock is only supported on Android, iOS, and macOS"
                    .to_string(),
        })
    }
}

pub async fn lock_vault() -> Result<(), FrbError> {
    get_client().await?.lock().await
}

/// Gracefully locks and shuts down the backing `fw-agent` daemon (or stops the embedded core watcher).
pub async fn shutdown_agent() -> Result<(), FrbError> {
    let existing = {
        let mut guard = client_slot().write().await;
        guard.take()
    };
    if let Some(client) = existing {
        return client.shutdown_agent().await;
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let client = DesktopAgentClient::default_local()?;
        client.shutdown_agent().await
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        Ok(())
    }
}

pub async fn sync_vault() -> Result<(), FrbError> {
    get_client().await?.sync().await
}

pub async fn list_items() -> Result<Vec<VaultItemSummaryDto>, FrbError> {
    get_client().await?.list_items().await
}

pub async fn search_items(query: String) -> Result<Vec<VaultItemSummaryDto>, FrbError> {
    get_client().await?.search_items(&query).await
}

pub async fn match_uris(url: String) -> Result<Vec<VaultItemSummaryDto>, FrbError> {
    get_client().await?.match_uris(&url).await
}

pub async fn record_item_use(id: String, used_at_ms: Option<i64>) -> Result<i64, FrbError> {
    get_client().await?.record_item_use(&id, used_at_ms).await
}

pub async fn get_item(id: String) -> Result<VaultItemFfi, FrbError> {
    get_client()
        .await?
        .get_item(&id)
        .await
        .map(VaultItemFfi::from)
}

pub async fn create_item(item: NewVaultItemFfi) -> Result<VaultItemFfi, FrbError> {
    get_client()
        .await?
        .create_item(NewVaultItemDto::from(item))
        .await
        .map(VaultItemFfi::from)
}

pub async fn update_item(id: String, item: VaultItemFfi) -> Result<VaultItemFfi, FrbError> {
    get_client()
        .await?
        .update_item(&id, VaultItemDto::from(item))
        .await
        .map(VaultItemFfi::from)
}

pub async fn move_item_to_org(
    id: String,
    org_id: String,
    collection_ids: Vec<String>,
    confirm_v1_downgrade: bool,
) -> Result<VaultItemFfi, FrbError> {
    get_client()
        .await?
        .move_item_to_org(&id, &org_id, collection_ids, confirm_v1_downgrade)
        .await
        .map(VaultItemFfi::from)
}

pub async fn trash_item(id: String) -> Result<(), FrbError> {
    get_client().await?.trash_item(&id).await
}

pub async fn restore_item(id: String) -> Result<VaultItemFfi, FrbError> {
    get_client()
        .await?
        .restore_item(&id)
        .await
        .map(VaultItemFfi::from)
}

pub async fn delete_item(id: String) -> Result<(), FrbError> {
    get_client().await?.delete_item(&id).await
}

pub async fn list_folders() -> Result<Vec<FolderDto>, FrbError> {
    get_client().await?.list_folders().await
}

pub async fn create_folder(name: String) -> Result<FolderDto, FrbError> {
    get_client().await?.create_folder(&name).await
}

pub async fn update_folder(id: String, name: String) -> Result<FolderDto, FrbError> {
    get_client().await?.update_folder(&id, &name).await
}

pub async fn delete_folder(id: String) -> Result<(), FrbError> {
    get_client().await?.delete_folder(&id).await
}

pub async fn list_collections() -> Result<Vec<CollectionDto>, FrbError> {
    get_client().await?.list_collections().await
}

pub async fn list_organizations() -> Result<Vec<OrganizationDto>, FrbError> {
    get_client().await?.list_organizations().await
}

pub async fn upload_attachment(
    cipher_id: String,
    file_name: String,
    bytes: Vec<u8>,
) -> Result<VaultItemFfi, FrbError> {
    let bytes = Zeroizing::new(bytes);
    get_client()
        .await?
        .upload_attachment(UploadAttachmentRequest {
            cipher_id,
            file_name,
            bytes,
        })
        .await
        .map(VaultItemFfi::from)
}

pub async fn download_attachment(
    cipher_id: String,
    attachment_id: String,
) -> Result<Vec<u8>, FrbError> {
    let downloaded = get_client()
        .await?
        .download_attachment(&cipher_id, &attachment_id)
        .await?;
    Ok(downloaded.bytes.to_vec())
}

pub async fn get_biometric_status() -> Result<BiometricStatusDto, FrbError> {
    get_client().await?.biometric_status().await
}

pub async fn set_biometric_unlock(enabled: bool) -> Result<BiometricStatusDto, FrbError> {
    get_client().await?.set_biometric_unlock(enabled).await
}

pub async fn compute_totp(secret_or_uri: String) -> Result<TotpCodeFfi, FrbError> {
    let secret_or_uri = Zeroizing::new(secret_or_uri);
    let totp = get_client()
        .await?
        .compute_totp(secret_or_uri.as_str())
        .await?;
    Ok(TotpCodeFfi::from(totp))
}

pub async fn generate_password(opts: PasswordGenOptionsDto) -> Result<String, FrbError> {
    get_client().await?.generate_password(opts).await
}

#[frb(sync)]
pub fn generate_passphrase(opts: PassphraseGenOptionsDto) -> Result<String, FrbError> {
    generate_passphrase_local(&opts)
}

#[frb(sync)]
pub fn generate_username(opts: UsernameGenOptionsDto) -> Result<String, FrbError> {
    generate_username_local(&opts)
}

pub async fn passkey_create(
    req: PasskeyCreateRequestDto,
) -> Result<PasskeyCreateResponseDto, FrbError> {
    get_client().await?.passkey_create(req).await
}

pub async fn passkey_assert(
    req: PasskeyAssertionRequestDto,
) -> Result<PasskeyAssertionResponseDto, FrbError> {
    get_client().await?.passkey_assert(req).await
}

pub async fn ssh_agent_status() -> Result<SshAgentStatusDto, FrbError> {
    get_client().await?.ssh_agent_status().await
}

pub async fn respond_ssh_approval(
    request_id: String,
    approved: bool,
    grace_seconds: u64,
    until_lock: bool,
) -> Result<(), FrbError> {
    get_client()
        .await?
        .respond_ssh_approval(&request_id, approved, grace_seconds, until_lock)
        .await
}

/// Updates the runtime idle auto-lock timeout in seconds (`0` disables auto-lock until explicit lock or exit).
pub async fn set_auto_lock_timeout(idle_timeout_secs: u64) -> Result<(), FrbError> {
    get_client()
        .await?
        .set_auto_lock_timeout(idle_timeout_secs)
        .await
}

pub async fn respond_passkey_uv(
    request_id: String,
    approved: bool,
    uv_verified: bool,
    master_password: Option<String>,
) -> Result<(), FrbError> {
    let secret = master_password.map(zeroize::Zeroizing::new);
    get_client()
        .await?
        .respond_passkey_uv(&request_id, approved, uv_verified, secret)
        .await
}

#[frb(sync)]
pub fn decode_otpauth_qr_png(png_bytes: Vec<u8>) -> Result<OtpAuthSpecFfi, FrbError> {
    let spec = crate::qr::decode_otpauth_qr_png(&png_bytes)?;
    Ok(OtpAuthSpecFfi::from(spec))
}

/// Probes OS biometric availability, assurance level, and platform notice without agent state.
#[frb(sync)]
pub fn get_platform_biometric_capability() -> BiometricCapability {
    SystemBiometricProvider.probe_capability()
}

/// Combines OS biometric capability with `fw-agent`'s persisted opt-in state.
pub async fn get_combined_biometric_capability() -> Result<BiometricCapability, FrbError> {
    let status = get_client().await?.biometric_status().await?;
    Ok(SystemBiometricProvider.capability_with_status(&status))
}

/// Prompts interactive OS biometric verification on a blocking worker thread.
pub async fn authenticate_platform_biometrics(reason: String) -> Result<bool, FrbError> {
    tokio::task::spawn_blocking(move || SystemBiometricProvider.authenticate(&reason))
        .await
        .map_err(|err| FrbError::Internal {
            message: format!("biometric verification task failed: {err}"),
        })?
}

/// Maximum supported auto-clear delay in seconds (24 hours).
const MAX_CLIPBOARD_CLEAR_SECS: u64 = 86_400;

/// Copies a sensitive secret to the OS clipboard and schedules SHA-256-guarded auto-clear.
///
/// When `clear_after_secs > 0`, the timer task captures only the monotonic generation token and
/// `ClipboardGuard` (never the plaintext secret).
pub async fn copy_sensitive_to_clipboard(
    text: String,
    clear_after_secs: u64,
) -> Result<(), FrbError> {
    if clear_after_secs > MAX_CLIPBOARD_CLEAR_SECS {
        return Err(FrbError::InvalidInput {
            message: format!("clear_after_secs must not exceed {MAX_CLIPBOARD_CLEAR_SECS}"),
        });
    }
    let text = Zeroizing::new(text);
    let guard = Arc::clone(clipboard_guard());
    let copy_guard = Arc::clone(&guard);
    let generation =
        tokio::task::spawn_blocking(move || copy_guard.copy_sensitive_tracked(text.as_str()))
            .await
            .map_err(|err| FrbError::Internal {
                message: format!("clipboard copy task failed: {err}"),
            })??;
    if clear_after_secs > 0 {
        let timer_guard = Arc::clone(&guard);
        let ttl = Duration::from_secs(clear_after_secs);
        tokio::spawn(async move {
            tokio::time::sleep(ttl).await;
            let _ = tokio::task::spawn_blocking(move || {
                timer_guard.clear_if_generation_matches(generation)
            })
            .await;
        });
    }
    Ok(())
}

/// Clears the clipboard immediately if its current SHA-256 digest still matches the last copy.
pub async fn clear_guarded_clipboard_if_unchanged() -> Result<bool, FrbError> {
    let guard = Arc::clone(clipboard_guard());
    tokio::task::spawn_blocking(move || guard.clear_if_unchanged())
        .await
        .map_err(|err| FrbError::Internal {
            message: format!("clipboard clear task failed: {err}"),
        })?
}

/// Captures an interactive screen region and decodes an `otpauth://` QR code in memory.
pub async fn scan_qr_from_screenshot() -> Result<OtpAuthSpecFfi, FrbError> {
    let spec = tokio::task::spawn_blocking(|| {
        crate::platform::scan_qr_from_screenshot(&SystemScreenshotProvider)
    })
    .await
    .map_err(|err| FrbError::Internal {
        message: format!("screenshot QR scan task failed: {err}"),
    })??;
    Ok(OtpAuthSpecFfi::from(spec))
}

/// Probes Auto-Type availability (including Wayland restriction status) for UI hints.
#[frb(sync)]
pub fn get_autotype_status() -> AutoTypeStatus {
    SystemAutoTypeProvider.probe_status()
}

/// Types `username` and `password` into the focused window without passing secrets via argv.
pub async fn perform_autotype(
    username: String,
    password: String,
    submit: bool,
) -> Result<(), FrbError> {
    let username = Zeroizing::new(username);
    let password = Zeroizing::new(password);
    tokio::task::spawn_blocking(move || {
        SystemAutoTypeProvider
            .type_sequence(username.as_str(), password.as_str(), submit)
            .map_err(FrbError::from)
    })
    .await
    .map_err(|err| FrbError::Internal {
        message: format!("Auto-Type task failed: {err}"),
    })?
}

/// Non-`Drop` FRB v2 wire view for exported vault payloads with `Zeroize` and redacted `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct ExportVaultResultFfi {
    pub format: String,
    pub data: String,
}

impl Zeroize for ExportVaultResultFfi {
    fn zeroize(&mut self) {
        self.data.zeroize();
    }
}

impl fmt::Debug for ExportVaultResultFfi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportVaultResultFfi")
            .field("format", &self.format)
            .field("data", &"[REDACTED]")
            .finish()
    }
}

impl From<ExportVaultResultDto> for ExportVaultResultFfi {
    fn from(dto: ExportVaultResultDto) -> Self {
        Self {
            format: dto.format,
            data: dto.data.as_str().to_string(),
        }
    }
}

/// Exports the unlocked vault after re-verifying the master password locally.
pub async fn export_vault(
    master_password: String,
    format: ExportFormatDto,
    export_password: Option<String>,
) -> Result<ExportVaultResultFfi, FrbError> {
    let master_password = Zeroizing::new(master_password);
    let export_password = export_password.map(Zeroizing::new);
    let res = get_client()
        .await?
        .export_vault(master_password, format, export_password)
        .await?;
    Ok(ExportVaultResultFfi::from(res))
}

/// Exports the unlocked vault after re-verifying the master password and writes it atomically
/// to `destination_path` with `0o600` permissions on Unix (never returning plaintext across FFI).
pub async fn export_vault_to_file(
    master_password: String,
    format: ExportFormatDto,
    export_password: Option<String>,
    destination_path: String,
) -> Result<String, FrbError> {
    let trimmed_dest = destination_path.trim();
    if trimmed_dest.is_empty() {
        return Err(FrbError::InvalidInput {
            message: "destination_path must not be empty".to_string(),
        });
    }
    let master_password = Zeroizing::new(master_password);
    let export_password = export_password.map(Zeroizing::new);
    let dest = PathBuf::from(trimmed_dest);
    get_client()
        .await?
        .export_vault_to_file(master_password, format, export_password, &dest)
        .await
}

/// Changes the authenticated account's master password on the server and locks the session.
pub async fn change_master_password(
    current_password: String,
    new_password: String,
    new_hint: Option<String>,
) -> Result<(), FrbError> {
    let current_password = Zeroizing::new(current_password);
    let new_password = Zeroizing::new(new_password);
    get_client()
        .await?
        .change_master_password(current_password, new_password, new_hint)
        .await
}

/// Permanently deletes the authenticated account and purges local vault storage.
pub async fn delete_account(master_password: String) -> Result<(), FrbError> {
    let master_password = Zeroizing::new(master_password);
    get_client().await?.delete_account(master_password).await
}

/// Toggles verbose debug logging on the backing `fw-agent` daemon.
pub async fn set_debug_mode(enabled: bool) -> Result<DebugLogsDto, FrbError> {
    get_client().await?.set_debug_mode(enabled).await
}

/// Fetches recent non-secret diagnostic log lines from `fw-agent`.
pub async fn get_debug_logs(limit: u32) -> Result<DebugLogsDto, FrbError> {
    get_client().await?.get_debug_logs(limit).await
}

/// Clears the `fw-agent` diagnostic log buffer and truncates its log file.
pub async fn clear_debug_logs() -> Result<DebugLogsDto, FrbError> {
    get_client().await?.clear_debug_logs().await
}

/// Inspects installed browser Native Messaging host manifests (desktop only).
#[frb(sync)]
pub fn get_native_messaging_status() -> Result<NativeMessagingStatusDto, FrbError> {
    crate::nm_host::get_native_messaging_status()
}

/// Installs or updates a browser Native Messaging host manifest via the bundled `fw` binary.
pub async fn install_native_messaging_manifest(
    browser: String,
    extension_id: String,
) -> Result<NativeMessagingStatusDto, FrbError> {
    crate::nm_host::install_native_messaging_manifest(browser, extension_id).await
}

/// Subscribes to asynchronous agent events.
#[frb(ignore)]
pub async fn subscribe_events() -> Result<VaultEventStream, FrbError> {
    get_client().await?.subscribe_events().await
}

/// Streams asynchronous `fw-agent` UI events to Dart via an FRB v2 `StreamSink`.
pub async fn subscribe_events_stream(
    sink: crate::frb_generated::StreamSink<crate::events::VaultUiEvent>,
) -> Result<(), FrbError> {
    let mut stream = get_client().await?.subscribe_events().await?;
    while let Some(event) = stream.next().await {
        if sink.add(event).is_err() {
            break;
        }
    }
    Ok(())
}
