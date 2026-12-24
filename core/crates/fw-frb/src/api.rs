//! Concise top-level `flutter_rust_bridge` v2 API surface.
//!
//! Functions in this module accept and return plain FRB-friendly types (wrapping secrets
//! immediately in `Zeroizing<String>` internally) so `flutter_rust_bridge_codegen` can generate
//! bindings cleanly without foreign `zeroize::Zeroizing` type mappings.

use std::fmt;
use std::sync::{Arc, OnceLock};

use flutter_rust_bridge::frb;
use tokio::sync::RwLock;
use zeroize::{Zeroize, Zeroizing};

use crate::client::CoreClient;
use crate::desktop_agent::{
    generate_passphrase_local, generate_username_local, DesktopAgentClient,
};
use crate::dto::{
    BiometricStatusDto, CollectionDto, FolderDto, FrbError, LoginApiKeyRequest,
    LoginPasswordRequest, NewVaultItemDto, OrganizationDto, OtpAlgorithmDto, OtpAuthSpecDto,
    PasskeyAssertionRequestDto, PasskeyAssertionResponseDto, PasskeyCreateRequestDto,
    PasskeyCreateResponseDto, PassphraseGenOptionsDto, PasswordGenOptionsDto, SessionStatusDto,
    TotpCodeDto, TwoFactorSubmissionDto, UnlockRequest, UploadAttachmentRequest,
    UsernameGenOptionsDto, VaultItemDto, VaultItemSummaryDto,
};
use crate::events::VaultEventStream;

static AGENT_CLIENT: OnceLock<RwLock<Option<Arc<DesktopAgentClient>>>> = OnceLock::new();

fn client_slot() -> &'static RwLock<Option<Arc<DesktopAgentClient>>> {
    AGENT_CLIENT.get_or_init(|| RwLock::new(None))
}

async fn get_client() -> Result<Arc<DesktopAgentClient>, FrbError> {
    {
        let guard = client_slot().read().await;
        if let Some(client) = guard.as_ref() {
            return Ok(Arc::clone(client));
        }
    }
    let mut guard = client_slot().write().await;
    if let Some(client) = guard.as_ref() {
        return Ok(Arc::clone(client));
    }
    let client = Arc::new(DesktopAgentClient::default_local()?);
    *guard = Some(Arc::clone(&client));
    Ok(client)
}

/// FRB-friendly OTP specification view with `Drop`-time zeroization and redacted `Debug`.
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

impl Drop for OtpAuthSpecFfi {
    fn drop(&mut self) {
        self.zeroize();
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

/// FRB-friendly TOTP code view with `Drop`-time zeroization and redacted `Debug`.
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

impl Drop for TotpCodeFfi {
    fn drop(&mut self) {
        self.zeroize();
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

/// FRB-friendly two-factor verification input with `Drop`-time zeroization and redacted `Debug`.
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

impl Drop for TwoFactorFfi {
    fn drop(&mut self) {
        self.zeroize();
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

/// Initializes or reconfigures the global [`DesktopAgentClient`] used by FRB calls.
pub async fn init_desktop_agent(endpoint: Option<String>) -> Result<(), FrbError> {
    let client = match endpoint {
        Some(path) => DesktopAgentClient::with_endpoint(path),
        None => DesktopAgentClient::default_local()?,
    };
    let mut guard = client_slot().write().await;
    *guard = Some(Arc::new(client));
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
    let two_factor = two_factor.map(|tf| TwoFactorSubmissionDto {
        provider: tf.provider,
        token: Zeroizing::new(tf.token.clone()),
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

/// Unlocks with biometrics. Callers must gate this behind platform biometric verification.
pub async fn unlock_with_biometrics(account_id: String) -> Result<SessionStatusDto, FrbError> {
    get_client()
        .await?
        .unlock_with_biometrics(&account_id)
        .await
}

pub async fn lock_vault() -> Result<(), FrbError> {
    get_client().await?.lock().await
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

pub async fn get_item(id: String) -> Result<VaultItemDto, FrbError> {
    get_client().await?.get_item(&id).await
}

pub async fn create_item(item: NewVaultItemDto) -> Result<VaultItemDto, FrbError> {
    get_client().await?.create_item(item).await
}

pub async fn update_item(id: String, item: VaultItemDto) -> Result<VaultItemDto, FrbError> {
    get_client().await?.update_item(&id, item).await
}

pub async fn move_item_to_org(
    id: String,
    org_id: String,
    collection_ids: Vec<String>,
    confirm_v1_downgrade: bool,
) -> Result<VaultItemDto, FrbError> {
    get_client()
        .await?
        .move_item_to_org(&id, &org_id, collection_ids, confirm_v1_downgrade)
        .await
}

pub async fn trash_item(id: String) -> Result<(), FrbError> {
    get_client().await?.trash_item(&id).await
}

pub async fn restore_item(id: String) -> Result<VaultItemDto, FrbError> {
    get_client().await?.restore_item(&id).await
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
) -> Result<VaultItemDto, FrbError> {
    let bytes = Zeroizing::new(bytes);
    get_client()
        .await?
        .upload_attachment(UploadAttachmentRequest {
            cipher_id,
            file_name,
            bytes,
        })
        .await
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

#[frb(sync)]
pub fn decode_otpauth_qr_png(png_bytes: Vec<u8>) -> Result<OtpAuthSpecFfi, FrbError> {
    let spec = crate::qr::decode_otpauth_qr_png(&png_bytes)?;
    Ok(OtpAuthSpecFfi::from(spec))
}

/// Subscribes to asynchronous agent events.
///
/// Marked `#[frb(ignore)]` until Task 8 runs `flutter_rust_bridge_codegen` and wires this
/// stream into a generated `StreamSink<VaultUiEvent>`.
#[frb(ignore)]
pub async fn subscribe_events() -> Result<VaultEventStream, FrbError> {
    get_client().await?.subscribe_events().await
}
