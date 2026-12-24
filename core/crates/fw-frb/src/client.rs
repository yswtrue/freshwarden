use async_trait::async_trait;

use crate::dto::{
    BiometricStatusDto, CollectionDto, DownloadedAttachmentDto, FolderDto, FrbError,
    LoginApiKeyRequest, LoginPasswordRequest, NewVaultItemDto, OrganizationDto,
    PasskeyAssertionRequestDto, PasskeyAssertionResponseDto, PasskeyCreateRequestDto,
    PasskeyCreateResponseDto, PassphraseGenOptionsDto, PasswordGenOptionsDto, SessionStatusDto,
    SshAgentStatusDto, TotpCodeDto, UnlockRequest, UploadAttachmentRequest, UsernameGenOptionsDto,
    VaultItemDto, VaultItemSummaryDto,
};
use crate::events::VaultEventStream;

/// Transport-agnostic async contract between the Flutter desktop shell and FreshWarden core.
#[async_trait]
pub trait CoreClient: Send + Sync {
    async fn status(&self) -> Result<SessionStatusDto, FrbError>;
    async fn login_password(&self, req: LoginPasswordRequest)
        -> Result<SessionStatusDto, FrbError>;
    async fn login_api_key(&self, req: LoginApiKeyRequest) -> Result<SessionStatusDto, FrbError>;
    async fn logout(&self) -> Result<(), FrbError>;
    async fn unlock(&self, req: UnlockRequest) -> Result<SessionStatusDto, FrbError>;
    /// Unlocks using a user-opted-in `SecretStore` envelope.
    ///
    /// **Security contract:** Callers must gate this call behind genuine OS biometric
    /// verification (`LocalAuthentication` / Windows Hello / software-gated `fprintd`/Polkit).
    async fn unlock_with_biometrics(&self, account_id: &str) -> Result<SessionStatusDto, FrbError>;
    async fn lock(&self) -> Result<(), FrbError>;
    async fn sync(&self) -> Result<(), FrbError>;
    async fn list_items(&self) -> Result<Vec<VaultItemSummaryDto>, FrbError>;
    async fn search_items(&self, query: &str) -> Result<Vec<VaultItemSummaryDto>, FrbError>;
    async fn match_uris(&self, url: &str) -> Result<Vec<VaultItemSummaryDto>, FrbError>;
    async fn get_item(&self, id: &str) -> Result<VaultItemDto, FrbError>;
    async fn create_item(&self, item: NewVaultItemDto) -> Result<VaultItemDto, FrbError>;
    async fn update_item(&self, id: &str, item: VaultItemDto) -> Result<VaultItemDto, FrbError>;
    async fn move_item_to_org(
        &self,
        id: &str,
        org_id: &str,
        collection_ids: Vec<String>,
        confirm_v1_downgrade: bool,
    ) -> Result<VaultItemDto, FrbError>;
    async fn trash_item(&self, id: &str) -> Result<(), FrbError>;
    async fn restore_item(&self, id: &str) -> Result<VaultItemDto, FrbError>;
    async fn delete_item(&self, id: &str) -> Result<(), FrbError>;
    async fn list_folders(&self) -> Result<Vec<FolderDto>, FrbError>;
    async fn create_folder(&self, name: &str) -> Result<FolderDto, FrbError>;
    async fn update_folder(&self, id: &str, name: &str) -> Result<FolderDto, FrbError>;
    async fn delete_folder(&self, id: &str) -> Result<(), FrbError>;
    async fn list_collections(&self) -> Result<Vec<CollectionDto>, FrbError>;
    async fn list_organizations(&self) -> Result<Vec<OrganizationDto>, FrbError>;
    async fn upload_attachment(
        &self,
        req: UploadAttachmentRequest,
    ) -> Result<VaultItemDto, FrbError>;
    async fn download_attachment(
        &self,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<DownloadedAttachmentDto, FrbError>;
    async fn biometric_status(&self) -> Result<BiometricStatusDto, FrbError>;
    async fn set_biometric_unlock(&self, enabled: bool) -> Result<BiometricStatusDto, FrbError>;
    async fn compute_totp(&self, secret_or_uri: &str) -> Result<TotpCodeDto, FrbError>;
    async fn generate_password(&self, opts: PasswordGenOptionsDto) -> Result<String, FrbError>;
    async fn generate_passphrase(&self, opts: PassphraseGenOptionsDto) -> Result<String, FrbError>;
    async fn generate_username(&self, opts: UsernameGenOptionsDto) -> Result<String, FrbError>;
    async fn passkey_create(
        &self,
        req: PasskeyCreateRequestDto,
    ) -> Result<PasskeyCreateResponseDto, FrbError>;
    async fn passkey_assert(
        &self,
        req: PasskeyAssertionRequestDto,
    ) -> Result<PasskeyAssertionResponseDto, FrbError>;
    async fn ssh_agent_status(&self) -> Result<SshAgentStatusDto, FrbError>;
    async fn respond_ssh_approval(
        &self,
        request_id: &str,
        approved: bool,
        grace_seconds: u64,
    ) -> Result<(), FrbError>;
    async fn respond_passkey_uv(
        &self,
        request_id: &str,
        approved: bool,
        uv_verified: bool,
    ) -> Result<(), FrbError>;
    async fn subscribe_events(&self) -> Result<VaultEventStream, FrbError>;
}
