use async_trait::async_trait;
use fw_core::WORDLIST;
use ring::rand::{SecureRandom, SystemRandom};

use crate::dto::{
    BiometricStatusDto, CollectionDto, DebugLogsDto, DownloadedAttachmentDto, ExportFormatDto,
    ExportVaultResultDto, FolderDto, FrbError, LoginApiKeyRequest, LoginPasswordRequest,
    NewVaultItemDto, OrganizationDto, PasskeyAssertionRequestDto, PasskeyAssertionResponseDto,
    PasskeyCreateRequestDto, PasskeyCreateResponseDto, PassphraseGenOptionsDto,
    PasswordGenOptionsDto, SessionStatusDto, SshAgentStatusDto, TotpCodeDto, UnlockRequest,
    UploadAttachmentRequest, UsernameGenOptionsDto, VaultItemDto, VaultItemSummaryDto,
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
    /// Unlocks locally with biometrics without blocking on online network reconnect.
    ///
    /// Defaults to [`Self::unlock_with_biometrics`] for mock/test clients.
    async fn unlock_with_biometrics_fast(
        &self,
        account_id: &str,
    ) -> Result<SessionStatusDto, FrbError> {
        self.unlock_with_biometrics(account_id).await
    }
    async fn lock(&self) -> Result<(), FrbError>;
    async fn shutdown_agent(&self) -> Result<(), FrbError>;
    async fn sync(&self) -> Result<(), FrbError>;
    async fn list_items(&self) -> Result<Vec<VaultItemSummaryDto>, FrbError>;
    async fn search_items(&self, query: &str) -> Result<Vec<VaultItemSummaryDto>, FrbError>;
    async fn match_uris(&self, url: &str) -> Result<Vec<VaultItemSummaryDto>, FrbError>;
    async fn record_item_use(&self, id: &str, used_at_ms: Option<i64>) -> Result<i64, FrbError>;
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
        until_lock: bool,
    ) -> Result<(), FrbError>;
    async fn set_auto_lock_timeout(&self, idle_timeout_secs: u64) -> Result<(), FrbError>;
    async fn respond_passkey_uv(
        &self,
        request_id: &str,
        approved: bool,
        uv_verified: bool,
        master_password: Option<zeroize::Zeroizing<String>>,
    ) -> Result<(), FrbError>;
    async fn export_vault(
        &self,
        master_password: zeroize::Zeroizing<String>,
        format: ExportFormatDto,
        export_password: Option<zeroize::Zeroizing<String>>,
    ) -> Result<ExportVaultResultDto, FrbError>;
    async fn export_vault_to_file(
        &self,
        master_password: zeroize::Zeroizing<String>,
        format: ExportFormatDto,
        export_password: Option<zeroize::Zeroizing<String>>,
        destination_path: &std::path::Path,
    ) -> Result<String, FrbError>;
    async fn change_master_password(
        &self,
        current_password: zeroize::Zeroizing<String>,
        new_password: zeroize::Zeroizing<String>,
        new_hint: Option<String>,
    ) -> Result<(), FrbError>;
    async fn delete_account(
        &self,
        master_password: zeroize::Zeroizing<String>,
    ) -> Result<(), FrbError>;
    async fn set_debug_mode(&self, enabled: bool) -> Result<DebugLogsDto, FrbError>;
    async fn get_debug_logs(&self, limit: u32) -> Result<DebugLogsDto, FrbError>;
    async fn clear_debug_logs(&self) -> Result<DebugLogsDto, FrbError>;
    async fn subscribe_events(&self) -> Result<VaultEventStream, FrbError>;
}

pub(crate) async fn write_export_atomic_0600(
    destination_path: std::path::PathBuf,
    data: zeroize::Zeroizing<String>,
) -> Result<(), FrbError> {
    tokio::task::spawn_blocking(move || {
        write_export_atomic_0600_sync(&destination_path, data.as_bytes())
    })
    .await
    .map_err(|err| FrbError::Internal {
        message: format!("vault export file write task failed: {err}"),
    })?
}

pub(crate) fn write_export_atomic_0600_sync(
    destination_path: &std::path::Path,
    data: &[u8],
) -> Result<(), FrbError> {
    fw_storage::write_atomic_0600(destination_path, data).map_err(|err| {
        if err.kind() == std::io::ErrorKind::InvalidInput {
            FrbError::InvalidInput {
                message: err.to_string(),
            }
        } else {
            FrbError::Internal {
                message: format!("failed to write export file: {err}"),
            }
        }
    })
}

const MAX_PASSPHRASE_WORDS: usize = 64;

fn random_index(rng: &SystemRandom, upper: usize) -> Result<usize, FrbError> {
    if upper == 0 {
        return Err(FrbError::InvalidInput {
            message: "random upper bound must be > 0".to_string(),
        });
    }
    let upper_u64 = upper as u64;
    let zone = u64::MAX - (u64::MAX % upper_u64);
    let mut buf = [0u8; 8];
    loop {
        rng.fill(&mut buf)
            .map_err(|_| FrbError::PlatformUnavailable {
                message: "OS CSPRNG unavailable".to_string(),
            })?;
        let val = u64::from_le_bytes(buf);
        if val < zone {
            return Ok((val % upper_u64) as usize);
        }
    }
}

pub(crate) fn generate_passphrase_local(
    opts: &PassphraseGenOptionsDto,
) -> Result<String, FrbError> {
    if opts.num_words > MAX_PASSPHRASE_WORDS {
        return Err(FrbError::InvalidInput {
            message: format!("num_words must be <= {MAX_PASSPHRASE_WORDS}"),
        });
    }
    let rng = SystemRandom::new();
    let count = opts.num_words.max(1);
    let mut words = Vec::with_capacity(count);
    for _ in 0..count {
        let idx = random_index(&rng, WORDLIST.len())?;
        let word = WORDLIST[idx];
        if opts.capitalize {
            let mut chars = word.chars();
            let mut cap = String::with_capacity(word.len());
            if let Some(first) = chars.next() {
                cap.push(first.to_ascii_uppercase());
                cap.push_str(chars.as_str());
            }
            words.push(cap);
        } else {
            words.push(word.to_string());
        }
    }
    if opts.include_number {
        let idx = random_index(&rng, words.len())?;
        let digit = random_index(&rng, 10)? as u32;
        words[idx].push(char::from_digit(digit, 10).expect("0..10 is a valid digit"));
    }
    Ok(words.join(&opts.separator))
}

pub(crate) fn generate_username_local(opts: &UsernameGenOptionsDto) -> Result<String, FrbError> {
    const ALPH: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let rng = SystemRandom::new();
    match opts {
        UsernameGenOptionsDto::PlusAddressedEmail { base_email } => {
            let mut tag = String::with_capacity(8);
            for _ in 0..8 {
                let idx = random_index(&rng, ALPH.len())?;
                tag.push(ALPH[idx] as char);
            }
            match base_email.trim().split_once('@') {
                Some((local, domain)) if !local.is_empty() && !domain.is_empty() => {
                    Ok(format!("{local}+{tag}@{domain}"))
                }
                _ => Ok(format!("{tag}@example.com")),
            }
        }
        UsernameGenOptionsDto::CatchAllEmail { domain } => {
            let word = WORDLIST[random_index(&rng, WORDLIST.len())?];
            let suffix = random_index(&rng, 10_000)?;
            Ok(format!("{word}{suffix}@{}", domain.trim()))
        }
        UsernameGenOptionsDto::RandomWord { include_number } => {
            let mut word = WORDLIST[random_index(&rng, WORDLIST.len())?].to_string();
            if *include_number {
                word.push_str(&format!("{:04}", random_index(&rng, 10_000)?));
            }
            Ok(word)
        }
    }
}
