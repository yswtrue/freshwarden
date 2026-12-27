//! In-process [`CoreClient`] implementation backed directly by [`VaultCore`].
//!
//! Designed for Android and iOS mobile hosts where no standalone `fw-agent` daemon runs.
//! Holds `Arc<Mutex<VaultCore>>`, emits [`VaultUiEvent`] notifications over a broadcast
//! channel, and runs a background idle-lock watcher that zeroizes in-memory keys and
//! emits [`VaultUiEvent::Locked`] automatically when the idle timeout expires.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use fw_api::{BitwardenApiClient, ServerEndpoints, TwoFactorProvider, TwoFactorSubmission};
use fw_core::{
    AttachmentMeta, BankAccountData, CardData, CipherType, Clock, CollectionSummary, CoreError,
    CustomField, DriversLicenseData, ExportFormat, Fido2Credential, FolderItem, IdentityData,
    LoginData, LoginUri, NewVaultItem, OrganizationSummary, PasskeyAssertionRequest,
    PasskeyAssertionResponse, PasskeyCreateRequest, PasskeyCreateResponse, PassportData,
    PasswordGenOptions, SecureNoteData, SshKeyData, SystemClock, TotpCode, UriMatchType, VaultCore,
    VaultItem, VaultItemData, VaultItemSummary,
};
use fw_crypto::{DefaultCryptoEngine, EncryptionProfile, SignatureStatus};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use fw_storage::OsSecretStore;
#[cfg(any(target_os = "android", target_os = "ios"))]
use fw_storage::StorageError;
use fw_storage::{AccountId, SecretStore, VaultStore};
use tokio::sync::{broadcast, mpsc, watch, Mutex};
use zeroize::Zeroizing;

use crate::client::{
    generate_passphrase_local, generate_username_local, write_export_atomic_0600, CoreClient,
};
use crate::dto::{
    AttachmentMetaDto, BankAccountDataDto, BiometricStatusDto, CardDataDto, CipherTypeDto,
    CollectionDto, CustomFieldDto, DebugLogsDto, DownloadedAttachmentDto, DriversLicenseDataDto,
    EncryptionProfileDto, ExportFormatDto, ExportVaultResultDto, Fido2CredentialDto, FolderDto,
    FrbError, IdentityDataDto, LoginApiKeyRequest, LoginDataDto, LoginPasswordRequest, LoginUriDto,
    NewVaultItemDto, OrganizationDto, PasskeyAssertionRequestDto, PasskeyAssertionResponseDto,
    PasskeyCreateRequestDto, PasskeyCreateResponseDto, PassphraseGenOptionsDto, PassportDataDto,
    PasswordGenOptionsDto, SecureNoteDataDto, SessionStatusDto, SignatureStatusDto,
    SshAgentStatusDto, SshKeyDataDto, TotpCodeDto, TwoFactorSubmissionDto, UnlockRequest,
    UploadAttachmentRequest, UriMatchTypeDto, UsernameGenOptionsDto, VaultItemDataDto,
    VaultItemDto, VaultItemSummaryDto,
};
use crate::events::{VaultEventStream, VaultUiEvent};

const EVENT_BUFFER_CAPACITY: usize = 128;
const MAX_ATTACHMENT_BYTES: usize = 10 * 1024 * 1024;
const DEFAULT_IDLE_CHECK_INTERVAL: Duration = Duration::from_secs(1);
const EMBEDDED_PROTOCOL_VERSION: u32 = 0;
const MAX_EMBEDDED_DEBUG_LOG_ENTRIES: usize = 500;
const MAX_EMBEDDED_DEBUG_LOG_LINE_LEN: usize = 512;

const MOBILE_SSH_UNAVAILABLE_NOTICE: &str = "SSH Agent is not available on mobile platforms.";

static MOBILE_SECRET_STORE: OnceLock<RwLock<Option<Arc<dyn SecretStore>>>> = OnceLock::new();

/// Registers a host-provided [`SecretStore`] (such as `fw_storage::CallbackSecretStore`)
/// for [`EmbeddedCoreClient::open_default`] on Android and iOS.
pub fn register_mobile_secret_store(store: Arc<dyn SecretStore>) {
    let slot = MOBILE_SECRET_STORE.get_or_init(|| RwLock::new(None));
    if let Ok(mut guard) = slot.write() {
        *guard = Some(store);
    }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
struct UnavailableSecretStore;

#[cfg(any(target_os = "android", target_os = "ios"))]
impl SecretStore for UnavailableSecretStore {
    fn set_secret(
        &self,
        _account_id: &AccountId,
        _key: &str,
        _value: &[u8],
    ) -> Result<(), StorageError> {
        Err(StorageError::SecretStore(
            "mobile SecretStore callback is not registered".to_string(),
        ))
    }

    fn get_secret(
        &self,
        _account_id: &AccountId,
        _key: &str,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        Err(StorageError::SecretStore(
            "mobile SecretStore callback is not registered".to_string(),
        ))
    }

    fn delete_secret(&self, _account_id: &AccountId, _key: &str) -> Result<(), StorageError> {
        Err(StorageError::SecretStore(
            "mobile SecretStore callback is not registered".to_string(),
        ))
    }
}

fn default_secret_store() -> Arc<dyn SecretStore> {
    if let Some(slot) = MOBILE_SECRET_STORE.get() {
        if let Ok(guard) = slot.read() {
            if let Some(store) = guard.as_ref() {
                return Arc::clone(store);
            }
        }
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        Arc::new(OsSecretStore::new("freshwarden"))
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        Arc::new(UnavailableSecretStore)
    }
}

/// Configuration for [`EmbeddedCoreClient`].
#[derive(Debug, Clone)]
pub struct EmbeddedCoreConfig {
    pub db_path: PathBuf,
    pub server_url: Option<String>,
    pub custom_ca_pem: Option<String>,
    pub idle_timeout_secs: u64,
    pub idle_check_interval: Duration,
    pub device_id: String,
    pub device_name: String,
}

impl EmbeddedCoreConfig {
    /// Creates a config with sensible mobile defaults.
    pub fn new(db_path: PathBuf, server_url: Option<String>, idle_timeout_secs: u64) -> Self {
        Self {
            db_path,
            server_url,
            custom_ca_pem: None,
            idle_timeout_secs,
            idle_check_interval: DEFAULT_IDLE_CHECK_INTERVAL,
            device_id: "freshwarden-mobile".to_string(),
            device_name: "FreshWarden Mobile".to_string(),
        }
    }
}

#[derive(Default)]
struct EmbeddedDebugLogState {
    debug_mode: bool,
    entries: VecDeque<String>,
}

impl EmbeddedDebugLogState {
    fn push(&mut self, msg: &str) {
        let sanitized = redact_debug_log_line(msg);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let line = format!("[{ts}] {sanitized}");
        if self.entries.len() >= MAX_EMBEDDED_DEBUG_LOG_ENTRIES {
            self.entries.pop_front();
        }
        self.entries.push_back(line);
    }
}

fn redact_debug_log_line(input: &str) -> String {
    let mut out = input.replace(['\r', '\n'], " ");
    for marker in [
        "password=",
        "secret=",
        "token=",
        "authorization:",
        "bearer ",
        "otpauth://",
        "otpauth-migration://",
    ] {
        let lower = out.to_ascii_lowercase();
        if let Some(idx) = lower.find(marker) {
            let prefix = &out[..idx + marker.len()];
            out = format!("{prefix}[REDACTED]");
        }
    }
    if out.len() > MAX_EMBEDDED_DEBUG_LOG_LINE_LEN {
        let mut end = MAX_EMBEDDED_DEBUG_LOG_LINE_LEN;
        while !out.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        out.truncate(end);
        out.push_str("...");
    }
    out
}

/// In-process [`CoreClient`] driving [`VaultCore`] directly without an IPC daemon.
pub struct EmbeddedCoreClient {
    core: Arc<Mutex<VaultCore>>,
    events_tx: broadcast::Sender<VaultUiEvent>,
    shutdown_tx: std::sync::Mutex<Option<watch::Sender<bool>>>,
    idle_check_interval: Duration,
    meta_store: Option<std::sync::Mutex<VaultStore>>,
    last_sync_utc: std::sync::Mutex<Option<i64>>,
    debug_logs: std::sync::Mutex<EmbeddedDebugLogState>,
}

impl EmbeddedCoreClient {
    /// Opens an [`EmbeddedCoreClient`] using platform-default [`SecretStore`] and [`SystemClock`].
    pub fn open_default(
        db_path: PathBuf,
        server_url: Option<String>,
        idle_timeout_secs: u64,
    ) -> Result<Self, FrbError> {
        let config = EmbeddedCoreConfig::new(db_path, server_url, idle_timeout_secs);
        Self::open(config, default_secret_store(), Arc::new(SystemClock))
    }

    /// Opens an [`EmbeddedCoreClient`] with explicit [`SecretStore`] and [`Clock`] dependencies.
    pub fn open(
        config: EmbeddedCoreConfig,
        secrets: Arc<dyn SecretStore>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, FrbError> {
        let store = VaultStore::open(&config.db_path).map_err(|err| FrbError::Internal {
            message: format!("failed to open vault store: {err}"),
        })?;
        let meta_store = VaultStore::open(&config.db_path)
            .ok()
            .map(std::sync::Mutex::new);
        let api = BitwardenApiClient::new(
            ServerEndpoints::official_us(),
            config.device_id,
            config.device_name,
        )
        .map_err(|err| FrbError::Internal {
            message: format!("failed to initialize API client: {err}"),
        })?;
        let mut core = VaultCore::new(
            Arc::new(DefaultCryptoEngine),
            store,
            secrets,
            api,
            clock,
            config.idle_timeout_secs,
        );
        if config.server_url.is_some() || config.custom_ca_pem.is_some() {
            let url = config.server_url.as_deref().unwrap_or("");
            core.configure_server(url, config.custom_ca_pem.as_deref())
                .map_err(FrbError::from)?;
        }
        let mut client = Self::from_core(Arc::new(Mutex::new(core)), config.idle_check_interval);
        client.meta_store = meta_store;
        Ok(client)
    }

    /// Wraps an existing `Arc<Mutex<VaultCore>>` and starts the background idle-lock watcher.
    pub fn from_core(core: Arc<Mutex<VaultCore>>, idle_check_interval: Duration) -> Self {
        let (events_tx, _) = broadcast::channel(EVENT_BUFFER_CAPACITY);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        spawn_idle_watcher(
            Arc::clone(&core),
            events_tx.clone(),
            idle_check_interval,
            shutdown_rx,
        );
        Self {
            core,
            events_tx,
            shutdown_tx: std::sync::Mutex::new(Some(shutdown_tx)),
            idle_check_interval,
            meta_store: None,
            last_sync_utc: std::sync::Mutex::new(None),
            debug_logs: std::sync::Mutex::new(EmbeddedDebugLogState::default()),
        }
    }

    fn ensure_idle_watcher(&self) {
        let Ok(mut slot) = self.shutdown_tx.lock() else {
            return;
        };
        if slot.is_some() {
            return;
        }
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        spawn_idle_watcher(
            Arc::clone(&self.core),
            self.events_tx.clone(),
            self.idle_check_interval,
            shutdown_rx,
        );
        *slot = Some(shutdown_tx);
    }

    fn record_debug_event(&self, message: &str) {
        if let Ok(mut logs) = self.debug_logs.lock() {
            if logs.debug_mode {
                logs.push(message);
            }
        }
    }

    fn set_last_sync_now(&self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        if let Ok(mut slot) = self.last_sync_utc.lock() {
            *slot = Some(now);
        }
    }

    fn clear_last_sync(&self) {
        if let Ok(mut slot) = self.last_sync_utc.lock() {
            *slot = None;
        }
    }

    fn status_snapshot(&self, guard: &VaultCore) -> SessionStatusDto {
        let summary = guard.active_account_profile_summary();
        let (account_id, email, server_url) = match summary {
            Some((id, mail, url)) => (Some(id), Some(mail), Some(url)),
            None => (guard.active_account_id().map(|id| id.0), None, None),
        };
        let mut encryption_profile: Option<EncryptionProfileDto> = None;
        let mut last_sync_utc: Option<i64> = None;

        if let (Some(ref store_mutex), Some(ref acct_id)) = (&self.meta_store, &account_id) {
            if let Ok(store) = store_mutex.lock() {
                if let Ok(Some(profile)) = store.get_account_profile(&AccountId(acct_id.clone())) {
                    encryption_profile = parse_profile_hint_dto(&profile.encryption_profile_hint);
                    last_sync_utc = profile.last_sync_utc;
                }
            }
        }
        if last_sync_utc.is_none() && account_id.is_some() {
            if let Ok(slot) = self.last_sync_utc.lock() {
                last_sync_utc = *slot;
            }
        }
        if encryption_profile.is_none() && guard.is_unlocked() {
            if let Ok(items) = guard.list_items() {
                if let Some(personal) = items.iter().find(|item| item.organization_id.is_none()) {
                    encryption_profile = Some(profile_to_dto(personal.profile.clone()));
                } else if let Some(first) = items.first() {
                    encryption_profile = Some(profile_to_dto(first.profile.clone()));
                }
            }
        }

        SessionStatusDto {
            unlocked: guard.is_unlocked(),
            online: guard.is_online(),
            protocol_version: EMBEDDED_PROTOCOL_VERSION,
            account_id,
            email,
            server_url,
            encryption_profile,
            last_sync_utc,
        }
    }

    fn emit_if_locked(&self, newly_locked: bool) {
        if newly_locked {
            self.record_debug_event("vault auto-locked after idle timeout");
            let _ = self.events_tx.send(VaultUiEvent::Locked);
        }
    }

    async fn read_with_idle_check<T, F>(&self, f: F) -> Result<T, FrbError>
    where
        F: FnOnce(&VaultCore) -> Result<T, CoreError>,
    {
        let (result, newly_locked) = {
            let mut guard = self.core.lock().await;
            let newly_locked = guard.check_idle_timeout();
            (f(&guard).map_err(FrbError::from), newly_locked)
        };
        self.emit_if_locked(newly_locked);
        result
    }
}

impl Drop for EmbeddedCoreClient {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.shutdown_tx.lock() {
            if let Some(tx) = slot.take() {
                let _ = tx.send(true);
            }
        }
    }
}

fn parse_profile_hint_dto(hint: &str) -> Option<EncryptionProfileDto> {
    let trimmed = hint.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("v1") {
        Some(EncryptionProfileDto::V1)
    } else if trimmed.eq_ignore_ascii_case("v2") {
        Some(EncryptionProfileDto::V2)
    } else {
        Some(EncryptionProfileDto::Unknown {
            tag: trimmed.to_string(),
        })
    }
}

fn spawn_idle_watcher(
    core: Arc<Mutex<VaultCore>>,
    events_tx: broadcast::Sender<VaultUiEvent>,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let interval = interval.max(Duration::from_millis(10));
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                if *shutdown_rx.borrow_and_update() {
                    break;
                }
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = ticker.tick() => {
                        let newly_locked = {
                            let mut guard = core.lock().await;
                            guard.check_idle_timeout()
                        };
                        if newly_locked {
                            let _ = events_tx.send(VaultUiEvent::Locked);
                        }
                    }
                }
            }
        });
    }
}

#[async_trait]
impl CoreClient for EmbeddedCoreClient {
    async fn status(&self) -> Result<SessionStatusDto, FrbError> {
        let (snapshot, newly_locked) = {
            let mut guard = self.core.lock().await;
            let newly_locked = guard.check_idle_timeout();
            (self.status_snapshot(&guard), newly_locked)
        };
        if newly_locked {
            self.record_debug_event("vault auto-locked on status check");
            let _ = self.events_tx.send(VaultUiEvent::Locked);
        }
        Ok(snapshot)
    }

    async fn login_password(
        &self,
        req: LoginPasswordRequest,
    ) -> Result<SessionStatusDto, FrbError> {
        let tf = req
            .two_factor
            .as_ref()
            .map(two_factor_from_dto)
            .transpose()?;
        let (locked_on_switch, result, snapshot) = {
            let mut guard = self.core.lock().await;
            let locked_on_switch = guard
                .configure_server(&req.server_url, req.custom_ca_pem.as_deref())
                .map_err(FrbError::from)?;
            let res = guard
                .login_password(
                    &req.email,
                    req.password.as_str(),
                    tf,
                    req.new_device_otp.as_ref().map(|s| s.as_str()),
                )
                .await;
            if res.is_ok() {
                self.set_last_sync_now();
            }
            (locked_on_switch, res, self.status_snapshot(&guard))
        };
        if locked_on_switch {
            let _ = self.events_tx.send(VaultUiEvent::Locked);
        }
        result.map_err(FrbError::from)?;
        self.ensure_idle_watcher();
        self.record_debug_event("password login completed");
        let _ = self.events_tx.send(VaultUiEvent::Unlocked);
        Ok(snapshot)
    }

    async fn login_api_key(&self, req: LoginApiKeyRequest) -> Result<SessionStatusDto, FrbError> {
        let (locked_on_switch, was_unlocked, result, snapshot) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let locked_on_switch = guard
                .configure_server(&req.server_url, req.custom_ca_pem.as_deref())
                .map_err(FrbError::from)?;
            let res = guard
                .login_api_key(&req.client_id, req.client_secret.as_str())
                .await;
            (
                locked_on_switch,
                was_unlocked,
                res,
                self.status_snapshot(&guard),
            )
        };
        if locked_on_switch {
            let _ = self.events_tx.send(VaultUiEvent::Locked);
        }
        result.map_err(FrbError::from)?;
        if was_unlocked && !locked_on_switch {
            let _ = self.events_tx.send(VaultUiEvent::Locked);
        }
        self.record_debug_event("API key login completed (vault remains locked)");
        Ok(snapshot)
    }

    async fn logout(&self) -> Result<(), FrbError> {
        {
            let mut guard = self.core.lock().await;
            guard.logout();
        }
        self.clear_last_sync();
        self.record_debug_event("logged out");
        let _ = self.events_tx.send(VaultUiEvent::Locked);
        Ok(())
    }

    async fn unlock(&self, req: UnlockRequest) -> Result<SessionStatusDto, FrbError> {
        let (result, snapshot) = {
            let mut guard = self.core.lock().await;
            let res = guard
                .unlock_with_password_and_reconnect(
                    &AccountId(req.account_id),
                    req.password.as_str(),
                )
                .await;
            (res, self.status_snapshot(&guard))
        };
        result.map_err(FrbError::from)?;
        self.ensure_idle_watcher();
        self.record_debug_event("unlocked with password");
        let _ = self.events_tx.send(VaultUiEvent::Unlocked);
        Ok(snapshot)
    }

    async fn unlock_with_biometrics(&self, account_id: &str) -> Result<SessionStatusDto, FrbError> {
        let (result, snapshot) = {
            let mut guard = self.core.lock().await;
            let res = guard
                .unlock_with_biometrics_and_reconnect(&AccountId(account_id.to_string()))
                .await;
            (res, self.status_snapshot(&guard))
        };
        result.map_err(FrbError::from)?;
        self.ensure_idle_watcher();
        self.record_debug_event("unlocked with biometrics");
        let _ = self.events_tx.send(VaultUiEvent::Unlocked);
        Ok(snapshot)
    }

    async fn lock(&self) -> Result<(), FrbError> {
        {
            let mut guard = self.core.lock().await;
            guard.lock();
        }
        self.record_debug_event("vault locked");
        let _ = self.events_tx.send(VaultUiEvent::Locked);
        Ok(())
    }

    async fn shutdown_agent(&self) -> Result<(), FrbError> {
        {
            let mut guard = self.core.lock().await;
            guard.lock();
        }
        self.record_debug_event("embedded core shutdown");
        let _ = self.events_tx.send(VaultUiEvent::Locked);
        if let Ok(mut slot) = self.shutdown_tx.lock() {
            if let Some(tx) = slot.take() {
                let _ = tx.send(true);
            }
        }
        Ok(())
    }

    async fn sync(&self) -> Result<(), FrbError> {
        let (result, newly_locked) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let res = guard.sync().await;
            (res, was_unlocked && !guard.is_unlocked())
        };
        self.emit_if_locked(newly_locked);
        result.map_err(FrbError::from)?;
        self.set_last_sync_now();
        self.record_debug_event("vault sync completed");
        let _ = self.events_tx.send(VaultUiEvent::SyncCompleted);
        Ok(())
    }

    async fn list_items(&self) -> Result<Vec<VaultItemSummaryDto>, FrbError> {
        self.read_with_idle_check(|guard| {
            Ok(guard
                .list_items()?
                .into_iter()
                .map(summary_to_dto)
                .collect())
        })
        .await
    }

    async fn search_items(&self, query: &str) -> Result<Vec<VaultItemSummaryDto>, FrbError> {
        self.read_with_idle_check(|guard| {
            Ok(guard
                .search_items(query)?
                .into_iter()
                .map(summary_to_dto)
                .collect())
        })
        .await
    }

    async fn match_uris(&self, url: &str) -> Result<Vec<VaultItemSummaryDto>, FrbError> {
        self.read_with_idle_check(|guard| {
            Ok(guard
                .match_uris(url)?
                .into_iter()
                .map(summary_to_dto)
                .collect())
        })
        .await
    }

    async fn record_item_use(&self, id: &str, used_at_ms: Option<i64>) -> Result<i64, FrbError> {
        let (result, newly_locked) = {
            let mut guard = self.core.lock().await;
            let newly_locked = guard.check_idle_timeout();
            if newly_locked {
                (Err(CoreError::Locked), true)
            } else {
                (guard.record_item_use(id, used_at_ms), false)
            }
        };
        self.emit_if_locked(newly_locked);
        let last_used_utc = result.map_err(FrbError::from)?;
        let _ = self.events_tx.send(VaultUiEvent::ItemUsed {
            id: id.to_string(),
            last_used_utc,
        });
        Ok(last_used_utc)
    }

    async fn get_item(&self, id: &str) -> Result<VaultItemDto, FrbError> {
        self.read_with_idle_check(|guard| Ok(item_to_dto(guard.get_item(id)?)))
            .await
    }

    async fn create_item(&self, item: NewVaultItemDto) -> Result<VaultItemDto, FrbError> {
        let core_item = new_item_from_dto(&item);
        let (result, newly_locked) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let res = guard.create_item(core_item).await;
            (res, was_unlocked && !guard.is_unlocked())
        };
        self.emit_if_locked(newly_locked);
        result.map(item_to_dto).map_err(FrbError::from)
    }

    async fn update_item(&self, id: &str, item: VaultItemDto) -> Result<VaultItemDto, FrbError> {
        let core_item = item_from_dto(&item);
        let (result, newly_locked) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let res = guard.update_item(id, core_item).await;
            (res, was_unlocked && !guard.is_unlocked())
        };
        self.emit_if_locked(newly_locked);
        result.map(item_to_dto).map_err(FrbError::from)
    }

    async fn move_item_to_org(
        &self,
        id: &str,
        org_id: &str,
        collection_ids: Vec<String>,
        confirm_v1_downgrade: bool,
    ) -> Result<VaultItemDto, FrbError> {
        let (result, newly_locked) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let res = guard
                .move_item_to_org(id, org_id, collection_ids, confirm_v1_downgrade)
                .await;
            (res, was_unlocked && !guard.is_unlocked())
        };
        self.emit_if_locked(newly_locked);
        result.map(item_to_dto).map_err(FrbError::from)
    }

    async fn trash_item(&self, id: &str) -> Result<(), FrbError> {
        let (result, newly_locked) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let res = guard.trash_item(id).await;
            (res, was_unlocked && !guard.is_unlocked())
        };
        self.emit_if_locked(newly_locked);
        result.map_err(FrbError::from)
    }

    async fn restore_item(&self, id: &str) -> Result<VaultItemDto, FrbError> {
        let (result, newly_locked) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let res = guard.restore_item(id).await;
            (res, was_unlocked && !guard.is_unlocked())
        };
        self.emit_if_locked(newly_locked);
        result.map(item_to_dto).map_err(FrbError::from)
    }

    async fn delete_item(&self, id: &str) -> Result<(), FrbError> {
        let (result, newly_locked) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let res = guard.delete_item(id).await;
            (res, was_unlocked && !guard.is_unlocked())
        };
        self.emit_if_locked(newly_locked);
        result.map_err(FrbError::from)
    }

    async fn list_folders(&self) -> Result<Vec<FolderDto>, FrbError> {
        self.read_with_idle_check(|guard| {
            Ok(guard
                .list_folders()?
                .into_iter()
                .map(folder_to_dto)
                .collect())
        })
        .await
    }

    async fn create_folder(&self, name: &str) -> Result<FolderDto, FrbError> {
        let (result, newly_locked) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let res = guard.create_folder(name).await;
            (res, was_unlocked && !guard.is_unlocked())
        };
        self.emit_if_locked(newly_locked);
        result.map(folder_to_dto).map_err(FrbError::from)
    }

    async fn update_folder(&self, id: &str, name: &str) -> Result<FolderDto, FrbError> {
        let (result, newly_locked) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let res = guard.update_folder(id, name).await;
            (res, was_unlocked && !guard.is_unlocked())
        };
        self.emit_if_locked(newly_locked);
        result.map(folder_to_dto).map_err(FrbError::from)
    }

    async fn delete_folder(&self, id: &str) -> Result<(), FrbError> {
        let (result, newly_locked) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let res = guard.delete_folder(id).await;
            (res, was_unlocked && !guard.is_unlocked())
        };
        self.emit_if_locked(newly_locked);
        result.map_err(FrbError::from)
    }

    async fn list_collections(&self) -> Result<Vec<CollectionDto>, FrbError> {
        self.read_with_idle_check(|guard| {
            Ok(guard
                .list_collections()?
                .into_iter()
                .map(collection_to_dto)
                .collect())
        })
        .await
    }

    async fn list_organizations(&self) -> Result<Vec<OrganizationDto>, FrbError> {
        self.read_with_idle_check(|guard| {
            Ok(guard
                .list_organizations()?
                .into_iter()
                .map(org_to_dto)
                .collect())
        })
        .await
    }

    async fn upload_attachment(
        &self,
        req: UploadAttachmentRequest,
    ) -> Result<VaultItemDto, FrbError> {
        if req.bytes.len() > MAX_ATTACHMENT_BYTES {
            return Err(FrbError::InvalidInput {
                message: format!(
                    "attachment exceeds maximum allowed size ({MAX_ATTACHMENT_BYTES} bytes)"
                ),
            });
        }
        let (result, newly_locked) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let res = guard
                .upload_attachment(&req.cipher_id, &req.file_name, req.bytes.as_slice())
                .await;
            (res, was_unlocked && !guard.is_unlocked())
        };
        self.emit_if_locked(newly_locked);
        result.map(item_to_dto).map_err(FrbError::from)
    }

    async fn download_attachment(
        &self,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<DownloadedAttachmentDto, FrbError> {
        let (result, newly_locked) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let res = guard.download_attachment(cipher_id, attachment_id).await;
            (res, was_unlocked && !guard.is_unlocked())
        };
        self.emit_if_locked(newly_locked);
        let bytes = result.map_err(FrbError::from)?;
        if bytes.len() > MAX_ATTACHMENT_BYTES {
            return Err(FrbError::InvalidInput {
                message: format!(
                    "attachment exceeds maximum allowed size ({MAX_ATTACHMENT_BYTES} bytes)"
                ),
            });
        }
        let size = bytes.len();
        Ok(DownloadedAttachmentDto {
            cipher_id: cipher_id.to_string(),
            attachment_id: attachment_id.to_string(),
            bytes,
            size,
        })
    }

    async fn biometric_status(&self) -> Result<BiometricStatusDto, FrbError> {
        let guard = self.core.lock().await;
        let status = guard.biometric_status();
        Ok(BiometricStatusDto {
            available: status.available,
            enabled_by_user: status.enabled_by_user,
            account_id: status.account_id,
        })
    }

    async fn set_biometric_unlock(&self, enabled: bool) -> Result<BiometricStatusDto, FrbError> {
        let (result, newly_locked) = {
            let mut guard = self.core.lock().await;
            let newly_locked = guard.check_idle_timeout();
            if newly_locked {
                (Err(CoreError::Locked), true)
            } else {
                (guard.set_biometric_unlock(enabled), false)
            }
        };
        self.emit_if_locked(newly_locked);
        let status = result.map_err(FrbError::from)?;
        Ok(BiometricStatusDto {
            available: status.available,
            enabled_by_user: status.enabled_by_user,
            account_id: status.account_id,
        })
    }

    async fn compute_totp(&self, secret_or_uri: &str) -> Result<TotpCodeDto, FrbError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.read_with_idle_check(|guard| {
            let mut totp: TotpCode = guard.compute_totp(secret_or_uri, now)?;
            Ok(TotpCodeDto {
                code: Zeroizing::new(std::mem::take(&mut totp.code)),
                period: totp.period,
                remaining_secs: totp.remaining_secs,
            })
        })
        .await
    }

    async fn generate_password(&self, opts: PasswordGenOptionsDto) -> Result<String, FrbError> {
        let guard = self.core.lock().await;
        let core_opts = PasswordGenOptions {
            length: opts.length,
            uppercase: opts.uppercase,
            lowercase: opts.lowercase,
            numbers: opts.numbers,
            special: opts.special,
            min_numbers: opts.min_numbers,
            min_special: opts.min_special,
            avoid_ambiguous: opts.avoid_ambiguous,
        };
        Ok(guard.generate_password(&core_opts))
    }

    async fn generate_passphrase(&self, opts: PassphraseGenOptionsDto) -> Result<String, FrbError> {
        generate_passphrase_local(&opts)
    }

    async fn generate_username(&self, opts: UsernameGenOptionsDto) -> Result<String, FrbError> {
        generate_username_local(&opts)
    }

    async fn passkey_create(
        &self,
        req: PasskeyCreateRequestDto,
    ) -> Result<PasskeyCreateResponseDto, FrbError> {
        let core_req = PasskeyCreateRequest {
            rp_id: req.rp_id,
            rp_name: req.rp_name,
            user_id: decode_b64url(&req.user_id, "user_id")?,
            user_name: req.user_name,
            user_display_name: req.user_display_name,
            challenge: decode_b64url(&req.challenge, "challenge")?,
            origin: req.origin,
            cipher_id: req.cipher_id,
            uv_verified: false,
            exclude_credential_ids: Vec::new(),
        };
        let (result, newly_locked) = {
            let mut guard = self.core.lock().await;
            let newly_locked = guard.check_idle_timeout();
            if newly_locked {
                (Err(CoreError::Locked), true)
            } else {
                (guard.passkey_create(core_req), false)
            }
        };
        if newly_locked {
            let _ = self.events_tx.send(VaultUiEvent::Locked);
        }
        let resp = result.map_err(FrbError::from)?;
        Ok(passkey_create_to_dto(&resp))
    }

    async fn passkey_assert(
        &self,
        req: PasskeyAssertionRequestDto,
    ) -> Result<PasskeyAssertionResponseDto, FrbError> {
        let core_req = PasskeyAssertionRequest {
            rp_id: req.rp_id,
            challenge: decode_b64url(&req.challenge, "challenge")?,
            origin: req.origin,
            credential_id: req.credential_id,
            uv_verified: false,
            allow_credential_ids: Vec::new(),
        };
        let (result, newly_locked) = {
            let mut guard = self.core.lock().await;
            let newly_locked = guard.check_idle_timeout();
            if newly_locked {
                (Err(CoreError::Locked), true)
            } else {
                (guard.passkey_get_assertion_with_usage(core_req), false)
            }
        };
        if newly_locked {
            let _ = self.events_tx.send(VaultUiEvent::Locked);
        }
        let (resp, used) = result.map_err(FrbError::from)?;
        if let Some((used_id, last_used_utc)) = used {
            let _ = self.events_tx.send(VaultUiEvent::ItemUsed {
                id: used_id,
                last_used_utc,
            });
        }
        Ok(passkey_assertion_to_dto(&resp))
    }

    async fn ssh_agent_status(&self) -> Result<SshAgentStatusDto, FrbError> {
        Ok(SshAgentStatusDto {
            running: false,
            socket_path: None,
            using_fallback: false,
            key_count: 0,
            notice: Some(MOBILE_SSH_UNAVAILABLE_NOTICE.to_string()),
        })
    }

    async fn respond_ssh_approval(
        &self,
        _request_id: &str,
        _approved: bool,
        _grace_seconds: u64,
        _until_lock: bool,
    ) -> Result<(), FrbError> {
        Err(FrbError::PlatformUnavailable {
            message: MOBILE_SSH_UNAVAILABLE_NOTICE.to_string(),
        })
    }

    async fn set_auto_lock_timeout(&self, idle_timeout_secs: u64) -> Result<(), FrbError> {
        let newly_locked = {
            let mut guard = self.core.lock().await;
            let newly_locked = guard.check_idle_timeout();
            guard.set_idle_timeout_secs(idle_timeout_secs);
            newly_locked
        };
        self.emit_if_locked(newly_locked);
        Ok(())
    }

    async fn respond_passkey_uv(
        &self,
        _request_id: &str,
        _approved: bool,
        _uv_verified: bool,
        _master_password: Option<Zeroizing<String>>,
    ) -> Result<(), FrbError> {
        Err(FrbError::PlatformUnavailable {
            message: "No pending IPC passkey UV request in embedded mode.".to_string(),
        })
    }

    async fn export_vault(
        &self,
        master_password: Zeroizing<String>,
        format: ExportFormatDto,
        export_password: Option<Zeroizing<String>>,
    ) -> Result<ExportVaultResultDto, FrbError> {
        let core_fmt = match format {
            ExportFormatDto::Json => ExportFormat::Json,
            ExportFormatDto::Csv => ExportFormat::Csv,
            ExportFormatDto::EncryptedJson => ExportFormat::EncryptedJson,
        };
        let (result, newly_locked) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let idle_locked = guard.check_idle_timeout();
            if idle_locked {
                (Err(CoreError::Locked), true)
            } else {
                let res = guard.export_vault(
                    master_password.as_str(),
                    core_fmt,
                    export_password.as_deref().map(String::as_str),
                );
                (res, was_unlocked && !guard.is_unlocked())
            }
        };
        self.emit_if_locked(newly_locked);
        let data = result.map_err(FrbError::from)?;
        self.record_debug_event(&format!("exported vault ({})", core_fmt.as_str()));
        Ok(ExportVaultResultDto {
            format: core_fmt.as_str().to_string(),
            data,
        })
    }

    async fn export_vault_to_file(
        &self,
        master_password: Zeroizing<String>,
        format: ExportFormatDto,
        export_password: Option<Zeroizing<String>>,
        destination_path: &std::path::Path,
    ) -> Result<String, FrbError> {
        if destination_path.as_os_str().is_empty() {
            return Err(FrbError::InvalidInput {
                message: "destination_path must not be empty".to_string(),
            });
        }
        let exported = self
            .export_vault(master_password, format, export_password)
            .await?;
        write_export_atomic_0600(destination_path.to_path_buf(), exported.data).await?;
        Ok(exported.format)
    }

    async fn change_master_password(
        &self,
        current_password: Zeroizing<String>,
        new_password: Zeroizing<String>,
        new_hint: Option<String>,
    ) -> Result<(), FrbError> {
        let (res, newly_locked) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let idle_locked = guard.check_idle_timeout();
            if idle_locked {
                (Err(CoreError::Locked), true)
            } else {
                let r = guard
                    .change_master_password(
                        current_password.as_str(),
                        new_password.as_str(),
                        new_hint.as_deref(),
                    )
                    .await;
                (r, was_unlocked && !guard.is_unlocked())
            }
        };
        if res.is_ok() || newly_locked {
            self.record_debug_event("master password changed or idle-locked");
            let _ = self.events_tx.send(VaultUiEvent::Locked);
        }
        res.map_err(FrbError::from)?;
        Ok(())
    }

    async fn delete_account(&self, master_password: Zeroizing<String>) -> Result<(), FrbError> {
        let (res, newly_locked) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let idle_locked = guard.check_idle_timeout();
            if idle_locked {
                (Err(CoreError::Locked), true)
            } else {
                let r = guard.delete_account(master_password.as_str()).await;
                (r, was_unlocked && !guard.is_unlocked())
            }
        };
        if res.is_ok() {
            self.clear_last_sync();
        }
        if res.is_ok() || newly_locked {
            self.record_debug_event("account deleted or idle-locked");
            let _ = self.events_tx.send(VaultUiEvent::Locked);
        }
        res.map_err(FrbError::from)?;
        Ok(())
    }

    async fn set_debug_mode(&self, enabled: bool) -> Result<DebugLogsDto, FrbError> {
        let mut logs = self.debug_logs.lock().map_err(|_| FrbError::Internal {
            message: "debug log lock poisoned".to_string(),
        })?;
        logs.debug_mode = enabled;
        logs.push(&format!("embedded debug mode set to {enabled}"));
        let entries: Vec<String> = logs
            .entries
            .iter()
            .rev()
            .take(200)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        Ok(DebugLogsDto {
            debug_mode: logs.debug_mode,
            log_file_path: None,
            entries,
        })
    }

    async fn get_debug_logs(&self, limit: u32) -> Result<DebugLogsDto, FrbError> {
        let logs = self.debug_logs.lock().map_err(|_| FrbError::Internal {
            message: "debug log lock poisoned".to_string(),
        })?;
        let count = (limit as usize).min(MAX_EMBEDDED_DEBUG_LOG_ENTRIES);
        let entries: Vec<String> = logs
            .entries
            .iter()
            .rev()
            .take(count)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        Ok(DebugLogsDto {
            debug_mode: logs.debug_mode,
            log_file_path: None,
            entries,
        })
    }

    async fn clear_debug_logs(&self) -> Result<DebugLogsDto, FrbError> {
        let mut logs = self.debug_logs.lock().map_err(|_| FrbError::Internal {
            message: "debug log lock poisoned".to_string(),
        })?;
        logs.entries.clear();
        Ok(DebugLogsDto {
            debug_mode: logs.debug_mode,
            log_file_path: None,
            entries: Vec::new(),
        })
    }

    async fn subscribe_events(&self) -> Result<VaultEventStream, FrbError> {
        let mut rx = self.events_tx.subscribe();
        let (tx, mpsc_rx) = mpsc::channel(EVENT_BUFFER_CAPACITY);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tx.closed() => return,
                    received = rx.recv() => match received {
                        Ok(ev) => {
                            if tx.send(ev).await.is_err() {
                                return;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => {
                            let _ = tx.send(VaultUiEvent::Disconnected).await;
                            return;
                        }
                    }
                }
            }
        });

        Ok(VaultEventStream::new(mpsc_rx))
    }
}

fn decode_b64url(input: &str, field: &str) -> Result<Vec<u8>, FrbError> {
    URL_SAFE_NO_PAD
        .decode(input.as_bytes())
        .map_err(|_| FrbError::InvalidInput {
            message: format!("invalid base64url in `{field}`"),
        })
}

fn two_factor_from_dto(dto: &TwoFactorSubmissionDto) -> Result<TwoFactorSubmission, FrbError> {
    let provider =
        TwoFactorProvider::from_u8(dto.provider).ok_or_else(|| FrbError::InvalidInput {
            message: format!("unsupported two-factor provider code: {}", dto.provider),
        })?;
    if dto.token.trim().is_empty() {
        return Err(FrbError::InvalidInput {
            message: "two-factor token cannot be empty".to_string(),
        });
    }
    Ok(TwoFactorSubmission {
        provider,
        token: dto.token.as_str().to_string(),
        remember: dto.remember,
    })
}

fn profile_to_dto(profile: EncryptionProfile) -> EncryptionProfileDto {
    match profile {
        EncryptionProfile::V1 => EncryptionProfileDto::V1,
        EncryptionProfile::V2 => EncryptionProfileDto::V2,
        EncryptionProfile::Unknown(tag) => EncryptionProfileDto::Unknown { tag },
    }
}

fn profile_from_dto(profile: &EncryptionProfileDto) -> EncryptionProfile {
    match profile {
        EncryptionProfileDto::V1 => EncryptionProfile::V1,
        EncryptionProfileDto::V2 => EncryptionProfile::V2,
        EncryptionProfileDto::Unknown { tag } => EncryptionProfile::Unknown(tag.clone()),
    }
}

fn signature_to_dto(sig: SignatureStatus) -> SignatureStatusDto {
    match sig {
        SignatureStatus::Verified => SignatureStatusDto::Verified,
        SignatureStatus::Missing => SignatureStatusDto::Missing,
        SignatureStatus::Invalid(reason) => SignatureStatusDto::Invalid { reason },
    }
}

fn signature_from_dto(sig: &SignatureStatusDto) -> SignatureStatus {
    match sig {
        SignatureStatusDto::Verified => SignatureStatus::Verified,
        SignatureStatusDto::Missing => SignatureStatus::Missing,
        SignatureStatusDto::Invalid { reason } => SignatureStatus::Invalid(reason.clone()),
    }
}

fn cipher_type_to_dto(kind: CipherType) -> CipherTypeDto {
    match kind {
        CipherType::Login => CipherTypeDto::Login,
        CipherType::SecureNote => CipherTypeDto::SecureNote,
        CipherType::Card => CipherTypeDto::Card,
        CipherType::Identity => CipherTypeDto::Identity,
        CipherType::SshKey => CipherTypeDto::SshKey,
        CipherType::BankAccount => CipherTypeDto::BankAccount,
        CipherType::DriversLicense => CipherTypeDto::DriversLicense,
        CipherType::Passport => CipherTypeDto::Passport,
    }
}

fn uri_match_to_dto(m: UriMatchType) -> UriMatchTypeDto {
    match m {
        UriMatchType::BaseDomain => UriMatchTypeDto::BaseDomain,
        UriMatchType::Host => UriMatchTypeDto::Host,
        UriMatchType::StartsWith => UriMatchTypeDto::StartsWith,
        UriMatchType::Exact => UriMatchTypeDto::Exact,
        UriMatchType::Regex => UriMatchTypeDto::Regex,
        UriMatchType::Never => UriMatchTypeDto::Never,
    }
}

fn uri_match_from_dto(m: UriMatchTypeDto) -> UriMatchType {
    match m {
        UriMatchTypeDto::BaseDomain => UriMatchType::BaseDomain,
        UriMatchTypeDto::Host => UriMatchType::Host,
        UriMatchTypeDto::StartsWith => UriMatchType::StartsWith,
        UriMatchTypeDto::Exact => UriMatchType::Exact,
        UriMatchTypeDto::Regex => UriMatchType::Regex,
        UriMatchTypeDto::Never => UriMatchType::Never,
    }
}

fn summary_to_dto(s: VaultItemSummary) -> VaultItemSummaryDto {
    VaultItemSummaryDto {
        id: s.id,
        cipher_type: cipher_type_to_dto(s.cipher_type),
        name: s.name,
        subtitle: s.subtitle,
        uris: s.uris,
        folder_id: s.folder_id,
        organization_id: s.organization_id,
        collection_ids: s.collection_ids,
        favorite: s.favorite,
        revision_date: s.revision_date,
        deleted_date: s.deleted_date,
        last_used_utc: s.last_used_utc,
        has_totp: s.has_totp,
        has_passkey: s.has_passkey,
        profile: profile_to_dto(s.profile),
        signature: signature_to_dto(s.signature),
    }
}

fn folder_to_dto(f: FolderItem) -> FolderDto {
    FolderDto {
        id: f.id,
        name: f.name,
        revision_date: f.revision_date,
    }
}

fn collection_to_dto(c: CollectionSummary) -> CollectionDto {
    CollectionDto {
        id: c.id,
        organization_id: c.organization_id,
        name: c.name,
        read_only: c.read_only,
        hide_passwords: c.hide_passwords,
        manage: c.manage,
    }
}

fn org_to_dto(o: OrganizationSummary) -> OrganizationDto {
    OrganizationDto {
        id: o.id,
        name: o.name,
        profile: profile_to_dto(o.profile),
        enabled: o.enabled,
    }
}

fn custom_field_to_dto(f: &CustomField) -> CustomFieldDto {
    CustomFieldDto {
        field_type: f.field_type,
        name: f.name.clone(),
        value: f.value.clone(),
        linked_id: f.linked_id,
    }
}

fn custom_field_from_dto(f: &CustomFieldDto) -> CustomField {
    CustomField {
        field_type: f.field_type,
        name: f.name.clone(),
        value: f.value.clone(),
        linked_id: f.linked_id,
    }
}

fn attachment_to_dto(a: &AttachmentMeta) -> AttachmentMetaDto {
    AttachmentMetaDto {
        id: a.id.clone(),
        file_name: a.file_name.clone(),
        size: a.size,
        key: a.key.clone(),
        profile: profile_to_dto(a.profile.clone()),
    }
}

fn attachment_from_dto(a: &AttachmentMetaDto) -> AttachmentMeta {
    AttachmentMeta {
        id: a.id.clone(),
        file_name: a.file_name.clone(),
        size: a.size,
        key: a.key.clone(),
        profile: profile_from_dto(&a.profile),
    }
}

fn data_to_dto(data: &VaultItemData) -> VaultItemDataDto {
    match data {
        VaultItemData::Login(login) => VaultItemDataDto::Login(LoginDataDto {
            username: login.username.clone(),
            password: login.password.clone(),
            totp: login.totp.clone(),
            uris: login
                .uris
                .iter()
                .map(|u| LoginUriDto {
                    uri: u.uri.clone(),
                    match_type: u.match_type.map(uri_match_to_dto),
                })
                .collect(),
            fido2_credentials: login
                .fido2_credentials
                .iter()
                .map(|c| Fido2CredentialDto {
                    credential_id: c.credential_id.clone(),
                    key_type: c.key_type.clone(),
                    key_algorithm: c.key_algorithm.clone(),
                    key_curve: c.key_curve.clone(),
                    key_value: c.key_value.clone(),
                    rp_id: c.rp_id.clone(),
                    rp_name: c.rp_name.clone(),
                    user_handle: c.user_handle.clone(),
                    user_name: c.user_name.clone(),
                    user_display_name: c.user_display_name.clone(),
                    counter: c.counter,
                    discoverable: c.discoverable,
                    creation_date: c.creation_date.clone(),
                })
                .collect(),
        }),
        VaultItemData::SecureNote(note) => VaultItemDataDto::SecureNote(SecureNoteDataDto {
            note_type: note.note_type,
        }),
        VaultItemData::Card(card) => VaultItemDataDto::Card(CardDataDto {
            cardholder_name: card.cardholder_name.clone(),
            brand: card.brand.clone(),
            number: card.number.clone(),
            exp_month: card.exp_month.clone(),
            exp_year: card.exp_year.clone(),
            code: card.code.clone(),
        }),
        VaultItemData::Identity(id) => VaultItemDataDto::Identity(IdentityDataDto {
            title: id.title.clone(),
            first_name: id.first_name.clone(),
            middle_name: id.middle_name.clone(),
            last_name: id.last_name.clone(),
            address1: id.address1.clone(),
            address2: id.address2.clone(),
            address3: id.address3.clone(),
            city: id.city.clone(),
            state: id.state.clone(),
            postal_code: id.postal_code.clone(),
            country: id.country.clone(),
            company: id.company.clone(),
            email: id.email.clone(),
            phone: id.phone.clone(),
            ssn: id.ssn.clone(),
            username: id.username.clone(),
            passport_number: id.passport_number.clone(),
            license_number: id.license_number.clone(),
        }),
        VaultItemData::SshKey(ssh) => VaultItemDataDto::SshKey(SshKeyDataDto {
            private_key: ssh.private_key.clone(),
            public_key: ssh.public_key.clone(),
            key_fingerprint: ssh.key_fingerprint.clone(),
        }),
        VaultItemData::BankAccount(bank) => VaultItemDataDto::BankAccount(BankAccountDataDto {
            bank_name: bank.bank_name.clone(),
            name_on_account: bank.name_on_account.clone(),
            account_type: bank.account_type.clone(),
            account_number: bank.account_number.clone(),
            routing_number: bank.routing_number.clone(),
            branch_number: bank.branch_number.clone(),
            pin: bank.pin.clone(),
            swift_code: bank.swift_code.clone(),
            iban: bank.iban.clone(),
            bank_contact_phone: bank.bank_contact_phone.clone(),
        }),
        VaultItemData::DriversLicense(dl) => {
            VaultItemDataDto::DriversLicense(DriversLicenseDataDto {
                first_name: dl.first_name.clone(),
                middle_name: dl.middle_name.clone(),
                last_name: dl.last_name.clone(),
                date_of_birth: dl.date_of_birth.clone(),
                license_number: dl.license_number.clone(),
                issuing_country: dl.issuing_country.clone(),
                issuing_state: dl.issuing_state.clone(),
                issue_date: dl.issue_date.clone(),
                expiration_date: dl.expiration_date.clone(),
                issuing_authority: dl.issuing_authority.clone(),
                license_class: dl.license_class.clone(),
            })
        }
        VaultItemData::Passport(passport) => VaultItemDataDto::Passport(PassportDataDto {
            surname: passport.surname.clone(),
            given_name: passport.given_name.clone(),
            date_of_birth: passport.date_of_birth.clone(),
            sex: passport.sex.clone(),
            birth_place: passport.birth_place.clone(),
            nationality: passport.nationality.clone(),
            issuing_country: passport.issuing_country.clone(),
            passport_number: passport.passport_number.clone(),
            passport_type: passport.passport_type.clone(),
            national_identification_number: passport.national_identification_number.clone(),
            issuing_authority: passport.issuing_authority.clone(),
            issue_date: passport.issue_date.clone(),
            expiration_date: passport.expiration_date.clone(),
        }),
    }
}

fn data_from_dto(data: &VaultItemDataDto) -> VaultItemData {
    match data {
        VaultItemDataDto::Login(login) => VaultItemData::Login(LoginData {
            username: login.username.clone(),
            password: login.password.clone(),
            totp: login.totp.clone(),
            uris: login
                .uris
                .iter()
                .map(|u| LoginUri {
                    uri: u.uri.clone(),
                    match_type: u.match_type.map(uri_match_from_dto),
                })
                .collect(),
            fido2_credentials: login
                .fido2_credentials
                .iter()
                .map(|c| Fido2Credential {
                    credential_id: c.credential_id.clone(),
                    key_type: c.key_type.clone(),
                    key_algorithm: c.key_algorithm.clone(),
                    key_curve: c.key_curve.clone(),
                    key_value: c.key_value.clone(),
                    rp_id: c.rp_id.clone(),
                    rp_name: c.rp_name.clone(),
                    user_handle: c.user_handle.clone(),
                    user_name: c.user_name.clone(),
                    user_display_name: c.user_display_name.clone(),
                    counter: c.counter,
                    discoverable: c.discoverable,
                    creation_date: c.creation_date.clone(),
                })
                .collect(),
        }),
        VaultItemDataDto::SecureNote(note) => VaultItemData::SecureNote(SecureNoteData {
            note_type: note.note_type,
        }),
        VaultItemDataDto::Card(card) => VaultItemData::Card(CardData {
            cardholder_name: card.cardholder_name.clone(),
            brand: card.brand.clone(),
            number: card.number.clone(),
            exp_month: card.exp_month.clone(),
            exp_year: card.exp_year.clone(),
            code: card.code.clone(),
        }),
        VaultItemDataDto::Identity(id) => VaultItemData::Identity(Box::new(IdentityData {
            title: id.title.clone(),
            first_name: id.first_name.clone(),
            middle_name: id.middle_name.clone(),
            last_name: id.last_name.clone(),
            address1: id.address1.clone(),
            address2: id.address2.clone(),
            address3: id.address3.clone(),
            city: id.city.clone(),
            state: id.state.clone(),
            postal_code: id.postal_code.clone(),
            country: id.country.clone(),
            company: id.company.clone(),
            email: id.email.clone(),
            phone: id.phone.clone(),
            ssn: id.ssn.clone(),
            username: id.username.clone(),
            passport_number: id.passport_number.clone(),
            license_number: id.license_number.clone(),
        })),
        VaultItemDataDto::SshKey(ssh) => VaultItemData::SshKey(SshKeyData {
            private_key: ssh.private_key.clone(),
            public_key: ssh.public_key.clone(),
            key_fingerprint: ssh.key_fingerprint.clone(),
        }),
        VaultItemDataDto::BankAccount(bank) => {
            VaultItemData::BankAccount(Box::new(BankAccountData {
                bank_name: bank.bank_name.clone(),
                name_on_account: bank.name_on_account.clone(),
                account_type: bank.account_type.clone(),
                account_number: bank.account_number.clone(),
                routing_number: bank.routing_number.clone(),
                branch_number: bank.branch_number.clone(),
                pin: bank.pin.clone(),
                swift_code: bank.swift_code.clone(),
                iban: bank.iban.clone(),
                bank_contact_phone: bank.bank_contact_phone.clone(),
            }))
        }
        VaultItemDataDto::DriversLicense(dl) => {
            VaultItemData::DriversLicense(Box::new(DriversLicenseData {
                first_name: dl.first_name.clone(),
                middle_name: dl.middle_name.clone(),
                last_name: dl.last_name.clone(),
                date_of_birth: dl.date_of_birth.clone(),
                license_number: dl.license_number.clone(),
                issuing_country: dl.issuing_country.clone(),
                issuing_state: dl.issuing_state.clone(),
                issue_date: dl.issue_date.clone(),
                expiration_date: dl.expiration_date.clone(),
                issuing_authority: dl.issuing_authority.clone(),
                license_class: dl.license_class.clone(),
            }))
        }
        VaultItemDataDto::Passport(passport) => VaultItemData::Passport(Box::new(PassportData {
            surname: passport.surname.clone(),
            given_name: passport.given_name.clone(),
            date_of_birth: passport.date_of_birth.clone(),
            sex: passport.sex.clone(),
            birth_place: passport.birth_place.clone(),
            nationality: passport.nationality.clone(),
            issuing_country: passport.issuing_country.clone(),
            passport_number: passport.passport_number.clone(),
            passport_type: passport.passport_type.clone(),
            national_identification_number: passport.national_identification_number.clone(),
            issuing_authority: passport.issuing_authority.clone(),
            issue_date: passport.issue_date.clone(),
            expiration_date: passport.expiration_date.clone(),
        })),
    }
}

fn item_to_dto(item: VaultItem) -> VaultItemDto {
    VaultItemDto {
        id: item.id.clone(),
        name: item.name.clone(),
        notes: item.notes.clone(),
        folder_id: item.folder_id.clone(),
        organization_id: item.organization_id.clone(),
        collection_ids: item.collection_ids.clone(),
        favorite: item.favorite,
        reprompt: item.reprompt,
        revision_date: item.revision_date.clone(),
        deleted_date: item.deleted_date.clone(),
        fields: item.fields.iter().map(custom_field_to_dto).collect(),
        attachments: item.attachments.iter().map(attachment_to_dto).collect(),
        data: data_to_dto(&item.data),
        profile: profile_to_dto(item.profile.clone()),
        signature: signature_to_dto(item.signature.clone()),
    }
}

fn new_item_from_dto(item: &NewVaultItemDto) -> NewVaultItem {
    NewVaultItem {
        name: item.name.clone(),
        notes: item.notes.clone(),
        folder_id: item.folder_id.clone(),
        organization_id: item.organization_id.clone(),
        collection_ids: item.collection_ids.clone(),
        favorite: item.favorite,
        reprompt: item.reprompt,
        fields: item.fields.iter().map(custom_field_from_dto).collect(),
        data: data_from_dto(&item.data),
    }
}

fn item_from_dto(item: &VaultItemDto) -> VaultItem {
    VaultItem {
        id: item.id.clone(),
        name: item.name.clone(),
        notes: item.notes.clone(),
        folder_id: item.folder_id.clone(),
        organization_id: item.organization_id.clone(),
        collection_ids: item.collection_ids.clone(),
        favorite: item.favorite,
        reprompt: item.reprompt,
        revision_date: item.revision_date.clone(),
        deleted_date: item.deleted_date.clone(),
        fields: item.fields.iter().map(custom_field_from_dto).collect(),
        attachments: item.attachments.iter().map(attachment_from_dto).collect(),
        data: data_from_dto(&item.data),
        profile: profile_from_dto(&item.profile),
        signature: signature_from_dto(&item.signature),
    }
}

fn passkey_create_to_dto(resp: &PasskeyCreateResponse) -> PasskeyCreateResponseDto {
    // Intentionally omit `credential.key_value` (PKCS#8 private key).
    PasskeyCreateResponseDto {
        credential_id: resp.credential_id.clone(),
        rp_id: resp.credential.rp_id.clone(),
        rp_name: resp.credential.rp_name.clone(),
        user_handle: resp.credential.user_handle.clone(),
        user_name: resp.credential.user_name.clone(),
        user_display_name: resp.credential.user_display_name.clone(),
        counter: resp.credential.counter,
        discoverable: resp.credential.discoverable,
        creation_date: resp.credential.creation_date.clone(),
        public_key_sec1: URL_SAFE_NO_PAD.encode(&resp.public_key_sec1),
        public_key_cose: URL_SAFE_NO_PAD.encode(&resp.public_key_cose),
        authenticator_data: URL_SAFE_NO_PAD.encode(&resp.authenticator_data),
        attestation_object: URL_SAFE_NO_PAD.encode(&resp.attestation_object),
        client_data_json: URL_SAFE_NO_PAD.encode(&resp.client_data_json),
    }
}

fn passkey_assertion_to_dto(resp: &PasskeyAssertionResponse) -> PasskeyAssertionResponseDto {
    PasskeyAssertionResponseDto {
        credential_id: resp.credential_id.clone(),
        user_handle: URL_SAFE_NO_PAD.encode(&resp.user_handle),
        authenticator_data: URL_SAFE_NO_PAD.encode(&resp.authenticator_data),
        client_data_json: URL_SAFE_NO_PAD.encode(&resp.client_data_json),
        signature: URL_SAFE_NO_PAD.encode(&resp.signature),
        public_key_sec1: URL_SAFE_NO_PAD.encode(&resp.public_key_sec1),
    }
}
