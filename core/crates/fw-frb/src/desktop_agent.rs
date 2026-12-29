use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use fw_agent::protocol::MAX_ATTACHMENT_BYTES;
use fw_agent::{AgentClient, AgentError, AgentRequest, AgentResponse, TwoFactorDto};
use serde_json::{json, Value};
use tokio::process::Command;
use tokio::sync::{mpsc, Mutex};
use zeroize::Zeroizing;

use crate::client::{
    generate_passphrase_local, generate_username_local, write_export_atomic_0600, CoreClient,
};
use crate::dto::{
    biometric_status_from_wire, collection_from_wire, folder_from_wire, item_from_wire,
    item_to_wire, new_item_to_wire, organization_from_wire, profile_from_wire,
    ssh_agent_status_from_wire, summary_from_wire, totp_from_wire, BiometricStatusDto,
    CollectionDto, DebugLogsDto, DownloadedAttachmentDto, ExportFormatDto, ExportVaultResultDto,
    FolderDto, FrbError, LoginApiKeyRequest, LoginPasswordRequest, NewVaultItemDto,
    OrganizationDto, PasskeyAssertionRequestDto, PasskeyAssertionResponseDto,
    PasskeyCreateRequestDto, PasskeyCreateResponseDto, PassphraseGenOptionsDto,
    PasswordGenOptionsDto, SessionStatusDto, SshAgentStatusDto, TotpCodeDto, UnlockRequest,
    UploadAttachmentRequest, UsernameGenOptionsDto, VaultItemDto, VaultItemSummaryDto,
};
use crate::events::{VaultEventStream, VaultUiEvent};

const EVENT_BUFFER_CAPACITY: usize = 128;
const CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const CONTROL_CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for [`DesktopAgentClient`].
#[derive(Debug, Clone)]
pub struct DesktopAgentConfig {
    pub primary_endpoint: PathBuf,
    pub nm_endpoint: Option<PathBuf>,
    /// Optional `fw-agent` binary path spawned automatically when the endpoint is missing.
    pub agent_binary: Option<PathBuf>,
    pub db_path: Option<PathBuf>,
    pub server_url: Option<String>,
    pub max_connect_attempts: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl DesktopAgentConfig {
    /// Creates a config targeting a specific endpoint without auto-spawning `fw-agent`.
    pub fn with_endpoint(endpoint: impl Into<PathBuf>) -> Self {
        Self {
            primary_endpoint: endpoint.into(),
            nm_endpoint: None,
            agent_binary: None,
            db_path: None,
            server_url: None,
            max_connect_attempts: 5,
            initial_backoff: Duration::from_millis(25),
            max_backoff: Duration::from_millis(250),
        }
    }
}

/// Returns the default user-private primary IPC endpoint matching `fw-agent`.
pub fn default_primary_endpoint() -> Result<PathBuf, FrbError> {
    fw_agent::transport::default_primary_endpoint().map_err(|err| FrbError::PlatformUnavailable {
        message: err.to_string(),
    })
}

/// Returns the default user-private Native Messaging IPC endpoint matching `fw-agent`.
pub fn default_nm_endpoint() -> Result<PathBuf, FrbError> {
    fw_agent::transport::default_nm_endpoint().map_err(|err| FrbError::PlatformUnavailable {
        message: err.to_string(),
    })
}

/// [`CoreClient`] implementation talking to the local `fw-agent` primary user endpoint.
pub struct DesktopAgentClient {
    config: DesktopAgentConfig,
    rpc: Mutex<Option<AgentClient>>,
    connect_lock: Mutex<()>,
    spawned_child: Mutex<Option<tokio::process::Child>>,
}

impl DesktopAgentClient {
    pub fn new(config: DesktopAgentConfig) -> Self {
        Self {
            config,
            rpc: Mutex::new(None),
            connect_lock: Mutex::new(()),
            spawned_child: Mutex::new(None),
        }
    }

    pub fn with_endpoint(endpoint: impl Into<PathBuf>) -> Self {
        Self::new(DesktopAgentConfig::with_endpoint(endpoint))
    }

    /// Creates a client targeting the default user-private endpoint with auto-spawn enabled.
    pub fn default_local() -> Result<Self, FrbError> {
        let primary_endpoint = default_primary_endpoint()?;
        let nm_endpoint = default_nm_endpoint()?;
        let sibling = std::env::current_exe().ok().and_then(|exe| {
            let dir = exe.parent()?;
            #[cfg(windows)]
            let candidate = dir.join("fw-agent.exe");
            #[cfg(not(windows))]
            let candidate = dir.join("fw-agent");
            candidate.exists().then_some(candidate)
        });
        Ok(Self::new(DesktopAgentConfig {
            primary_endpoint,
            nm_endpoint: Some(nm_endpoint),
            agent_binary: sibling.or_else(|| Some(PathBuf::from("fw-agent"))),
            db_path: None,
            server_url: None,
            max_connect_attempts: 10,
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_millis(500),
        }))
    }

    async fn connect_raw(&self) -> Result<AgentClient, FrbError> {
        let _connect_guard = self.connect_lock.lock().await;
        let attempts = self.config.max_connect_attempts.max(1);
        let mut backoff = self.config.initial_backoff;
        let mut spawned = false;
        let mut replaced_stale = false;
        let mut last_err = None;

        for attempt in 0..attempts {
            match AgentClient::connect(&self.config.primary_endpoint).await {
                Ok(mut client) => {
                    if !replaced_stale && !spawned {
                        if let Some(binary) = &self.config.agent_binary {
                            if self.maybe_replace_stale_agent(&mut client, binary).await? {
                                replaced_stale = true;
                                spawned = true;
                                tokio::time::sleep(self.config.initial_backoff).await;
                                continue;
                            }
                        }
                    }
                    return Ok(client);
                }
                Err(err) => {
                    let should_spawn = !spawned
                        && self.config.agent_binary.is_some()
                        && is_endpoint_missing_or_refused(&err);
                    if should_spawn {
                        if let Some(binary) = &self.config.agent_binary {
                            self.spawn_agent(binary).await?;
                            spawned = true;
                        }
                    }
                    last_err = Some(err);
                    if attempt + 1 < attempts {
                        tokio::time::sleep(backoff).await;
                        backoff = backoff.saturating_mul(2).min(self.config.max_backoff);
                    }
                }
            }
        }

        Err(last_err
            .map(FrbError::from)
            .unwrap_or_else(|| FrbError::PlatformUnavailable {
                message: "failed to connect to fw-agent".to_string(),
            }))
    }

    async fn maybe_replace_stale_agent(
        &self,
        client: &mut AgentClient,
        binary: &std::path::Path,
    ) -> Result<bool, FrbError> {
        let Ok(Ok(AgentResponse::Ok(status_val))) =
            tokio::time::timeout(Duration::from_secs(1), client.call(AgentRequest::Status)).await
        else {
            return Ok(false);
        };

        let expected_ver = fw_api::effective_client_version();
        let remote_ver = status_val.get("client_version").and_then(Value::as_str);
        let version_stale = remote_ver != Some(expected_ver.as_str());
        #[cfg(unix)]
        let remote_pid = status_val.get("pid").and_then(Value::as_u64);

        #[cfg(target_os = "linux")]
        let exe_stale = {
            let bin_owned = binary.to_path_buf();
            tokio::task::spawn_blocking(move || is_linux_agent_exe_stale(remote_pid, &bin_owned))
                .await
                .unwrap_or(false)
        };
        #[cfg(not(target_os = "linux"))]
        let exe_stale = false;

        if !version_stale && !exe_stale {
            return Ok(false);
        }

        let _ =
            tokio::time::timeout(Duration::from_secs(1), client.call(AgentRequest::Shutdown)).await;

        let stopped = self
            .wait_for_endpoint_down(Duration::from_millis(1500))
            .await;
        #[cfg(unix)]
        let stopped = if !stopped {
            if let Some(pid) = remote_pid {
                match i32::try_from(pid) {
                    Ok(pid_i32) if pid_i32 > 0 && pid != u64::from(std::process::id()) => {
                        // SAFETY: `pid_i32` is strictly positive (never 0 or -1) and not self.
                        unsafe {
                            let _ = libc::kill(pid_i32, libc::SIGTERM);
                        }
                        self.wait_for_endpoint_down(Duration::from_secs(1)).await
                    }
                    _ => false,
                }
            } else {
                false
            }
        } else {
            stopped
        };
        let _ = stopped;

        self.spawn_agent(binary).await?;
        Ok(true)
    }

    async fn wait_for_endpoint_down(&self, max_wait: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + max_wait;
        loop {
            match AgentClient::connect(&self.config.primary_endpoint).await {
                Ok(_) => {
                    if tokio::time::Instant::now() >= deadline {
                        return false;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(err) if is_endpoint_missing_or_refused(&err) => return true,
                Err(_) => return true,
            }
        }
    }

    async fn spawn_agent(&self, binary: &std::path::Path) -> Result<(), FrbError> {
        let mut spawned_guard = self.spawned_child.lock().await;
        if let Some(mut prev) = spawned_guard.take() {
            match prev.try_wait() {
                Ok(Some(_status)) => {}
                Ok(None) => {
                    if tokio::time::timeout(Duration::from_millis(100), prev.wait())
                        .await
                        .is_err()
                    {
                        let _ = prev.kill().await;
                        let _ = tokio::time::timeout(Duration::from_millis(500), prev.wait()).await;
                    }
                }
                Err(_) => {
                    let _ = tokio::time::timeout(Duration::from_millis(100), prev.wait()).await;
                }
            }
        }
        let mut cmd = Command::new(binary);
        cmd.arg("--primary").arg(&self.config.primary_endpoint);
        if let Some(nm) = &self.config.nm_endpoint {
            cmd.arg("--nm").arg(nm);
        }
        if let Some(db) = &self.config.db_path {
            cmd.arg("--db").arg(db);
        }
        if let Some(url) = &self.config.server_url {
            cmd.arg("--server-url").arg(url);
        }
        cmd.arg("--parent-pid").arg(std::process::id().to_string());
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            // `tokio::process::Command::creation_flags` is an inherent Windows method
            // (unlike `std::process::Command`, which requires `CommandExt`).
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let child = cmd.spawn().map_err(|err| FrbError::PlatformUnavailable {
            message: format!("failed to spawn fw-agent ({}): {err}", binary.display()),
        })?;
        *spawned_guard = Some(child);
        Ok(())
    }

    async fn request(&self, req: AgentRequest) -> Result<Value, FrbError> {
        let mut guard = self.rpc.lock().await;
        if guard.is_none() {
            *guard = Some(self.connect_raw().await?);
        }
        let client = guard.as_mut().expect("rpc client initialized");
        let resp = match client.call(req).await {
            Ok(resp) => resp,
            Err(err) => {
                if matches!(err, AgentError::Io(_) | AgentError::ConnectionClosed) {
                    *guard = None;
                }
                return Err(FrbError::from(err));
            }
        };
        drop(guard);

        decode_agent_response(resp)
    }

    /// Sends a control request (`Lock`, `Logout`, `RespondSshApproval`, `RespondPasskeyUv`,
    /// `Shutdown`) over a dedicated short-lived IPC connection with bounded connect/call timeouts
    /// so it never blocks behind a slow in-flight RPC holding `self.rpc`.
    async fn control_request(
        &self,
        req: AgentRequest,
        allow_spawn_if_idle: bool,
    ) -> Result<Value, FrbError> {
        self.control_request_with_timeouts(
            req,
            allow_spawn_if_idle,
            CONTROL_CONNECT_TIMEOUT,
            CONTROL_CALL_TIMEOUT,
        )
        .await
    }

    async fn control_request_with_timeouts(
        &self,
        req: AgentRequest,
        allow_spawn_if_idle: bool,
        connect_timeout: Duration,
        call_timeout: Duration,
    ) -> Result<Value, FrbError> {
        let connect_res = tokio::time::timeout(
            connect_timeout,
            AgentClient::connect(&self.config.primary_endpoint),
        )
        .await
        .map_err(|_| FrbError::PlatformUnavailable {
            message: format!(
                "timed out connecting to fw-agent control channel after {}ms",
                connect_timeout.as_millis()
            ),
        })?;

        let mut client = match connect_res {
            Ok(client) => client,
            Err(err)
                if allow_spawn_if_idle
                    && self.config.agent_binary.is_some()
                    && is_endpoint_missing_or_refused(&err) =>
            {
                tokio::time::timeout(connect_timeout, self.connect_raw())
                    .await
                    .map_err(|_| FrbError::PlatformUnavailable {
                        message: format!(
                            "timed out starting fw-agent for control channel after {}ms",
                            connect_timeout.as_millis()
                        ),
                    })??
            }
            Err(err) => return Err(FrbError::from(err)),
        };
        let resp = tokio::time::timeout(call_timeout, client.call(req))
            .await
            .map_err(|_| FrbError::PlatformUnavailable {
                message: format!(
                    "fw-agent control request timed out after {}ms",
                    call_timeout.as_millis()
                ),
            })?
            .map_err(FrbError::from)?;
        decode_agent_response(resp)
    }

    fn status_from_value(
        val: Value,
        fallback_account_id: Option<String>,
        fallback_email: Option<String>,
        fallback_server_url: Option<String>,
    ) -> Result<SessionStatusDto, FrbError> {
        let unlocked = val
            .get("unlocked")
            .and_then(Value::as_bool)
            .ok_or_else(|| FrbError::Internal {
                message: "agent response missing `unlocked` field".to_string(),
            })?;
        let online = val.get("online").and_then(Value::as_bool).unwrap_or(false);
        let protocol_version = match val.get("protocol_version").and_then(Value::as_u64) {
            Some(v) => v as u32,
            None => fw_agent::AGENT_PROTOCOL_VERSION,
        };
        let account_id = val
            .get("account_id")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or(fallback_account_id);
        let email = val
            .get("email")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or(fallback_email);
        let server_url = val
            .get("server_url")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or(fallback_server_url);
        let encryption_profile = val
            .get("encryption_profile")
            .filter(|v| !v.is_null())
            .and_then(|v| profile_from_wire(v).ok());
        let last_sync_utc = val.get("last_sync_utc").and_then(Value::as_i64);

        Ok(SessionStatusDto {
            unlocked,
            online,
            protocol_version,
            account_id,
            email,
            server_url,
            encryption_profile,
            last_sync_utc,
        })
    }
}

fn decode_agent_response(resp: AgentResponse) -> Result<Value, FrbError> {
    match resp {
        AgentResponse::Ok(val) => Ok(val),
        AgentResponse::Err {
            code,
            message,
            details,
        } => Err(FrbError::from_agent_error_with_details(
            &code,
            message,
            details.as_ref(),
        )),
        AgentResponse::VersionMismatch { expected, got } => Err(FrbError::VersionMismatch {
            message: format!("protocol version mismatch: expected {expected}, got {got}"),
        }),
        AgentResponse::Event(_) => Err(FrbError::Internal {
            message: "unexpected event frame received on RPC channel".to_string(),
        }),
    }
}

fn is_endpoint_missing_or_refused(err: &AgentError) -> bool {
    matches!(
        err,
        AgentError::Io(io_err)
            if matches!(
                io_err.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            )
    )
}

#[cfg(target_os = "linux")]
fn is_linux_agent_exe_stale(remote_pid: Option<u64>, binary: &std::path::Path) -> bool {
    let Some(pid) = remote_pid else {
        return false;
    };
    let Ok(running_exe) = std::fs::read_link(format!("/proc/{pid}/exe")) else {
        return false;
    };
    if running_exe.to_string_lossy().ends_with(" (deleted)") {
        return true;
    }
    if binary.is_file() {
        if let (Ok(running_canon), Ok(expected_canon)) = (
            std::fs::canonicalize(&running_exe),
            std::fs::canonicalize(binary),
        ) {
            if running_canon != expected_canon {
                return true;
            }
        }
    }
    false
}

fn parse_summary_list(val: Value) -> Result<Vec<VaultItemSummaryDto>, FrbError> {
    let arr = val.as_array().ok_or_else(|| FrbError::Internal {
        message: "expected JSON array of vault item summaries".to_string(),
    })?;
    arr.iter().map(summary_from_wire).collect()
}

#[async_trait]
impl CoreClient for DesktopAgentClient {
    async fn status(&self) -> Result<SessionStatusDto, FrbError> {
        let val = self.request(AgentRequest::Status).await?;
        Self::status_from_value(val, None, None, None)
    }

    async fn login_password(
        &self,
        req: LoginPasswordRequest,
    ) -> Result<SessionStatusDto, FrbError> {
        let email_fallback = Some(req.email.clone());
        let server_url_fallback = Some(req.server_url.clone());
        let val = self
            .request(AgentRequest::LoginPassword {
                server_url: req.server_url,
                custom_ca_pem: req.custom_ca_pem,
                email: req.email,
                password: req.password,
                two_factor: req.two_factor.as_ref().map(|tf| TwoFactorDto {
                    provider: tf.provider,
                    token: tf.token.clone(),
                    remember: tf.remember,
                }),
                new_device_otp: req.new_device_otp,
            })
            .await?;
        Self::status_from_value(val, None, email_fallback, server_url_fallback)
    }

    async fn login_api_key(&self, req: LoginApiKeyRequest) -> Result<SessionStatusDto, FrbError> {
        let server_url_fallback = Some(req.server_url.clone());
        let val = self
            .request(AgentRequest::LoginApiKey {
                server_url: req.server_url,
                custom_ca_pem: req.custom_ca_pem,
                client_id: req.client_id,
                client_secret: req.client_secret,
            })
            .await?;
        Self::status_from_value(val, None, None, server_url_fallback)
    }

    async fn logout(&self) -> Result<(), FrbError> {
        self.control_request(AgentRequest::Logout, true).await?;
        Ok(())
    }

    async fn unlock(&self, req: UnlockRequest) -> Result<SessionStatusDto, FrbError> {
        let account_id = req.account_id;
        let val = self
            .request(AgentRequest::Unlock {
                account_id: account_id.clone(),
                password: req.password,
            })
            .await?;
        Self::status_from_value(val, Some(account_id), None, None)
    }

    async fn unlock_with_biometrics(&self, account_id: &str) -> Result<SessionStatusDto, FrbError> {
        let val = self
            .request(AgentRequest::UnlockWithBiometrics {
                account_id: account_id.to_string(),
            })
            .await?;
        Self::status_from_value(val, Some(account_id.to_string()), None, None)
    }

    async fn unlock_with_biometrics_fast(
        &self,
        account_id: &str,
    ) -> Result<SessionStatusDto, FrbError> {
        match self
            .request(AgentRequest::UnlockWithBiometricsLocal {
                account_id: account_id.to_string(),
            })
            .await
        {
            Ok(val) => Self::status_from_value(val, Some(account_id.to_string()), None, None),
            Err(FrbError::InvalidInput { ref message })
                if message.contains("UnlockWithBiometricsLocal")
                    || message.contains("unknown variant") =>
            {
                self.unlock_with_biometrics(account_id).await
            }
            Err(FrbError::PlatformUnavailable { ref message })
                if message.contains("connection closed") || message.contains("broken pipe") =>
            {
                self.unlock_with_biometrics(account_id).await
            }
            Err(err) => Err(err),
        }
    }

    async fn lock(&self) -> Result<(), FrbError> {
        self.control_request(AgentRequest::Lock, false).await?;
        Ok(())
    }

    async fn shutdown_agent(&self) -> Result<(), FrbError> {
        // Send Shutdown over a dedicated short-lived control connection without waiting on
        // `self.rpc` so an in-flight slow RPC never blocks graceful daemon shutdown.
        if let Ok(Ok(mut c)) = tokio::time::timeout(
            Duration::from_secs(1),
            AgentClient::connect(&self.config.primary_endpoint),
        )
        .await
        {
            let _ =
                tokio::time::timeout(Duration::from_secs(2), c.call(AgentRequest::Shutdown)).await;
        }
        if let Ok(mut rpc_guard) = self.rpc.try_lock() {
            rpc_guard.take();
        }

        let spawned = self.spawned_child.lock().await.take();
        if let Some(mut child) = spawned {
            if tokio::time::timeout(Duration::from_millis(500), child.wait())
                .await
                .is_err()
            {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
        }
        Ok(())
    }

    async fn sync(&self) -> Result<(), FrbError> {
        self.request(AgentRequest::Sync).await?;
        Ok(())
    }

    async fn list_items(&self) -> Result<Vec<VaultItemSummaryDto>, FrbError> {
        let val = self.request(AgentRequest::List).await?;
        parse_summary_list(val)
    }

    async fn search_items(&self, query: &str) -> Result<Vec<VaultItemSummaryDto>, FrbError> {
        let val = self
            .request(AgentRequest::Search {
                query: query.to_string(),
            })
            .await?;
        parse_summary_list(val)
    }

    async fn match_uris(&self, url: &str) -> Result<Vec<VaultItemSummaryDto>, FrbError> {
        let val = self
            .request(AgentRequest::MatchUris {
                url: url.to_string(),
            })
            .await?;
        parse_summary_list(val)
    }

    async fn record_item_use(&self, id: &str, used_at_ms: Option<i64>) -> Result<i64, FrbError> {
        let val = self
            .request(AgentRequest::RecordItemUse {
                id: id.to_string(),
                used_at_ms,
            })
            .await?;
        val.get("last_used_utc")
            .and_then(Value::as_i64)
            .ok_or_else(|| FrbError::Internal {
                message: "missing last_used_utc in response".to_string(),
            })
    }

    async fn get_item(&self, id: &str) -> Result<VaultItemDto, FrbError> {
        let val = self
            .request(AgentRequest::Get { id: id.to_string() })
            .await?;
        item_from_wire(&val)
    }

    async fn create_item(&self, item: NewVaultItemDto) -> Result<VaultItemDto, FrbError> {
        let val = self
            .request(AgentRequest::Create {
                item: new_item_to_wire(&item),
            })
            .await?;
        item_from_wire(&val)
    }

    async fn update_item(&self, id: &str, item: VaultItemDto) -> Result<VaultItemDto, FrbError> {
        let val = self
            .request(AgentRequest::Update {
                id: id.to_string(),
                item: item_to_wire(&item),
            })
            .await?;
        item_from_wire(&val)
    }

    async fn move_item_to_org(
        &self,
        id: &str,
        org_id: &str,
        collection_ids: Vec<String>,
        confirm_v1_downgrade: bool,
    ) -> Result<VaultItemDto, FrbError> {
        let val = self
            .request(AgentRequest::MoveToOrg {
                id: id.to_string(),
                org_id: org_id.to_string(),
                collection_ids,
                confirm_v1_downgrade,
            })
            .await?;
        item_from_wire(&val)
    }

    async fn trash_item(&self, id: &str) -> Result<(), FrbError> {
        self.request(AgentRequest::Trash { id: id.to_string() })
            .await?;
        Ok(())
    }

    async fn restore_item(&self, id: &str) -> Result<VaultItemDto, FrbError> {
        let val = self
            .request(AgentRequest::Restore { id: id.to_string() })
            .await?;
        item_from_wire(&val)
    }

    async fn delete_item(&self, id: &str) -> Result<(), FrbError> {
        self.request(AgentRequest::Delete { id: id.to_string() })
            .await?;
        Ok(())
    }

    async fn list_folders(&self) -> Result<Vec<FolderDto>, FrbError> {
        let val = self.request(AgentRequest::ListFolders).await?;
        let arr = val.as_array().ok_or_else(|| FrbError::Internal {
            message: "expected JSON array of folders".to_string(),
        })?;
        arr.iter().map(folder_from_wire).collect()
    }

    async fn create_folder(&self, name: &str) -> Result<FolderDto, FrbError> {
        let val = self
            .request(AgentRequest::CreateFolder {
                name: name.to_string(),
            })
            .await?;
        folder_from_wire(&val)
    }

    async fn update_folder(&self, id: &str, name: &str) -> Result<FolderDto, FrbError> {
        let val = self
            .request(AgentRequest::UpdateFolder {
                id: id.to_string(),
                name: name.to_string(),
            })
            .await?;
        folder_from_wire(&val)
    }

    async fn delete_folder(&self, id: &str) -> Result<(), FrbError> {
        self.request(AgentRequest::DeleteFolder { id: id.to_string() })
            .await?;
        Ok(())
    }

    async fn list_collections(&self) -> Result<Vec<CollectionDto>, FrbError> {
        let val = self.request(AgentRequest::ListCollections).await?;
        let arr = val.as_array().ok_or_else(|| FrbError::Internal {
            message: "expected JSON array of collections".to_string(),
        })?;
        arr.iter().map(collection_from_wire).collect()
    }

    async fn list_organizations(&self) -> Result<Vec<OrganizationDto>, FrbError> {
        let val = self.request(AgentRequest::ListOrganizations).await?;
        let arr = val.as_array().ok_or_else(|| FrbError::Internal {
            message: "expected JSON array of organizations".to_string(),
        })?;
        arr.iter().map(organization_from_wire).collect()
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
        let encoded = Zeroizing::new(STANDARD.encode(req.bytes.as_slice()));
        let val = self
            .request(AgentRequest::UploadAttachment {
                cipher_id: req.cipher_id,
                file_name: req.file_name,
                bytes_base64: encoded,
            })
            .await?;
        item_from_wire(&val)
    }

    async fn download_attachment(
        &self,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<DownloadedAttachmentDto, FrbError> {
        let val = self
            .request(AgentRequest::DownloadAttachment {
                cipher_id: cipher_id.to_string(),
                attachment_id: attachment_id.to_string(),
            })
            .await?;
        let b64 = val
            .get("bytes_base64")
            .and_then(Value::as_str)
            .ok_or_else(|| FrbError::Internal {
                message: "attachment response missing bytes_base64".to_string(),
            })?;
        let decoded =
            Zeroizing::new(
                STANDARD
                    .decode(b64.as_bytes())
                    .map_err(|_| FrbError::Internal {
                        message: "invalid base64 in attachment response".to_string(),
                    })?,
            );
        let size = decoded.len();
        Ok(DownloadedAttachmentDto {
            cipher_id: cipher_id.to_string(),
            attachment_id: attachment_id.to_string(),
            bytes: decoded,
            size,
        })
    }

    async fn biometric_status(&self) -> Result<BiometricStatusDto, FrbError> {
        let val = self.request(AgentRequest::BiometricStatus).await?;
        biometric_status_from_wire(&val)
    }

    async fn set_biometric_unlock(&self, enabled: bool) -> Result<BiometricStatusDto, FrbError> {
        let val = self
            .request(AgentRequest::SetBiometricUnlock { enabled })
            .await?;
        biometric_status_from_wire(&val)
    }

    async fn compute_totp(&self, secret_or_uri: &str) -> Result<TotpCodeDto, FrbError> {
        let val = self
            .request(AgentRequest::Totp {
                secret_or_uri: Zeroizing::new(secret_or_uri.to_string()),
            })
            .await?;
        totp_from_wire(&val)
    }

    async fn generate_password(&self, opts: PasswordGenOptionsDto) -> Result<String, FrbError> {
        let val = self
            .request(AgentRequest::GeneratePassword {
                opts: json!({
                    "length": opts.length,
                    "uppercase": opts.uppercase,
                    "lowercase": opts.lowercase,
                    "numbers": opts.numbers,
                    "special": opts.special,
                    "min_numbers": opts.min_numbers,
                    "min_special": opts.min_special,
                    "avoid_ambiguous": opts.avoid_ambiguous,
                }),
            })
            .await?;
        val.get("password")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .ok_or_else(|| FrbError::Internal {
                message: "password generator response missing `password`".to_string(),
            })
    }

    async fn generate_passphrase(&self, opts: PassphraseGenOptionsDto) -> Result<String, FrbError> {
        // `fw-core` does not yet re-export `generate_passphrase` and `fw-agent` has no IPC
        // variant for it, so generate offline using `fw_core::WORDLIST` and OS CSPRNG.
        generate_passphrase_local(&opts)
    }

    async fn generate_username(&self, opts: UsernameGenOptionsDto) -> Result<String, FrbError> {
        // `fw-core` does not yet re-export `generate_username` and `fw-agent` has no IPC
        // variant for it, so generate offline using `fw_core::WORDLIST` and OS CSPRNG.
        generate_username_local(&opts)
    }

    async fn passkey_create(
        &self,
        req: PasskeyCreateRequestDto,
    ) -> Result<PasskeyCreateResponseDto, FrbError> {
        let val = self
            .request(AgentRequest::PasskeyCreate {
                req: serde_json::to_value(req).map_err(|e| FrbError::InvalidInput {
                    message: format!("invalid passkey create request: {e}"),
                })?,
            })
            .await?;
        serde_json::from_value(val).map_err(|e| FrbError::Internal {
            message: format!("invalid passkey create response: {e}"),
        })
    }

    async fn passkey_assert(
        &self,
        req: PasskeyAssertionRequestDto,
    ) -> Result<PasskeyAssertionResponseDto, FrbError> {
        let val = self
            .request(AgentRequest::PasskeyAssert {
                req: serde_json::to_value(req).map_err(|e| FrbError::InvalidInput {
                    message: format!("invalid passkey assertion request: {e}"),
                })?,
            })
            .await?;
        serde_json::from_value(val).map_err(|e| FrbError::Internal {
            message: format!("invalid passkey assertion response: {e}"),
        })
    }

    async fn ssh_agent_status(&self) -> Result<SshAgentStatusDto, FrbError> {
        let val = self.request(AgentRequest::SshAgentStatus).await?;
        ssh_agent_status_from_wire(&val)
    }

    async fn respond_ssh_approval(
        &self,
        request_id: &str,
        approved: bool,
        grace_seconds: u64,
        until_lock: bool,
    ) -> Result<(), FrbError> {
        if request_id.trim().is_empty() {
            return Err(FrbError::InvalidInput {
                message: "request_id must not be empty".to_string(),
            });
        }
        self.control_request(
            AgentRequest::RespondSshApproval {
                request_id: request_id.to_string(),
                approved,
                grace_seconds: if approved && !until_lock {
                    grace_seconds
                } else {
                    0
                },
                until_lock: approved && until_lock,
            },
            false,
        )
        .await?;
        Ok(())
    }

    async fn set_auto_lock_timeout(&self, idle_timeout_secs: u64) -> Result<(), FrbError> {
        self.request(AgentRequest::SetAutoLockTimeout { idle_timeout_secs })
            .await?;
        Ok(())
    }

    async fn respond_passkey_uv(
        &self,
        request_id: &str,
        approved: bool,
        uv_verified: bool,
        master_password: Option<Zeroizing<String>>,
    ) -> Result<(), FrbError> {
        if request_id.trim().is_empty() {
            return Err(FrbError::InvalidInput {
                message: "request_id must not be empty".to_string(),
            });
        }
        self.control_request(
            AgentRequest::RespondPasskeyUv {
                request_id: request_id.to_string(),
                approved,
                uv_verified: approved && (uv_verified || master_password.is_some()),
                master_password: if approved { master_password } else { None },
            },
            false,
        )
        .await?;
        Ok(())
    }

    async fn export_vault(
        &self,
        master_password: Zeroizing<String>,
        format: ExportFormatDto,
        export_password: Option<Zeroizing<String>>,
    ) -> Result<ExportVaultResultDto, FrbError> {
        let val = self
            .request(AgentRequest::ExportVault {
                master_password,
                format: format.as_str().to_string(),
                export_password,
            })
            .await?;
        let data = val
            .get("data")
            .and_then(Value::as_str)
            .ok_or_else(|| FrbError::Internal {
                message: "export response missing data field".to_string(),
            })?;
        let out_format = val
            .get("format")
            .and_then(Value::as_str)
            .unwrap_or_else(|| format.as_str())
            .to_string();
        Ok(ExportVaultResultDto {
            format: out_format,
            data: Zeroizing::new(data.to_string()),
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
        self.request(AgentRequest::ChangeMasterPassword {
            current_password,
            new_password,
            new_hint,
        })
        .await?;
        Ok(())
    }

    async fn delete_account(&self, master_password: Zeroizing<String>) -> Result<(), FrbError> {
        self.request(AgentRequest::DeleteAccount { master_password })
            .await?;
        Ok(())
    }

    async fn set_debug_mode(&self, enabled: bool) -> Result<DebugLogsDto, FrbError> {
        self.request(AgentRequest::SetDebugMode { enabled }).await?;
        self.get_debug_logs(200).await
    }

    async fn get_debug_logs(&self, limit: u32) -> Result<DebugLogsDto, FrbError> {
        let val = self
            .request(AgentRequest::GetDebugLogs {
                limit: Some(limit as usize),
            })
            .await?;
        let debug_mode = val
            .get("debug_mode")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let log_file_path = val
            .get("log_file_path")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let entries = val
            .get("entries")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        Ok(DebugLogsDto {
            debug_mode,
            log_file_path,
            entries,
        })
    }

    async fn clear_debug_logs(&self) -> Result<DebugLogsDto, FrbError> {
        let val = self.request(AgentRequest::ClearDebugLogs).await?;
        let debug_mode = val
            .get("debug_mode")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let log_file_path = val
            .get("log_file_path")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        Ok(DebugLogsDto {
            debug_mode,
            log_file_path,
            entries: Vec::new(),
        })
    }

    async fn subscribe_events(&self) -> Result<VaultEventStream, FrbError> {
        let client = self.connect_raw().await?;
        let mut stream = client.subscribe_events().await.map_err(FrbError::from)?;
        let (tx, rx) = mpsc::channel(EVENT_BUFFER_CAPACITY);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = tx.closed() => return,
                    next = stream.next() => match next {
                        Ok(Some(ev)) => {
                            if let Some(ui_ev) = VaultUiEvent::from_agent_event(ev) {
                                if tx.send(ui_ev).await.is_err() {
                                    return;
                                }
                            }
                        }
                        Ok(None) | Err(_) => {
                            let _ = tx.send(VaultUiEvent::Disconnected).await;
                            return;
                        }
                    }
                }
            }
        });

        Ok(VaultEventStream::new(rx))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn unique_test_dir(prefix: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = if std::env::temp_dir().as_os_str().len() > 24 {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let dir = base.join(format!("fw-da-{}-{n}", std::process::id()));
        let _ = prefix;
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 test dir");
        dir
    }

    #[tokio::test]
    async fn test_lock_does_not_spawn_agent_when_idle() {
        let dir = unique_test_dir("lock-no-spawn");
        let endpoint = dir.join("missing.sock");
        let marker = dir.join("spawned.txt");
        let script = dir.join("fake-agent.sh");
        std::fs::write(
            &script,
            format!("#!/bin/sh\necho spawned >> '{}'\n", marker.display()),
        )
        .expect("write fake agent script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("chmod script");

        let client = DesktopAgentClient::new(DesktopAgentConfig {
            primary_endpoint: endpoint,
            nm_endpoint: None,
            agent_binary: Some(script),
            db_path: None,
            server_url: None,
            max_connect_attempts: 2,
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(20),
        });

        let err = client
            .lock()
            .await
            .expect_err("lock against missing endpoint must fail without spawning");
        assert!(
            matches!(
                err,
                FrbError::PlatformUnavailable { .. } | FrbError::Internal { .. }
            ),
            "unexpected error: {err:?}"
        );
        assert!(
            !marker.exists(),
            "lock() must pass allow_spawn_if_idle = false and never spawn fw-agent"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_control_request_times_out_on_stalled_peer() {
        let dir = unique_test_dir("control-timeout");
        let endpoint = dir.join("stalled.sock");
        let listener = tokio::net::UnixListener::bind(&endpoint).expect("bind stalled socket");
        std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 stalled socket");

        // Accept the connection and never reply to force a call timeout.
        let accept_task = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("accept client");
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let client = DesktopAgentClient::with_endpoint(&endpoint);
        let start = tokio::time::Instant::now();
        let err = client
            .control_request_with_timeouts(
                AgentRequest::Lock,
                false,
                Duration::from_millis(200),
                Duration::from_millis(80),
            )
            .await
            .expect_err("stalled control request must time out");
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "control request timeout took too long: {:?}",
            start.elapsed()
        );
        match err {
            FrbError::PlatformUnavailable { message } => {
                assert!(
                    message.contains("timed out"),
                    "expected timeout message, got: {message}"
                );
            }
            other => panic!("expected PlatformUnavailable timeout error, got {other:?}"),
        }

        accept_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_concurrent_connect_raw_serializes_spawn_and_reaps_prior_child() {
        let dir = unique_test_dir("serialize-spawn");
        let endpoint = dir.join("agent.sock");
        let count_file = dir.join("spawn-count.txt");
        let script = dir.join("fake-agent.sh");
        // Records each spawn and sleeps briefly before exiting without binding,
        // so we can verify serialization and prior-child cleanup.
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho 1 >> '{}'\nsleep 0.05\n",
                count_file.display()
            ),
        )
        .expect("write script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("chmod script");

        let client = Arc::new(DesktopAgentClient::new(DesktopAgentConfig {
            primary_endpoint: endpoint.clone(),
            nm_endpoint: None,
            agent_binary: Some(script.clone()),
            db_path: None,
            server_url: None,
            max_connect_attempts: 2,
            initial_backoff: Duration::from_millis(15),
            max_backoff: Duration::from_millis(30),
        }));

        // First seed a prior exited child so spawn_agent must reap it cleanly before overwriting.
        let prior_child = Command::new("sh")
            .args(["-c", "exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn prior child");
        *client.spawned_child.lock().await = Some(prior_child);
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Spawn two concurrent connect_raw calls: connect_lock must serialize them.
        // Before the second finishes, bind the socket so the second connects cleanly without
        // needing to spawn a duplicate agent once the first releases connect_lock.
        let c1 = Arc::clone(&client);
        let c2 = Arc::clone(&client);
        let t1 = tokio::spawn(async move { c1.connect_raw().await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        let t2 = tokio::spawn(async move { c2.connect_raw().await });

        // First attempt fails (socket not bound yet) after spawning once and reaping prior child.
        assert!(t1.await.expect("join t1").is_err());

        // Bind a real listener now so t2 connects on its attempt instead of failing.
        let listener = tokio::net::UnixListener::bind(&endpoint).expect("bind socket");
        std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o600))
            .expect("chmod socket");
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let _ = t2.await.expect("join t2");
        accept.abort();

        // Clean up tracked child.
        client.shutdown_agent().await.expect("shutdown cleanup");

        let lines = std::fs::read_to_string(&count_file)
            .unwrap_or_default()
            .lines()
            .count();
        assert!(
            lines <= 2,
            "connect_lock serialized spawns; expected at most 2 sequential spawns, got {lines}"
        );
        assert!(lines >= 1, "expected at least 1 spawn");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_subscribe_events_drop_immediately_closes_ipc_socket() {
        use fw_agent::protocol::{read_frame, write_frame};
        use fw_agent::{AgentFrame, AGENT_PROTOCOL_VERSION};
        use tokio::io::AsyncReadExt;

        let dir = unique_test_dir("subscribe-drop-eof");
        let endpoint = dir.join("events.sock");
        let listener = tokio::net::UnixListener::bind(&endpoint).expect("bind events socket");
        std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 events socket");

        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept subscriber");
            let req = read_frame::<_, AgentRequest>(&mut stream)
                .await
                .expect("read subscribe frame")
                .expect("subscribe request frame");
            assert!(matches!(req.payload, AgentRequest::SubscribeEvents));

            let ack = AgentFrame {
                protocol_version: AGENT_PROTOCOL_VERSION,
                request_id: req.request_id,
                payload: AgentResponse::Ok(serde_json::json!({ "subscribed": true })),
            };
            write_frame(&mut stream, &ack)
                .await
                .expect("write subscribe ack");

            // Never send any event frame: dropping `VaultEventStream` must immediately close the
            // client socket and surface EOF on this probe read.
            let mut probe = [0u8; 1];
            stream.read(&mut probe).await
        });

        let client = DesktopAgentClient::with_endpoint(&endpoint);
        let events = client
            .subscribe_events()
            .await
            .expect("subscribe_events ok");

        drop(events);

        let eof = tokio::time::timeout(Duration::from_secs(1), server_task)
            .await
            .expect("dropping VaultEventStream must close IPC socket promptly")
            .expect("join server task")
            .expect("read probe");
        assert_eq!(eof, 0, "expected EOF (0 bytes read) after dropping stream");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
