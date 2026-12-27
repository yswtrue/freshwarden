use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fw_core::{CoreError, ExportFormat, VaultCore, VaultItemData};
use fw_storage::AccountId;
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio::sync::{broadcast, oneshot, watch, Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

use crate::logging::AgentLogController;
use crate::nm_scope::{check_request_scope, is_event_allowed};
use crate::protocol::{
    biometric_status_to_json, collection_to_json, core_error_to_response, decode_attachment_base64,
    encode_attachment_base64, folder_to_json, organization_to_json, parse_new_vault_item,
    parse_passkey_assertion_request, parse_passkey_create_request, parse_password_gen_options,
    parse_two_factor_dto, parse_vault_item, passkey_assertion_response_to_json,
    passkey_create_context_to_json, passkey_create_response_to_json, passkey_summary_to_json,
    read_frame, summary_to_json, totp_to_json, vault_item_to_json, write_frame, AgentError,
    AgentEvent, AgentFrame, AgentRequest, AgentResponse, EndpointKind, AGENT_PROTOCOL_VERSION,
};
use crate::ssh_agent::{self, SshApprovalDecision, SshGraceGrant};
use crate::ssh_transport::{self, SshAgentConfig, SshEndpointInfo, DEFAULT_SSH_APPROVAL_TIMEOUT};
use crate::transport::{self, LocalListener, LocalStream, PeerCredentials};

const EVENT_CHANNEL_CAPACITY: usize = 128;
const MIN_LOCK_CHECK_INTERVAL_MS: u64 = 10;
const MAX_EPHEMERAL_PASSKEYS_PER_SESSION: usize = 64;
const PASSKEY_UV_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_PENDING_UV_APPROVALS: usize = 16;
const DESKTOP_EDIT_TTL: Duration = Duration::from_secs(120);
const MAX_PENDING_DESKTOP_EDITS: usize = 16;
const MAX_DESKTOP_EDIT_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 128;
const IPC_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);
const TRANSIENT_ACCEPT_BACKOFF: Duration = Duration::from_millis(25);

struct PasskeyUvDecision {
    approved: bool,
    uv_verified: bool,
}

struct PendingDesktopEdit {
    draft: Value,
    queued_at: Instant,
}

#[derive(Default)]
pub(crate) struct SessionGuardState {
    ephemeral_passkeys_created: usize,
    next_uv_request_id: u64,
    pending_uv_approvals: HashMap<String, oneshot::Sender<PasskeyUvDecision>>,
    pub(crate) session_epoch: u64,
    pub(crate) next_ssh_request_id: u64,
    pub(crate) pending_ssh_approvals: HashMap<String, oneshot::Sender<SshApprovalDecision>>,
    pub(crate) ssh_grace_grants: HashMap<String, SshGraceGrant>,
    pub(crate) last_ssh_unlock_request: Option<Instant>,
    pending_desktop_edits: VecDeque<PendingDesktopEdit>,
    pub(crate) primary_subscribers: usize,
    pub(crate) unlocked_since_activity: Option<Instant>,
    pub(crate) idle_timeout_secs: u64,
}

impl SessionGuardState {
    pub(crate) fn reset_on_lock(&mut self) {
        self.ephemeral_passkeys_created = 0;
        self.pending_uv_approvals.clear();
        self.session_epoch = self.session_epoch.wrapping_add(1);
        self.pending_ssh_approvals.clear();
        self.ssh_grace_grants.clear();
        self.unlocked_since_activity = None;
    }

    pub(crate) fn note_unlocked(&mut self, idle_timeout_secs: u64) {
        self.unlocked_since_activity = Some(Instant::now());
        self.idle_timeout_secs = idle_timeout_secs;
    }

    pub(crate) fn clear_desktop_edits(&mut self) {
        self.pending_desktop_edits.clear();
    }

    fn prune_expired_desktop_edits(&mut self) {
        while let Some(front) = self.pending_desktop_edits.front() {
            if front.queued_at.elapsed() >= DESKTOP_EDIT_TTL {
                self.pending_desktop_edits.pop_front();
            } else {
                break;
            }
        }
    }

    fn queue_desktop_edit(&mut self, draft: Value) {
        self.prune_expired_desktop_edits();
        if self.pending_desktop_edits.len() >= MAX_PENDING_DESKTOP_EDITS {
            self.pending_desktop_edits.pop_front();
        }
        self.pending_desktop_edits.push_back(PendingDesktopEdit {
            draft,
            queued_at: Instant::now(),
        });
    }
}

/// Configuration for the dual-endpoint `fw-agent` daemon.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub primary_endpoint: PathBuf,
    pub nm_endpoint: PathBuf,
    pub lock_check_interval_ms: u64,
}

/// Dual-endpoint local IPC server wrapping [`VaultCore`] behind `Arc<tokio::sync::Mutex<_>>`.
pub struct AgentServer {
    primary_listener: LocalListener,
    nm_listener: LocalListener,
    ssh_listener: Option<LocalListener>,
    ssh_info: Option<SshEndpointInfo>,
    ssh_approval_timeout: Duration,
    primary_endpoint: PathBuf,
    nm_endpoint: PathBuf,
    core: Arc<Mutex<VaultCore>>,
    session_state: Arc<Mutex<SessionGuardState>>,
    events_tx: broadcast::Sender<AgentEvent>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    lock_cancel_tx: watch::Sender<u64>,
    lock_cancel_rx: watch::Receiver<u64>,
    lock_check_interval: Duration,
    max_connections: usize,
    shutdown_drain_timeout: Duration,
}

impl AgentServer {
    /// Binds both the primary user endpoint and the restricted Native Messaging endpoint.
    pub fn bind(config: AgentConfig, core: Arc<Mutex<VaultCore>>) -> Result<Self, AgentError> {
        Self::bind_with_ssh(config, None, core)
    }

    /// Binds the primary IPC endpoint, the restricted Native Messaging endpoint, and optionally
    /// the built-in OpenSSH agent listener.
    pub fn bind_with_ssh(
        config: AgentConfig,
        ssh_config: Option<SshAgentConfig>,
        core: Arc<Mutex<VaultCore>>,
    ) -> Result<Self, AgentError> {
        if config.primary_endpoint == config.nm_endpoint {
            return Err(AgentError::InsecureEndpoint(
                "primary and native messaging endpoints must be distinct".into(),
            ));
        }

        let (ssh_listener, ssh_info, ssh_approval_timeout) = match ssh_config {
            Some(ssh) => {
                if let Some(ref ssh_path) = ssh.socket_path {
                    if ssh_path == &config.primary_endpoint || ssh_path == &config.nm_endpoint {
                        return Err(AgentError::InsecureEndpoint(
                            "SSH agent endpoint must be distinct from IPC endpoints".into(),
                        ));
                    }
                }
                let (listener, info) =
                    ssh_transport::bind_ssh_endpoint(ssh.socket_path.as_deref())?;
                if info.socket_path == config.primary_endpoint.to_string_lossy()
                    || info.socket_path == config.nm_endpoint.to_string_lossy()
                {
                    return Err(AgentError::InsecureEndpoint(
                        "SSH agent endpoint must be distinct from IPC endpoints".into(),
                    ));
                }
                (Some(listener), Some(info), ssh.approval_timeout)
            }
            None => (None, None, DEFAULT_SSH_APPROVAL_TIMEOUT),
        };

        let primary_listener = transport::bind(&config.primary_endpoint)?;
        let nm_listener = transport::bind(&config.nm_endpoint)?;
        let (events_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (lock_cancel_tx, lock_cancel_rx) = watch::channel(0u64);
        let interval_ms = config
            .lock_check_interval_ms
            .max(MIN_LOCK_CHECK_INTERVAL_MS);
        let initial_idle_timeout_secs = core
            .try_lock()
            .map(|guard| guard.idle_timeout_secs())
            .unwrap_or(0);
        let initial_session_state = SessionGuardState {
            idle_timeout_secs: initial_idle_timeout_secs,
            ..SessionGuardState::default()
        };

        Ok(Self {
            primary_listener,
            nm_listener,
            ssh_listener,
            ssh_info,
            ssh_approval_timeout,
            primary_endpoint: config.primary_endpoint,
            nm_endpoint: config.nm_endpoint,
            core,
            session_state: Arc::new(Mutex::new(initial_session_state)),
            events_tx,
            shutdown_tx,
            shutdown_rx,
            lock_cancel_tx,
            lock_cancel_rx,
            lock_check_interval: Duration::from_millis(interval_ms),
            max_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS,
            shutdown_drain_timeout: DEFAULT_SHUTDOWN_DRAIN_TIMEOUT,
        })
    }

    /// Sets the maximum number of concurrent client connections accepted across IPC and SSH endpoints.
    pub fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.max_connections = max_connections.max(1);
        self
    }

    /// Sets the maximum grace period waited during shutdown before aborting remaining tasks.
    pub fn with_shutdown_drain_timeout(mut self, timeout: Duration) -> Self {
        self.shutdown_drain_timeout = timeout;
        self
    }

    pub fn primary_endpoint(&self) -> &Path {
        &self.primary_endpoint
    }

    pub fn nm_endpoint(&self) -> &Path {
        &self.nm_endpoint
    }

    pub fn ssh_endpoint_info(&self) -> Option<&SshEndpointInfo> {
        self.ssh_info.as_ref()
    }

    /// Signals the accept loops, background idle-lock watcher, and active connections to stop.
    pub fn shutdown(&self) {
        signal_lock_cancel(&self.lock_cancel_tx);
        let _ = self.shutdown_tx.send(true);
    }

    /// Runs both IPC endpoints and the background idle-lock watcher until [`Self::shutdown`].
    pub async fn run(&self) -> Result<(), AgentError> {
        let mut shutdown_rx = self.shutdown_rx.clone();
        if *shutdown_rx.borrow_and_update() {
            return Ok(());
        }

        let conn_semaphore = Arc::new(Semaphore::new(self.max_connections));
        let mut tasks = JoinSet::new();
        {
            let core = self.core.clone();
            let session_state = self.session_state.clone();
            let events_tx = self.events_tx.clone();
            let lock_cancel_tx = self.lock_cancel_tx.clone();
            let mut watcher_shutdown = self.shutdown_rx.clone();
            let interval = self.lock_check_interval;
            if !*watcher_shutdown.borrow() {
                tasks.spawn(async move {
                    run_idle_lock_watcher(
                        core,
                        session_state,
                        events_tx,
                        lock_cancel_tx,
                        interval,
                        &mut watcher_shutdown,
                    )
                    .await;
                });
            }
        }

        loop {
            while tasks.try_join_next().is_some() {}
            if *shutdown_rx.borrow_and_update() {
                break;
            }
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    break;
                }
                accepted = self.primary_listener.accept() => {
                    if *shutdown_rx.borrow_and_update() {
                        break;
                    }
                    match accepted {
                        Ok((stream, _peer)) => {
                            while tasks.try_join_next().is_some() {}
                            let Ok(permit) = conn_semaphore.clone().try_acquire_owned() else {
                                tracing::warn!(
                                    endpoint = ?EndpointKind::PrimaryUser,
                                    max = self.max_connections,
                                    "IPC connection limit reached; dropping connection"
                                );
                                drop(stream);
                                continue;
                            };
                            spawn_connection(
                                &mut tasks,
                                stream,
                                EndpointKind::PrimaryUser,
                                self.core.clone(),
                                self.session_state.clone(),
                                self.events_tx.clone(),
                                self.ssh_info.clone(),
                                self.shutdown_tx.clone(),
                                self.shutdown_rx.clone(),
                                self.lock_cancel_tx.clone(),
                                self.lock_cancel_rx.clone(),
                                permit,
                            );
                        }
                        Err(AgentError::PeerVerificationFailed(reason)) => {
                            tracing::warn!(
                                endpoint = ?EndpointKind::PrimaryUser,
                                reason = %reason,
                                "rejected unauthorized IPC peer"
                            );
                        }
                        Err(err) if is_transient_accept_error(&err) => {
                            tracing::warn!(
                                endpoint = ?EndpointKind::PrimaryUser,
                                error = %err,
                                "transient IPC accept error; continuing"
                            );
                            if needs_accept_backoff(&err) {
                                tokio::select! {
                                    _ = shutdown_rx.changed() => break,
                                    _ = tokio::time::sleep(TRANSIENT_ACCEPT_BACKOFF) => {}
                                }
                            }
                        }
                        Err(err) => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                            self.shutdown();
                            drain_tasks_bounded(&mut tasks, self.shutdown_drain_timeout).await;
                            return Err(err);
                        }
                    }
                }
                accepted = self.nm_listener.accept() => {
                    if *shutdown_rx.borrow_and_update() {
                        break;
                    }
                    match accepted {
                        Ok((stream, _peer)) => {
                            while tasks.try_join_next().is_some() {}
                            let Ok(permit) = conn_semaphore.clone().try_acquire_owned() else {
                                tracing::warn!(
                                    endpoint = ?EndpointKind::RestrictedNativeMessaging,
                                    max = self.max_connections,
                                    "NM IPC connection limit reached; dropping connection"
                                );
                                drop(stream);
                                continue;
                            };
                            spawn_connection(
                                &mut tasks,
                                stream,
                                EndpointKind::RestrictedNativeMessaging,
                                self.core.clone(),
                                self.session_state.clone(),
                                self.events_tx.clone(),
                                self.ssh_info.clone(),
                                self.shutdown_tx.clone(),
                                self.shutdown_rx.clone(),
                                self.lock_cancel_tx.clone(),
                                self.lock_cancel_rx.clone(),
                                permit,
                            );
                        }
                        Err(AgentError::PeerVerificationFailed(reason)) => {
                            tracing::warn!(
                                endpoint = ?EndpointKind::RestrictedNativeMessaging,
                                reason = %reason,
                                "rejected unauthorized NM IPC peer"
                            );
                        }
                        Err(err) if is_transient_accept_error(&err) => {
                            tracing::warn!(
                                endpoint = ?EndpointKind::RestrictedNativeMessaging,
                                error = %err,
                                "transient NM IPC accept error; continuing"
                            );
                            if needs_accept_backoff(&err) {
                                tokio::select! {
                                    _ = shutdown_rx.changed() => break,
                                    _ = tokio::time::sleep(TRANSIENT_ACCEPT_BACKOFF) => {}
                                }
                            }
                        }
                        Err(err) => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                            self.shutdown();
                            drain_tasks_bounded(&mut tasks, self.shutdown_drain_timeout).await;
                            return Err(err);
                        }
                    }
                }
                accepted = accept_optional_ssh(self.ssh_listener.as_ref()) => {
                    if *shutdown_rx.borrow_and_update() {
                        break;
                    }
                    match accepted {
                        Ok((stream, _peer)) => {
                            while tasks.try_join_next().is_some() {}
                            let Ok(permit) = conn_semaphore.clone().try_acquire_owned() else {
                                tracing::warn!(
                                    max = self.max_connections,
                                    "SSH agent connection limit reached; dropping connection"
                                );
                                drop(stream);
                                continue;
                            };
                            let core = self.core.clone();
                            let session_state = self.session_state.clone();
                            let events_tx = self.events_tx.clone();
                            let approval_timeout = self.ssh_approval_timeout;
                            let mut conn_shutdown = self.shutdown_rx.clone();
                            if !*conn_shutdown.borrow_and_update() {
                                tasks.spawn(async move {
                                    let _permit = permit;
                                    let _ = ssh_agent::handle_ssh_connection(
                                        stream,
                                        core,
                                        session_state,
                                        events_tx,
                                        approval_timeout,
                                        &mut conn_shutdown,
                                    )
                                    .await;
                                });
                            }
                        }
                        Err(AgentError::PeerVerificationFailed(reason)) => {
                            tracing::warn!(
                                reason = %reason,
                                "rejected unauthorized SSH agent peer"
                            );
                        }
                        Err(err) if is_transient_accept_error(&err) => {
                            tracing::warn!(
                                error = %err,
                                "transient SSH agent accept error; continuing"
                            );
                            if needs_accept_backoff(&err) {
                                tokio::select! {
                                    _ = shutdown_rx.changed() => break,
                                    _ = tokio::time::sleep(TRANSIENT_ACCEPT_BACKOFF) => {}
                                }
                            }
                        }
                        Err(err) => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                            self.shutdown();
                            drain_tasks_bounded(&mut tasks, self.shutdown_drain_timeout).await;
                            return Err(err);
                        }
                    }
                }
            }
        }

        drain_tasks_bounded(&mut tasks, self.shutdown_drain_timeout).await;
        Ok(())
    }
}

fn signal_lock_cancel(tx: &watch::Sender<u64>) {
    tx.send_modify(|n| *n = n.wrapping_add(1));
}

async fn run_cancellable<T>(
    fut: impl std::future::Future<Output = Result<T, CoreError>>,
    shutdown_rx: &mut watch::Receiver<bool>,
    lock_cancel_rx: &mut watch::Receiver<u64>,
) -> Result<T, CoreError> {
    if *shutdown_rx.borrow_and_update() {
        return Err(CoreError::Locked);
    }
    let _ = *lock_cancel_rx.borrow_and_update();
    tokio::select! {
        biased;
        _ = shutdown_rx.changed() => Err(CoreError::Locked),
        _ = lock_cancel_rx.changed() => Err(CoreError::Locked),
        res = fut => res,
    }
}

async fn write_frame_timed<W, T>(writer: &mut W, frame: &AgentFrame<T>) -> Result<(), AgentError>
where
    W: tokio::io::AsyncWrite + Unpin,
    T: serde::Serialize,
{
    write_frame_with_timeout(writer, frame, IPC_WRITE_TIMEOUT).await
}

async fn write_frame_with_timeout<W, T>(
    writer: &mut W,
    frame: &AgentFrame<T>,
    timeout_duration: Duration,
) -> Result<(), AgentError>
where
    W: tokio::io::AsyncWrite + Unpin,
    T: serde::Serialize,
{
    match tokio::time::timeout(timeout_duration, write_frame(writer, frame)).await {
        Ok(res) => res,
        Err(_) => Err(AgentError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out writing IPC frame to client",
        ))),
    }
}

async fn drain_tasks_bounded(tasks: &mut JoinSet<()>, grace: Duration) {
    let drain = async { while tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(grace, drain).await.is_err() {
        tracing::warn!(
            remaining = tasks.len(),
            grace_ms = grace.as_millis() as u64,
            "shutdown drain grace timeout exceeded; aborting remaining tasks"
        );
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}

fn is_transient_accept_error(err: &AgentError) -> bool {
    match err {
        AgentError::PeerVerificationFailed(_) => true,
        AgentError::Io(io_err) => {
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::Interrupted
                    | std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::NotConnected
                    | std::io::ErrorKind::BrokenPipe
            ) {
                return true;
            }
            #[cfg(unix)]
            {
                matches!(
                    io_err.raw_os_error(),
                    Some(
                        libc::EMFILE
                            | libc::ENFILE
                            | libc::ENOBUFS
                            | libc::ENOMEM
                            | libc::ECONNABORTED
                            | libc::ECONNRESET
                            | libc::EINTR
                            | libc::EAGAIN
                            | libc::ENOTCONN
                            | libc::EPIPE
                    )
                )
            }
            #[cfg(windows)]
            {
                // ERROR_BROKEN_PIPE (109), ERROR_PIPE_BUSY (231), ERROR_NO_DATA (232),
                // ERROR_PIPE_NOT_CONNECTED (233)
                matches!(io_err.raw_os_error(), Some(109 | 231 | 232 | 233))
            }
            #[cfg(not(any(unix, windows)))]
            {
                false
            }
        }
        _ => false,
    }
}

fn needs_accept_backoff(err: &AgentError) -> bool {
    let AgentError::Io(io_err) = err else {
        return false;
    };
    #[cfg(unix)]
    {
        matches!(
            io_err.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
        )
    }
    #[cfg(windows)]
    {
        matches!(io_err.raw_os_error(), Some(231))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = io_err;
        false
    }
}

async fn accept_optional_ssh(
    listener: Option<&LocalListener>,
) -> Result<(LocalStream, PeerCredentials), AgentError> {
    match listener {
        Some(l) => l.accept().await,
        None => std::future::pending().await,
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_connection(
    tasks: &mut JoinSet<()>,
    stream: LocalStream,
    endpoint: EndpointKind,
    core: Arc<Mutex<VaultCore>>,
    session_state: Arc<Mutex<SessionGuardState>>,
    events_tx: broadcast::Sender<AgentEvent>,
    ssh_info: Option<SshEndpointInfo>,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
    lock_cancel_tx: watch::Sender<u64>,
    mut lock_cancel_rx: watch::Receiver<u64>,
    permit: OwnedSemaphorePermit,
) {
    if *shutdown_rx.borrow_and_update() {
        return;
    }
    tasks.spawn(async move {
        let _permit = permit;
        let _ = handle_connection(
            stream,
            endpoint,
            core,
            session_state,
            events_tx,
            ssh_info,
            shutdown_tx,
            &mut shutdown_rx,
            lock_cancel_tx,
            &mut lock_cancel_rx,
        )
        .await;
    });
}

async fn run_idle_lock_watcher(
    core: Arc<Mutex<VaultCore>>,
    session_state: Arc<Mutex<SessionGuardState>>,
    events_tx: broadcast::Sender<AgentEvent>,
    lock_cancel_tx: watch::Sender<u64>,
    interval: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if *shutdown_rx.borrow_and_update() {
            break;
        }
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            _ = ticker.tick() => {
                let locked = match core.try_lock() {
                    Ok(mut guard) => {
                        let locked = guard.check_idle_timeout();
                        let mut state = session_state.lock().await;
                        state.idle_timeout_secs = guard.idle_timeout_secs();
                        if locked {
                            state.reset_on_lock();
                        } else if !guard.is_unlocked() {
                            state.unlocked_since_activity = None;
                        }
                        locked
                    }
                    Err(_) => {
                        let should_cancel = {
                            let state = session_state.lock().await;
                            state.idle_timeout_secs > 0
                                && state.unlocked_since_activity.is_some_and(|since| {
                                    since.elapsed() >= Duration::from_secs(state.idle_timeout_secs)
                                })
                        };
                        if should_cancel {
                            signal_lock_cancel(&lock_cancel_tx);
                            let mut guard = core.lock().await;
                            let locked = guard.check_idle_timeout();
                            if locked {
                                session_state.lock().await.reset_on_lock();
                            }
                            locked
                        } else {
                            false
                        }
                    }
                };
                if locked {
                    let _ = events_tx.send(AgentEvent::Locked);
                }
            }
        }
    }
}

struct PrimarySubscriberGuard {
    session_state: Arc<Mutex<SessionGuardState>>,
    armed: bool,
}

impl Drop for PrimarySubscriberGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut state) = self.session_state.try_lock() {
            state.primary_subscribers = state.primary_subscribers.saturating_sub(1);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let session_state = self.session_state.clone();
            handle.spawn(async move {
                let mut state = session_state.lock().await;
                state.primary_subscribers = state.primary_subscribers.saturating_sub(1);
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    mut stream: LocalStream,
    endpoint: EndpointKind,
    core: Arc<Mutex<VaultCore>>,
    session_state: Arc<Mutex<SessionGuardState>>,
    events_tx: broadcast::Sender<AgentEvent>,
    ssh_info: Option<SshEndpointInfo>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: &mut watch::Receiver<bool>,
    lock_cancel_tx: watch::Sender<u64>,
    lock_cancel_rx: &mut watch::Receiver<u64>,
) -> Result<(), AgentError> {
    loop {
        if *shutdown_rx.borrow_and_update() {
            return Ok(());
        }
        let next_frame = tokio::select! {
            _ = shutdown_rx.changed() => return Ok(()),
            frame = read_frame::<_, AgentRequest>(&mut stream) => frame,
        };

        let frame = match next_frame {
            Ok(Some(f)) => f,
            Ok(None) => return Ok(()),
            Err(AgentError::FrameTooLarge { len, max }) => {
                let err_frame = AgentFrame {
                    protocol_version: AGENT_PROTOCOL_VERSION,
                    request_id: 0,
                    payload: AgentResponse::Err {
                        code: "FRAME_TOO_LARGE".to_string(),
                        message: format!("frame length {len} exceeds maximum {max} bytes"),
                    },
                };
                let _ = write_frame_timed(&mut stream, &err_frame).await;
                return Err(AgentError::FrameTooLarge { len, max });
            }
            Err(e) => return Err(e),
        };

        let request_id = frame.request_id;
        if frame.protocol_version != AGENT_PROTOCOL_VERSION {
            let mismatch = AgentFrame {
                protocol_version: AGENT_PROTOCOL_VERSION,
                request_id,
                payload: AgentResponse::VersionMismatch {
                    expected: AGENT_PROTOCOL_VERSION,
                    got: frame.protocol_version,
                },
            };
            write_frame_timed(&mut stream, &mismatch).await?;
            continue;
        }

        if let Err(forbidden) = check_request_scope(endpoint, &frame.payload) {
            let resp_frame = AgentFrame {
                protocol_version: AGENT_PROTOCOL_VERSION,
                request_id,
                payload: forbidden,
            };
            write_frame_timed(&mut stream, &resp_frame).await?;
            continue;
        }

        if matches!(frame.payload, AgentRequest::Shutdown) {
            // Cancel any in-flight slow HTTP call holding `core` before locking and shutting down.
            signal_lock_cancel(&lock_cancel_tx);
            {
                let mut guard = core.lock().await;
                guard.lock();
                session_state.lock().await.reset_on_lock();
            }
            let _ = events_tx.send(AgentEvent::Locked);
            let resp_frame = AgentFrame {
                protocol_version: AGENT_PROTOCOL_VERSION,
                request_id,
                payload: AgentResponse::Ok(json!({ "shutting_down": true })),
            };
            let _ = write_frame_timed(&mut stream, &resp_frame).await;
            let _ = shutdown_tx.send(true);
            return Ok(());
        }

        if matches!(frame.payload, AgentRequest::SubscribeEvents) {
            // Subscribe (and drain queued desktop-edit drafts for the first primary subscriber)
            // before sending the acknowledgement so callers cannot miss or duplicate events.
            let (mut rx, replayed_drafts) = if endpoint == EndpointKind::PrimaryUser {
                let mut state = session_state.lock().await;
                let rx = events_tx.subscribe();
                state.primary_subscribers += 1;
                state.prune_expired_desktop_edits();
                let drafts: Vec<Value> = state
                    .pending_desktop_edits
                    .drain(..)
                    .map(|entry| entry.draft)
                    .collect();
                (rx, drafts)
            } else {
                (events_tx.subscribe(), Vec::new())
            };
            let mut sub_guard = PrimarySubscriberGuard {
                session_state: session_state.clone(),
                armed: endpoint == EndpointKind::PrimaryUser,
            };
            let ack = AgentFrame {
                protocol_version: AGENT_PROTOCOL_VERSION,
                request_id,
                payload: AgentResponse::Ok(json!({ "subscribed": true })),
            };
            let write_res = async {
                write_frame_timed(&mut stream, &ack).await?;
                for draft in replayed_drafts {
                    let frame = AgentFrame {
                        protocol_version: AGENT_PROTOCOL_VERSION,
                        request_id,
                        payload: AgentResponse::Event(Box::new(AgentEvent::DesktopEditRequested {
                            draft,
                        })),
                    };
                    write_frame_timed(&mut stream, &frame).await?;
                }
                stream_events(&mut stream, endpoint, request_id, &mut rx, shutdown_rx).await
            }
            .await;
            if endpoint == EndpointKind::PrimaryUser {
                let mut state = session_state.lock().await;
                state.primary_subscribers = state.primary_subscribers.saturating_sub(1);
                sub_guard.armed = false;
            }
            return write_res;
        }

        let payload = dispatch_request(
            &mut stream,
            endpoint,
            &core,
            &session_state,
            &events_tx,
            ssh_info.as_ref(),
            shutdown_rx,
            &lock_cancel_tx,
            lock_cancel_rx,
            &frame.payload,
        )
        .await;
        let resp_frame = AgentFrame {
            protocol_version: AGENT_PROTOCOL_VERSION,
            request_id,
            payload,
        };
        write_frame_timed(&mut stream, &resp_frame).await?;
    }
}

async fn stream_events(
    stream: &mut LocalStream,
    endpoint: EndpointKind,
    request_id: u64,
    rx: &mut broadcast::Receiver<AgentEvent>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), AgentError> {
    let mut probe = [0u8; 1];
    loop {
        if *shutdown_rx.borrow_and_update() {
            drain_pending_events(stream, endpoint, request_id, rx).await?;
            return Ok(());
        }
        tokio::select! {
            biased;
            event = rx.recv() => match event {
                Ok(ev) => {
                    if !is_event_allowed(endpoint, &ev) {
                        continue;
                    }
                    let frame = AgentFrame {
                        protocol_version: AGENT_PROTOCOL_VERSION,
                        request_id,
                        payload: AgentResponse::Event(Box::new(ev)),
                    };
                    write_frame_timed(stream, &frame).await?;
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
            },
            _ = shutdown_rx.changed() => {
                drain_pending_events(stream, endpoint, request_id, rx).await?;
                return Ok(());
            }
            read_res = stream.read(&mut probe) => match read_res {
                Ok(0) => return Ok(()),
                Ok(_) => {
                    return Err(AgentError::InvalidFrame(
                        "unexpected client data on event stream".into(),
                    ));
                }
                Err(err) => return Err(AgentError::Io(err)),
            }
        }
    }
}

async fn drain_pending_events(
    stream: &mut LocalStream,
    endpoint: EndpointKind,
    request_id: u64,
    rx: &mut broadcast::Receiver<AgentEvent>,
) -> Result<(), AgentError> {
    loop {
        match rx.try_recv() {
            Ok(ev) => {
                if !is_event_allowed(endpoint, &ev) {
                    continue;
                }
                let frame = AgentFrame {
                    protocol_version: AGENT_PROTOCOL_VERSION,
                    request_id,
                    payload: AgentResponse::Event(Box::new(ev)),
                };
                write_frame_timed(stream, &frame).await?;
            }
            Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
            Err(broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed) => {
                return Ok(());
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_request(
    stream: &mut LocalStream,
    endpoint: EndpointKind,
    core: &Arc<Mutex<VaultCore>>,
    session_state: &Arc<Mutex<SessionGuardState>>,
    events_tx: &broadcast::Sender<AgentEvent>,
    ssh_info: Option<&SshEndpointInfo>,
    shutdown_rx: &mut watch::Receiver<bool>,
    lock_cancel_tx: &watch::Sender<u64>,
    lock_cancel_rx: &mut watch::Receiver<u64>,
    req: &AgentRequest,
) -> AgentResponse {
    let dispatch_start = Instant::now();
    let req_kind = req.kind_name();
    tracing::debug!(?endpoint, request = req_kind, "ipc request start");
    let response = dispatch_request_inner(
        stream,
        endpoint,
        core,
        session_state,
        events_tx,
        ssh_info,
        shutdown_rx,
        lock_cancel_tx,
        lock_cancel_rx,
        req,
    )
    .await;
    let elapsed_ms = dispatch_start.elapsed().as_millis() as u64;
    match &response {
        AgentResponse::Ok(_) => {
            tracing::debug!(?endpoint, request = req_kind, elapsed_ms, "ipc request ok");
        }
        AgentResponse::Err { code, .. } => {
            tracing::warn!(?endpoint, request = req_kind, code = %code, elapsed_ms, "ipc request error");
        }
        _ => {}
    }
    response
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_request_inner(
    stream: &mut LocalStream,
    endpoint: EndpointKind,
    core: &Arc<Mutex<VaultCore>>,
    session_state: &Arc<Mutex<SessionGuardState>>,
    events_tx: &broadcast::Sender<AgentEvent>,
    ssh_info: Option<&SshEndpointInfo>,
    shutdown_rx: &mut watch::Receiver<bool>,
    lock_cancel_tx: &watch::Sender<u64>,
    lock_cancel_rx: &mut watch::Receiver<u64>,
    req: &AgentRequest,
) -> AgentResponse {
    match req {
        AgentRequest::Status => {
            let (unlocked, online, account_id, email, server_url, newly_locked) = {
                let mut guard = core.lock().await;
                let newly_locked = guard.check_idle_timeout();
                if newly_locked {
                    session_state.lock().await.reset_on_lock();
                }
                let summary = guard.active_account_profile_summary();
                let (acct, email, server_url) = match summary {
                    Some((id, mail, url)) => (Some(id), Some(mail), Some(url)),
                    None => (guard.active_account_id().map(|id| id.0), None, None),
                };
                (
                    guard.is_unlocked(),
                    guard.is_online(),
                    acct,
                    email,
                    server_url,
                    newly_locked,
                )
            };
            if newly_locked {
                let _ = events_tx.send(AgentEvent::Locked);
            }
            AgentResponse::Ok(json!({
                "unlocked": unlocked,
                "online": online,
                "account_id": account_id,
                "email": email,
                "server_url": server_url,
                "protocol_version": AGENT_PROTOCOL_VERSION,
                "client_version": fw_api::effective_client_version(),
                "pid": std::process::id(),
            }))
        }
        AgentRequest::LoginPassword {
            server_url,
            custom_ca_pem,
            email,
            password,
            two_factor,
            new_device_otp,
        } => {
            let tf = match two_factor.as_ref().map(parse_two_factor_dto).transpose() {
                Ok(v) => v,
                Err(err) => return core_error_to_response(err),
            };
            let (online, result) = {
                let mut guard = core.lock().await;
                let prev_endpoints = guard.endpoints().clone();
                let prev_account = guard.active_account_id();
                let locked_on_switch =
                    match guard.configure_server(server_url, custom_ca_pem.as_deref()) {
                        Ok(locked) => locked,
                        Err(err) => return core_error_to_response(err),
                    };
                let server_switched = guard.endpoints() != &prev_endpoints;
                if locked_on_switch || server_switched {
                    let mut state = session_state.lock().await;
                    if locked_on_switch {
                        state.reset_on_lock();
                    }
                    if server_switched {
                        state.clear_desktop_edits();
                    }
                }
                if locked_on_switch {
                    let _ = events_tx.send(AgentEvent::Locked);
                }
                let res = run_cancellable(
                    guard.login_password(email, password.as_str(), tf, new_device_otp.as_deref()),
                    shutdown_rx,
                    lock_cancel_rx,
                )
                .await;
                if let Ok(ref new_account) = res {
                    let mut state = session_state.lock().await;
                    state.reset_on_lock();
                    state.note_unlocked(guard.idle_timeout_secs());
                    if prev_account
                        .as_ref()
                        .is_some_and(|prev| prev != new_account)
                    {
                        state.clear_desktop_edits();
                    }
                }
                (guard.is_online(), res)
            };
            match result {
                Ok(account_id) => {
                    let _ = events_tx.send(AgentEvent::Unlocked);
                    AgentResponse::Ok(json!({
                        "account_id": account_id.0,
                        "unlocked": true,
                        "online": online,
                    }))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::LoginApiKey {
            server_url,
            custom_ca_pem,
            client_id,
            client_secret,
        } => {
            let (was_unlocked, online, result) = {
                let mut guard = core.lock().await;
                let prev_endpoints = guard.endpoints().clone();
                let prev_account = guard.active_account_id();
                let locked_on_switch =
                    match guard.configure_server(server_url, custom_ca_pem.as_deref()) {
                        Ok(locked) => locked,
                        Err(err) => return core_error_to_response(err),
                    };
                let server_switched = guard.endpoints() != &prev_endpoints;
                if locked_on_switch || server_switched {
                    let mut state = session_state.lock().await;
                    if locked_on_switch {
                        state.reset_on_lock();
                    }
                    if server_switched {
                        state.clear_desktop_edits();
                    }
                }
                if locked_on_switch {
                    let _ = events_tx.send(AgentEvent::Locked);
                }
                let was_unlocked = guard.is_unlocked();
                let res = run_cancellable(
                    guard.login_api_key(client_id, client_secret.as_str()),
                    shutdown_rx,
                    lock_cancel_rx,
                )
                .await;
                if let Ok(ref new_account) = res {
                    let mut state = session_state.lock().await;
                    state.reset_on_lock();
                    if prev_account
                        .as_ref()
                        .is_some_and(|prev| prev != new_account)
                    {
                        state.clear_desktop_edits();
                    }
                }
                (was_unlocked, guard.is_online(), res)
            };
            match result {
                Ok(account_id) => {
                    if was_unlocked {
                        let _ = events_tx.send(AgentEvent::Locked);
                    }
                    AgentResponse::Ok(json!({
                        "account_id": account_id.0,
                        "unlocked": false,
                        "online": online,
                    }))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Logout => {
            signal_lock_cancel(lock_cancel_tx);
            let was_unlocked = {
                let mut guard = core.lock().await;
                let was_unlocked = guard.is_unlocked();
                guard.logout();
                let mut state = session_state.lock().await;
                state.reset_on_lock();
                state.clear_desktop_edits();
                was_unlocked
            };
            if was_unlocked {
                let _ = events_tx.send(AgentEvent::Locked);
            }
            AgentResponse::Ok(json!({
                "logged_out": true,
                "unlocked": false,
            }))
        }
        AgentRequest::Unlock {
            account_id,
            password,
        } => {
            let (online, result) = {
                let mut guard = core.lock().await;
                let res = run_cancellable(
                    guard.unlock_with_password_and_reconnect(
                        &AccountId(account_id.clone()),
                        password,
                    ),
                    shutdown_rx,
                    lock_cancel_rx,
                )
                .await;
                if res.is_ok() {
                    let mut state = session_state.lock().await;
                    state.reset_on_lock();
                    state.note_unlocked(guard.idle_timeout_secs());
                }
                (guard.is_online(), res)
            };
            match result {
                Ok(()) => {
                    let _ = events_tx.send(AgentEvent::Unlocked);
                    AgentResponse::Ok(json!({
                        "account_id": account_id,
                        "unlocked": true,
                        "online": online,
                    }))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Lock => {
            signal_lock_cancel(lock_cancel_tx);
            let was_unlocked = {
                let mut guard = core.lock().await;
                let was_unlocked = guard.is_unlocked();
                guard.lock();
                session_state.lock().await.reset_on_lock();
                was_unlocked
            };
            if was_unlocked {
                let _ = events_tx.send(AgentEvent::Locked);
            }
            AgentResponse::Ok(json!({ "unlocked": false }))
        }
        AgentRequest::Sync => {
            let result = {
                let mut guard = core.lock().await;
                let res = run_cancellable(guard.sync(), shutdown_rx, lock_cancel_rx).await;
                if res.is_ok() && guard.is_unlocked() {
                    session_state
                        .lock()
                        .await
                        .note_unlocked(guard.idle_timeout_secs());
                }
                res
            };
            match result {
                Ok(()) => {
                    let _ = events_tx.send(AgentEvent::SyncCompleted);
                    AgentResponse::Ok(json!({ "synced": true }))
                }
                Err(CoreError::Locked) => {
                    session_state.lock().await.reset_on_lock();
                    let _ = events_tx.send(AgentEvent::Locked);
                    core_error_to_response(CoreError::Locked)
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::List => {
            let result = {
                let guard = core.lock().await;
                guard.list_items()
            };
            match result {
                Ok(items) => {
                    AgentResponse::Ok(Value::Array(items.iter().map(summary_to_json).collect()))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Search { query } => {
            let result = {
                let guard = core.lock().await;
                guard.search_items(query)
            };
            match result {
                Ok(items) => {
                    AgentResponse::Ok(Value::Array(items.iter().map(summary_to_json).collect()))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::MatchUris { url } => {
            let result = {
                let guard = core.lock().await;
                guard.match_uris(url)
            };
            match result {
                Ok(items) => {
                    AgentResponse::Ok(Value::Array(items.iter().map(summary_to_json).collect()))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::RecordItemUse { id, used_at_ms } => {
            // Never trust client-supplied timestamps from the restricted NM endpoint.
            let effective_ts = if endpoint == EndpointKind::RestrictedNativeMessaging {
                None
            } else {
                *used_at_ms
            };
            let result = {
                let mut guard = core.lock().await;
                guard.record_item_use(id, effective_ts)
            };
            match result {
                Ok(last_used_utc) => {
                    let _ = events_tx.send(AgentEvent::ItemUsed {
                        id: id.clone(),
                        last_used_utc,
                    });
                    AgentResponse::Ok(json!({
                        "id": id,
                        "last_used_utc": last_used_utc,
                    }))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::GetFillCredentials { id, url } => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let (result, recorded_use) = {
                let mut guard = core.lock().await;
                let res = match guard.match_uris(url) {
                    Ok(matched) => {
                        if !matched.iter().any(|item| item.id == *id) {
                            Err(None)
                        } else {
                            match guard.get_item(id) {
                                Ok(item) => {
                                    if item.deleted_date.is_some() {
                                        Err(Some(CoreError::NotFound))
                                    } else {
                                        match &item.data {
                                            VaultItemData::Login(login) => {
                                                let totp_code = login
                                                    .totp
                                                    .as_deref()
                                                    .filter(|s| !s.is_empty())
                                                    .and_then(|secret| {
                                                        guard
                                                            .compute_totp(secret, now)
                                                            .ok()
                                                            .map(|c| c.code.clone())
                                                    });
                                                Ok(json!({
                                                    "id": item.id,
                                                    "name": item.name,
                                                    "username": login.username,
                                                    "password": login.password,
                                                    "totp_code": totp_code,
                                                }))
                                            }
                                            _ => Err(Some(CoreError::InvalidInput(
                                                "item is not a login credential".to_string(),
                                            ))),
                                        }
                                    }
                                }
                                Err(err) => Err(Some(err)),
                            }
                        }
                    }
                    Err(err) => Err(Some(err)),
                };
                let recorded = if res.is_ok() {
                    guard.record_item_use(id, None).ok()
                } else {
                    None
                };
                (res, recorded)
            };
            if let Some(last_used_utc) = recorded_use {
                let _ = events_tx.send(AgentEvent::ItemUsed {
                    id: id.clone(),
                    last_used_utc,
                });
            }
            match result {
                Ok(payload) => AgentResponse::Ok(payload),
                Err(None) => AgentResponse::Err {
                    code: "FORBIDDEN_SCOPE".to_string(),
                    message: "item does not match requested url".to_string(),
                },
                Err(Some(err)) => core_error_to_response(err),
            }
        }
        AgentRequest::GetItemTotp { id, url } => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let (result, newly_locked) = {
                let mut guard = core.lock().await;
                let newly_locked = guard.check_idle_timeout();
                if newly_locked {
                    session_state.lock().await.reset_on_lock();
                    (Err(Some(CoreError::Locked)), true)
                } else {
                    let res = match guard.match_uris(url) {
                        Ok(matched) => {
                            if !matched.iter().any(|item| item.id == *id) {
                                Err(None)
                            } else {
                                match guard.get_item(id) {
                                    Ok(item) => {
                                        if item.deleted_date.is_some() {
                                            Err(Some(CoreError::NotFound))
                                        } else {
                                            match &item.data {
                                                VaultItemData::Login(login) => {
                                                    match login
                                                        .totp
                                                        .as_deref()
                                                        .map(str::trim)
                                                        .filter(|s| !s.is_empty())
                                                    {
                                                        Some(secret) => guard
                                                            .compute_totp(secret, now)
                                                            .map(|code| totp_to_json(&code))
                                                            .map_err(Some),
                                                        None => Err(Some(CoreError::InvalidInput(
                                                            "item has no TOTP secret configured"
                                                                .to_string(),
                                                        ))),
                                                    }
                                                }
                                                _ => Err(Some(CoreError::InvalidInput(
                                                    "item is not a login credential".to_string(),
                                                ))),
                                            }
                                        }
                                    }
                                    Err(err) => Err(Some(err)),
                                }
                            }
                        }
                        Err(err) => Err(Some(err)),
                    };
                    (res, false)
                }
            };
            if newly_locked {
                let _ = events_tx.send(AgentEvent::Locked);
            }
            match result {
                Ok(payload) => AgentResponse::Ok(payload),
                Err(None) => AgentResponse::Err {
                    code: "FORBIDDEN_SCOPE".to_string(),
                    message: "item does not match requested url".to_string(),
                },
                Err(Some(err)) => core_error_to_response(err),
            }
        }
        AgentRequest::CheckCredentialSave {
            url,
            username,
            password,
        } => {
            let result = {
                let guard = core.lock().await;
                guard.match_uris(url).map(|matched| {
                    let req_user = username.trim().to_ascii_lowercase();
                    let mut login_items = Vec::new();
                    for summary in matched {
                        if let Ok(item) = guard.get_item(&summary.id) {
                            if item.deleted_date.is_some() {
                                continue;
                            }
                            if let VaultItemData::Login(ref login) = item.data {
                                login_items.push((
                                    item.id.clone(),
                                    item.name.clone(),
                                    login.username.clone(),
                                    login.password.clone(),
                                ));
                            }
                        }
                    }

                    // 1. Exact unchanged check (same user case-insensitively, or empty user with exact matching password)
                    for (id, name, existing_user, existing_pw) in &login_items {
                        let norm_existing = existing_user
                            .as_deref()
                            .unwrap_or("")
                            .trim()
                            .to_ascii_lowercase();
                        let user_matches = (!req_user.is_empty() && norm_existing == req_user)
                            || req_user.is_empty();
                        if user_matches && existing_pw.as_deref() == Some(password.as_str()) {
                            return json!({
                                "action": "unchanged",
                                "item_id": id,
                                "item_name": name,
                            });
                        }
                    }

                    // 2. Update check (same non-empty username, or empty username with exactly 1 login item)
                    if !req_user.is_empty() {
                        if let Some((id, name, existing_user, _)) =
                            login_items.iter().find(|(_, _, u, _)| {
                                u.as_deref().unwrap_or("").trim().to_ascii_lowercase() == req_user
                            })
                        {
                            return json!({
                                "action": "update",
                                "item_id": id,
                                "item_name": name,
                                "existing_username": existing_user,
                            });
                        }
                    } else if login_items.len() == 1 {
                        let (id, name, existing_user, _) = &login_items[0];
                        return json!({
                            "action": "update",
                            "item_id": id,
                            "item_name": name,
                            "existing_username": existing_user,
                        });
                    }

                    // 3. Otherwise offer to save a new item
                    json!({
                        "action": "save",
                        "item_id": Value::Null,
                        "item_name": Value::Null,
                    })
                })
            };
            match result {
                Ok(payload) => AgentResponse::Ok(payload),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Get { id } => {
            let result = {
                let guard = core.lock().await;
                guard.get_item(id)
            };
            match result {
                Ok(item) => AgentResponse::Ok(vault_item_to_json(&item)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Create { item } => {
            let new_item = match parse_new_vault_item(item.clone()) {
                Ok(i) => i,
                Err(err) => return core_error_to_response(err),
            };
            let result = {
                let mut guard = core.lock().await;
                let res =
                    run_cancellable(guard.create_item(new_item), shutdown_rx, lock_cancel_rx).await;
                if res.is_ok() && guard.is_unlocked() {
                    session_state
                        .lock()
                        .await
                        .note_unlocked(guard.idle_timeout_secs());
                }
                res
            };
            match result {
                Ok(created) => AgentResponse::Ok(vault_item_to_json(&created)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Update { id, item } => {
            let patch = match parse_vault_item(item.clone()) {
                Ok(i) => i,
                Err(err) => return core_error_to_response(err),
            };
            let result = {
                let mut guard = core.lock().await;
                let res =
                    run_cancellable(guard.update_item(id, patch), shutdown_rx, lock_cancel_rx)
                        .await;
                if res.is_ok() && guard.is_unlocked() {
                    session_state
                        .lock()
                        .await
                        .note_unlocked(guard.idle_timeout_secs());
                }
                res
            };
            match result {
                Ok(updated) => AgentResponse::Ok(vault_item_to_json(&updated)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::MoveToOrg {
            id,
            org_id,
            collection_ids,
            confirm_v1_downgrade,
        } => {
            let result = {
                let mut guard = core.lock().await;
                let res = run_cancellable(
                    guard.move_item_to_org(
                        id,
                        org_id,
                        collection_ids.clone(),
                        *confirm_v1_downgrade,
                    ),
                    shutdown_rx,
                    lock_cancel_rx,
                )
                .await;
                if res.is_ok() && guard.is_unlocked() {
                    session_state
                        .lock()
                        .await
                        .note_unlocked(guard.idle_timeout_secs());
                }
                res
            };
            match result {
                Ok(moved) => AgentResponse::Ok(vault_item_to_json(&moved)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Trash { id } => {
            let result = {
                let mut guard = core.lock().await;
                run_cancellable(guard.trash_item(id), shutdown_rx, lock_cancel_rx).await
            };
            match result {
                Ok(()) => AgentResponse::Ok(json!({ "trashed": true, "id": id })),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Restore { id } => {
            let result = {
                let mut guard = core.lock().await;
                run_cancellable(guard.restore_item(id), shutdown_rx, lock_cancel_rx).await
            };
            match result {
                Ok(restored) => AgentResponse::Ok(vault_item_to_json(&restored)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Delete { id } => {
            let result = {
                let mut guard = core.lock().await;
                run_cancellable(guard.delete_item(id), shutdown_rx, lock_cancel_rx).await
            };
            match result {
                Ok(()) => AgentResponse::Ok(json!({ "deleted": true, "id": id })),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::ListFolders => {
            let result = {
                let guard = core.lock().await;
                guard.list_folders()
            };
            match result {
                Ok(folders) => {
                    AgentResponse::Ok(Value::Array(folders.iter().map(folder_to_json).collect()))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::CreateFolder { name } => {
            let result = {
                let mut guard = core.lock().await;
                run_cancellable(guard.create_folder(name), shutdown_rx, lock_cancel_rx).await
            };
            match result {
                Ok(folder) => AgentResponse::Ok(folder_to_json(&folder)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::UpdateFolder { id, name } => {
            let result = {
                let mut guard = core.lock().await;
                run_cancellable(guard.update_folder(id, name), shutdown_rx, lock_cancel_rx).await
            };
            match result {
                Ok(folder) => AgentResponse::Ok(folder_to_json(&folder)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::DeleteFolder { id } => {
            let result = {
                let mut guard = core.lock().await;
                run_cancellable(guard.delete_folder(id), shutdown_rx, lock_cancel_rx).await
            };
            match result {
                Ok(()) => AgentResponse::Ok(json!({ "deleted": true, "id": id })),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::ListCollections => {
            let result = {
                let guard = core.lock().await;
                guard.list_collections()
            };
            match result {
                Ok(cols) => {
                    AgentResponse::Ok(Value::Array(cols.iter().map(collection_to_json).collect()))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::ListOrganizations => {
            let result = {
                let guard = core.lock().await;
                guard.list_organizations()
            };
            match result {
                Ok(orgs) => AgentResponse::Ok(Value::Array(
                    orgs.iter().map(organization_to_json).collect(),
                )),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::UploadAttachment {
            cipher_id,
            file_name,
            bytes_base64,
        } => {
            let decoded = match decode_attachment_base64(bytes_base64) {
                Ok(b) => b,
                Err(err) => return core_error_to_response(err),
            };
            let result = {
                let mut guard = core.lock().await;
                run_cancellable(
                    guard.upload_attachment(cipher_id, file_name, decoded.as_slice()),
                    shutdown_rx,
                    lock_cancel_rx,
                )
                .await
            };
            match result {
                Ok(updated) => AgentResponse::Ok(vault_item_to_json(&updated)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::DownloadAttachment {
            cipher_id,
            attachment_id,
        } => {
            let result = {
                let mut guard = core.lock().await;
                run_cancellable(
                    guard.download_attachment(cipher_id, attachment_id),
                    shutdown_rx,
                    lock_cancel_rx,
                )
                .await
            };
            match result {
                Ok(bytes) => match encode_attachment_base64(bytes.as_slice()) {
                    Ok(encoded) => AgentResponse::Ok(json!({
                        "cipher_id": cipher_id,
                        "attachment_id": attachment_id,
                        "bytes_base64": encoded.as_str(),
                        "size": bytes.len(),
                    })),
                    Err(resp) => resp,
                },
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::BiometricStatus => {
            let status = {
                let guard = core.lock().await;
                guard.biometric_status()
            };
            AgentResponse::Ok(biometric_status_to_json(&status))
        }
        AgentRequest::SetBiometricUnlock { enabled } => {
            let result = {
                let mut guard = core.lock().await;
                guard.set_biometric_unlock(*enabled)
            };
            match result {
                Ok(status) => AgentResponse::Ok(biometric_status_to_json(&status)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::UnlockWithBiometrics { account_id } => {
            // Security contract: `SecretStore` envelope protects integrity/format/profile downgrade
            // only and is NOT a standalone OS biometric barrier. Desktop callers (`fw-frb` /
            // Flutter shell) must gate this IPC request behind genuine platform biometric
            // verification (`LocalAuthentication` / Windows Hello / software-gated `fprintd`).
            let (online, result) = {
                let mut guard = core.lock().await;
                let res = run_cancellable(
                    guard.unlock_with_biometrics_and_reconnect(&AccountId(account_id.clone())),
                    shutdown_rx,
                    lock_cancel_rx,
                )
                .await;
                if res.is_ok() {
                    let mut state = session_state.lock().await;
                    state.reset_on_lock();
                    state.note_unlocked(guard.idle_timeout_secs());
                }
                (guard.is_online(), res)
            };
            match result {
                Ok(()) => {
                    let _ = events_tx.send(AgentEvent::Unlocked);
                    AgentResponse::Ok(json!({
                        "unlocked": true,
                        "online": online,
                        "account_id": account_id,
                    }))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Totp { secret_or_uri } => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let result = {
                let guard = core.lock().await;
                guard.compute_totp(secret_or_uri, now)
            };
            match result {
                Ok(code) => AgentResponse::Ok(totp_to_json(&code)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::GeneratePassword { opts } => {
            let parsed = match parse_password_gen_options(opts.clone()) {
                Ok(o) => o,
                Err(err) => return core_error_to_response(err),
            };
            let password = {
                let guard = core.lock().await;
                guard.generate_password(&parsed)
            };
            AgentResponse::Ok(json!({ "password": password }))
        }
        AgentRequest::PasskeyList {
            rp_id,
            origin,
            allow_credential_ids,
        } => {
            let (result, newly_locked) = {
                let mut guard = core.lock().await;
                let newly_locked = guard.check_idle_timeout();
                if newly_locked {
                    session_state.lock().await.reset_on_lock();
                    (Err(CoreError::Locked), true)
                } else {
                    (
                        guard.list_matching_passkeys(rp_id, origin, allow_credential_ids),
                        false,
                    )
                }
            };
            if newly_locked {
                let _ = events_tx.send(AgentEvent::Locked);
            }
            match result {
                Ok(items) => {
                    let out: Vec<Value> = items.iter().map(passkey_summary_to_json).collect();
                    AgentResponse::Ok(json!({ "credentials": out }))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::PasskeyCreateContext {
            rp_id,
            origin,
            exclude_credential_ids,
        } => {
            let (result, newly_locked) = {
                let mut guard = core.lock().await;
                let newly_locked = guard.check_idle_timeout();
                if newly_locked {
                    session_state.lock().await.reset_on_lock();
                    (Err(CoreError::Locked), true)
                } else {
                    (
                        guard.passkey_create_context(rp_id, origin, exclude_credential_ids),
                        false,
                    )
                }
            };
            if newly_locked {
                let _ = events_tx.send(AgentEvent::Locked);
            }
            match result {
                Ok(ctx) => AgentResponse::Ok(passkey_create_context_to_json(&ctx)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::PasskeyCreate { req } => {
            let mut parsed = match parse_passkey_create_request(req.clone()) {
                Ok(r) => r,
                Err(err) => return core_error_to_response(err),
            };
            let persist_mode = parsed
                .persist_mode
                .as_deref()
                .unwrap_or("ephemeral")
                .to_string();
            if endpoint == EndpointKind::RestrictedNativeMessaging {
                // Never trust client-supplied UV verification claims from the NM endpoint.
                parsed.request.uv_verified = false;
                if persist_mode == "ephemeral" && parsed.request.cipher_id.is_some() {
                    return AgentResponse::Err {
                        code: "FORBIDDEN_SCOPE".to_string(),
                        message: "restricted native messaging endpoint cannot attach passkeys to existing items"
                            .to_string(),
                    };
                }
            }
            if persist_mode == "create_new" || persist_mode == "attach_existing" {
                let target_cipher_id = if persist_mode == "attach_existing" {
                    match parsed
                        .request
                        .cipher_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        Some(cid) => Some(cid.to_string()),
                        None => {
                            return core_error_to_response(CoreError::InvalidInput(
                                "attach_existing requires non-empty cipher_id".to_string(),
                            ));
                        }
                    }
                } else {
                    if parsed.request.cipher_id.is_some() {
                        return core_error_to_response(CoreError::InvalidInput(
                            "create_new must not specify cipher_id".to_string(),
                        ));
                    }
                    None
                };

                let pre_res = {
                    let (res, newly_locked) = {
                        let mut guard = core.lock().await;
                        let newly_locked = guard.check_idle_timeout();
                        let mut state = session_state.lock().await;
                        if newly_locked {
                            state.reset_on_lock();
                            (Err(CoreError::Locked), true)
                        } else {
                            let res = guard
                                .check_passkey_create_persist_preconditions(
                                    &parsed.request,
                                    target_cipher_id.as_deref(),
                                )
                                .map(|name| (state.session_epoch, name));
                            (res, false)
                        }
                    };
                    if newly_locked {
                        let _ = events_tx.send(AgentEvent::Locked);
                    }
                    res.map_err(core_error_to_response)
                };
                let (captured_epoch, existing_item_name) = match pre_res {
                    Ok(pair) => pair,
                    Err(err_resp) => return err_resp,
                };

                let target_item_name = if persist_mode == "attach_existing" {
                    existing_item_name
                } else {
                    parsed
                        .item_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .or_else(|| {
                            (!parsed.request.rp_name.trim().is_empty())
                                .then(|| parsed.request.rp_name.trim().to_string())
                        })
                        .or_else(|| Some(parsed.request.rp_id.trim().to_string()))
                };

                let uv_required = requires_uv(parsed.user_verification.as_deref());
                if endpoint == EndpointKind::RestrictedNativeMessaging
                    || (uv_required && !parsed.request.uv_verified)
                {
                    let user_name_opt = (!parsed.request.user_name.is_empty())
                        .then_some(parsed.request.user_name.as_str());
                    match await_passkey_uv(
                        stream,
                        session_state,
                        events_tx,
                        shutdown_rx,
                        PasskeyUvPrompt {
                            rp_id: &parsed.request.rp_id,
                            origin: &parsed.request.origin,
                            action: "create",
                            user_name: user_name_opt,
                            persist_mode: Some(persist_mode.as_str()),
                            target_item_name: target_item_name.as_deref(),
                            uv_required,
                        },
                    )
                    .await
                    {
                        Ok(verified) => parsed.request.uv_verified = verified,
                        Err(err_resp) => return err_resp,
                    }
                }

                let (result, newly_locked) = {
                    let mut guard = core.lock().await;
                    let newly_locked = guard.check_idle_timeout();
                    let still_valid = {
                        let mut state = session_state.lock().await;
                        if newly_locked {
                            state.reset_on_lock();
                            false
                        } else {
                            state.session_epoch == captured_epoch && guard.is_unlocked()
                        }
                    };
                    if newly_locked {
                        (Err(CoreError::Locked), true)
                    } else if !still_valid {
                        (Err(CoreError::Locked), false)
                    } else if let Some(cid) = target_cipher_id {
                        (
                            run_cancellable(
                                guard.passkey_create_and_attach(parsed.request, &cid),
                                shutdown_rx,
                                lock_cancel_rx,
                            )
                            .await,
                            false,
                        )
                    } else {
                        (
                            run_cancellable(
                                guard.passkey_create_and_persist_new(
                                    parsed.request,
                                    parsed.item_name,
                                ),
                                shutdown_rx,
                                lock_cancel_rx,
                            )
                            .await,
                            false,
                        )
                    }
                };
                if newly_locked {
                    let _ = events_tx.send(AgentEvent::Locked);
                }
                return match result {
                    Ok((resp, _item)) => {
                        let _ = events_tx.send(AgentEvent::SyncCompleted);
                        AgentResponse::Ok(passkey_create_response_to_json(&resp))
                    }
                    Err(err) => core_error_to_response(err),
                };
            }

            let is_ephemeral = parsed.request.cipher_id.is_none();
            let captured_epoch =
                match check_passkey_preconditions(core, session_state, events_tx, |guard| {
                    guard.check_passkey_create_preconditions(&parsed.request)
                })
                .await
                {
                    Ok(epoch) => epoch,
                    Err(err_resp) => return err_resp,
                };
            if is_ephemeral
                && session_state.lock().await.ephemeral_passkeys_created
                    >= MAX_EPHEMERAL_PASSKEYS_PER_SESSION
            {
                return AgentResponse::Err {
                    code: "RATE_LIMITED".to_string(),
                    message: format!(
                        "ephemeral passkey creation limit ({MAX_EPHEMERAL_PASSKEYS_PER_SESSION}) reached for this session"
                    ),
                };
            }
            if requires_uv(parsed.user_verification.as_deref())
                && (endpoint == EndpointKind::RestrictedNativeMessaging
                    || !parsed.request.uv_verified)
            {
                let user_name_opt = (!parsed.request.user_name.is_empty())
                    .then_some(parsed.request.user_name.as_str());
                match await_passkey_uv(
                    stream,
                    session_state,
                    events_tx,
                    shutdown_rx,
                    PasskeyUvPrompt {
                        rp_id: &parsed.request.rp_id,
                        origin: &parsed.request.origin,
                        action: "create",
                        user_name: user_name_opt,
                        persist_mode: Some("ephemeral"),
                        target_item_name: None,
                        uv_required: true,
                    },
                )
                .await
                {
                    Ok(verified) => parsed.request.uv_verified = verified,
                    Err(err_resp) => return err_resp,
                }
            }
            let (result, newly_locked) = {
                let mut guard = core.lock().await;
                let newly_locked = guard.check_idle_timeout();
                let mut state = session_state.lock().await;
                if newly_locked {
                    state.reset_on_lock();
                    (Err(CoreError::Locked), true)
                } else if state.session_epoch != captured_epoch || !guard.is_unlocked() {
                    (Err(CoreError::Locked), false)
                } else if is_ephemeral
                    && state.ephemeral_passkeys_created >= MAX_EPHEMERAL_PASSKEYS_PER_SESSION
                {
                    return AgentResponse::Err {
                        code: "RATE_LIMITED".to_string(),
                        message: format!(
                            "ephemeral passkey creation limit ({MAX_EPHEMERAL_PASSKEYS_PER_SESSION}) reached for this session"
                        ),
                    };
                } else {
                    let res = guard.passkey_create(parsed.request);
                    if res.is_ok() && is_ephemeral {
                        state.ephemeral_passkeys_created += 1;
                    }
                    (res, false)
                }
            };
            if newly_locked {
                let _ = events_tx.send(AgentEvent::Locked);
            }
            match result {
                Ok(resp) => AgentResponse::Ok(passkey_create_response_to_json(&resp)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::PasskeyAssert { req } => {
            let mut parsed = match parse_passkey_assertion_request(req.clone()) {
                Ok(r) => r,
                Err(err) => return core_error_to_response(err),
            };
            if endpoint == EndpointKind::RestrictedNativeMessaging {
                parsed.request.uv_verified = false;
            }
            let captured_epoch =
                match check_passkey_preconditions(core, session_state, events_tx, |guard| {
                    guard.check_passkey_assert_preconditions(&parsed.request)
                })
                .await
                {
                    Ok(epoch) => epoch,
                    Err(err_resp) => return err_resp,
                };
            if requires_uv(parsed.user_verification.as_deref())
                && (endpoint == EndpointKind::RestrictedNativeMessaging
                    || !parsed.request.uv_verified)
            {
                match await_passkey_uv(
                    stream,
                    session_state,
                    events_tx,
                    shutdown_rx,
                    PasskeyUvPrompt {
                        rp_id: &parsed.request.rp_id,
                        origin: &parsed.request.origin,
                        action: "assert",
                        user_name: None,
                        persist_mode: None,
                        target_item_name: None,
                        uv_required: true,
                    },
                )
                .await
                {
                    Ok(verified) => parsed.request.uv_verified = verified,
                    Err(err_resp) => return err_resp,
                }
            }
            let (result, newly_locked) = {
                let mut guard = core.lock().await;
                let newly_locked = guard.check_idle_timeout();
                let mut state = session_state.lock().await;
                if newly_locked {
                    state.reset_on_lock();
                    (Err(CoreError::Locked), true)
                } else if state.session_epoch != captured_epoch || !guard.is_unlocked() {
                    (Err(CoreError::Locked), false)
                } else {
                    (
                        guard.passkey_get_assertion_with_usage(parsed.request),
                        false,
                    )
                }
            };
            if newly_locked {
                let _ = events_tx.send(AgentEvent::Locked);
            }
            match result {
                Ok((resp, used)) => {
                    if let Some((used_id, last_used_utc)) = used {
                        let _ = events_tx.send(AgentEvent::ItemUsed {
                            id: used_id,
                            last_used_utc,
                        });
                    }
                    AgentResponse::Ok(passkey_assertion_response_to_json(&resp))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::RespondPasskeyUv {
            request_id,
            approved,
            uv_verified,
            master_password,
        } => {
            if *approved {
                if let Some(pw) = master_password {
                    let exists = session_state
                        .lock()
                        .await
                        .pending_uv_approvals
                        .contains_key(request_id);
                    if !exists {
                        return AgentResponse::Err {
                            code: "NOT_FOUND".to_string(),
                            message: "pending passkey UV request not found or expired".to_string(),
                        };
                    }
                    let verify_res = {
                        let mut guard = core.lock().await;
                        if guard.check_idle_timeout() {
                            session_state.lock().await.reset_on_lock();
                            let _ = events_tx.send(AgentEvent::Locked);
                            Err(CoreError::Locked)
                        } else {
                            guard.verify_master_password(pw.as_str())
                        }
                    };
                    match verify_res {
                        Ok(()) => {
                            let sender = session_state
                                .lock()
                                .await
                                .pending_uv_approvals
                                .remove(request_id);
                            return match sender {
                                Some(tx) => {
                                    if tx
                                        .send(PasskeyUvDecision {
                                            approved: true,
                                            uv_verified: true,
                                        })
                                        .is_ok()
                                    {
                                        AgentResponse::Ok(json!({ "accepted": true }))
                                    } else {
                                        AgentResponse::Err {
                                            code: "NOT_FOUND".to_string(),
                                            message:
                                                "pending passkey UV request not found or expired"
                                                    .to_string(),
                                        }
                                    }
                                }
                                None => AgentResponse::Err {
                                    code: "NOT_FOUND".to_string(),
                                    message: "pending passkey UV request not found or expired"
                                        .to_string(),
                                },
                            };
                        }
                        Err(CoreError::Crypto(_)) => {
                            // Keep request_id pending so the user can retry in PasskeyUvDialog.
                            return AgentResponse::Err {
                                code: "INVALID_MASTER_PASSWORD".to_string(),
                                message: "master password is incorrect".to_string(),
                            };
                        }
                        Err(other) => return core_error_to_response(other),
                    }
                }
            }
            let sender = session_state
                .lock()
                .await
                .pending_uv_approvals
                .remove(request_id);
            match sender {
                Some(tx) => {
                    if tx
                        .send(PasskeyUvDecision {
                            approved: *approved,
                            uv_verified: *uv_verified,
                        })
                        .is_ok()
                    {
                        AgentResponse::Ok(json!({ "accepted": true }))
                    } else {
                        AgentResponse::Err {
                            code: "NOT_FOUND".to_string(),
                            message: "pending passkey UV request not found or expired".to_string(),
                        }
                    }
                }
                None => AgentResponse::Err {
                    code: "NOT_FOUND".to_string(),
                    message: "pending passkey UV request not found or expired".to_string(),
                },
            }
        }
        AgentRequest::RespondSshApproval {
            request_id,
            approved,
            grace_seconds,
            until_lock,
        } => {
            let sender = session_state
                .lock()
                .await
                .pending_ssh_approvals
                .remove(request_id);
            match sender {
                Some(tx) => {
                    if tx
                        .send(SshApprovalDecision {
                            approved: *approved,
                            grace_seconds: if *approved && !*until_lock {
                                *grace_seconds
                            } else {
                                0
                            },
                            until_lock: *approved && *until_lock,
                        })
                        .is_ok()
                    {
                        AgentResponse::Ok(json!({ "accepted": true }))
                    } else {
                        AgentResponse::Err {
                            code: "NOT_FOUND".to_string(),
                            message: "pending SSH approval request not found or expired"
                                .to_string(),
                        }
                    }
                }
                None => AgentResponse::Err {
                    code: "NOT_FOUND".to_string(),
                    message: "pending SSH approval request not found or expired".to_string(),
                },
            }
        }
        AgentRequest::SetAutoLockTimeout { idle_timeout_secs } => {
            let (effective, newly_locked) = {
                let mut guard = core.lock().await;
                let newly_locked = guard.check_idle_timeout();
                guard.set_idle_timeout_secs(*idle_timeout_secs);
                let effective = guard.idle_timeout_secs();
                let mut state = session_state.lock().await;
                if newly_locked {
                    state.reset_on_lock();
                }
                state.idle_timeout_secs = effective;
                (effective, newly_locked)
            };
            if newly_locked {
                let _ = events_tx.send(AgentEvent::Locked);
            }
            AgentResponse::Ok(json!({ "idle_timeout_secs": effective }))
        }
        AgentRequest::SshAgentStatus => {
            let (unlocked, keys_count, newly_locked) = {
                let mut guard = core.lock().await;
                let newly_locked = guard.check_idle_timeout();
                if newly_locked {
                    session_state.lock().await.reset_on_lock();
                }
                let unlocked = !newly_locked && guard.is_unlocked();
                let count = if unlocked && ssh_info.is_some() {
                    ssh_agent::count_available_ssh_keys(&guard)
                } else {
                    0
                };
                (unlocked, count, newly_locked)
            };
            if newly_locked {
                let _ = events_tx.send(AgentEvent::Locked);
            }
            match ssh_info {
                Some(info) => AgentResponse::Ok(json!({
                    "enabled": true,
                    "running": true,
                    "socket_path": info.socket_path,
                    "using_fallback": info.using_fallback,
                    "unlocked": unlocked,
                    "keys_count": keys_count,
                })),
                None => AgentResponse::Ok(json!({
                    "enabled": false,
                    "running": false,
                    "socket_path": Value::Null,
                    "using_fallback": false,
                    "unlocked": unlocked,
                    "keys_count": 0,
                })),
            }
        }
        AgentRequest::RequestDesktopEdit { draft } => {
            if json_exceeds_limit(draft, MAX_DESKTOP_EDIT_BYTES) {
                return AgentResponse::Err {
                    code: "DRAFT_TOO_LARGE".to_string(),
                    message: format!(
                        "desktop edit draft exceeds maximum size ({MAX_DESKTOP_EDIT_BYTES} bytes)"
                    ),
                };
            }
            let should_launch = {
                let mut state = session_state.lock().await;
                if state.primary_subscribers == 0 {
                    state.queue_desktop_edit(draft.clone());
                    true
                } else {
                    let _ = events_tx.send(AgentEvent::DesktopEditRequested {
                        draft: draft.clone(),
                    });
                    false
                }
            };
            if should_launch {
                maybe_launch_desktop_app();
            }
            AgentResponse::Ok(json!({ "accepted": true }))
        }
        AgentRequest::RequestDesktopUnlock { reason } => {
            let primary_connected = {
                let state = session_state.lock().await;
                let connected = state.primary_subscribers > 0;
                let _ = events_tx.send(AgentEvent::DesktopUnlockRequested {
                    reason: reason.clone(),
                });
                connected
            };
            if !primary_connected {
                maybe_launch_desktop_app();
            }
            AgentResponse::Ok(json!({
                "accepted": true,
                "primary_connected": primary_connected,
            }))
        }
        AgentRequest::ExportVault {
            master_password,
            format,
            export_password,
        } => {
            let parsed_format = match ExportFormat::parse(format) {
                Ok(fmt) => fmt,
                Err(err) => return core_error_to_response(err),
            };
            let result = {
                let mut guard = core.lock().await;
                guard.export_vault(master_password, parsed_format, export_password.as_deref())
            };
            match result {
                Ok(data) => AgentResponse::Ok(json!({
                    "format": parsed_format.as_str(),
                    "data": data.as_str(),
                })),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::ChangeMasterPassword {
            current_password,
            new_password,
            new_hint,
        } => {
            let result = {
                let mut guard = core.lock().await;
                let res = run_cancellable(
                    guard.change_master_password(
                        current_password,
                        new_password,
                        new_hint.as_deref(),
                    ),
                    shutdown_rx,
                    lock_cancel_rx,
                )
                .await;
                if res.is_ok() {
                    let mut state = session_state.lock().await;
                    state.reset_on_lock();
                    state.clear_desktop_edits();
                }
                res
            };
            match result {
                Ok(()) => {
                    let _ = events_tx.send(AgentEvent::Locked);
                    AgentResponse::Ok(json!({
                        "changed": true,
                        "locked": true,
                    }))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::DeleteAccount { master_password } => {
            let result = {
                let mut guard = core.lock().await;
                let res = run_cancellable(
                    guard.delete_account(master_password),
                    shutdown_rx,
                    lock_cancel_rx,
                )
                .await;
                if res.is_ok() {
                    let mut state = session_state.lock().await;
                    state.reset_on_lock();
                    state.clear_desktop_edits();
                }
                res
            };
            match result {
                Ok(()) => {
                    let _ = events_tx.send(AgentEvent::Locked);
                    AgentResponse::Ok(json!({
                        "deleted": true,
                    }))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::SetDebugMode { enabled } => {
            let logger = AgentLogController::standalone();
            logger.set_debug_mode(*enabled);
            AgentResponse::Ok(json!({
                "debug_mode": logger.is_debug_mode(),
                "log_file_path": logger.log_file_path(),
            }))
        }
        AgentRequest::GetDebugLogs { limit } => {
            let logger = AgentLogController::standalone();
            let entries = logger.recent_entries(limit.unwrap_or(200));
            AgentResponse::Ok(json!({
                "debug_mode": logger.is_debug_mode(),
                "log_file_path": logger.log_file_path(),
                "entries": entries,
            }))
        }
        AgentRequest::ClearDebugLogs => {
            let logger = AgentLogController::standalone();
            logger.clear_entries();
            AgentResponse::Ok(json!({
                "cleared": true,
                "debug_mode": logger.is_debug_mode(),
                "log_file_path": logger.log_file_path(),
            }))
        }
        AgentRequest::SubscribeEvents => AgentResponse::Err {
            code: "INVALID_REQUEST".to_string(),
            message: "SubscribeEvents must be handled on the connection loop".to_string(),
        },
        AgentRequest::Shutdown => AgentResponse::Ok(json!({ "shutting_down": true })),
    }
}

fn requires_uv(user_verification: Option<&str>) -> bool {
    user_verification.is_some_and(|v| v.eq_ignore_ascii_case("required"))
}

struct CountingLimitWriter {
    remaining: usize,
}

impl std::io::Write for CountingLimitWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.len() > self.remaining {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "json byte limit exceeded",
            ));
        }
        self.remaining -= buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn json_exceeds_limit(value: &Value, max_bytes: usize) -> bool {
    let mut writer = CountingLimitWriter {
        remaining: max_bytes,
    };
    serde_json::to_writer(&mut writer, value).is_err()
}

struct PendingUvGuard {
    session_state: Arc<Mutex<SessionGuardState>>,
    request_id: String,
    armed: bool,
}

impl Drop for PendingUvGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let request_id = std::mem::take(&mut self.request_id);
        if let Ok(mut state) = self.session_state.try_lock() {
            state.pending_uv_approvals.remove(&request_id);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let session_state = self.session_state.clone();
            handle.spawn(async move {
                session_state
                    .lock()
                    .await
                    .pending_uv_approvals
                    .remove(&request_id);
            });
        }
    }
}

async fn check_passkey_preconditions(
    core: &Arc<Mutex<VaultCore>>,
    session_state: &Arc<Mutex<SessionGuardState>>,
    events_tx: &broadcast::Sender<AgentEvent>,
    check: impl FnOnce(&VaultCore) -> Result<(), CoreError>,
) -> Result<u64, AgentResponse> {
    let (res, newly_locked) = {
        let mut guard = core.lock().await;
        let newly_locked = guard.check_idle_timeout();
        let mut state = session_state.lock().await;
        if newly_locked {
            state.reset_on_lock();
            (Err(CoreError::Locked), true)
        } else {
            let res = check(&guard).map(|()| state.session_epoch);
            (res, false)
        }
    };
    if newly_locked {
        let _ = events_tx.send(AgentEvent::Locked);
    }
    res.map_err(core_error_to_response)
}

struct PasskeyUvPrompt<'a> {
    rp_id: &'a str,
    origin: &'a str,
    action: &'a str,
    user_name: Option<&'a str>,
    persist_mode: Option<&'a str>,
    target_item_name: Option<&'a str>,
    uv_required: bool,
}

async fn await_passkey_uv(
    stream: &mut LocalStream,
    session_state: &Arc<Mutex<SessionGuardState>>,
    events_tx: &broadcast::Sender<AgentEvent>,
    shutdown_rx: &mut watch::Receiver<bool>,
    prompt: PasskeyUvPrompt<'_>,
) -> Result<bool, AgentResponse> {
    let (tx, mut rx) = oneshot::channel();
    let request_id = {
        let mut state = session_state.lock().await;
        if state.primary_subscribers == 0 {
            return Err(AgentResponse::Err {
                code: "NO_APPROVER".to_string(),
                message: "no desktop client connected to perform user verification".to_string(),
            });
        }
        if state.pending_uv_approvals.len() >= MAX_PENDING_UV_APPROVALS {
            return Err(AgentResponse::Err {
                code: "RATE_LIMITED".to_string(),
                message: "too many pending passkey verification requests".to_string(),
            });
        }
        state.next_uv_request_id = state.next_uv_request_id.wrapping_add(1);
        let id = format!("pk-uv-{}", state.next_uv_request_id);
        state.pending_uv_approvals.insert(id.clone(), tx);
        let _ = events_tx.send(AgentEvent::PasskeyUvRequested {
            request_id: id.clone(),
            rp_id: prompt.rp_id.to_string(),
            origin: prompt.origin.to_string(),
            action: prompt.action.to_string(),
            user_name: prompt.user_name.map(ToOwned::to_owned),
            persist_mode: prompt.persist_mode.map(ToOwned::to_owned),
            target_item_name: prompt.target_item_name.map(ToOwned::to_owned),
            uv_required: prompt.uv_required,
        });
        id
    };
    let mut guard = PendingUvGuard {
        session_state: session_state.clone(),
        request_id: request_id.clone(),
        armed: true,
    };
    let mut probe = [0u8; 1];

    tokio::select! {
        res = &mut rx => {
            guard.armed = false;
            match res {
                Ok(PasskeyUvDecision { approved: false, .. }) => Err(AgentResponse::Err {
                    code: "USER_CANCELLED".to_string(),
                    message: "passkey user verification was cancelled".to_string(),
                }),
                Ok(PasskeyUvDecision { approved: true, uv_verified: false }) => {
                    if prompt.uv_required {
                        Err(AgentResponse::Err {
                            code: "UV_REQUIRED".to_string(),
                            message: "passkey operation requires completed user verification".to_string(),
                        })
                    } else {
                        Ok(false)
                    }
                }
                Ok(PasskeyUvDecision { approved: true, uv_verified: true }) => Ok(true),
                Err(_) => Err(core_error_to_response(CoreError::Locked)),
            }
        }
        read_res = stream.read(&mut probe) => {
            session_state.lock().await.pending_uv_approvals.remove(&request_id);
            guard.armed = false;
            match read_res {
                Ok(0) | Err(_) => Err(AgentResponse::Err {
                    code: "CLIENT_DISCONNECTED".to_string(),
                    message: "caller disconnected while awaiting passkey user verification".to_string(),
                }),
                Ok(_) => Err(AgentResponse::Err {
                    code: "INVALID_REQUEST".to_string(),
                    message: "unexpected data received while awaiting passkey user verification".to_string(),
                }),
            }
        }
        _ = tokio::time::sleep(PASSKEY_UV_TIMEOUT) => {
            session_state.lock().await.pending_uv_approvals.remove(&request_id);
            guard.armed = false;
            Err(AgentResponse::Err {
                code: "UV_TIMEOUT".to_string(),
                message: "timed out awaiting passkey user verification".to_string(),
            })
        }
        _ = shutdown_rx.changed() => {
            session_state.lock().await.pending_uv_approvals.remove(&request_id);
            guard.armed = false;
            Err(AgentResponse::Err {
                code: "LOCKED".to_string(),
                message: "agent is shutting down".to_string(),
            })
        }
    }
}

fn maybe_launch_desktop_app() {
    let Some(bin) = std::env::var_os("FW_DESKTOP_APP_BIN").filter(|v| !v.is_empty()) else {
        return;
    };
    let mut cmd = ProcessCommand::new(bin);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `setsid` is async-signal-safe and detaches the launched desktop app.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
    }
    let _ = cmd.spawn();
}

/// Async client for communicating with a local `fw-agent` endpoint.
pub struct AgentClient {
    stream: LocalStream,
    next_request_id: u64,
}

impl AgentClient {
    /// Connects to a local `fw-agent` endpoint and verifies the server's peer identity.
    pub async fn connect(endpoint: &Path) -> Result<Self, AgentError> {
        let stream = transport::connect(endpoint).await?;
        Ok(Self {
            stream,
            next_request_id: 1,
        })
    }

    /// Sends a request using [`AGENT_PROTOCOL_VERSION`] and waits for its response frame.
    pub async fn call(&mut self, req: AgentRequest) -> Result<AgentResponse, AgentError> {
        self.call_with_version(AGENT_PROTOCOL_VERSION, req).await
    }

    /// Sends a request with an explicit `protocol_version` header and waits for its response frame.
    pub async fn call_with_version(
        &mut self,
        protocol_version: u32,
        req: AgentRequest,
    ) -> Result<AgentResponse, AgentError> {
        let request_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1);

        let frame = AgentFrame {
            protocol_version,
            request_id,
            payload: req,
        };
        write_frame(&mut self.stream, &frame).await?;
        let resp = read_frame::<_, AgentResponse>(&mut self.stream)
            .await?
            .ok_or(AgentError::ConnectionClosed)?;
        if resp.request_id != request_id {
            return Err(AgentError::InvalidFrame(format!(
                "mismatched response request_id: expected {request_id}, got {}",
                resp.request_id
            )));
        }
        Ok(resp.payload)
    }

    /// Upgrades this connection into an asynchronous [`EventStream`].
    pub async fn subscribe_events(mut self) -> Result<EventStream, AgentError> {
        let resp = self.call(AgentRequest::SubscribeEvents).await?;
        match resp {
            AgentResponse::Ok(_) => Ok(EventStream {
                stream: self.stream,
            }),
            AgentResponse::Err { code, message } => Err(AgentError::Remote { code, message }),
            AgentResponse::VersionMismatch { expected, got } => {
                Err(AgentError::ProtocolVersionMismatch { expected, got })
            }
            AgentResponse::Event(_) => Err(AgentError::InvalidFrame(
                "unexpected event frame before subscription acknowledgement".into(),
            )),
        }
    }
}

/// Asynchronous stream of [`AgentEvent`] frames pushed by `fw-agent`.
pub struct EventStream {
    stream: LocalStream,
}

impl EventStream {
    /// Reads the next broadcast event, returning `Ok(None)` when the daemon closes the stream.
    pub async fn next(&mut self) -> Result<Option<AgentEvent>, AgentError> {
        match read_frame::<_, AgentResponse>(&mut self.stream).await? {
            Some(frame) => match frame.payload {
                AgentResponse::Event(ev) => Ok(Some(*ev)),
                other => Err(AgentError::InvalidFrame(format!(
                    "expected AgentResponse::Event on event stream, got {other:?}"
                ))),
            },
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_transient_accept_error_classification() {
        assert!(is_transient_accept_error(
            &AgentError::PeerVerificationFailed("uid mismatch".into())
        ));
        assert!(is_transient_accept_error(&AgentError::Io(
            std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset")
        )));
        assert!(is_transient_accept_error(&AgentError::Io(
            std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "aborted")
        )));
        assert!(is_transient_accept_error(&AgentError::Io(
            std::io::Error::new(std::io::ErrorKind::Interrupted, "eintr")
        )));
        #[cfg(unix)]
        {
            let emfile = AgentError::Io(std::io::Error::from_raw_os_error(libc::EMFILE));
            assert!(is_transient_accept_error(&emfile));
            assert!(needs_accept_backoff(&emfile));

            let ebadf = AgentError::Io(std::io::Error::from_raw_os_error(libc::EBADF));
            assert!(!is_transient_accept_error(&ebadf));
            assert!(!needs_accept_backoff(&ebadf));
        }
    }

    #[tokio::test]
    async fn test_write_frame_with_timeout_errors_on_stalled_peer() {
        let (_reader, mut writer) = tokio::io::duplex(64);
        let big_payload = "x".repeat(4096);
        let frame = AgentFrame {
            protocol_version: AGENT_PROTOCOL_VERSION,
            request_id: 1,
            payload: AgentResponse::Ok(json!({ "blob": big_payload })),
        };
        let err = write_frame_with_timeout(&mut writer, &frame, Duration::from_millis(50))
            .await
            .expect_err("stalled peer write must time out");
        match err {
            AgentError::Io(io_err) => assert_eq!(io_err.kind(), std::io::ErrorKind::TimedOut),
            other => panic!("expected TimedOut IO error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_drain_tasks_bounded_aborts_stuck_tasks_after_grace_timeout() {
        let mut tasks = JoinSet::new();
        tasks.spawn(async {
            std::future::pending::<()>().await;
        });
        let start = Instant::now();
        drain_tasks_bounded(&mut tasks, Duration::from_millis(50)).await;
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "bounded drain must abort hung tasks promptly"
        );
        assert!(tasks.is_empty());
    }
}
