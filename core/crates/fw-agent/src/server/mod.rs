//! Dual-endpoint local IPC server (`PrimaryUser` + `RestrictedNativeMessaging` + optional SSH agent).

mod dispatch;
mod events;
mod passkey_uv;

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fw_core::{CoreError, VaultActivityState, VaultCore};
use serde_json::{json, Value};
use tokio::sync::{broadcast, oneshot, watch, Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

use crate::nm_scope::check_request_scope;
use crate::protocol::{
    read_frame, read_frame_timed, write_frame, AgentError, AgentEvent, AgentFrame, AgentRequest,
    AgentResponse, EndpointKind, AGENT_PROTOCOL_VERSION, IPC_FRAME_READ_TIMEOUT,
};
use crate::ssh_agent::{self, SshApprovalDecision, SshGraceGrant, SshIdentityCache};
use crate::ssh_transport::{self, SshAgentConfig, SshEndpointInfo, DEFAULT_SSH_APPROVAL_TIMEOUT};
use crate::transport::{self, LocalListener, LocalStream, PeerCredentials};

use self::dispatch::dispatch_request;
use self::events::{handle_subscribe_events, write_frame_timed};
use self::passkey_uv::PendingPasskeyUv;

const EVENT_CHANNEL_CAPACITY: usize = 128;
const MIN_LOCK_CHECK_INTERVAL_MS: u64 = 10;
const DESKTOP_EDIT_TTL: Duration = Duration::from_secs(120);
const MAX_PENDING_DESKTOP_EDITS: usize = 16;
const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 128;
const DEFAULT_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);
const TRANSIENT_ACCEPT_BACKOFF: Duration = Duration::from_millis(25);

pub(crate) struct PendingDesktopEdit {
    pub(crate) draft: Value,
    pub(crate) queued_at: Instant,
}

#[derive(Default)]
pub(crate) struct SessionGuardState {
    pub(crate) ephemeral_passkeys_created: usize,
    pub(crate) next_uv_request_id: u64,
    pub(crate) pending_uv_approvals: HashMap<String, PendingPasskeyUv>,
    pub(crate) pending_uv_attempts: HashMap<String, u32>,
    pub(crate) session_epoch: u64,
    pub(crate) next_ssh_request_id: u64,
    pub(crate) pending_ssh_approvals: HashMap<String, oneshot::Sender<SshApprovalDecision>>,
    pub(crate) ssh_grace_grants: HashMap<String, SshGraceGrant>,
    pub(crate) ssh_identity_cache: Option<SshIdentityCache>,
    pub(crate) last_ssh_unlock_request: Option<Instant>,
    pub(crate) pending_desktop_edits: VecDeque<PendingDesktopEdit>,
    pub(crate) primary_subscribers: usize,
    pub(crate) unlocked: bool,
    pub(crate) unlock_in_flight_started: Option<(Instant, i64)>,
    pub(crate) last_monotonic: Option<Instant>,
    pub(crate) last_wall: Option<i64>,
    pub(crate) idle_timeout_secs: u64,
}

impl SessionGuardState {
    pub(crate) fn reset_on_lock(&mut self) {
        self.ephemeral_passkeys_created = 0;
        self.pending_uv_approvals.clear();
        self.pending_uv_attempts.clear();
        self.session_epoch = self.session_epoch.wrapping_add(1);
        self.pending_ssh_approvals.clear();
        self.ssh_grace_grants.clear();
        self.ssh_identity_cache = None;
        self.unlocked = false;
        self.unlock_in_flight_started = None;
        self.last_monotonic = None;
        self.last_wall = None;
    }

    /// Synchronizes unlock status, idle timeout, and dual-clock activity timestamps from
    /// [`VaultCore::activity_state`] so the background idle watcher never drifts from `LockPolicy`.
    pub(crate) fn sync_activity(&mut self, activity: VaultActivityState) {
        self.unlocked = activity.unlocked;
        self.unlock_in_flight_started = None;
        self.idle_timeout_secs = activity.idle_timeout_secs;
        self.last_monotonic = activity.last_monotonic;
        self.last_wall = activity.last_wall;
    }

    /// Refreshes dual-clock activity timestamps right before entering a slow in-flight HTTP call
    /// while unlocked so the background watcher never falsely aborts active calls.
    pub(crate) fn mark_active_now(&mut self) {
        if self.unlocked {
            self.last_monotonic = Some(Instant::now());
            self.last_wall = Some(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64,
            );
        }
    }

    /// Tracks an in-flight unlock/reconnect call while `core` is locked by the unlock task so
    /// `run_idle_lock_watcher` can cancel a stalled reconnect once `idle_timeout_secs` elapses.
    pub(crate) fn mark_unlock_in_flight(&mut self) {
        let now_mono = Instant::now();
        let now_wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        if self.unlocked {
            self.last_monotonic = Some(now_mono);
            self.last_wall = Some(now_wall);
            self.unlock_in_flight_started = None;
        } else {
            self.unlock_in_flight_started = Some((now_mono, now_wall));
        }
    }

    /// Dual-clock idle check mirroring `LockPolicy::is_expired` while `core` is locked by another
    /// task (e.g. a slow HTTP request or unlock reconnect).
    pub(crate) fn is_idle_expired(&self) -> bool {
        if self.idle_timeout_secs == 0 {
            return false;
        }
        let (last_mono, last_wall) = if self.unlocked {
            let (Some(m), Some(w)) = (self.last_monotonic, self.last_wall) else {
                return false;
            };
            (m, w)
        } else if let Some((m, w)) = self.unlock_in_flight_started {
            (m, w)
        } else {
            return false;
        };
        let mono_elapsed = last_mono.elapsed().as_secs();
        let now_wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let wall_elapsed = now_wall.saturating_sub(last_wall).max(0) as u64;
        mono_elapsed.max(wall_elapsed) >= self.idle_timeout_secs
    }

    pub(crate) fn invalidate_ssh_cache(&mut self) {
        self.ssh_identity_cache = None;
    }

    pub(crate) fn clear_desktop_edits(&mut self) {
        self.pending_desktop_edits.clear();
    }

    pub(crate) fn prune_expired_desktop_edits(&mut self) {
        while let Some(front) = self.pending_desktop_edits.front() {
            if front.queued_at.elapsed() >= DESKTOP_EDIT_TTL {
                self.pending_desktop_edits.pop_front();
            } else {
                break;
            }
        }
    }

    pub(crate) fn queue_desktop_edit(&mut self, draft: Value) {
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

/// Shared runtime context passed to IPC connections and dispatch handlers.
///
/// Centralizes `VaultCore` locking and guarantees [`SessionGuardState::sync_activity`] runs
/// on every activity-touching request while maintaining global lock ordering (`core` -> `session_state`).
#[derive(Clone)]
pub(crate) struct ServerContext {
    pub(crate) core: Arc<Mutex<VaultCore>>,
    pub(crate) session_state: Arc<Mutex<SessionGuardState>>,
    pub(crate) events_tx: broadcast::Sender<AgentEvent>,
    pub(crate) ssh_info: Option<SshEndpointInfo>,
    pub(crate) shutdown_tx: watch::Sender<bool>,
    pub(crate) lock_cancel_tx: watch::Sender<u64>,
}

impl ServerContext {
    /// Executes a synchronous operation against [`VaultCore`], resetting session state and
    /// emitting [`AgentEvent::Locked`] if the call transitioned the vault from unlocked to locked,
    /// and syncs dual-clock activity state while still holding the `core` mutex.
    pub(crate) async fn with_core_sync<T>(&self, f: impl FnOnce(&mut VaultCore) -> T) -> T {
        let (res, newly_locked) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let res = f(&mut guard);
            let newly_locked = was_unlocked && !guard.is_unlocked();
            let mut state = self.session_state.lock().await;
            if newly_locked {
                state.reset_on_lock();
            }
            state.sync_activity(guard.activity_state());
            (res, newly_locked)
        };
        if newly_locked {
            let _ = self.events_tx.send(AgentEvent::Locked);
        }
        res
    }

    /// Checks idle timeout first (emitting [`AgentEvent::Locked`] on expiration), then runs a
    /// synchronous operation against [`VaultCore`] and syncs dual-clock activity state.
    pub(crate) async fn with_core_idle_checked<T>(
        &self,
        f: impl FnOnce(&mut VaultCore) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        let (res, newly_locked) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let idle_locked = guard.check_idle_timeout();
            let mut state = self.session_state.lock().await;
            if idle_locked {
                state.reset_on_lock();
                state.sync_activity(guard.activity_state());
                (Err(CoreError::Locked), true)
            } else {
                let res = f(&mut guard);
                let newly_locked = was_unlocked && !guard.is_unlocked();
                if newly_locked {
                    state.reset_on_lock();
                }
                state.sync_activity(guard.activity_state());
                (res, newly_locked)
            }
        };
        if newly_locked {
            let _ = self.events_tx.send(AgentEvent::Locked);
        }
        res
    }

    /// Executes a cancellable async operation against [`VaultCore`], keeping `SessionGuardState`
    /// synchronized before and after the call and emitting [`AgentEvent::Locked`] strictly on an
    /// actual unlocked -> locked transition.
    pub(crate) async fn run_core_async<T, F>(
        &self,
        shutdown_rx: &mut watch::Receiver<bool>,
        lock_cancel_rx: &mut watch::Receiver<u64>,
        invalidate_ssh_cache: bool,
        op: F,
    ) -> Result<T, CoreError>
    where
        F: AsyncFnOnce(&mut VaultCore) -> Result<T, CoreError>,
    {
        let cancel_baseline = snapshot_lock_cancel(lock_cancel_rx);
        let (res, newly_locked) = {
            let mut guard = self.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            if guard.check_idle_timeout() {
                let mut state = self.session_state.lock().await;
                state.reset_on_lock();
                state.sync_activity(guard.activity_state());
                (Err(CoreError::Locked), was_unlocked)
            } else {
                if was_unlocked {
                    let mut state = self.session_state.lock().await;
                    state.sync_activity(guard.activity_state());
                    state.mark_active_now();
                }
                let res =
                    run_cancellable(op(&mut guard), shutdown_rx, lock_cancel_rx, cancel_baseline)
                        .await;
                let newly_locked = was_unlocked && !guard.is_unlocked();
                let mut state = self.session_state.lock().await;
                if newly_locked {
                    state.reset_on_lock();
                } else if invalidate_ssh_cache && res.is_ok() {
                    state.invalidate_ssh_cache();
                }
                state.sync_activity(guard.activity_state());
                (res, newly_locked)
            }
        };
        if newly_locked {
            let _ = self.events_tx.send(AgentEvent::Locked);
        }
        res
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
    ssh_approval_timeout: Duration,
    primary_endpoint: PathBuf,
    nm_endpoint: PathBuf,
    ctx: ServerContext,
    shutdown_rx: watch::Receiver<bool>,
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
        let mut initial_session_state = SessionGuardState::default();
        if let Ok(guard) = core.try_lock() {
            initial_session_state.sync_activity(guard.activity_state());
        }

        let ctx = ServerContext {
            core,
            session_state: Arc::new(Mutex::new(initial_session_state)),
            events_tx,
            ssh_info,
            shutdown_tx,
            lock_cancel_tx,
        };

        Ok(Self {
            primary_listener,
            nm_listener,
            ssh_listener,
            ssh_approval_timeout,
            primary_endpoint: config.primary_endpoint,
            nm_endpoint: config.nm_endpoint,
            ctx,
            shutdown_rx,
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
        self.ctx.ssh_info.as_ref()
    }

    /// Signals the accept loops, background idle-lock watcher, and active connections to stop.
    pub fn shutdown(&self) {
        signal_lock_cancel(&self.ctx.lock_cancel_tx);
        let _ = self.ctx.shutdown_tx.send(true);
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
            let ctx = self.ctx.clone();
            let mut watcher_shutdown = self.shutdown_rx.clone();
            let interval = self.lock_check_interval;
            if !*watcher_shutdown.borrow() {
                tasks.spawn(async move {
                    run_idle_lock_watcher(ctx, interval, &mut watcher_shutdown).await;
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
                                self.ctx.clone(),
                                self.shutdown_rx.clone(),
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
                                self.ctx.clone(),
                                self.shutdown_rx.clone(),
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
                            let core = self.ctx.core.clone();
                            let session_state = self.ctx.session_state.clone();
                            let events_tx = self.ctx.events_tx.clone();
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

pub(crate) fn signal_lock_cancel(tx: &watch::Sender<u64>) {
    tx.send_modify(|n| *n = n.wrapping_add(1));
}

pub(crate) fn snapshot_lock_cancel(lock_cancel_rx: &mut watch::Receiver<u64>) -> u64 {
    *lock_cancel_rx.borrow_and_update()
}

pub(crate) async fn run_cancellable_tracked<T>(
    fut: impl Future<Output = Result<T, CoreError>>,
    shutdown_rx: &mut watch::Receiver<bool>,
    lock_cancel_rx: &mut watch::Receiver<u64>,
    cancel_baseline: u64,
) -> (Result<T, CoreError>, bool) {
    if *shutdown_rx.borrow_and_update() {
        return (Err(CoreError::Locked), true);
    }
    if *lock_cancel_rx.borrow_and_update() != cancel_baseline {
        return (Err(CoreError::Locked), true);
    }
    tokio::select! {
        biased;
        _ = shutdown_rx.changed() => (Err(CoreError::Locked), true),
        _ = lock_cancel_rx.changed() => (Err(CoreError::Locked), true),
        res = fut => (res, false),
    }
}

pub(crate) async fn run_cancellable<T>(
    fut: impl Future<Output = Result<T, CoreError>>,
    shutdown_rx: &mut watch::Receiver<bool>,
    lock_cancel_rx: &mut watch::Receiver<u64>,
    cancel_baseline: u64,
) -> Result<T, CoreError> {
    run_cancellable_tracked(fut, shutdown_rx, lock_cancel_rx, cancel_baseline)
        .await
        .0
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

fn spawn_connection(
    tasks: &mut JoinSet<()>,
    stream: LocalStream,
    endpoint: EndpointKind,
    ctx: ServerContext,
    mut shutdown_rx: watch::Receiver<bool>,
    mut lock_cancel_rx: watch::Receiver<u64>,
    permit: OwnedSemaphorePermit,
) {
    if *shutdown_rx.borrow_and_update() {
        return;
    }
    tasks.spawn(async move {
        let _permit = permit;
        let _ =
            handle_connection(stream, endpoint, ctx, &mut shutdown_rx, &mut lock_cancel_rx).await;
    });
}

async fn run_idle_lock_watcher(
    ctx: ServerContext,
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
                let locked = match ctx.core.try_lock() {
                    Ok(mut guard) => {
                        let locked = guard.check_idle_timeout();
                        let mut state = ctx.session_state.lock().await;
                        if locked {
                            state.reset_on_lock();
                        }
                        state.sync_activity(guard.activity_state());
                        locked
                    }
                    Err(_) => {
                        let should_cancel = ctx.session_state.lock().await.is_idle_expired();
                        if should_cancel {
                            signal_lock_cancel(&ctx.lock_cancel_tx);
                            let mut guard = ctx.core.lock().await;
                            let locked = guard.check_idle_timeout();
                            let mut state = ctx.session_state.lock().await;
                            if locked {
                                state.reset_on_lock();
                            }
                            state.sync_activity(guard.activity_state());
                            locked
                        } else {
                            false
                        }
                    }
                };
                if locked {
                    let _ = ctx.events_tx.send(AgentEvent::Locked);
                }
            }
        }
    }
}

async fn handle_connection(
    mut stream: LocalStream,
    endpoint: EndpointKind,
    ctx: ServerContext,
    shutdown_rx: &mut watch::Receiver<bool>,
    lock_cancel_rx: &mut watch::Receiver<u64>,
) -> Result<(), AgentError> {
    loop {
        if *shutdown_rx.borrow_and_update() {
            return Ok(());
        }
        let next_frame = tokio::select! {
            _ = shutdown_rx.changed() => return Ok(()),
            frame = read_frame_timed::<_, AgentRequest>(&mut stream, IPC_FRAME_READ_TIMEOUT) => frame,
        };

        let frame = match next_frame {
            Ok(Some(f)) => f,
            Ok(None) => return Ok(()),
            Err(AgentError::FrameTooLarge { len, max }) => {
                let err_frame = AgentFrame {
                    protocol_version: AGENT_PROTOCOL_VERSION,
                    request_id: 0,
                    payload: AgentResponse::err(
                        "FRAME_TOO_LARGE",
                        format!("frame length {len} exceeds maximum {max} bytes"),
                    ),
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
            signal_lock_cancel(&ctx.lock_cancel_tx);
            {
                let mut guard = ctx.core.lock().await;
                guard.lock();
                let mut state = ctx.session_state.lock().await;
                state.reset_on_lock();
                state.sync_activity(guard.activity_state());
            }
            let _ = ctx.events_tx.send(AgentEvent::Locked);
            let resp_frame = AgentFrame {
                protocol_version: AGENT_PROTOCOL_VERSION,
                request_id,
                payload: AgentResponse::Ok(json!({ "shutting_down": true })),
            };
            let _ = write_frame_timed(&mut stream, &resp_frame).await;
            let _ = ctx.shutdown_tx.send(true);
            return Ok(());
        }

        if matches!(frame.payload, AgentRequest::SubscribeEvents) {
            return handle_subscribe_events(
                &mut stream,
                endpoint,
                request_id,
                &ctx.session_state,
                &ctx.events_tx,
                shutdown_rx,
            )
            .await;
        }

        let outcome = dispatch_request(
            &mut stream,
            endpoint,
            &ctx,
            shutdown_rx,
            lock_cancel_rx,
            &frame.payload,
        )
        .await;
        let resp_frame = AgentFrame {
            protocol_version: AGENT_PROTOCOL_VERSION,
            request_id,
            payload: outcome.payload,
        };
        if outcome.close_connection {
            let _ = write_frame_timed(&mut stream, &resp_frame).await;
            return Ok(());
        }
        write_frame_timed(&mut stream, &resp_frame).await?;
    }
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
            AgentResponse::Err { code, message, .. } => Err(AgentError::Remote { code, message }),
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
    use super::events::write_frame_with_timeout;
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

    #[tokio::test]
    async fn test_run_cancellable_detects_lock_cancel_fired_during_intermediate_await() {
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (lock_cancel_tx, mut lock_cancel_rx) = watch::channel(0u64);
        let session_state = Arc::new(Mutex::new(SessionGuardState::default()));

        // Snapshot baseline before intermediate awaits (core.lock / session_state.lock).
        let baseline = snapshot_lock_cancel(&mut lock_cancel_rx);

        // Hold session_state lock so the caller suspends before entering run_cancellable.
        let held = session_state.lock().await;
        let session_state_clone = session_state.clone();
        let polled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let polled_clone = polled.clone();

        let task = tokio::spawn(async move {
            let _state = session_state_clone.lock().await;
            drop(_state);
            run_cancellable(
                async {
                    polled_clone.store(true, std::sync::atomic::Ordering::SeqCst);
                    std::future::pending::<Result<(), CoreError>>().await
                },
                &mut shutdown_rx,
                &mut lock_cancel_rx,
                baseline,
            )
            .await
        });

        // Give the spawned task time to park on session_state.lock().await.
        tokio::task::yield_now().await;

        // Fire lock_cancel while the task is suspended before run_cancellable.
        signal_lock_cancel(&lock_cancel_tx);
        drop(held);

        let result = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("must not hang swallowing lock_cancel signal")
            .expect("task join");
        assert!(
            matches!(result, Err(CoreError::Locked)),
            "expected CoreError::Locked, got {result:?}"
        );
        assert!(
            !polled.load(std::sync::atomic::Ordering::SeqCst),
            "inner future must never be polled after cancel signal arrived"
        );
    }

    #[tokio::test]
    async fn test_run_cancellable_allows_new_call_after_prior_lock_cancel() {
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (lock_cancel_tx, mut lock_cancel_rx) = watch::channel(0u64);

        // A previous Lock happened earlier on the connection.
        signal_lock_cancel(&lock_cancel_tx);

        // A subsequent request takes a fresh baseline before entering its critical section.
        let baseline = snapshot_lock_cancel(&mut lock_cancel_rx);
        let result = run_cancellable(
            async { Ok::<_, CoreError>(42u32) },
            &mut shutdown_rx,
            &mut lock_cancel_rx,
            baseline,
        )
        .await;
        assert_eq!(result.expect("new call after prior lock must succeed"), 42);
    }
}
