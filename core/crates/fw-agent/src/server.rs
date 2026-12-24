use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fw_core::{CoreError, VaultCore};
use fw_storage::AccountId;
use serde_json::{json, Value};
use tokio::sync::{broadcast, watch, Mutex};
use tokio::task::JoinSet;

use crate::nm_scope::{check_request_scope, is_event_allowed};
use crate::protocol::{
    biometric_status_to_json, collection_to_json, core_error_to_response, decode_attachment_base64,
    encode_attachment_base64, folder_to_json, organization_to_json, parse_new_vault_item,
    parse_passkey_assertion_request, parse_passkey_create_request, parse_password_gen_options,
    parse_two_factor_dto, parse_vault_item, passkey_assertion_response_to_json,
    passkey_create_response_to_json, read_frame, summary_to_json, totp_to_json, vault_item_to_json,
    write_frame, AgentError, AgentEvent, AgentFrame, AgentRequest, AgentResponse, EndpointKind,
    AGENT_PROTOCOL_VERSION,
};
use crate::transport::{self, LocalListener, LocalStream};

const EVENT_CHANNEL_CAPACITY: usize = 128;
const MIN_LOCK_CHECK_INTERVAL_MS: u64 = 10;
const MAX_EPHEMERAL_PASSKEYS_PER_SESSION: usize = 64;

#[derive(Default)]
struct SessionGuardState {
    ephemeral_passkeys_created: usize,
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
    primary_endpoint: PathBuf,
    nm_endpoint: PathBuf,
    core: Arc<Mutex<VaultCore>>,
    session_state: Arc<Mutex<SessionGuardState>>,
    events_tx: broadcast::Sender<AgentEvent>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    lock_check_interval: Duration,
}

impl AgentServer {
    /// Binds both the primary user endpoint and the restricted Native Messaging endpoint.
    pub fn bind(config: AgentConfig, core: Arc<Mutex<VaultCore>>) -> Result<Self, AgentError> {
        if config.primary_endpoint == config.nm_endpoint {
            return Err(AgentError::InsecureEndpoint(
                "primary and native messaging endpoints must be distinct".into(),
            ));
        }

        let primary_listener = transport::bind(&config.primary_endpoint)?;
        let nm_listener = transport::bind(&config.nm_endpoint)?;
        let (events_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let interval_ms = config
            .lock_check_interval_ms
            .max(MIN_LOCK_CHECK_INTERVAL_MS);

        Ok(Self {
            primary_listener,
            nm_listener,
            primary_endpoint: config.primary_endpoint,
            nm_endpoint: config.nm_endpoint,
            core,
            session_state: Arc::new(Mutex::new(SessionGuardState::default())),
            events_tx,
            shutdown_tx,
            shutdown_rx,
            lock_check_interval: Duration::from_millis(interval_ms),
        })
    }

    pub fn primary_endpoint(&self) -> &Path {
        &self.primary_endpoint
    }

    pub fn nm_endpoint(&self) -> &Path {
        &self.nm_endpoint
    }

    /// Signals the accept loops, background idle-lock watcher, and active connections to stop.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Runs both IPC endpoints and the background idle-lock watcher until [`Self::shutdown`].
    pub async fn run(&self) -> Result<(), AgentError> {
        let mut shutdown_rx = self.shutdown_rx.clone();
        if *shutdown_rx.borrow_and_update() {
            return Ok(());
        }

        let mut tasks = JoinSet::new();
        {
            let core = self.core.clone();
            let session_state = self.session_state.clone();
            let events_tx = self.events_tx.clone();
            let mut watcher_shutdown = self.shutdown_rx.clone();
            let interval = self.lock_check_interval;
            if !*watcher_shutdown.borrow() {
                tasks.spawn(async move {
                    run_idle_lock_watcher(
                        core,
                        session_state,
                        events_tx,
                        interval,
                        &mut watcher_shutdown,
                    )
                    .await;
                });
            }
        }

        loop {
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
                            spawn_connection(
                                &mut tasks,
                                stream,
                                EndpointKind::PrimaryUser,
                                self.core.clone(),
                                self.session_state.clone(),
                                self.events_tx.clone(),
                                self.shutdown_rx.clone(),
                            );
                        }
                        Err(AgentError::PeerVerificationFailed(_)) => {
                            // Drop unauthorized peer and continue serving legitimate clients.
                        }
                        Err(err) => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                            self.shutdown();
                            while tasks.join_next().await.is_some() {}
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
                            spawn_connection(
                                &mut tasks,
                                stream,
                                EndpointKind::RestrictedNativeMessaging,
                                self.core.clone(),
                                self.session_state.clone(),
                                self.events_tx.clone(),
                                self.shutdown_rx.clone(),
                            );
                        }
                        Err(AgentError::PeerVerificationFailed(_)) => {
                            // Drop unauthorized peer and continue serving legitimate clients.
                        }
                        Err(err) => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                            self.shutdown();
                            while tasks.join_next().await.is_some() {}
                            return Err(err);
                        }
                    }
                }
            }
        }

        while tasks.join_next().await.is_some() {}
        Ok(())
    }
}

fn spawn_connection(
    tasks: &mut JoinSet<()>,
    stream: LocalStream,
    endpoint: EndpointKind,
    core: Arc<Mutex<VaultCore>>,
    session_state: Arc<Mutex<SessionGuardState>>,
    events_tx: broadcast::Sender<AgentEvent>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    if *shutdown_rx.borrow_and_update() {
        return;
    }
    tasks.spawn(async move {
        let _ = handle_connection(
            stream,
            endpoint,
            core,
            session_state,
            events_tx,
            &mut shutdown_rx,
        )
        .await;
    });
}

async fn run_idle_lock_watcher(
    core: Arc<Mutex<VaultCore>>,
    session_state: Arc<Mutex<SessionGuardState>>,
    events_tx: broadcast::Sender<AgentEvent>,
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
                let locked = {
                    let mut guard = core.lock().await;
                    let locked = guard.check_idle_timeout();
                    if locked {
                        session_state.lock().await.ephemeral_passkeys_created = 0;
                    }
                    locked
                };
                if locked {
                    let _ = events_tx.send(AgentEvent::Locked);
                }
            }
        }
    }
}

async fn handle_connection(
    mut stream: LocalStream,
    endpoint: EndpointKind,
    core: Arc<Mutex<VaultCore>>,
    session_state: Arc<Mutex<SessionGuardState>>,
    events_tx: broadcast::Sender<AgentEvent>,
    shutdown_rx: &mut watch::Receiver<bool>,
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
                let _ = write_frame(&mut stream, &err_frame).await;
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
            write_frame(&mut stream, &mismatch).await?;
            continue;
        }

        if let Err(forbidden) = check_request_scope(endpoint, &frame.payload) {
            let resp_frame = AgentFrame {
                protocol_version: AGENT_PROTOCOL_VERSION,
                request_id,
                payload: forbidden,
            };
            write_frame(&mut stream, &resp_frame).await?;
            continue;
        }

        if matches!(frame.payload, AgentRequest::SubscribeEvents) {
            // Subscribe before sending the acknowledgement so callers cannot miss subsequent events.
            let mut rx = events_tx.subscribe();
            let ack = AgentFrame {
                protocol_version: AGENT_PROTOCOL_VERSION,
                request_id,
                payload: AgentResponse::Ok(json!({ "subscribed": true })),
            };
            write_frame(&mut stream, &ack).await?;
            return stream_events(&mut stream, endpoint, request_id, &mut rx, shutdown_rx).await;
        }

        let payload =
            dispatch_request(endpoint, &core, &session_state, &events_tx, &frame.payload).await;
        let resp_frame = AgentFrame {
            protocol_version: AGENT_PROTOCOL_VERSION,
            request_id,
            payload,
        };
        write_frame(&mut stream, &resp_frame).await?;
    }
}

async fn stream_events(
    stream: &mut LocalStream,
    endpoint: EndpointKind,
    request_id: u64,
    rx: &mut broadcast::Receiver<AgentEvent>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), AgentError> {
    loop {
        if *shutdown_rx.borrow_and_update() {
            return Ok(());
        }
        tokio::select! {
            _ = shutdown_rx.changed() => return Ok(()),
            event = rx.recv() => match event {
                Ok(ev) => {
                    if !is_event_allowed(endpoint, &ev) {
                        continue;
                    }
                    let frame = AgentFrame {
                        protocol_version: AGENT_PROTOCOL_VERSION,
                        request_id,
                        payload: AgentResponse::Event(ev),
                    };
                    write_frame(stream, &frame).await?;
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
            },
        }
    }
}

async fn dispatch_request(
    endpoint: EndpointKind,
    core: &Arc<Mutex<VaultCore>>,
    session_state: &Arc<Mutex<SessionGuardState>>,
    events_tx: &broadcast::Sender<AgentEvent>,
    req: &AgentRequest,
) -> AgentResponse {
    match req {
        AgentRequest::Status => {
            let (unlocked, online, account_id, newly_locked) = {
                let mut guard = core.lock().await;
                let newly_locked = guard.check_idle_timeout();
                if newly_locked {
                    session_state.lock().await.ephemeral_passkeys_created = 0;
                }
                (
                    guard.is_unlocked(),
                    guard.is_online(),
                    guard.active_account_id().map(|id| id.0),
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
                "protocol_version": AGENT_PROTOCOL_VERSION,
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
                let locked_on_switch =
                    match guard.configure_server(server_url, custom_ca_pem.as_deref()) {
                        Ok(locked) => locked,
                        Err(err) => return core_error_to_response(err),
                    };
                if locked_on_switch {
                    session_state.lock().await.ephemeral_passkeys_created = 0;
                    let _ = events_tx.send(AgentEvent::Locked);
                }
                let res = guard
                    .login_password(email, password.as_str(), tf, new_device_otp.as_deref())
                    .await;
                if res.is_ok() {
                    session_state.lock().await.ephemeral_passkeys_created = 0;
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
                let locked_on_switch =
                    match guard.configure_server(server_url, custom_ca_pem.as_deref()) {
                        Ok(locked) => locked,
                        Err(err) => return core_error_to_response(err),
                    };
                if locked_on_switch {
                    session_state.lock().await.ephemeral_passkeys_created = 0;
                    let _ = events_tx.send(AgentEvent::Locked);
                }
                let was_unlocked = guard.is_unlocked();
                let res = guard.login_api_key(client_id, client_secret.as_str()).await;
                if res.is_ok() {
                    session_state.lock().await.ephemeral_passkeys_created = 0;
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
            let was_unlocked = {
                let mut guard = core.lock().await;
                let was_unlocked = guard.is_unlocked();
                guard.logout();
                session_state.lock().await.ephemeral_passkeys_created = 0;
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
                let res = guard.unlock_with_password(&AccountId(account_id.clone()), password);
                if res.is_ok() {
                    session_state.lock().await.ephemeral_passkeys_created = 0;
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
            let was_unlocked = {
                let mut guard = core.lock().await;
                let was_unlocked = guard.is_unlocked();
                guard.lock();
                session_state.lock().await.ephemeral_passkeys_created = 0;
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
                guard.sync().await
            };
            match result {
                Ok(()) => {
                    let _ = events_tx.send(AgentEvent::SyncCompleted);
                    AgentResponse::Ok(json!({ "synced": true }))
                }
                Err(CoreError::Locked) => {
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
                guard.create_item(new_item).await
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
                guard.update_item(id, patch).await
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
                guard
                    .move_item_to_org(id, org_id, collection_ids.clone(), *confirm_v1_downgrade)
                    .await
            };
            match result {
                Ok(moved) => AgentResponse::Ok(vault_item_to_json(&moved)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Trash { id } => {
            let result = {
                let mut guard = core.lock().await;
                guard.trash_item(id).await
            };
            match result {
                Ok(()) => AgentResponse::Ok(json!({ "trashed": true, "id": id })),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Restore { id } => {
            let result = {
                let mut guard = core.lock().await;
                guard.restore_item(id).await
            };
            match result {
                Ok(restored) => AgentResponse::Ok(vault_item_to_json(&restored)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Delete { id } => {
            let result = {
                let mut guard = core.lock().await;
                guard.delete_item(id).await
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
                guard.create_folder(name).await
            };
            match result {
                Ok(folder) => AgentResponse::Ok(folder_to_json(&folder)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::UpdateFolder { id, name } => {
            let result = {
                let mut guard = core.lock().await;
                guard.update_folder(id, name).await
            };
            match result {
                Ok(folder) => AgentResponse::Ok(folder_to_json(&folder)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::DeleteFolder { id } => {
            let result = {
                let mut guard = core.lock().await;
                guard.delete_folder(id).await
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
                guard
                    .upload_attachment(cipher_id, file_name, decoded.as_slice())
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
                guard.download_attachment(cipher_id, attachment_id).await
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
                let res = guard.unlock_with_biometrics(&AccountId(account_id.clone()));
                if res.is_ok() {
                    session_state.lock().await.ephemeral_passkeys_created = 0;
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
        AgentRequest::PasskeyCreate { req } => {
            let parsed = match parse_passkey_create_request(req.clone()) {
                Ok(r) => r,
                Err(err) => return core_error_to_response(err),
            };
            if endpoint == EndpointKind::RestrictedNativeMessaging && parsed.cipher_id.is_some() {
                return AgentResponse::Err {
                    code: "FORBIDDEN_SCOPE".to_string(),
                    message: "restricted native messaging endpoint cannot attach passkeys to existing items"
                        .to_string(),
                };
            }
            let is_ephemeral = parsed.cipher_id.is_none();
            let result = {
                let mut guard = core.lock().await;
                let mut state = session_state.lock().await;
                if is_ephemeral
                    && state.ephemeral_passkeys_created >= MAX_EPHEMERAL_PASSKEYS_PER_SESSION
                {
                    return AgentResponse::Err {
                        code: "RATE_LIMITED".to_string(),
                        message: format!(
                            "ephemeral passkey creation limit ({MAX_EPHEMERAL_PASSKEYS_PER_SESSION}) reached for this session"
                        ),
                    };
                }
                let res = guard.passkey_create(parsed);
                if res.is_ok() && is_ephemeral {
                    state.ephemeral_passkeys_created += 1;
                }
                res
            };
            match result {
                Ok(resp) => AgentResponse::Ok(passkey_create_response_to_json(&resp)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::PasskeyAssert { req } => {
            let parsed = match parse_passkey_assertion_request(req.clone()) {
                Ok(r) => r,
                Err(err) => return core_error_to_response(err),
            };
            let result = {
                let guard = core.lock().await;
                guard.passkey_get_assertion(parsed)
            };
            match result {
                Ok(resp) => AgentResponse::Ok(passkey_assertion_response_to_json(&resp)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::RequestDesktopEdit { draft } => {
            let _ = events_tx.send(AgentEvent::DesktopEditRequested {
                draft: draft.clone(),
            });
            AgentResponse::Ok(json!({ "accepted": true }))
        }
        AgentRequest::ExportVault => AgentResponse::Err {
            code: "NOT_IMPLEMENTED".to_string(),
            message: "ExportVault is not implemented in this milestone".to_string(),
        },
        AgentRequest::ChangeMasterPassword => AgentResponse::Err {
            code: "NOT_IMPLEMENTED".to_string(),
            message: "ChangeMasterPassword is not implemented in this milestone".to_string(),
        },
        AgentRequest::DeleteAccount => AgentResponse::Err {
            code: "NOT_IMPLEMENTED".to_string(),
            message: "DeleteAccount is not implemented in this milestone".to_string(),
        },
        AgentRequest::SubscribeEvents => AgentResponse::Err {
            code: "INVALID_REQUEST".to_string(),
            message: "SubscribeEvents must be handled on the connection loop".to_string(),
        },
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
                AgentResponse::Event(ev) => Ok(Some(ev)),
                other => Err(AgentError::InvalidFrame(format!(
                    "expected AgentResponse::Event on event stream, got {other:?}"
                ))),
            },
            None => Ok(None),
        }
    }
}
