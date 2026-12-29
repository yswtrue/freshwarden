use std::process::{Command as ProcessCommand, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fw_core::{CoreError, ExportFormat, VaultCore, VaultItemData};
use fw_storage::AccountId;
use serde_json::{json, Value};
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::logging::AgentLogController;
use crate::protocol::{
    biometric_status_to_json, collection_to_json, core_error_to_response, decode_attachment_base64,
    encode_attachment_base64, folder_to_json, organization_to_json, parse_new_vault_item,
    parse_password_gen_options, parse_two_factor_dto, parse_vault_item,
    passkey_create_context_to_json, passkey_summary_to_json, profile_hint_to_json, summary_to_json,
    totp_to_json, vault_item_to_json, AgentEvent, AgentRequest, AgentResponse, EndpointKind,
    AGENT_PROTOCOL_VERSION,
};
use crate::ssh_agent::{self, SshApprovalDecision};
use crate::transport::LocalStream;

use super::passkey_uv::{
    handle_passkey_assert, handle_passkey_cancel, handle_passkey_create, handle_respond_passkey_uv,
};
use super::{
    run_cancellable, run_cancellable_tracked, signal_lock_cancel, snapshot_lock_cancel,
    ServerContext,
};

const MAX_DESKTOP_EDIT_BYTES: usize = 64 * 1024;

pub(crate) struct DispatchOutcome {
    pub(crate) payload: AgentResponse,
    pub(crate) close_connection: bool,
}

impl DispatchOutcome {
    pub(crate) fn keep_open(payload: AgentResponse) -> Self {
        Self {
            payload,
            close_connection: false,
        }
    }

    pub(crate) fn close(payload: AgentResponse) -> Self {
        Self {
            payload,
            close_connection: true,
        }
    }
}

struct AccountStatusFields {
    account_id: Option<String>,
    email: Option<String>,
    server_url: Option<String>,
    encryption_profile: Value,
    last_sync_utc: Option<i64>,
}

fn account_status_fields(guard: &VaultCore) -> AccountStatusFields {
    match guard.active_account_metadata() {
        Some(meta) => AccountStatusFields {
            account_id: Some(meta.account_id),
            email: Some(meta.email),
            server_url: Some(meta.server_url),
            encryption_profile: profile_hint_to_json(&meta.encryption_profile_hint)
                .unwrap_or(Value::Null),
            last_sync_utc: meta.last_sync_utc,
        },
        None => AccountStatusFields {
            account_id: guard.active_account_id().map(|id| id.0),
            email: None,
            server_url: None,
            encryption_profile: Value::Null,
            last_sync_utc: None,
        },
    }
}

pub(crate) async fn dispatch_request(
    stream: &mut LocalStream,
    endpoint: EndpointKind,
    ctx: &ServerContext,
    shutdown_rx: &mut watch::Receiver<bool>,
    lock_cancel_rx: &mut watch::Receiver<u64>,
    req: &AgentRequest,
) -> DispatchOutcome {
    let dispatch_start = Instant::now();
    let req_kind = req.kind_name();
    tracing::debug!(?endpoint, request = req_kind, "ipc request start");
    let outcome = match req {
        AgentRequest::PasskeyCreate { req } => {
            handle_passkey_create(stream, endpoint, ctx, shutdown_rx, lock_cancel_rx, req).await
        }
        AgentRequest::PasskeyAssert { req } => {
            handle_passkey_assert(stream, endpoint, ctx, shutdown_rx, req).await
        }
        other => DispatchOutcome::keep_open(
            dispatch_request_inner(endpoint, ctx, shutdown_rx, lock_cancel_rx, other).await,
        ),
    };
    let elapsed_ms = dispatch_start.elapsed().as_millis() as u64;
    match &outcome.payload {
        AgentResponse::Ok(_) => {
            tracing::debug!(?endpoint, request = req_kind, elapsed_ms, "ipc request ok");
        }
        AgentResponse::Err { code, .. } => {
            tracing::warn!(?endpoint, request = req_kind, code = %code, elapsed_ms, "ipc request error");
        }
        _ => {}
    }
    outcome
}

async fn run_unlock_and_reconnect<F>(
    ctx: &ServerContext,
    shutdown_rx: &mut watch::Receiver<bool>,
    lock_cancel_rx: &mut watch::Receiver<u64>,
    account_id: &str,
    op: F,
) -> AgentResponse
where
    F: AsyncFnOnce(&mut VaultCore) -> Result<(), CoreError>,
{
    let cancel_baseline = snapshot_lock_cancel(lock_cancel_rx);
    let (unlocked, online, fields, result, emit_locked) = {
        let mut guard = ctx.core.lock().await;
        let was_unlocked = guard.is_unlocked();
        {
            let mut state = ctx.session_state.lock().await;
            state.sync_activity(guard.activity_state());
            state.mark_unlock_in_flight();
        }
        let (res, cancelled) =
            run_cancellable_tracked(op(&mut guard), shutdown_rx, lock_cancel_rx, cancel_baseline)
                .await;
        let locked_on_cancel = if cancelled && guard.is_unlocked() {
            guard.lock();
            true
        } else {
            false
        };
        let unlocked = guard.is_unlocked();
        let expired_during_unlock = res.is_ok() && !unlocked;
        let emit_locked = locked_on_cancel || expired_during_unlock || (was_unlocked && !unlocked);
        {
            let mut state = ctx.session_state.lock().await;
            if res.is_ok() || emit_locked {
                state.reset_on_lock();
            }
            state.sync_activity(guard.activity_state());
        }
        let fields = account_status_fields(&guard);
        let result = if expired_during_unlock {
            Err(CoreError::Locked)
        } else {
            res
        };
        (unlocked, guard.is_online(), fields, result, emit_locked)
    };
    if emit_locked {
        let _ = ctx.events_tx.send(AgentEvent::Locked);
    }
    match result {
        Ok(()) => {
            let _ = ctx.events_tx.send(AgentEvent::Unlocked);
            AgentResponse::Ok(json!({
                "account_id": account_id,
                "unlocked": unlocked,
                "online": online,
                "email": fields.email,
                "server_url": fields.server_url,
                "encryption_profile": fields.encryption_profile,
                "last_sync_utc": fields.last_sync_utc,
            }))
        }
        Err(err) => core_error_to_response(err),
    }
}

async fn dispatch_request_inner(
    endpoint: EndpointKind,
    ctx: &ServerContext,
    shutdown_rx: &mut watch::Receiver<bool>,
    lock_cancel_rx: &mut watch::Receiver<u64>,
    req: &AgentRequest,
) -> AgentResponse {
    match req {
        AgentRequest::Status => {
            let (unlocked, online, fields, newly_locked) = {
                let mut guard = ctx.core.lock().await;
                let newly_locked = guard.check_idle_timeout();
                let mut state = ctx.session_state.lock().await;
                if newly_locked {
                    state.reset_on_lock();
                }
                state.sync_activity(guard.activity_state());
                let fields = account_status_fields(&guard);
                (guard.is_unlocked(), guard.is_online(), fields, newly_locked)
            };
            if newly_locked {
                let _ = ctx.events_tx.send(AgentEvent::Locked);
            }
            AgentResponse::Ok(json!({
                "unlocked": unlocked,
                "online": online,
                "account_id": fields.account_id,
                "email": fields.email,
                "server_url": fields.server_url,
                "encryption_profile": fields.encryption_profile,
                "last_sync_utc": fields.last_sync_utc,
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
            let cancel_baseline = snapshot_lock_cancel(lock_cancel_rx);
            let (online, fields, result) = {
                let mut guard = ctx.core.lock().await;
                let prev_endpoints = guard.endpoints().clone();
                let prev_account = guard.active_account_id();
                let locked_on_switch =
                    match guard.configure_server(server_url, custom_ca_pem.as_deref()) {
                        Ok(locked) => locked,
                        Err(err) => return core_error_to_response(err),
                    };
                let server_switched = guard.endpoints() != &prev_endpoints;
                if locked_on_switch || server_switched {
                    let mut state = ctx.session_state.lock().await;
                    if locked_on_switch {
                        state.reset_on_lock();
                    }
                    if server_switched {
                        state.clear_desktop_edits();
                    }
                    state.sync_activity(guard.activity_state());
                } else if guard.is_unlocked() {
                    let mut state = ctx.session_state.lock().await;
                    state.sync_activity(guard.activity_state());
                    state.mark_active_now();
                }
                if locked_on_switch {
                    let _ = ctx.events_tx.send(AgentEvent::Locked);
                }
                let res = run_cancellable(
                    guard.login_password(
                        email,
                        password.as_str(),
                        tf,
                        new_device_otp.as_deref().map(String::as_str),
                    ),
                    shutdown_rx,
                    lock_cancel_rx,
                    cancel_baseline,
                )
                .await;
                {
                    let mut state = ctx.session_state.lock().await;
                    if let Ok(ref new_account) = res {
                        state.reset_on_lock();
                        if prev_account
                            .as_ref()
                            .is_some_and(|prev| prev != new_account)
                        {
                            state.clear_desktop_edits();
                        }
                    }
                    state.sync_activity(guard.activity_state());
                }
                let fields = account_status_fields(&guard);
                (guard.is_online(), fields, res)
            };
            match result {
                Ok(account_id) => {
                    let _ = ctx.events_tx.send(AgentEvent::Unlocked);
                    AgentResponse::Ok(json!({
                        "account_id": account_id.0,
                        "unlocked": true,
                        "online": online,
                        "email": fields.email,
                        "server_url": fields.server_url,
                        "encryption_profile": fields.encryption_profile,
                        "last_sync_utc": fields.last_sync_utc,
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
            let cancel_baseline = snapshot_lock_cancel(lock_cancel_rx);
            let (was_unlocked, online, fields, result) = {
                let mut guard = ctx.core.lock().await;
                let prev_endpoints = guard.endpoints().clone();
                let prev_account = guard.active_account_id();
                let locked_on_switch =
                    match guard.configure_server(server_url, custom_ca_pem.as_deref()) {
                        Ok(locked) => locked,
                        Err(err) => return core_error_to_response(err),
                    };
                let server_switched = guard.endpoints() != &prev_endpoints;
                if locked_on_switch || server_switched {
                    let mut state = ctx.session_state.lock().await;
                    if locked_on_switch {
                        state.reset_on_lock();
                    }
                    if server_switched {
                        state.clear_desktop_edits();
                    }
                    state.sync_activity(guard.activity_state());
                } else if guard.is_unlocked() {
                    let mut state = ctx.session_state.lock().await;
                    state.sync_activity(guard.activity_state());
                    state.mark_active_now();
                }
                if locked_on_switch {
                    let _ = ctx.events_tx.send(AgentEvent::Locked);
                }
                let was_unlocked = guard.is_unlocked();
                let res = run_cancellable(
                    guard.login_api_key(client_id, client_secret.as_str()),
                    shutdown_rx,
                    lock_cancel_rx,
                    cancel_baseline,
                )
                .await;
                {
                    let mut state = ctx.session_state.lock().await;
                    if let Ok(ref new_account) = res {
                        state.reset_on_lock();
                        if prev_account
                            .as_ref()
                            .is_some_and(|prev| prev != new_account)
                        {
                            state.clear_desktop_edits();
                        }
                    }
                    state.sync_activity(guard.activity_state());
                }
                let fields = account_status_fields(&guard);
                (was_unlocked, guard.is_online(), fields, res)
            };
            match result {
                Ok(account_id) => {
                    if was_unlocked {
                        let _ = ctx.events_tx.send(AgentEvent::Locked);
                    }
                    AgentResponse::Ok(json!({
                        "account_id": account_id.0,
                        "unlocked": false,
                        "online": online,
                        "email": fields.email,
                        "server_url": fields.server_url,
                        "encryption_profile": fields.encryption_profile,
                        "last_sync_utc": fields.last_sync_utc,
                    }))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Logout => {
            signal_lock_cancel(&ctx.lock_cancel_tx);
            let was_unlocked = {
                let mut guard = ctx.core.lock().await;
                let was_unlocked = guard.is_unlocked();
                guard.logout();
                let mut state = ctx.session_state.lock().await;
                state.reset_on_lock();
                state.clear_desktop_edits();
                state.sync_activity(guard.activity_state());
                was_unlocked
            };
            if was_unlocked {
                let _ = ctx.events_tx.send(AgentEvent::Locked);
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
            run_unlock_and_reconnect(
                ctx,
                shutdown_rx,
                lock_cancel_rx,
                account_id,
                async |guard| {
                    guard
                        .unlock_with_password_and_reconnect(
                            &AccountId(account_id.clone()),
                            password.as_str(),
                        )
                        .await
                },
            )
            .await
        }
        AgentRequest::Lock => {
            signal_lock_cancel(&ctx.lock_cancel_tx);
            let was_unlocked = {
                let mut guard = ctx.core.lock().await;
                let was_unlocked = guard.is_unlocked();
                guard.lock();
                let mut state = ctx.session_state.lock().await;
                state.reset_on_lock();
                state.sync_activity(guard.activity_state());
                was_unlocked
            };
            if was_unlocked {
                let _ = ctx.events_tx.send(AgentEvent::Locked);
            }
            AgentResponse::Ok(json!({ "unlocked": false }))
        }
        AgentRequest::Sync => {
            let result = ctx
                .run_core_async(shutdown_rx, lock_cancel_rx, true, async |guard| {
                    guard.sync().await
                })
                .await;
            match result {
                Ok(()) => {
                    let _ = ctx.events_tx.send(AgentEvent::SyncCompleted);
                    AgentResponse::Ok(json!({ "synced": true }))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::List => {
            let result = ctx.with_core_idle_checked(|guard| guard.list_items()).await;
            match result {
                Ok(items) => {
                    AgentResponse::Ok(Value::Array(items.iter().map(summary_to_json).collect()))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Search { query } => {
            let result = ctx
                .with_core_idle_checked(|guard| guard.search_items(query))
                .await;
            match result {
                Ok(items) => {
                    AgentResponse::Ok(Value::Array(items.iter().map(summary_to_json).collect()))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::MatchUris { url } => {
            let result = ctx
                .with_core_idle_checked(|guard| guard.match_uris(url))
                .await;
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
            let result = ctx
                .with_core_idle_checked(|guard| guard.record_item_use(id, effective_ts))
                .await;
            match result {
                Ok(last_used_utc) => {
                    let _ = ctx.events_tx.send(AgentEvent::ItemUsed {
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
            let result = ctx
                .with_core_idle_checked(|guard| {
                    let matched = guard.match_uris(url)?;
                    if !matched.iter().any(|item| item.id == *id) {
                        return Ok(Err(()));
                    }
                    let item = guard.get_item(id)?;
                    if item.deleted_date.is_some() {
                        return Err(CoreError::NotFound);
                    }
                    let payload = match &item.data {
                        VaultItemData::Login(login) => {
                            let totp_code = match login.totp.as_deref().filter(|s| !s.is_empty()) {
                                Some(secret) => match guard.compute_totp(secret, now) {
                                    Ok(c) => Some(c.code.clone()),
                                    Err(CoreError::Locked) => return Err(CoreError::Locked),
                                    Err(_) => None,
                                },
                                None => None,
                            };
                            json!({
                                "id": item.id,
                                "name": item.name,
                                "username": login.username,
                                "password": login.password,
                                "totp_code": totp_code,
                            })
                        }
                        _ => {
                            return Err(CoreError::InvalidInput(
                                "item is not a login credential".to_string(),
                            ));
                        }
                    };
                    let recorded = match guard.record_item_use(id, None) {
                        Ok(ts) => Some(ts),
                        Err(CoreError::Locked) => return Err(CoreError::Locked),
                        Err(_) => None,
                    };
                    Ok(Ok((payload, recorded)))
                })
                .await;
            match result {
                Ok(Ok((payload, recorded_use))) => {
                    if let Some(last_used_utc) = recorded_use {
                        let _ = ctx.events_tx.send(AgentEvent::ItemUsed {
                            id: id.clone(),
                            last_used_utc,
                        });
                    }
                    AgentResponse::Ok(payload)
                }
                Ok(Err(())) => {
                    AgentResponse::err("FORBIDDEN_SCOPE", "item does not match requested url")
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::GetItemTotp { id, url } => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let result = ctx
                .with_core_idle_checked(|guard| {
                    let matched = guard.match_uris(url)?;
                    if !matched.iter().any(|item| item.id == *id) {
                        return Ok(Err(()));
                    }
                    let item = guard.get_item(id)?;
                    if item.deleted_date.is_some() {
                        return Err(CoreError::NotFound);
                    }
                    match &item.data {
                        VaultItemData::Login(login) => match login
                            .totp
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            Some(secret) => guard
                                .compute_totp(secret, now)
                                .map(|code| Ok(totp_to_json(&code))),
                            None => Err(CoreError::InvalidInput(
                                "item has no TOTP secret configured".to_string(),
                            )),
                        },
                        _ => Err(CoreError::InvalidInput(
                            "item is not a login credential".to_string(),
                        )),
                    }
                })
                .await;
            match result {
                Ok(Ok(payload)) => AgentResponse::Ok(payload),
                Ok(Err(())) => {
                    AgentResponse::err("FORBIDDEN_SCOPE", "item does not match requested url")
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::CheckCredentialSave {
            url,
            username,
            password,
        } => {
            let result = ctx
                .with_core_idle_checked(|guard| {
                    let matched = guard.match_uris(url)?;
                    let req_user = username.trim().to_ascii_lowercase();
                    let mut login_items = Vec::new();
                    for summary in matched {
                        match guard.get_item(&summary.id) {
                            Ok(item) => {
                                if item.deleted_date.is_some() {
                                    continue;
                                }
                                if let VaultItemData::Login(ref login) = item.data {
                                    login_items.push((
                                        item.id.clone(),
                                        item.name.clone(),
                                        login.username.clone(),
                                        login.password.clone().map(Zeroizing::new),
                                    ));
                                }
                            }
                            Err(CoreError::Locked) => return Err(CoreError::Locked),
                            Err(_) => continue,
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
                        if user_matches
                            && existing_pw.as_deref().map(String::as_str) == Some(password.as_str())
                        {
                            return Ok(json!({
                                "action": "unchanged",
                                "item_id": id,
                                "item_name": name,
                            }));
                        }
                    }

                    // 2. Update check (same non-empty username, or empty username with exactly 1 login item)
                    if !req_user.is_empty() {
                        if let Some((id, name, existing_user, _)) =
                            login_items.iter().find(|(_, _, u, _)| {
                                u.as_deref().unwrap_or("").trim().to_ascii_lowercase() == req_user
                            })
                        {
                            return Ok(json!({
                                "action": "update",
                                "item_id": id,
                                "item_name": name,
                                "existing_username": existing_user,
                            }));
                        }
                    } else if login_items.len() == 1 {
                        let (id, name, existing_user, _) = &login_items[0];
                        return Ok(json!({
                            "action": "update",
                            "item_id": id,
                            "item_name": name,
                            "existing_username": existing_user,
                        }));
                    }

                    // 3. Otherwise offer to save a new item
                    Ok(json!({
                        "action": "save",
                        "item_id": Value::Null,
                        "item_name": Value::Null,
                    }))
                })
                .await;
            match result {
                Ok(payload) => AgentResponse::Ok(payload),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Get { id } => {
            let result = ctx
                .with_core_idle_checked(|guard| guard.get_item_for_inspection(id))
                .await;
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
            let result = ctx
                .run_core_async(shutdown_rx, lock_cancel_rx, true, async |guard| {
                    guard.create_item(new_item).await
                })
                .await;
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
            let result = ctx
                .run_core_async(shutdown_rx, lock_cancel_rx, true, async |guard| {
                    guard.update_item(id, patch).await
                })
                .await;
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
            let cols = collection_ids.clone();
            let confirm = *confirm_v1_downgrade;
            let result = ctx
                .run_core_async(shutdown_rx, lock_cancel_rx, true, async |guard| {
                    guard.move_item_to_org(id, org_id, cols, confirm).await
                })
                .await;
            match result {
                Ok(moved) => AgentResponse::Ok(vault_item_to_json(&moved)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Trash { id } => {
            let result = ctx
                .run_core_async(shutdown_rx, lock_cancel_rx, true, async |guard| {
                    guard.trash_item(id).await
                })
                .await;
            match result {
                Ok(()) => AgentResponse::Ok(json!({ "trashed": true, "id": id })),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Restore { id } => {
            let result = ctx
                .run_core_async(shutdown_rx, lock_cancel_rx, true, async |guard| {
                    guard.restore_item(id).await
                })
                .await;
            match result {
                Ok(restored) => AgentResponse::Ok(vault_item_to_json(&restored)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::Delete { id } => {
            let result = ctx
                .run_core_async(shutdown_rx, lock_cancel_rx, true, async |guard| {
                    guard.delete_item(id).await
                })
                .await;
            match result {
                Ok(()) => AgentResponse::Ok(json!({ "deleted": true, "id": id })),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::ListFolders => {
            let result = ctx
                .with_core_idle_checked(|guard| guard.list_folders())
                .await;
            match result {
                Ok(folders) => {
                    AgentResponse::Ok(Value::Array(folders.iter().map(folder_to_json).collect()))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::CreateFolder { name } => {
            let result = ctx
                .run_core_async(shutdown_rx, lock_cancel_rx, false, async |guard| {
                    guard.create_folder(name).await
                })
                .await;
            match result {
                Ok(folder) => AgentResponse::Ok(folder_to_json(&folder)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::UpdateFolder { id, name } => {
            let result = ctx
                .run_core_async(shutdown_rx, lock_cancel_rx, false, async |guard| {
                    guard.update_folder(id, name).await
                })
                .await;
            match result {
                Ok(folder) => AgentResponse::Ok(folder_to_json(&folder)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::DeleteFolder { id } => {
            let result = ctx
                .run_core_async(shutdown_rx, lock_cancel_rx, false, async |guard| {
                    guard.delete_folder(id).await
                })
                .await;
            match result {
                Ok(()) => AgentResponse::Ok(json!({ "deleted": true, "id": id })),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::ListCollections => {
            let result = ctx
                .with_core_idle_checked(|guard| guard.list_collections())
                .await;
            match result {
                Ok(cols) => {
                    AgentResponse::Ok(Value::Array(cols.iter().map(collection_to_json).collect()))
                }
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::ListOrganizations => {
            let result = ctx
                .with_core_idle_checked(|guard| guard.list_organizations())
                .await;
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
            let decoded = match decode_attachment_base64(bytes_base64.as_str()) {
                Ok(b) => b,
                Err(err) => return core_error_to_response(err),
            };
            let result = ctx
                .run_core_async(shutdown_rx, lock_cancel_rx, false, async |guard| {
                    guard
                        .upload_attachment(cipher_id, file_name, decoded.as_slice())
                        .await
                })
                .await;
            match result {
                Ok(updated) => AgentResponse::Ok(vault_item_to_json(&updated)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::DownloadAttachment {
            cipher_id,
            attachment_id,
        } => {
            let result = ctx
                .run_core_async(shutdown_rx, lock_cancel_rx, false, async |guard| {
                    guard.download_attachment(cipher_id, attachment_id).await
                })
                .await;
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
            let status = ctx.with_core_sync(|guard| guard.biometric_status()).await;
            AgentResponse::Ok(biometric_status_to_json(&status))
        }
        AgentRequest::SetBiometricUnlock { enabled } => {
            let result = ctx
                .with_core_idle_checked(|guard| guard.set_biometric_unlock(*enabled))
                .await;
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
            run_unlock_and_reconnect(
                ctx,
                shutdown_rx,
                lock_cancel_rx,
                account_id,
                async |guard| {
                    guard
                        .unlock_with_biometrics_and_reconnect(&AccountId(account_id.clone()))
                        .await
                },
            )
            .await
        }
        AgentRequest::UnlockWithBiometricsLocal { account_id } => {
            // Security contract: same OS-verification gate as `UnlockWithBiometrics`, returning
            // immediately after local mirror unlock so callers can reconnect online in background.
            run_unlock_and_reconnect(
                ctx,
                shutdown_rx,
                lock_cancel_rx,
                account_id,
                async |guard| guard.unlock_with_biometrics(&AccountId(account_id.clone())),
            )
            .await
        }
        AgentRequest::Totp { secret_or_uri } => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let result = ctx
                .with_core_sync(|guard| guard.compute_totp(secret_or_uri.as_str(), now))
                .await;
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
            let password = ctx
                .with_core_sync(|guard| guard.generate_password(&parsed))
                .await;
            AgentResponse::Ok(json!({ "password": password }))
        }
        AgentRequest::PasskeyList {
            rp_id,
            origin,
            allow_credential_ids,
        } => {
            let result = ctx
                .with_core_idle_checked(|guard| {
                    guard.list_matching_passkeys(rp_id, origin, allow_credential_ids)
                })
                .await;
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
            let result = ctx
                .with_core_idle_checked(|guard| {
                    guard.passkey_create_context(rp_id, origin, exclude_credential_ids)
                })
                .await;
            match result {
                Ok(pctx) => AgentResponse::Ok(passkey_create_context_to_json(&pctx)),
                Err(err) => core_error_to_response(err),
            }
        }
        AgentRequest::PasskeyCreate { .. } | AgentRequest::PasskeyAssert { .. } => {
            unreachable!("PasskeyCreate/PasskeyAssert are dispatched in dispatch_request")
        }
        AgentRequest::PasskeyCancel { request_id, origin } => {
            handle_passkey_cancel(ctx, endpoint, request_id, origin.as_deref()).await
        }
        AgentRequest::RespondPasskeyUv {
            request_id,
            approved,
            uv_verified,
            master_password,
        } => {
            handle_respond_passkey_uv(
                ctx,
                request_id,
                *approved,
                *uv_verified,
                master_password.as_ref(),
            )
            .await
        }
        AgentRequest::RespondSshApproval {
            request_id,
            approved,
            grace_seconds,
            until_lock,
        } => {
            let sender = ctx
                .session_state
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
                        AgentResponse::err(
                            "NOT_FOUND",
                            "pending SSH approval request not found or expired",
                        )
                    }
                }
                None => AgentResponse::err(
                    "NOT_FOUND",
                    "pending SSH approval request not found or expired",
                ),
            }
        }
        AgentRequest::SetAutoLockTimeout { idle_timeout_secs } => {
            let (effective, newly_locked) = {
                let mut guard = ctx.core.lock().await;
                let newly_locked = guard.check_idle_timeout();
                guard.set_idle_timeout_secs(*idle_timeout_secs);
                let effective = guard.idle_timeout_secs();
                let mut state = ctx.session_state.lock().await;
                if newly_locked {
                    state.reset_on_lock();
                }
                state.sync_activity(guard.activity_state());
                (effective, newly_locked)
            };
            if newly_locked {
                let _ = ctx.events_tx.send(AgentEvent::Locked);
            }
            AgentResponse::Ok(json!({ "idle_timeout_secs": effective }))
        }
        AgentRequest::SshAgentStatus => {
            let (unlocked, keys_count, newly_locked) = {
                let mut guard = ctx.core.lock().await;
                let newly_locked = guard.check_idle_timeout();
                let mut state = ctx.session_state.lock().await;
                if newly_locked {
                    state.reset_on_lock();
                }
                state.sync_activity(guard.activity_state());
                let unlocked = !newly_locked && guard.is_unlocked();
                let count = if unlocked && ctx.ssh_info.is_some() {
                    ssh_agent::count_available_ssh_keys_cached(&guard, &mut state)
                } else {
                    0
                };
                (unlocked, count, newly_locked)
            };
            if newly_locked {
                let _ = ctx.events_tx.send(AgentEvent::Locked);
            }
            match ctx.ssh_info.as_ref() {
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
                return AgentResponse::err(
                    "DRAFT_TOO_LARGE",
                    format!(
                        "desktop edit draft exceeds maximum size ({MAX_DESKTOP_EDIT_BYTES} bytes)"
                    ),
                );
            }
            let should_launch = {
                let mut state = ctx.session_state.lock().await;
                if state.primary_subscribers == 0 {
                    state.queue_desktop_edit(draft.clone());
                    true
                } else {
                    let _ = ctx.events_tx.send(AgentEvent::DesktopEditRequested {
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
                let state = ctx.session_state.lock().await;
                let connected = state.primary_subscribers > 0;
                let _ = ctx.events_tx.send(AgentEvent::DesktopUnlockRequested {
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
            let (result, newly_locked) = {
                let mut guard = ctx.core.clone().lock_owned().await;
                let was_unlocked = guard.is_unlocked();
                let idle_locked = guard.check_idle_timeout();
                let mut state = ctx.session_state.lock().await;
                if idle_locked {
                    state.reset_on_lock();
                    state.sync_activity(guard.activity_state());
                    (Err(CoreError::Locked), true)
                } else {
                    drop(state);
                    let mp = master_password.clone();
                    let ep = export_password.clone();
                    let (guard, res) = match tokio::task::spawn_blocking(move || {
                        let res = guard.export_vault(
                            mp.as_str(),
                            parsed_format,
                            ep.as_deref().map(String::as_str),
                        );
                        (guard, res)
                    })
                    .await
                    {
                        Ok(pair) => pair,
                        Err(_) => {
                            return AgentResponse::err(
                                "INTERNAL_ERROR",
                                "vault export task failed",
                            );
                        }
                    };
                    let newly_locked = was_unlocked && !guard.is_unlocked();
                    let mut state = ctx.session_state.lock().await;
                    if newly_locked {
                        state.reset_on_lock();
                    }
                    state.sync_activity(guard.activity_state());
                    (res, newly_locked)
                }
            };
            if newly_locked {
                let _ = ctx.events_tx.send(AgentEvent::Locked);
            }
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
            let cancel_baseline = snapshot_lock_cancel(lock_cancel_rx);
            let result = {
                let mut guard = ctx.core.lock().await;
                let was_unlocked = guard.is_unlocked();
                if guard.check_idle_timeout() {
                    let mut state = ctx.session_state.lock().await;
                    state.reset_on_lock();
                    state.sync_activity(guard.activity_state());
                    drop(state);
                    drop(guard);
                    let _ = ctx.events_tx.send(AgentEvent::Locked);
                    return core_error_to_response(CoreError::Locked);
                }
                if was_unlocked {
                    let mut state = ctx.session_state.lock().await;
                    state.sync_activity(guard.activity_state());
                    state.mark_active_now();
                }
                let res = run_cancellable(
                    guard.change_master_password(
                        current_password.as_str(),
                        new_password.as_str(),
                        new_hint.as_deref(),
                    ),
                    shutdown_rx,
                    lock_cancel_rx,
                    cancel_baseline,
                )
                .await;
                let newly_locked = was_unlocked && !guard.is_unlocked();
                {
                    let mut state = ctx.session_state.lock().await;
                    if res.is_ok() || newly_locked {
                        state.reset_on_lock();
                    }
                    if res.is_ok() {
                        state.clear_desktop_edits();
                    }
                    state.sync_activity(guard.activity_state());
                }
                (res, newly_locked)
            };
            match result {
                (Ok(()), _) => {
                    let _ = ctx.events_tx.send(AgentEvent::Locked);
                    AgentResponse::Ok(json!({
                        "changed": true,
                        "locked": true,
                    }))
                }
                (Err(err), newly_locked) => {
                    if newly_locked {
                        let _ = ctx.events_tx.send(AgentEvent::Locked);
                    }
                    core_error_to_response(err)
                }
            }
        }
        AgentRequest::DeleteAccount { master_password } => {
            let cancel_baseline = snapshot_lock_cancel(lock_cancel_rx);
            let result = {
                let mut guard = ctx.core.lock().await;
                let was_unlocked = guard.is_unlocked();
                if guard.check_idle_timeout() {
                    let mut state = ctx.session_state.lock().await;
                    state.reset_on_lock();
                    state.sync_activity(guard.activity_state());
                    drop(state);
                    drop(guard);
                    let _ = ctx.events_tx.send(AgentEvent::Locked);
                    return core_error_to_response(CoreError::Locked);
                }
                if was_unlocked {
                    let mut state = ctx.session_state.lock().await;
                    state.sync_activity(guard.activity_state());
                    state.mark_active_now();
                }
                let res = run_cancellable(
                    guard.delete_account(master_password.as_str()),
                    shutdown_rx,
                    lock_cancel_rx,
                    cancel_baseline,
                )
                .await;
                let newly_locked = was_unlocked && !guard.is_unlocked();
                {
                    let mut state = ctx.session_state.lock().await;
                    if res.is_ok() || newly_locked {
                        state.reset_on_lock();
                    }
                    if res.is_ok() {
                        state.clear_desktop_edits();
                    }
                    state.sync_activity(guard.activity_state());
                }
                (res, newly_locked)
            };
            match result {
                (Ok(()), _) => {
                    let _ = ctx.events_tx.send(AgentEvent::Locked);
                    AgentResponse::Ok(json!({
                        "deleted": true,
                    }))
                }
                (Err(err), newly_locked) => {
                    if newly_locked {
                        let _ = ctx.events_tx.send(AgentEvent::Locked);
                    }
                    core_error_to_response(err)
                }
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
        AgentRequest::SubscribeEvents => AgentResponse::err(
            "INVALID_REQUEST",
            "SubscribeEvents must be handled on the connection loop",
        ),
        AgentRequest::Shutdown => AgentResponse::Ok(json!({ "shutting_down": true })),
    }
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
