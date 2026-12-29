use std::sync::Arc;
use std::time::Duration;

use fw_core::{CoreError, VaultCore};
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio::sync::{oneshot, watch, Mutex};
use zeroize::Zeroizing;

use crate::protocol::{
    core_error_to_response, parse_passkey_assertion_request, parse_passkey_create_request,
    passkey_assertion_response_to_json, passkey_create_response_to_json, AgentEvent, AgentResponse,
    EndpointKind,
};
use crate::transport::LocalStream;

use super::dispatch::DispatchOutcome;
use super::{run_cancellable, snapshot_lock_cancel, ServerContext, SessionGuardState};

const MAX_EPHEMERAL_PASSKEYS_PER_SESSION: usize = 64;
const PASSKEY_UV_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_PENDING_UV_APPROVALS: usize = 16;
const MAX_UV_PASSWORD_ATTEMPTS: u32 = 5;
const MAX_CLIENT_REQUEST_ID_LEN: usize = 512;

pub(crate) struct PasskeyUvDecision {
    pub(crate) approved: bool,
    pub(crate) uv_verified: bool,
}

pub(crate) struct PendingPasskeyUv {
    pub(crate) sender: oneshot::Sender<PasskeyUvDecision>,
    pub(crate) origin: String,
    pub(crate) client_request_id: Option<String>,
}

fn requires_uv(user_verification: Option<&str>) -> bool {
    user_verification.is_some_and(|v| v.eq_ignore_ascii_case("required"))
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
            state.pending_uv_attempts.remove(&request_id);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let session_state = self.session_state.clone();
            handle.spawn(async move {
                let mut state = session_state.lock().await;
                state.pending_uv_approvals.remove(&request_id);
                state.pending_uv_attempts.remove(&request_id);
            });
        }
    }
}

async fn check_passkey_preconditions(
    ctx: &ServerContext,
    check: impl FnOnce(&VaultCore) -> Result<(), CoreError>,
) -> Result<u64, AgentResponse> {
    let (res, newly_locked) = {
        let mut guard = ctx.core.lock().await;
        let newly_locked = guard.check_idle_timeout();
        let mut state = ctx.session_state.lock().await;
        if newly_locked {
            state.reset_on_lock();
            state.sync_activity(guard.activity_state());
            (Err(CoreError::Locked), true)
        } else {
            let res = check(&guard).map(|()| state.session_epoch);
            state.sync_activity(guard.activity_state());
            (res, false)
        }
    };
    if newly_locked {
        let _ = ctx.events_tx.send(AgentEvent::Locked);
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
    client_request_id: Option<&'a str>,
}

async fn await_passkey_uv(
    stream: &mut LocalStream,
    ctx: &ServerContext,
    shutdown_rx: &mut watch::Receiver<bool>,
    prompt: PasskeyUvPrompt<'_>,
) -> Result<bool, DispatchOutcome> {
    let (tx, mut rx) = oneshot::channel();
    let request_id = {
        let mut state = ctx.session_state.lock().await;
        if state.primary_subscribers == 0 {
            return Err(DispatchOutcome::keep_open(AgentResponse::err(
                "NO_APPROVER",
                "no desktop client connected to perform user verification",
            )));
        }
        if state.pending_uv_approvals.len() >= MAX_PENDING_UV_APPROVALS {
            return Err(DispatchOutcome::keep_open(AgentResponse::err(
                "RATE_LIMITED",
                "too many pending passkey verification requests",
            )));
        }
        state.next_uv_request_id = state.next_uv_request_id.wrapping_add(1);
        let id = format!("pk-uv-{}", state.next_uv_request_id);
        state.pending_uv_approvals.insert(
            id.clone(),
            PendingPasskeyUv {
                sender: tx,
                origin: prompt.origin.to_string(),
                client_request_id: prompt.client_request_id.map(ToOwned::to_owned),
            },
        );
        let _ = ctx.events_tx.send(AgentEvent::PasskeyUvRequested {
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
        session_state: ctx.session_state.clone(),
        request_id: request_id.clone(),
        armed: true,
    };
    let mut probe = [0u8; 1];

    tokio::select! {
        res = &mut rx => {
            guard.armed = false;
            match res {
                Ok(PasskeyUvDecision { approved: false, .. }) => Err(DispatchOutcome::keep_open(
                    AgentResponse::err(
                        "USER_CANCELLED",
                        "passkey user verification was cancelled",
                    ),
                )),
                Ok(PasskeyUvDecision { approved: true, uv_verified: false }) => {
                    if prompt.uv_required {
                        Err(DispatchOutcome::keep_open(AgentResponse::err(
                            "UV_REQUIRED",
                            "passkey operation requires completed user verification",
                        )))
                    } else {
                        Ok(false)
                    }
                }
                Ok(PasskeyUvDecision { approved: true, uv_verified: true }) => Ok(true),
                Err(_) => Err(DispatchOutcome::keep_open(core_error_to_response(CoreError::Locked))),
            }
        }
        read_res = stream.read(&mut probe) => {
            let mut state = ctx.session_state.lock().await;
            state.pending_uv_approvals.remove(&request_id);
            state.pending_uv_attempts.remove(&request_id);
            drop(state);
            guard.armed = false;
            match read_res {
                Ok(0) | Err(_) => Err(DispatchOutcome::close(AgentResponse::err(
                    "CLIENT_DISCONNECTED",
                    "caller disconnected while awaiting passkey user verification",
                ))),
                Ok(_) => Err(DispatchOutcome::close(AgentResponse::err(
                    "INVALID_REQUEST",
                    "unexpected data received while awaiting passkey user verification",
                ))),
            }
        }
        _ = tokio::time::sleep(PASSKEY_UV_TIMEOUT) => {
            let mut state = ctx.session_state.lock().await;
            state.pending_uv_approvals.remove(&request_id);
            state.pending_uv_attempts.remove(&request_id);
            drop(state);
            guard.armed = false;
            Err(DispatchOutcome::keep_open(AgentResponse::err(
                "UV_TIMEOUT",
                "timed out awaiting passkey user verification",
            )))
        }
        _ = shutdown_rx.changed() => {
            let mut state = ctx.session_state.lock().await;
            state.pending_uv_approvals.remove(&request_id);
            state.pending_uv_attempts.remove(&request_id);
            drop(state);
            guard.armed = false;
            Err(DispatchOutcome::close(AgentResponse::err("LOCKED", "agent is shutting down")))
        }
    }
}

pub(crate) async fn handle_passkey_create(
    stream: &mut LocalStream,
    endpoint: EndpointKind,
    ctx: &ServerContext,
    shutdown_rx: &mut watch::Receiver<bool>,
    lock_cancel_rx: &mut watch::Receiver<u64>,
    req: &Value,
) -> DispatchOutcome {
    let mut parsed = match parse_passkey_create_request(req.clone()) {
        Ok(r) => r,
        Err(err) => return DispatchOutcome::keep_open(core_error_to_response(err)),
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
            return DispatchOutcome::keep_open(AgentResponse::err(
                "FORBIDDEN_SCOPE",
                "restricted native messaging endpoint cannot attach passkeys to existing items",
            ));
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
                    return DispatchOutcome::keep_open(core_error_to_response(
                        CoreError::InvalidInput(
                            "attach_existing requires non-empty cipher_id".to_string(),
                        ),
                    ));
                }
            }
        } else {
            if parsed.request.cipher_id.is_some() {
                return DispatchOutcome::keep_open(core_error_to_response(
                    CoreError::InvalidInput("create_new must not specify cipher_id".to_string()),
                ));
            }
            None
        };

        let pre_res = {
            let (res, newly_locked) = {
                let mut guard = ctx.core.lock().await;
                let newly_locked = guard.check_idle_timeout();
                let mut state = ctx.session_state.lock().await;
                if newly_locked {
                    state.reset_on_lock();
                    state.sync_activity(guard.activity_state());
                    (Err(CoreError::Locked), true)
                } else {
                    let res = guard
                        .check_passkey_create_persist_preconditions(
                            &parsed.request,
                            target_cipher_id.as_deref(),
                        )
                        .map(|name| (state.session_epoch, name));
                    state.sync_activity(guard.activity_state());
                    (res, false)
                }
            };
            if newly_locked {
                let _ = ctx.events_tx.send(AgentEvent::Locked);
            }
            res.map_err(core_error_to_response)
        };
        let (captured_epoch, existing_item_name) = match pre_res {
            Ok(pair) => pair,
            Err(err_resp) => return DispatchOutcome::keep_open(err_resp),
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
            let user_name_opt =
                (!parsed.request.user_name.is_empty()).then_some(parsed.request.user_name.as_str());
            match await_passkey_uv(
                stream,
                ctx,
                shutdown_rx,
                PasskeyUvPrompt {
                    rp_id: &parsed.request.rp_id,
                    origin: &parsed.request.origin,
                    action: "create",
                    user_name: user_name_opt,
                    persist_mode: Some(persist_mode.as_str()),
                    target_item_name: target_item_name.as_deref(),
                    uv_required,
                    client_request_id: parsed.client_request_id.as_deref(),
                },
            )
            .await
            {
                Ok(verified) => parsed.request.uv_verified = verified,
                Err(err_resp) => return err_resp,
            }
        }

        let cancel_baseline = snapshot_lock_cancel(lock_cancel_rx);
        let (result, newly_locked) = {
            let mut guard = ctx.core.lock().await;
            let was_unlocked = guard.is_unlocked();
            let idle_locked = guard.check_idle_timeout();
            let still_valid = {
                let mut state = ctx.session_state.lock().await;
                if idle_locked {
                    state.reset_on_lock();
                    state.sync_activity(guard.activity_state());
                    false
                } else if state.session_epoch == captured_epoch && guard.is_unlocked() {
                    state.sync_activity(guard.activity_state());
                    state.mark_active_now();
                    true
                } else {
                    state.sync_activity(guard.activity_state());
                    false
                }
            };
            if idle_locked {
                (Err(CoreError::Locked), true)
            } else if !still_valid {
                (Err(CoreError::Locked), false)
            } else {
                let res = if let Some(cid) = target_cipher_id {
                    run_cancellable(
                        guard.passkey_create_and_attach(parsed.request, &cid),
                        shutdown_rx,
                        lock_cancel_rx,
                        cancel_baseline,
                    )
                    .await
                } else {
                    run_cancellable(
                        guard.passkey_create_and_persist_new(parsed.request, parsed.item_name),
                        shutdown_rx,
                        lock_cancel_rx,
                        cancel_baseline,
                    )
                    .await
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
        return DispatchOutcome::keep_open(match result {
            Ok((resp, _item)) => {
                let _ = ctx.events_tx.send(AgentEvent::SyncCompleted);
                AgentResponse::Ok(passkey_create_response_to_json(&resp))
            }
            Err(err) => core_error_to_response(err),
        });
    }

    let is_ephemeral = parsed.request.cipher_id.is_none();
    let captured_epoch = match check_passkey_preconditions(ctx, |guard| {
        guard.check_passkey_create_preconditions(&parsed.request)
    })
    .await
    {
        Ok(epoch) => epoch,
        Err(err_resp) => return DispatchOutcome::keep_open(err_resp),
    };
    if is_ephemeral
        && ctx.session_state.lock().await.ephemeral_passkeys_created
            >= MAX_EPHEMERAL_PASSKEYS_PER_SESSION
    {
        return DispatchOutcome::keep_open(AgentResponse::err(
            "RATE_LIMITED",
            format!(
                "ephemeral passkey creation limit ({MAX_EPHEMERAL_PASSKEYS_PER_SESSION}) reached for this session"
            ),
        ));
    }
    if requires_uv(parsed.user_verification.as_deref())
        && (endpoint == EndpointKind::RestrictedNativeMessaging || !parsed.request.uv_verified)
    {
        let user_name_opt =
            (!parsed.request.user_name.is_empty()).then_some(parsed.request.user_name.as_str());
        match await_passkey_uv(
            stream,
            ctx,
            shutdown_rx,
            PasskeyUvPrompt {
                rp_id: &parsed.request.rp_id,
                origin: &parsed.request.origin,
                action: "create",
                user_name: user_name_opt,
                persist_mode: Some("ephemeral"),
                target_item_name: None,
                uv_required: true,
                client_request_id: parsed.client_request_id.as_deref(),
            },
        )
        .await
        {
            Ok(verified) => parsed.request.uv_verified = verified,
            Err(err_resp) => return err_resp,
        }
    }
    let (result, newly_locked) = {
        let mut guard = ctx.core.lock().await;
        let newly_locked = guard.check_idle_timeout();
        let mut state = ctx.session_state.lock().await;
        if newly_locked {
            state.reset_on_lock();
            state.sync_activity(guard.activity_state());
            (Err(CoreError::Locked), true)
        } else if state.session_epoch != captured_epoch || !guard.is_unlocked() {
            state.sync_activity(guard.activity_state());
            (Err(CoreError::Locked), false)
        } else if is_ephemeral
            && state.ephemeral_passkeys_created >= MAX_EPHEMERAL_PASSKEYS_PER_SESSION
        {
            state.sync_activity(guard.activity_state());
            return DispatchOutcome::keep_open(AgentResponse::err(
                "RATE_LIMITED",
                format!(
                    "ephemeral passkey creation limit ({MAX_EPHEMERAL_PASSKEYS_PER_SESSION}) reached for this session"
                ),
            ));
        } else {
            let res = guard.passkey_create(parsed.request);
            if res.is_ok() && is_ephemeral {
                state.ephemeral_passkeys_created += 1;
            }
            state.sync_activity(guard.activity_state());
            (res, false)
        }
    };
    if newly_locked {
        let _ = ctx.events_tx.send(AgentEvent::Locked);
    }
    DispatchOutcome::keep_open(match result {
        Ok(resp) => AgentResponse::Ok(passkey_create_response_to_json(&resp)),
        Err(err) => core_error_to_response(err),
    })
}

pub(crate) async fn handle_passkey_assert(
    stream: &mut LocalStream,
    endpoint: EndpointKind,
    ctx: &ServerContext,
    shutdown_rx: &mut watch::Receiver<bool>,
    req: &Value,
) -> DispatchOutcome {
    let mut parsed = match parse_passkey_assertion_request(req.clone()) {
        Ok(r) => r,
        Err(err) => return DispatchOutcome::keep_open(core_error_to_response(err)),
    };
    if endpoint == EndpointKind::RestrictedNativeMessaging {
        parsed.request.uv_verified = false;
    }
    let captured_epoch = match check_passkey_preconditions(ctx, |guard| {
        guard.check_passkey_assert_preconditions(&parsed.request)
    })
    .await
    {
        Ok(epoch) => epoch,
        Err(err_resp) => return DispatchOutcome::keep_open(err_resp),
    };
    if requires_uv(parsed.user_verification.as_deref())
        && (endpoint == EndpointKind::RestrictedNativeMessaging || !parsed.request.uv_verified)
    {
        match await_passkey_uv(
            stream,
            ctx,
            shutdown_rx,
            PasskeyUvPrompt {
                rp_id: &parsed.request.rp_id,
                origin: &parsed.request.origin,
                action: "assert",
                user_name: None,
                persist_mode: None,
                target_item_name: None,
                uv_required: true,
                client_request_id: parsed.client_request_id.as_deref(),
            },
        )
        .await
        {
            Ok(verified) => parsed.request.uv_verified = verified,
            Err(err_resp) => return err_resp,
        }
    }
    let (result, newly_locked) = {
        let mut guard = ctx.core.lock().await;
        let newly_locked = guard.check_idle_timeout();
        let mut state = ctx.session_state.lock().await;
        if newly_locked {
            state.reset_on_lock();
            state.sync_activity(guard.activity_state());
            (Err(CoreError::Locked), true)
        } else if state.session_epoch != captured_epoch || !guard.is_unlocked() {
            state.sync_activity(guard.activity_state());
            (Err(CoreError::Locked), false)
        } else {
            let res = guard.passkey_get_assertion_with_usage(parsed.request);
            state.sync_activity(guard.activity_state());
            (res, false)
        }
    };
    if newly_locked {
        let _ = ctx.events_tx.send(AgentEvent::Locked);
    }
    DispatchOutcome::keep_open(match result {
        Ok((resp, used)) => {
            if let Some((used_id, last_used_utc)) = used {
                let _ = ctx.events_tx.send(AgentEvent::ItemUsed {
                    id: used_id,
                    last_used_utc,
                });
            }
            AgentResponse::Ok(passkey_assertion_response_to_json(&resp))
        }
        Err(err) => core_error_to_response(err),
    })
}

pub(crate) async fn handle_respond_passkey_uv(
    ctx: &ServerContext,
    request_id: &str,
    approved: bool,
    uv_verified: bool,
    master_password: Option<&Zeroizing<String>>,
) -> AgentResponse {
    if approved {
        if let Some(pw) = master_password {
            let exists = ctx
                .session_state
                .lock()
                .await
                .pending_uv_approvals
                .contains_key(request_id);
            if !exists {
                return AgentResponse::err(
                    "NOT_FOUND",
                    "pending passkey UV request not found or expired",
                );
            }
            let (verify_res, newly_locked) = {
                let mut guard = ctx.core.clone().lock_owned().await;
                let was_unlocked = guard.is_unlocked();
                let newly_locked = guard.check_idle_timeout();
                let mut state = ctx.session_state.lock().await;
                if newly_locked {
                    state.reset_on_lock();
                    state.sync_activity(guard.activity_state());
                    (Err(CoreError::Locked), true)
                } else if !state.pending_uv_approvals.contains_key(request_id) {
                    state.sync_activity(guard.activity_state());
                    return AgentResponse::err(
                        "NOT_FOUND",
                        "pending passkey UV request not found or expired",
                    );
                } else {
                    drop(state);
                    let pw_owned = pw.clone();
                    let (guard, res) = match tokio::task::spawn_blocking(move || {
                        let res = guard.verify_master_password(pw_owned.as_str());
                        (guard, res)
                    })
                    .await
                    {
                        Ok(pair) => pair,
                        Err(_) => {
                            return AgentResponse::err(
                                "INTERNAL_ERROR",
                                "password verification task failed",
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
            match verify_res {
                Ok(()) => {
                    let entry = {
                        let mut state = ctx.session_state.lock().await;
                        state.pending_uv_attempts.remove(request_id);
                        state.pending_uv_approvals.remove(request_id)
                    };
                    return match entry {
                        Some(pending) => {
                            if pending
                                .sender
                                .send(PasskeyUvDecision {
                                    approved: true,
                                    uv_verified: true,
                                })
                                .is_ok()
                            {
                                AgentResponse::Ok(json!({ "accepted": true }))
                            } else {
                                AgentResponse::err(
                                    "NOT_FOUND",
                                    "pending passkey UV request not found or expired",
                                )
                            }
                        }
                        None => AgentResponse::err(
                            "NOT_FOUND",
                            "pending passkey UV request not found or expired",
                        ),
                    };
                }
                Err(CoreError::Crypto(_)) => {
                    let exhausted = {
                        let mut state = ctx.session_state.lock().await;
                        match record_failed_uv_attempt(&mut state, request_id) {
                            Some(exhausted) => exhausted,
                            None => {
                                return AgentResponse::err(
                                    "NOT_FOUND",
                                    "pending passkey UV request not found or expired",
                                );
                            }
                        }
                    };
                    if exhausted {
                        return AgentResponse::err(
                            "TOO_MANY_ATTEMPTS",
                            "maximum master password verification attempts exceeded",
                        );
                    }
                    // Keep request_id pending so the user can retry in PasskeyUvDialog.
                    return AgentResponse::err(
                        "INVALID_MASTER_PASSWORD",
                        "master password is incorrect",
                    );
                }
                Err(other) => return core_error_to_response(other),
            }
        }
    }
    let entry = {
        let mut state = ctx.session_state.lock().await;
        state.pending_uv_attempts.remove(request_id);
        state.pending_uv_approvals.remove(request_id)
    };
    match entry {
        Some(pending) => {
            if pending
                .sender
                .send(PasskeyUvDecision {
                    approved,
                    uv_verified,
                })
                .is_ok()
            {
                AgentResponse::Ok(json!({ "accepted": true }))
            } else {
                AgentResponse::err(
                    "NOT_FOUND",
                    "pending passkey UV request not found or expired",
                )
            }
        }
        None => AgentResponse::err(
            "NOT_FOUND",
            "pending passkey UV request not found or expired",
        ),
    }
}

pub(crate) async fn handle_passkey_cancel(
    ctx: &ServerContext,
    endpoint: EndpointKind,
    request_id: &str,
    origin: Option<&str>,
) -> AgentResponse {
    let trimmed_id = request_id.trim();
    if trimmed_id.is_empty()
        || trimmed_id.len() > MAX_CLIENT_REQUEST_ID_LEN
        || trimmed_id.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return AgentResponse::err(
            "INVALID_INPUT",
            "passkey cancel request_id must be a valid non-empty string",
        );
    }
    let normalized_origin = origin.map(str::trim).filter(|s| !s.is_empty());
    if endpoint == EndpointKind::RestrictedNativeMessaging && normalized_origin.is_none() {
        return AgentResponse::err(
            "FORBIDDEN_SCOPE",
            "restricted native messaging PasskeyCancel requires origin",
        );
    }

    enum CancelLookup {
        Found {
            internal_request_id: String,
            entry: PendingPasskeyUv,
        },
        ForbiddenOrigin,
        NotFound,
    }

    let lookup = {
        let mut state = ctx.session_state.lock().await;
        match find_pending_uv_for_cancel(&state, endpoint, trimmed_id, normalized_origin) {
            Ok(Some(key)) => {
                state.pending_uv_attempts.remove(&key);
                match state.pending_uv_approvals.remove(&key) {
                    Some(entry) => CancelLookup::Found {
                        internal_request_id: key,
                        entry,
                    },
                    None => CancelLookup::NotFound,
                }
            }
            Ok(None) => CancelLookup::NotFound,
            Err(()) => CancelLookup::ForbiddenOrigin,
        }
    };

    match lookup {
        CancelLookup::Found {
            internal_request_id,
            entry,
        } => {
            if entry
                .sender
                .send(PasskeyUvDecision {
                    approved: false,
                    uv_verified: false,
                })
                .is_ok()
            {
                let _ = ctx.events_tx.send(AgentEvent::PasskeyUvCancelled {
                    request_id: internal_request_id,
                });
                AgentResponse::Ok(json!({ "cancelled": true }))
            } else {
                AgentResponse::err(
                    "NOT_FOUND",
                    "pending passkey UV request not found or expired",
                )
            }
        }
        CancelLookup::ForbiddenOrigin => AgentResponse::err(
            "FORBIDDEN_SCOPE",
            "passkey cancel origin does not match pending request",
        ),
        CancelLookup::NotFound => AgentResponse::err(
            "NOT_FOUND",
            "pending passkey UV request not found or expired",
        ),
    }
}

/// Resolves the internal `pending_uv_approvals` key for a `PasskeyCancel` request.
///
/// Prefers exact matching by `client_request_id` (+ exact `origin` when provided).
/// Falls back to internal `pk-uv-*` keys for `PrimaryUser`, or for
/// `RestrictedNativeMessaging` when no `client_request_id` is bound and `origin` matches.
/// Returns `Err(())` (fail-closed `FORBIDDEN_SCOPE`) when matching entries exist only
/// for a different `origin`.
fn find_pending_uv_for_cancel(
    state: &SessionGuardState,
    endpoint: EndpointKind,
    request_id: &str,
    origin: Option<&str>,
) -> Result<Option<String>, ()> {
    let mut saw_client_id_other_origin = false;
    for (key, entry) in &state.pending_uv_approvals {
        if entry.client_request_id.as_deref() == Some(request_id) {
            if let Some(req_origin) = origin {
                if entry.origin == req_origin {
                    return Ok(Some(key.clone()));
                }
                saw_client_id_other_origin = true;
            } else {
                return Ok(Some(key.clone()));
            }
        }
    }
    if saw_client_id_other_origin {
        return Err(());
    }

    if let Some(entry) = state.pending_uv_approvals.get(request_id) {
        if endpoint == EndpointKind::RestrictedNativeMessaging && entry.client_request_id.is_some()
        {
            return Ok(None);
        }
        if let Some(req_origin) = origin {
            if entry.origin != req_origin {
                return Err(());
            }
        }
        return Ok(Some(request_id.to_string()));
    }

    Ok(None)
}

/// Records a failed master-password attempt for a pending passkey UV request.
/// Returns `None` if `request_id` is no longer pending, `Some(false)` if retries remain,
/// or `Some(true)` once `MAX_UV_PASSWORD_ATTEMPTS` is reached and the request is revoked.
fn record_failed_uv_attempt(state: &mut SessionGuardState, request_id: &str) -> Option<bool> {
    if !state.pending_uv_approvals.contains_key(request_id) {
        return None;
    }
    let attempts = state
        .pending_uv_attempts
        .entry(request_id.to_string())
        .or_insert(0);
    *attempts = attempts.saturating_add(1);
    if *attempts >= MAX_UV_PASSWORD_ATTEMPTS {
        state.pending_uv_attempts.remove(request_id);
        state.pending_uv_approvals.remove(request_id);
        Some(true)
    } else {
        Some(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_record_failed_uv_attempt_revokes_after_max_attempts() {
        let mut state = SessionGuardState::default();
        assert_eq!(record_failed_uv_attempt(&mut state, "missing"), None);

        let (tx, _rx) = oneshot::channel();
        state.pending_uv_approvals.insert(
            "pk-uv-1".to_string(),
            PendingPasskeyUv {
                sender: tx,
                origin: "https://example.com".to_string(),
                client_request_id: None,
            },
        );
        for _ in 0..(MAX_UV_PASSWORD_ATTEMPTS - 1) {
            assert_eq!(record_failed_uv_attempt(&mut state, "pk-uv-1"), Some(false));
            assert!(state.pending_uv_approvals.contains_key("pk-uv-1"));
        }
        assert_eq!(record_failed_uv_attempt(&mut state, "pk-uv-1"), Some(true));
        assert!(!state.pending_uv_approvals.contains_key("pk-uv-1"));
        assert!(!state.pending_uv_attempts.contains_key("pk-uv-1"));
    }

    #[test]
    fn test_find_pending_uv_for_cancel_enforces_origin_and_client_request_id() {
        let mut state = SessionGuardState::default();
        let (tx1, _rx1) = oneshot::channel();
        state.pending_uv_approvals.insert(
            "pk-uv-1".to_string(),
            PendingPasskeyUv {
                sender: tx1,
                origin: "https://a.example".to_string(),
                client_request_id: Some("r1".to_string()),
            },
        );
        let (tx2, _rx2) = oneshot::channel();
        state.pending_uv_approvals.insert(
            "pk-uv-2".to_string(),
            PendingPasskeyUv {
                sender: tx2,
                origin: "https://b.example".to_string(),
                client_request_id: Some("r1".to_string()),
            },
        );
        let (tx3, _rx3) = oneshot::channel();
        state.pending_uv_approvals.insert(
            "pk-uv-3".to_string(),
            PendingPasskeyUv {
                sender: tx3,
                origin: "https://legacy.example".to_string(),
                client_request_id: None,
            },
        );

        // Exact client_request_id + origin disambiguates identical client IDs across origins.
        assert_eq!(
            find_pending_uv_for_cancel(
                &state,
                EndpointKind::RestrictedNativeMessaging,
                "r1",
                Some("https://b.example"),
            ),
            Ok(Some("pk-uv-2".to_string()))
        );
        // Mismatched origin fails closed.
        assert_eq!(
            find_pending_uv_for_cancel(
                &state,
                EndpointKind::RestrictedNativeMessaging,
                "r1",
                Some("https://evil.example"),
            ),
            Err(())
        );
        // NM cannot bypass a bound client_request_id by guessing internal pk-uv-* id.
        assert_eq!(
            find_pending_uv_for_cancel(
                &state,
                EndpointKind::RestrictedNativeMessaging,
                "pk-uv-1",
                Some("https://a.example"),
            ),
            Ok(None)
        );
        // Legacy request without client_request_id still matches by pk-uv-* + exact origin.
        assert_eq!(
            find_pending_uv_for_cancel(
                &state,
                EndpointKind::RestrictedNativeMessaging,
                "pk-uv-3",
                Some("https://legacy.example"),
            ),
            Ok(Some("pk-uv-3".to_string()))
        );
        // PrimaryUser can cancel by internal pk-uv-* id.
        assert_eq!(
            find_pending_uv_for_cancel(&state, EndpointKind::PrimaryUser, "pk-uv-1", None),
            Ok(Some("pk-uv-1".to_string()))
        );
    }
}
