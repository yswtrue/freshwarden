use crate::protocol::{AgentEvent, AgentRequest, AgentResponse, EndpointKind};

/// Default-deny authorization check for incoming requests on an IPC endpoint.
pub fn is_request_allowed(endpoint: EndpointKind, req: &AgentRequest) -> bool {
    match endpoint {
        EndpointKind::PrimaryUser => true,
        EndpointKind::RestrictedNativeMessaging => match req {
            AgentRequest::Status
            | AgentRequest::MatchUris { .. }
            | AgentRequest::RecordItemUse { .. }
            | AgentRequest::GetFillCredentials { .. }
            | AgentRequest::GetItemTotp { .. }
            | AgentRequest::CheckCredentialSave { .. }
            | AgentRequest::Totp { .. }
            | AgentRequest::GeneratePassword { .. }
            | AgentRequest::PasskeyList { .. }
            | AgentRequest::PasskeyCreateContext { .. }
            | AgentRequest::PasskeyAssert { .. }
            | AgentRequest::PasskeyCancel { .. }
            | AgentRequest::RequestDesktopEdit { .. }
            | AgentRequest::RequestDesktopUnlock { .. }
            | AgentRequest::SubscribeEvents => true,
            // Legacy/ephemeral NM creates (`persist_mode` absent or `"ephemeral"`) may only create
            // ephemeral passkeys (`cipher_id` absent or `null`). Persistent creates require an
            // explicit `persist_mode` and are always gated by desktop confirmation in `server.rs`.
            AgentRequest::PasskeyCreate { req } => match req.get("persist_mode") {
                None | Some(serde_json::Value::Null) => {
                    req.get("cipher_id").is_none_or(serde_json::Value::is_null)
                }
                Some(serde_json::Value::String(mode)) => match mode.as_str() {
                    "ephemeral" | "create_new" => {
                        req.get("cipher_id").is_none_or(serde_json::Value::is_null)
                    }
                    "attach_existing" => req
                        .get("cipher_id")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty()),
                    _ => false,
                },
                Some(_) => false,
            },
            _ => false,
        },
    }
}

/// Returns `Err(AgentResponse::Err { code: "FORBIDDEN_SCOPE", .. })` when denied.
pub fn check_request_scope(
    endpoint: EndpointKind,
    req: &AgentRequest,
) -> Result<(), AgentResponse> {
    if is_request_allowed(endpoint, req) {
        return Ok(());
    }
    Err(AgentResponse::err(
        "FORBIDDEN_SCOPE",
        format!(
            "request `{}` is not permitted on the restricted native messaging endpoint",
            req.kind_name()
        ),
    ))
}

/// Filters broadcast events so sensitive desktop drafts and SSH prompts never reach NM clients.
pub fn is_event_allowed(endpoint: EndpointKind, event: &AgentEvent) -> bool {
    match endpoint {
        EndpointKind::PrimaryUser => true,
        EndpointKind::RestrictedNativeMessaging => matches!(
            event,
            AgentEvent::Locked | AgentEvent::Unlocked | AgentEvent::SyncCompleted
        ),
    }
}
