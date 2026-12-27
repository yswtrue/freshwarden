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
            | AgentRequest::CheckCredentialSave { .. }
            | AgentRequest::Totp { .. }
            | AgentRequest::GeneratePassword { .. }
            | AgentRequest::PasskeyAssert { .. }
            | AgentRequest::RequestDesktopEdit { .. }
            | AgentRequest::RequestDesktopUnlock { .. }
            | AgentRequest::SubscribeEvents => true,
            // NM callers may only create ephemeral passkeys (`cipher_id` absent or `null`);
            // attaching a passkey to an existing item requires desktop confirmation.
            AgentRequest::PasskeyCreate { req } => {
                req.get("cipher_id").is_none_or(serde_json::Value::is_null)
            }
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
    Err(AgentResponse::Err {
        code: "FORBIDDEN_SCOPE".to_string(),
        message: format!(
            "request `{}` is not permitted on the restricted native messaging endpoint",
            req.kind_name()
        ),
    })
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
