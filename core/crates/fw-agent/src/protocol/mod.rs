//! Versioned IPC protocol framing, request/response envelopes, and `fw-core` wire codecs.

mod requests;
mod wire;

use std::fmt;
use std::time::Duration;

use fw_api::ApiError;
use fw_core::CoreError;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

pub use requests::{AgentRequest, TwoFactorDto};
pub(crate) use wire::{
    biometric_status_to_json, collection_to_json, decode_attachment_base64,
    encode_attachment_base64, folder_to_json, organization_to_json, parse_new_vault_item,
    parse_passkey_assertion_request, parse_passkey_create_request, parse_password_gen_options,
    parse_two_factor_dto, parse_vault_item, passkey_assertion_response_to_json,
    passkey_create_context_to_json, passkey_create_response_to_json, passkey_summary_to_json,
    profile_hint_to_json, profile_to_json, summary_to_json, totp_to_json, vault_item_to_json,
};

/// Current wire protocol version for `fw-agent` local IPC frames.
pub const AGENT_PROTOCOL_VERSION: u32 = 1;

/// Maximum permitted length of a single JSON IPC frame payload (16 MiB).
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

/// Maximum decoded attachment payload size permitted over local IPC (10 MiB).
pub const MAX_ATTACHMENT_BYTES: usize = 10 * 1024 * 1024;

/// Maximum time allowed to finish reading a frame's remaining header bytes and body once the
/// first header byte has arrived (prevents slow-loris stalls without dropping idle connections).
pub const IPC_FRAME_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Security boundary classification for the two `fw-agent` IPC endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndpointKind {
    /// Full local user endpoint used by the desktop app and `fw-cli`.
    PrimaryUser,
    /// Restricted endpoint exposed to the browser Native Messaging host.
    RestrictedNativeMessaging,
}

/// Versioned envelope carried in every length-prefixed IPC frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentFrame<T> {
    pub protocol_version: u32,
    pub request_id: u64,
    pub payload: T,
}

fn default_true() -> bool {
    true
}

/// Asynchronous events broadcast by `fw-agent`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentEvent {
    Locked,
    Unlocked,
    SyncCompleted,
    ItemUsed {
        id: String,
        last_used_utc: i64,
    },
    SshApprovalRequested {
        request_id: String,
        key_name: String,
        host: String,
    },
    DesktopEditRequested {
        draft: Value,
    },
    PasskeyUvRequested {
        request_id: String,
        rp_id: String,
        origin: String,
        action: String,
        #[serde(default)]
        user_name: Option<String>,
        #[serde(default)]
        persist_mode: Option<String>,
        #[serde(default)]
        target_item_name: Option<String>,
        #[serde(default = "default_true")]
        uv_required: bool,
    },
    PasskeyUvCancelled {
        request_id: String,
    },
    DesktopUnlockRequested {
        reason: String,
    },
}

impl fmt::Debug for AgentEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locked => f.write_str("Locked"),
            Self::Unlocked => f.write_str("Unlocked"),
            Self::SyncCompleted => f.write_str("SyncCompleted"),
            Self::ItemUsed { id, last_used_utc } => f
                .debug_struct("ItemUsed")
                .field("id", id)
                .field("last_used_utc", last_used_utc)
                .finish(),
            Self::SshApprovalRequested {
                request_id,
                key_name,
                host,
            } => f
                .debug_struct("SshApprovalRequested")
                .field("request_id", request_id)
                .field("key_name", key_name)
                .field("host", host)
                .finish(),
            Self::DesktopEditRequested { .. } => f
                .debug_struct("DesktopEditRequested")
                .field("draft", &"[REDACTED]")
                .finish(),
            Self::PasskeyUvRequested {
                request_id,
                rp_id,
                origin,
                action,
                user_name,
                persist_mode,
                target_item_name,
                uv_required,
            } => f
                .debug_struct("PasskeyUvRequested")
                .field("request_id", request_id)
                .field("rp_id", rp_id)
                .field("origin", origin)
                .field("action", action)
                .field("user_name", user_name)
                .field("persist_mode", persist_mode)
                .field("target_item_name", target_item_name)
                .field("uv_required", uv_required)
                .finish(),
            Self::PasskeyUvCancelled { request_id } => f
                .debug_struct("PasskeyUvCancelled")
                .field("request_id", request_id)
                .finish(),
            Self::DesktopUnlockRequested { reason } => f
                .debug_struct("DesktopUnlockRequested")
                .field("reason", reason)
                .finish(),
        }
    }
}

/// Response variants returned by `fw-agent`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentResponse {
    Ok(Value),
    Err {
        code: String,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        details: Option<Value>,
    },
    VersionMismatch {
        expected: u32,
        got: u32,
    },
    Event(Box<AgentEvent>),
}

impl AgentResponse {
    /// Constructs a standard error response without extra structured details.
    pub fn err(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Err {
            code: code.into(),
            message: message.into(),
            details: None,
        }
    }

    /// Constructs an error response with optional structured machine-readable details.
    pub fn err_with_details(
        code: impl Into<String>,
        message: impl Into<String>,
        details: Value,
    ) -> Self {
        Self::Err {
            code: code.into(),
            message: message.into(),
            details: Some(details),
        }
    }
}

impl fmt::Debug for AgentResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok(_) => f.write_str("Ok([REDACTED])"),
            Self::Err {
                code,
                message,
                details,
            } => {
                let mut s = f.debug_struct("Err");
                s.field("code", code).field("message", message);
                if let Some(d) = details {
                    s.field("details", d);
                }
                s.finish()
            }
            Self::VersionMismatch { expected, got } => f
                .debug_struct("VersionMismatch")
                .field("expected", expected)
                .field("got", got)
                .finish(),
            Self::Event(event) => f.debug_tuple("Event").field(event).finish(),
        }
    }
}

/// Transport, framing, and client errors returned by `fw-agent`.
#[derive(Debug, Error)]
pub enum AgentError {
    #[error("ipc I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ipc JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("frame length {len} exceeds maximum {max} bytes")]
    FrameTooLarge { len: usize, max: usize },
    #[error("invalid ipc frame: {0}")]
    InvalidFrame(String),
    #[error("protocol version mismatch: expected {expected}, got {got}")]
    ProtocolVersionMismatch { expected: u32, got: u32 },
    #[error("insecure IPC endpoint: {0}")]
    InsecureEndpoint(String),
    #[error("peer identity verification failed: {0}")]
    PeerVerificationFailed(String),
    #[error("ipc connection closed")]
    ConnectionClosed,
    #[error("remote error {code}: {message}")]
    Remote { code: String, message: String },
}

/// Serializes and writes a single 4-byte big-endian length-prefixed JSON frame.
pub async fn write_frame<W, T>(writer: &mut W, frame: &AgentFrame<T>) -> Result<(), AgentError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = Zeroizing::new(serde_json::to_vec(frame)?);
    if bytes.len() > MAX_FRAME_LEN {
        return Err(AgentError::FrameTooLarge {
            len: bytes.len(),
            max: MAX_FRAME_LEN,
        });
    }
    let header = (bytes.len() as u32).to_be_bytes();
    writer.write_all(&header).await?;
    writer.write_all(bytes.as_slice()).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a single 4-byte big-endian length-prefixed JSON frame.
///
/// Validates the declared frame length against [`MAX_FRAME_LEN`] before allocating any buffer.
/// Returns `Ok(None)` on clean EOF before the first header byte.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<Option<AgentFrame<T>>, AgentError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut header = [0u8; 4];
    match reader.read(&mut header[..1]).await? {
        0 => return Ok(None),
        1 => {}
        _ => unreachable!("single-byte slice read cannot exceed 1"),
    }
    read_frame_after_first_byte(reader, header).await
}

/// Reads a single 4-byte big-endian length-prefixed JSON frame, enforcing `body_timeout`
/// once the first header byte arrives so stalled/slow-loris senders cannot pin connection permits
/// or 16 MiB frame buffers while long-lived idle connections remain open.
pub async fn read_frame_timed<R, T>(
    reader: &mut R,
    body_timeout: Duration,
) -> Result<Option<AgentFrame<T>>, AgentError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut header = [0u8; 4];
    match reader.read(&mut header[..1]).await? {
        0 => return Ok(None),
        1 => {}
        _ => unreachable!("single-byte slice read cannot exceed 1"),
    }
    match tokio::time::timeout(body_timeout, read_frame_after_first_byte(reader, header)).await {
        Ok(res) => res,
        Err(_) => Err(AgentError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out reading IPC frame body",
        ))),
    }
}

async fn read_frame_after_first_byte<R, T>(
    reader: &mut R,
    mut header: [u8; 4],
) -> Result<Option<AgentFrame<T>>, AgentError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    reader.read_exact(&mut header[1..]).await?;

    let len = u32::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(AgentError::InvalidFrame("frame length must be > 0".into()));
    }
    if len > MAX_FRAME_LEN {
        return Err(AgentError::FrameTooLarge {
            len,
            max: MAX_FRAME_LEN,
        });
    }

    let mut body = Zeroizing::new(vec![0u8; len]);
    reader.read_exact(body.as_mut_slice()).await?;
    let frame: AgentFrame<T> = serde_json::from_slice(body.as_slice())?;
    Ok(Some(frame))
}

/// Maps a [`CoreError`] to a structured [`AgentResponse::Err`].
pub fn core_error_to_response(err: CoreError) -> AgentResponse {
    let mut details: Option<Value> = None;
    let (code, message) = match err {
        CoreError::Locked => ("LOCKED", "vault is locked".to_string()),
        CoreError::NetworkRequired => (
            "NETWORK_REQUIRED",
            "network connection required".to_string(),
        ),
        CoreError::DowngradeConfirmationRequired { from, to } => {
            details = Some(json!({
                "downgrade_from": profile_to_json(&from),
                "downgrade_to": profile_to_json(&to),
            }));
            (
                "DOWNGRADE_CONFIRMATION_REQUIRED",
                format!(
                    "explicit confirmation required to downgrade encryption from {from:?} to {to:?}"
                ),
            )
        }
        CoreError::ReadOnlyCollection => (
            "READ_ONLY_COLLECTION",
            "collection is read-only".to_string(),
        ),
        CoreError::SignatureInvalid => {
            ("SIGNATURE_INVALID", "item signature is invalid".to_string())
        }
        CoreError::CredentialExcluded => (
            "CREDENTIAL_EXCLUDED",
            "passkey credential already exists in excluded list".to_string(),
        ),
        CoreError::Conflict => ("CONFLICT", "revision conflict".to_string()),
        CoreError::NotFound => ("NOT_FOUND", "item not found".to_string()),
        CoreError::InvalidInput(msg) => ("INVALID_INPUT", msg),
        CoreError::Crypto(e) => ("CRYPTO_ERROR", e.to_string()),
        CoreError::Api(ApiError::TwoFactorRequired(providers)) => {
            let names: Vec<String> = providers
                .iter()
                .map(|p| format!("{p:?} ({})", *p as u8))
                .collect();
            let detail = if names.is_empty() {
                "two-factor authentication required".to_string()
            } else {
                format!(
                    "two-factor authentication required; providers: {}",
                    names.join(", ")
                )
            };
            ("TWO_FACTOR_REQUIRED", detail)
        }
        CoreError::Api(ApiError::NewDeviceVerificationRequired) => (
            "NEW_DEVICE_OTP_REQUIRED",
            "new device verification required; supply a new-device OTP".to_string(),
        ),
        CoreError::Api(e) => ("API_ERROR", e.to_string()),
        CoreError::Storage(e) => ("STORAGE_ERROR", e.to_string()),
    };
    AgentResponse::Err {
        code: code.to_string(),
        message,
        details,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_read_frame_timed_times_out_on_stalled_header_and_body() {
        // Stalled mid-header (sent 1 byte, then nothing).
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(&[0x00]).await.expect("write 1 byte");
        let err = read_frame_timed::<_, AgentRequest>(&mut reader, Duration::from_millis(40))
            .await
            .expect_err("stalled mid-header must time out");
        match err {
            AgentError::Io(io_err) => assert_eq!(io_err.kind(), std::io::ErrorKind::TimedOut),
            other => panic!("expected TimedOut, got {other:?}"),
        }
        drop(writer);

        // Stalled frame body (sent full 4-byte length header, then truncated body).
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer
            .write_all(&128u32.to_be_bytes())
            .await
            .expect("write len header");
        writer
            .write_all(b"{\"partial\":")
            .await
            .expect("write partial");
        let err = read_frame_timed::<_, AgentRequest>(&mut reader, Duration::from_millis(40))
            .await
            .expect_err("stalled frame body must time out");
        match err {
            AgentError::Io(io_err) => assert_eq!(io_err.kind(), std::io::ErrorKind::TimedOut),
            other => panic!("expected TimedOut, got {other:?}"),
        }
    }
}
