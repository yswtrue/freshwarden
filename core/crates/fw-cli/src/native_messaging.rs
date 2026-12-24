use std::path::Path;

use fw_agent::{
    append_line_0600, default_state_dir, env_or_marker_debug_enabled, AgentClient, AgentRequest,
    AgentResponse,
};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::CliError;

/// Independent wire protocol version for browser Native Messaging exchanges.
pub const BROWSER_PROTOCOL_VERSION: u32 = 1;

fn nm_debug_log(message: &str) {
    if !env_or_marker_debug_enabled() {
        return;
    }
    let path = default_state_dir().join("logs").join("fw-nm.log");
    append_line_0600(&path, message);
}

/// Maximum inbound Native Messaging frame size accepted from a browser (matches `fw-agent`).
pub const MAX_NM_INBOUND_LEN: usize = fw_agent::MAX_FRAME_LEN;

/// Maximum outbound Native Messaging frame size sent to a browser (1 MiB per browser NM spec).
pub const MAX_NM_OUTBOUND_LEN: usize = 1024 * 1024;

/// Runs the browser Native Messaging stdio bridge over 4-byte little-endian length-prefixed JSON.
///
/// Strictly connects to `nm_endpoint` (never the primary endpoint) and enforces
/// [`BROWSER_PROTOCOL_VERSION`] before forwarding requests to `fw-agent`.
pub async fn run_stdio_bridge(
    reader: impl AsyncRead,
    writer: impl AsyncWrite,
    nm_endpoint: &Path,
) -> Result<(), CliError> {
    tokio::pin!(reader);
    tokio::pin!(writer);

    nm_debug_log(&format!(
        "fw-nm start endpoint={}",
        nm_endpoint.to_string_lossy()
    ));
    let mut client = connect_nm_client(nm_endpoint).await?;

    while let Some(raw_bytes) = read_nm_frame(&mut reader).await? {
        let response = process_nm_message(&mut client, raw_bytes.as_slice()).await?;
        write_nm_response_bounded(&mut writer, &response).await?;
    }

    nm_debug_log("fw-nm exit eof");
    Ok(())
}

async fn connect_nm_client(nm_endpoint: &Path) -> Result<AgentClient, CliError> {
    match AgentClient::connect(nm_endpoint).await {
        Ok(client) => Ok(client),
        Err(err) if crate::commands::is_unreachable_agent_error(&err) => {
            if let Ok(defaults) = crate::commands::default_endpoints() {
                if nm_endpoint == defaults.nm.as_path() {
                    crate::commands::spawn_and_wait_agent(
                        &defaults.primary,
                        Some(&defaults.nm),
                        None,
                        None,
                        None,
                    )
                    .await?;
                    return Ok(AgentClient::connect(nm_endpoint).await?);
                }
            }
            Err(CliError::Agent(err))
        }
        Err(err) => Err(CliError::Agent(err)),
    }
}

async fn process_nm_message(client: &mut AgentClient, raw_bytes: &[u8]) -> Result<Value, CliError> {
    let raw: Value = match serde_json::from_slice(raw_bytes) {
        Ok(v) => v,
        Err(err) => {
            return Ok(error_envelope(
                Value::Null,
                "INVALID_JSON",
                &format!("malformed JSON payload: {err}"),
            ));
        }
    };

    let request_id = raw
        .get("request_id")
        .or_else(|| raw.get("requestId"))
        .cloned()
        .unwrap_or(Value::Null);

    let version_val = raw
        .get("version")
        .or_else(|| raw.get("protocol_version"))
        .or_else(|| raw.get("protocolVersion"));

    let Some(version_u64) = version_val.and_then(Value::as_u64) else {
        return Ok(error_envelope(
            request_id,
            "INVALID_REQUEST",
            "missing or invalid integer `version` field",
        ));
    };

    let Ok(version) = u32::try_from(version_u64) else {
        return Ok(json!({
            "version": BROWSER_PROTOCOL_VERSION,
            "request_id": request_id,
            "ok": false,
            "error": {
                "code": "BROWSER_VERSION_MISMATCH",
                "message": format!("browser protocol version mismatch: expected {BROWSER_PROTOCOL_VERSION}, got {version_u64}"),
                "expected": BROWSER_PROTOCOL_VERSION,
                "got": version_u64,
            }
        }));
    };

    if version != BROWSER_PROTOCOL_VERSION {
        return Ok(json!({
            "version": BROWSER_PROTOCOL_VERSION,
            "request_id": request_id,
            "ok": false,
            "error": {
                "code": "BROWSER_VERSION_MISMATCH",
                "message": format!("browser protocol version mismatch: expected {BROWSER_PROTOCOL_VERSION}, got {version}"),
                "expected": BROWSER_PROTOCOL_VERSION,
                "got": version,
            }
        }));
    }

    let Some(req_value) = raw.get("request").cloned() else {
        return Ok(error_envelope(
            request_id,
            "INVALID_REQUEST",
            "missing `request` field",
        ));
    };

    // Keep legacy string-form browser probes for restricted account actions returning
    // FORBIDDEN_SCOPE even after those variants gained structured payload fields.
    if let Some(name @ ("ExportVault" | "ChangeMasterPassword" | "DeleteAccount")) =
        req_value.as_str()
    {
        return Ok(error_envelope(
            request_id,
            "FORBIDDEN_SCOPE",
            &format!(
                "request `{name}` is not permitted on the restricted native messaging endpoint"
            ),
        ));
    }

    let req: AgentRequest = match serde_json::from_value(req_value) {
        Ok(r) => r,
        Err(err) => {
            return Ok(error_envelope(
                request_id,
                "INVALID_REQUEST",
                &format!("invalid request payload: {err}"),
            ));
        }
    };

    if matches!(req, AgentRequest::SubscribeEvents) {
        return Ok(error_envelope(
            request_id,
            "UNSUPPORTED_OVER_STDIO_BRIDGE",
            "SubscribeEvents is not supported over the synchronous Native Messaging stdio bridge",
        ));
    }

    let req_kind = req.kind_name();
    nm_debug_log(&format!(
        "fw-nm request kind={req_kind} bytes={}",
        raw_bytes.len()
    ));
    let resp = client.call(req).await?;
    let out = agent_response_to_nm_json(request_id, resp);
    let ok = out["ok"].as_bool().unwrap_or(false);
    let err_code = out["error"]["code"].as_str().unwrap_or("-");
    nm_debug_log(&format!(
        "fw-nm response kind={req_kind} ok={ok} err={err_code}"
    ));
    Ok(out)
}

fn agent_response_to_nm_json(request_id: Value, resp: AgentResponse) -> Value {
    match resp {
        AgentResponse::Ok(data) => json!({
            "version": BROWSER_PROTOCOL_VERSION,
            "request_id": request_id,
            "ok": true,
            "data": data,
        }),
        AgentResponse::Err { code, message } => error_envelope(request_id, &code, &message),
        AgentResponse::VersionMismatch { expected, got } => json!({
            "version": BROWSER_PROTOCOL_VERSION,
            "request_id": request_id,
            "ok": false,
            "error": {
                "code": "AGENT_VERSION_MISMATCH",
                "message": format!("agent protocol version mismatch: expected {expected}, got {got}"),
                "expected": expected,
                "got": got,
            }
        }),
        AgentResponse::Event(_) => error_envelope(
            request_id,
            "UNEXPECTED_EVENT",
            "unexpected asynchronous event received on request-response connection",
        ),
    }
}

fn error_envelope(request_id: Value, code: &str, message: &str) -> Value {
    json!({
        "version": BROWSER_PROTOCOL_VERSION,
        "request_id": request_id,
        "ok": false,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

async fn read_nm_frame<R>(reader: &mut R) -> Result<Option<Zeroizing<Vec<u8>>>, CliError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 4];
    match reader.read(&mut header[..1]).await? {
        0 => return Ok(None),
        1 => {}
        _ => unreachable!("single-byte slice read cannot exceed 1"),
    }
    reader.read_exact(&mut header[1..]).await?;

    let len = u32::from_le_bytes(header) as usize;
    if len == 0 {
        return Err(CliError::Protocol(
            "native messaging frame length must be > 0".into(),
        ));
    }
    if len > MAX_NM_INBOUND_LEN {
        return Err(CliError::Protocol(format!(
            "native messaging frame length {len} exceeds maximum {MAX_NM_INBOUND_LEN} bytes"
        )));
    }

    let mut body = Zeroizing::new(vec![0u8; len]);
    reader.read_exact(body.as_mut_slice()).await?;
    Ok(Some(body))
}

async fn write_nm_response_bounded<W>(writer: &mut W, value: &Value) -> Result<(), CliError>
where
    W: AsyncWrite + Unpin,
{
    let bytes = Zeroizing::new(serde_json::to_vec(value)?);
    if bytes.len() <= MAX_NM_OUTBOUND_LEN {
        return write_nm_raw(writer, bytes.as_slice()).await;
    }

    let request_id = value.get("request_id").cloned().unwrap_or(Value::Null);
    let fallback = error_envelope(
        request_id,
        "RESPONSE_TOO_LARGE",
        &format!(
            "response length {} exceeds 1 MiB native messaging limit",
            bytes.len()
        ),
    );
    let fallback_bytes = Zeroizing::new(serde_json::to_vec(&fallback)?);
    write_nm_raw(writer, fallback_bytes.as_slice()).await
}

async fn write_nm_raw<W>(writer: &mut W, payload: &[u8]) -> Result<(), CliError>
where
    W: AsyncWrite + Unpin,
{
    let len = u32::try_from(payload.len())
        .map_err(|_| CliError::Protocol("native messaging frame length overflows u32".into()))?;
    writer.write_all(&len.to_le_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}
