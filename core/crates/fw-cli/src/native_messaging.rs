use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use fw_agent::{
    append_line_0600, default_state_dir, env_or_marker_debug_enabled, AgentClient, AgentRequest,
    AgentResponse,
};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::CliError;

const MAX_CONCURRENT_NM_REQUESTS: usize = 8;

/// Independent wire protocol version for browser Native Messaging exchanges.
pub const BROWSER_PROTOCOL_VERSION: u32 = 1;

static CLI_DEBUG_ENABLED: AtomicBool = AtomicBool::new(false);

/// Enables or disables process-local CLI `--debug` diagnostic logging for the NM bridge.
pub(crate) fn set_cli_debug(enabled: bool) {
    CLI_DEBUG_ENABLED.store(enabled, Ordering::Relaxed);
}

fn nm_debug_log(message: &str) {
    if !CLI_DEBUG_ENABLED.load(Ordering::Relaxed) && !env_or_marker_debug_enabled() {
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
    writer: impl AsyncWrite + Send + 'static,
    nm_endpoint: &Path,
) -> Result<(), CliError> {
    tokio::pin!(reader);

    nm_debug_log(&format!(
        "fw-nm start endpoint={}",
        nm_endpoint.to_string_lossy()
    ));
    let mut client = connect_nm_client(nm_endpoint).await?;
    let writer = Arc::new(Mutex::new(Box::pin(writer)));
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_NM_REQUESTS));
    let mut tasks = JoinSet::new();
    let endpoint_buf = nm_endpoint.to_path_buf();

    while let Some(raw_bytes) = read_nm_frame(&mut reader).await? {
        // Reap completed concurrent tasks opportunistically without blocking reads.
        while let Some(res) = tasks.try_join_next() {
            if let Ok(Err(err)) = res {
                return Err(err);
            }
        }
        match parse_nm_envelope(raw_bytes.as_slice()) {
            ParsedNmFrame::Reply(response) => {
                let mut w = writer.lock().await;
                write_nm_response_bounded(&mut w.as_mut(), &response).await?;
            }
            ParsedNmFrame::Forward { request_id, req } => {
                if matches!(
                    req,
                    AgentRequest::PasskeyCreate { .. } | AgentRequest::PasskeyAssert { .. }
                ) {
                    // Dispatch long-running passkey operations on a dedicated IPC connection
                    // so waiting for desktop approval never head-of-line blocks popup/autofill.
                    let permit = sem.clone().acquire_owned().await.map_err(|_| {
                        CliError::Protocol("native messaging semaphore closed".into())
                    })?;
                    let ep = endpoint_buf.clone();
                    let w_arc = Arc::clone(&writer);
                    let raw_len = raw_bytes.len();
                    tasks.spawn(async move {
                        let _permit = permit;
                        let req_kind = req.kind_name();
                        nm_debug_log(&format!("fw-nm request kind={req_kind} bytes={raw_len}"));
                        let response = match AgentClient::connect(&ep).await {
                            Ok(mut dedicated) => match dedicated.call(req).await {
                                Ok(resp) => agent_response_to_nm_json(request_id, resp),
                                Err(err) => {
                                    error_envelope(request_id, "AGENT_ERROR", &err.to_string())
                                }
                            },
                            Err(err) => error_envelope(request_id, "AGENT_ERROR", &err.to_string()),
                        };
                        let ok = response["ok"].as_bool().unwrap_or(false);
                        let err_code = response["error"]["code"].as_str().unwrap_or("-");
                        nm_debug_log(&format!(
                            "fw-nm response kind={req_kind} ok={ok} err={err_code}"
                        ));
                        let mut w = w_arc.lock().await;
                        write_nm_response_bounded(&mut w.as_mut(), &response).await
                    });
                } else {
                    let response =
                        forward_nm_request(&mut client, request_id, req, raw_bytes.len()).await?;
                    let mut w = writer.lock().await;
                    write_nm_response_bounded(&mut w.as_mut(), &response).await?;
                }
            }
        }
    }

    tasks.abort_all();
    while let Some(res) = tasks.join_next().await {
        match res {
            Ok(Ok(())) | Ok(Err(_)) => {}
            Err(join_err) if join_err.is_cancelled() => {}
            Err(join_err) => {
                return Err(CliError::Protocol(format!(
                    "native messaging task panicked: {join_err}"
                )));
            }
        }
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
                        None,
                        CLI_DEBUG_ENABLED.load(Ordering::Relaxed),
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

enum ParsedNmFrame {
    Reply(Value),
    Forward {
        request_id: Value,
        req: AgentRequest,
    },
}

fn parse_nm_envelope(raw_bytes: &[u8]) -> ParsedNmFrame {
    let raw: Value = match serde_json::from_slice(raw_bytes) {
        Ok(v) => v,
        Err(err) => {
            return ParsedNmFrame::Reply(error_envelope(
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
        return ParsedNmFrame::Reply(error_envelope(
            request_id,
            "INVALID_REQUEST",
            "missing or invalid integer `version` field",
        ));
    };

    let Ok(version) = u32::try_from(version_u64) else {
        return ParsedNmFrame::Reply(json!({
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
        return ParsedNmFrame::Reply(json!({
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
        return ParsedNmFrame::Reply(error_envelope(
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
        return ParsedNmFrame::Reply(error_envelope(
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
            return ParsedNmFrame::Reply(error_envelope(
                request_id,
                "INVALID_REQUEST",
                &format!("invalid request payload: {err}"),
            ));
        }
    };

    if matches!(req, AgentRequest::SubscribeEvents) {
        return ParsedNmFrame::Reply(error_envelope(
            request_id,
            "UNSUPPORTED_OVER_STDIO_BRIDGE",
            "SubscribeEvents is not supported over the synchronous Native Messaging stdio bridge",
        ));
    }

    ParsedNmFrame::Forward { request_id, req }
}

async fn forward_nm_request(
    client: &mut AgentClient,
    request_id: Value,
    req: AgentRequest,
    raw_len: usize,
) -> Result<Value, CliError> {
    let req_kind = req.kind_name();
    nm_debug_log(&format!("fw-nm request kind={req_kind} bytes={raw_len}"));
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
        AgentResponse::Err { code, message, .. } => error_envelope(request_id, &code, &message),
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
