use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use fw_agent::{
    append_line_0600, default_state_dir, env_or_marker_debug_enabled, AgentClient, AgentRequest,
    AgentResponse,
};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{oneshot, Mutex, Notify, Semaphore};
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::CliError;

const MAX_CONCURRENT_NM_REQUESTS: usize = 8;
const MAX_CLIENT_REQUEST_ID_LEN: usize = 512;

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

/// Maximum time allowed to finish reading a Native Messaging frame after the first header byte.
pub const NM_FRAME_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum time allowed to write a Native Messaging response frame to stdout.
pub const NM_FRAME_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

const MAX_BROWSER_ARG_LEN: usize = 4096;

/// Validates browser-supplied trailing arguments passed to the Native Messaging stdio host.
///
/// Accepts empty args (direct CLI/test invocations), Chromium/Mozilla extension origins
/// (`chrome-extension://<id>/`, `moz-extension://<id>/`), and Firefox manifest path + Gecko ID
/// arguments, while rejecting control characters, oversized args, and malformed extension origins.
pub fn validate_browser_origin_args(args: &[String]) -> Result<(), CliError> {
    for arg in args {
        if arg.is_empty() || arg.len() > MAX_BROWSER_ARG_LEN {
            return Err(CliError::InvalidInput(
                "invalid browser origin argument length".into(),
            ));
        }
        if arg.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(CliError::InvalidInput(
                "browser origin argument contains control characters".into(),
            ));
        }
        if let Some(rest) = arg
            .strip_prefix("chrome-extension://")
            .or_else(|| arg.strip_prefix("moz-extension://"))
        {
            let id = rest.strip_suffix('/').unwrap_or(rest);
            let valid_id = !id.is_empty()
                && !id.contains('/')
                && id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !valid_id {
                return Err(CliError::InvalidInput(
                    "malformed browser extension origin argument".into(),
                ));
            }
        }
    }
    Ok(())
}

struct NmWriterState<W> {
    writer: W,
    poisoned: bool,
}

async fn write_nm_response_guarded<W>(
    writer: &Mutex<NmWriterState<W>>,
    poison_flag: &AtomicBool,
    poison_notify: &Notify,
    value: &Value,
) -> Result<(), CliError>
where
    W: AsyncWrite + Unpin,
{
    let mut guard = writer.lock().await;
    if guard.poisoned || poison_flag.load(Ordering::Acquire) {
        return Err(CliError::Protocol(
            "native messaging stdout stream is poisoned after a prior write error".into(),
        ));
    }
    match write_nm_response_bounded(&mut guard.writer, value).await {
        Ok(()) => Ok(()),
        Err(err) => {
            guard.poisoned = true;
            poison_flag.store(true, Ordering::Release);
            poison_notify.notify_one();
            Err(err)
        }
    }
}

struct NmPendingPasskeyTask {
    client_request_id: String,
    origin: String,
    cancel_tx: Option<oneshot::Sender<()>>,
}

fn nm_request_id_to_string(id: &Value) -> Option<String> {
    let raw = match id {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    if raw.is_empty()
        || raw.len() > MAX_CLIENT_REQUEST_ID_LEN
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    Some(raw)
}

/// Ensures `PasskeyCreate` / `PasskeyAssert` carry a `client_request_id` (falling back to the
/// Native Messaging envelope `request_id` for legacy callers) and returns `(client_request_id, origin)`.
fn bind_passkey_client_request_id(
    req: &mut AgentRequest,
    nm_request_id: &Value,
) -> Option<(String, String)> {
    let payload = match req {
        AgentRequest::PasskeyCreate { req } | AgentRequest::PasskeyAssert { req } => req,
        _ => return None,
    };
    let obj = payload.as_object_mut()?;
    let origin = obj
        .get("origin")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let existing_id = obj
        .get("client_request_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let client_request_id = if let Some(id) = existing_id {
        id
    } else {
        let fallback = nm_request_id_to_string(nm_request_id)?;
        obj.insert(
            "client_request_id".to_string(),
            Value::String(fallback.clone()),
        );
        fallback
    };
    Some((client_request_id, origin))
}

enum LocalCancelOutcome {
    Cancelled,
    ForbiddenOrigin,
    NotFound,
}

fn cancel_local_passkey_task(
    tasks: &mut HashMap<u64, NmPendingPasskeyTask>,
    cancel_id: &str,
    origin: &str,
) -> LocalCancelOutcome {
    let mut matched_key = None;
    let mut saw_other_origin = false;
    for (&task_id, task) in tasks.iter() {
        if task.client_request_id == cancel_id {
            if task.origin == origin {
                matched_key = Some(task_id);
                break;
            }
            saw_other_origin = true;
        }
    }
    if let Some(task_id) = matched_key {
        if let Some(mut task) = tasks.remove(&task_id) {
            if let Some(tx) = task.cancel_tx.take() {
                let _ = tx.send(());
            }
        }
        return LocalCancelOutcome::Cancelled;
    }
    if saw_other_origin {
        return LocalCancelOutcome::ForbiddenOrigin;
    }
    LocalCancelOutcome::NotFound
}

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
    let writer = Arc::new(Mutex::new(NmWriterState {
        writer: Box::pin(writer),
        poisoned: false,
    }));
    let poison_flag = Arc::new(AtomicBool::new(false));
    let poison_notify = Arc::new(Notify::new());
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_NM_REQUESTS));
    let pending_passkeys: Arc<Mutex<HashMap<u64, NmPendingPasskeyTask>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut next_task_id: u64 = 1;
    let mut tasks = JoinSet::new();
    let endpoint_buf = nm_endpoint.to_path_buf();

    loop {
        if poison_flag.load(Ordering::Acquire) {
            break;
        }
        let next_raw = tokio::select! {
            biased;
            _ = poison_notify.notified() => None,
            res = read_nm_frame(&mut reader) => res?,
        };
        let Some(raw_bytes) = next_raw else {
            break;
        };
        // Reap completed concurrent tasks opportunistically without blocking reads.
        while let Some(res) = tasks.try_join_next() {
            if let Ok(Err(err)) = res {
                return Err(err);
            }
        }
        match parse_nm_envelope(raw_bytes.as_slice()) {
            ParsedNmFrame::Reply(response) => {
                write_nm_response_guarded(&writer, &poison_flag, &poison_notify, &response).await?;
            }
            ParsedNmFrame::Forward { request_id, req } => {
                if matches!(
                    req,
                    AgentRequest::PasskeyCreate { .. } | AgentRequest::PasskeyAssert { .. }
                ) {
                    // Dispatch long-running passkey operations on a dedicated IPC connection
                    // so waiting for desktop approval never head-of-line blocks popup/autofill.
                    let permit = match sem.clone().try_acquire_owned() {
                        Ok(p) => p,
                        Err(_) => {
                            let response = error_envelope(
                                request_id,
                                "RATE_LIMITED",
                                "too many concurrent passkey requests in flight",
                            );
                            write_nm_response_guarded(
                                &writer,
                                &poison_flag,
                                &poison_notify,
                                &response,
                            )
                            .await?;
                            continue;
                        }
                    };
                    let mut req = req;
                    let tracking = bind_passkey_client_request_id(&mut req, &request_id);
                    let (task_id, cancel_rx) = if let Some((client_request_id, origin)) = tracking {
                        let id = next_task_id;
                        next_task_id = next_task_id.wrapping_add(1);
                        let (tx, rx) = oneshot::channel();
                        pending_passkeys.lock().await.insert(
                            id,
                            NmPendingPasskeyTask {
                                client_request_id,
                                origin,
                                cancel_tx: Some(tx),
                            },
                        );
                        (Some(id), Some(rx))
                    } else {
                        (None, None)
                    };
                    let ep = endpoint_buf.clone();
                    let w_arc = Arc::clone(&writer);
                    let p_flag = Arc::clone(&poison_flag);
                    let p_notify = Arc::clone(&poison_notify);
                    let pending_arc = Arc::clone(&pending_passkeys);
                    let raw_len = raw_bytes.len();
                    tasks.spawn(async move {
                        let _permit = permit;
                        let req_kind = req.kind_name();
                        nm_debug_log(&format!("fw-nm request kind={req_kind} bytes={raw_len}"));
                        let call_request_id = request_id.clone();
                        let call_fut = async move {
                            match AgentClient::connect(&ep).await {
                                Ok(mut dedicated) => match dedicated.call(req).await {
                                    Ok(resp) => {
                                        agent_response_to_nm_json(call_request_id.clone(), resp)
                                    }
                                    Err(err) => error_envelope(
                                        call_request_id.clone(),
                                        "AGENT_ERROR",
                                        &err.to_string(),
                                    ),
                                },
                                Err(err) => {
                                    error_envelope(call_request_id, "AGENT_ERROR", &err.to_string())
                                }
                            }
                        };
                        let response = match cancel_rx {
                            Some(rx) => tokio::select! {
                                biased;
                                _ = rx => error_envelope(
                                    request_id,
                                    "USER_CANCELLED",
                                    "passkey user verification was cancelled",
                                ),
                                resp = call_fut => resp,
                            },
                            None => call_fut.await,
                        };
                        if let Some(id) = task_id {
                            pending_arc.lock().await.remove(&id);
                        }
                        let ok = response["ok"].as_bool().unwrap_or(false);
                        let err_code = response["error"]["code"].as_str().unwrap_or("-");
                        nm_debug_log(&format!(
                            "fw-nm response kind={req_kind} ok={ok} err={err_code}"
                        ));
                        write_nm_response_guarded(&w_arc, &p_flag, &p_notify, &response).await
                    });
                } else if let AgentRequest::PasskeyCancel {
                    request_id: ref cancel_id,
                    ref origin,
                } = req
                {
                    let trimmed_id = cancel_id.trim();
                    let norm_origin = origin.as_deref().map(str::trim).filter(|s| !s.is_empty());
                    let local_outcome = if let Some(req_origin) = norm_origin {
                        if !trimmed_id.is_empty() {
                            let mut guard = pending_passkeys.lock().await;
                            cancel_local_passkey_task(&mut guard, trimmed_id, req_origin)
                        } else {
                            LocalCancelOutcome::NotFound
                        }
                    } else {
                        LocalCancelOutcome::NotFound
                    };
                    let response = match local_outcome {
                        LocalCancelOutcome::ForbiddenOrigin => error_envelope(
                            request_id,
                            "FORBIDDEN_SCOPE",
                            "passkey cancel origin does not match pending request",
                        ),
                        LocalCancelOutcome::Cancelled => {
                            let forwarded = forward_nm_request(
                                &mut client,
                                request_id.clone(),
                                req,
                                raw_bytes.len(),
                            )
                            .await?;
                            // If the dedicated task was aborted before registering in fw-agent,
                            // fw-agent reports NOT_FOUND even though the cancel succeeded locally.
                            if forwarded["error"]["code"].as_str() == Some("NOT_FOUND") {
                                json!({
                                    "version": BROWSER_PROTOCOL_VERSION,
                                    "request_id": request_id,
                                    "ok": true,
                                    "data": { "cancelled": true },
                                })
                            } else {
                                forwarded
                            }
                        }
                        LocalCancelOutcome::NotFound => {
                            forward_nm_request(&mut client, request_id, req, raw_bytes.len())
                                .await?
                        }
                    };
                    write_nm_response_guarded(&writer, &poison_flag, &poison_notify, &response)
                        .await?;
                } else {
                    let response =
                        forward_nm_request(&mut client, request_id, req, raw_bytes.len()).await?;
                    write_nm_response_guarded(&writer, &poison_flag, &poison_notify, &response)
                        .await?;
                }
            }
        }
    }

    tasks.abort_all();
    let mut first_task_err: Option<CliError> = None;
    while let Some(res) = tasks.join_next().await {
        match res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                if first_task_err.is_none() {
                    first_task_err = Some(err);
                }
            }
            Err(join_err) if join_err.is_cancelled() => {}
            Err(join_err) => {
                return Err(CliError::Protocol(format!(
                    "native messaging task panicked: {join_err}"
                )));
            }
        }
    }
    if poison_flag.load(Ordering::Acquire) {
        return Err(first_task_err.unwrap_or_else(|| {
            CliError::Protocol(
                "native messaging stdout stream is poisoned after a prior write error".into(),
            )
        }));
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
    read_nm_frame_timed(reader, NM_FRAME_READ_TIMEOUT).await
}

async fn read_nm_frame_timed<R>(
    reader: &mut R,
    body_timeout: Duration,
) -> Result<Option<Zeroizing<Vec<u8>>>, CliError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 4];
    match reader.read(&mut header[..1]).await? {
        0 => return Ok(None),
        1 => {}
        _ => unreachable!("single-byte slice read cannot exceed 1"),
    }
    let read_rest = async {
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
    };
    tokio::time::timeout(body_timeout, read_rest)
        .await
        .map_err(|_| {
            CliError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "timed out reading native messaging frame",
            ))
        })?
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
    let write_fut = async {
        writer.write_all(&len.to_le_bytes()).await?;
        writer.write_all(payload).await?;
        writer.flush().await?;
        Ok::<(), std::io::Error>(())
    };
    tokio::time::timeout(NM_FRAME_WRITE_TIMEOUT, write_fut)
        .await
        .map_err(|_| {
            CliError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "timed out writing native messaging frame",
            ))
        })??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_browser_origin_args_accepts_valid_and_rejects_malformed() {
        assert!(validate_browser_origin_args(&[]).is_ok());
        assert!(validate_browser_origin_args(
            &["chrome-extension://abcdefghijklmnop/".to_string()]
        )
        .is_ok());
        assert!(validate_browser_origin_args(&[
            "chrome-extension://mklhjhmjolnhbfimjnnicbgejncfgjjk/".to_string()
        ])
        .is_ok());
        assert!(validate_browser_origin_args(&[
            "/home/alice/.mozilla/native-messaging-hosts/com.freshwarden.nm.json".to_string(),
            "freshwarden@yswtrue.github.io".to_string(),
        ])
        .is_ok());
        assert!(validate_browser_origin_args(&["chrome-extension://".to_string()]).is_err());
        assert!(validate_browser_origin_args(&[
            "chrome-extension://abcdefghijklmnop/evil?x=1".to_string()
        ])
        .is_err());
        assert!(
            validate_browser_origin_args(&["chrome-extension://bad\norigin/".to_string()]).is_err()
        );
        assert!(validate_browser_origin_args(&["x".repeat(MAX_BROWSER_ARG_LEN + 1)]).is_err());
    }

    #[tokio::test]
    async fn test_read_nm_frame_timed_times_out_on_stalled_body() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer
            .write_all(&64u32.to_le_bytes())
            .await
            .expect("write header");
        writer.write_all(b"{").await.expect("write partial body");
        let err = read_nm_frame_timed(&mut reader, Duration::from_millis(40))
            .await
            .expect_err("stalled NM frame must time out");
        match err {
            CliError::Io(io_err) => assert_eq!(io_err.kind(), std::io::ErrorKind::TimedOut),
            other => panic!("expected TimedOut, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_write_nm_response_guarded_poisons_after_write_error() {
        struct FailOnceWriter {
            writes: usize,
        }
        impl AsyncWrite for FailOnceWriter {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &[u8],
            ) -> std::task::Poll<Result<usize, std::io::Error>> {
                self.writes += 1;
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "simulated stdout error",
                )))
            }
            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Result<(), std::io::Error>> {
                std::task::Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Result<(), std::io::Error>> {
                std::task::Poll::Ready(Ok(()))
            }
        }

        let writer = Mutex::new(NmWriterState {
            writer: FailOnceWriter { writes: 0 },
            poisoned: false,
        });
        let poison_flag = AtomicBool::new(false);
        let poison_notify = Notify::new();
        let payload = json!({ "ok": true });

        let first =
            write_nm_response_guarded(&writer, &poison_flag, &poison_notify, &payload).await;
        assert!(matches!(first, Err(CliError::Io(_))));
        assert!(poison_flag.load(Ordering::Acquire));
        assert_eq!(writer.lock().await.writer.writes, 1);

        let second =
            write_nm_response_guarded(&writer, &poison_flag, &poison_notify, &payload).await;
        assert!(matches!(second, Err(CliError::Protocol(_))));
        assert_eq!(
            writer.lock().await.writer.writes,
            1,
            "poisoned writer must not attempt further writes to desynced stdout"
        );
    }

    #[test]
    fn test_parse_nm_envelope_supports_passkey_cancel_and_local_origin_guard() {
        // With explicit origin
        let raw = serde_json::to_vec(&json!({
            "version": 1,
            "request_id": 42,
            "request": {
                "PasskeyCancel": {
                    "request_id": "5:https://example.com:r1",
                    "origin": "https://example.com"
                }
            }
        }))
        .expect("serialize");
        match parse_nm_envelope(&raw) {
            ParsedNmFrame::Forward {
                request_id,
                req:
                    AgentRequest::PasskeyCancel {
                        request_id: ref cancel_id,
                        ref origin,
                    },
            } => {
                assert_eq!(request_id, json!(42));
                assert_eq!(cancel_id.as_str(), "5:https://example.com:r1");
                assert_eq!(origin.as_deref(), Some("https://example.com"));
            }
            _ => panic!("expected Forward PasskeyCancel"),
        }

        // Backward compatible without origin field (forwarded to fw-agent which enforces scope)
        let raw_no_origin = serde_json::to_vec(&json!({
            "version": 1,
            "request_id": 43,
            "request": {
                "PasskeyCancel": {
                    "request_id": "legacy-id"
                }
            }
        }))
        .expect("serialize");
        match parse_nm_envelope(&raw_no_origin) {
            ParsedNmFrame::Forward {
                req:
                    AgentRequest::PasskeyCancel {
                        request_id: ref cancel_id,
                        ref origin,
                    },
                ..
            } => {
                assert_eq!(cancel_id.as_str(), "legacy-id");
                assert_eq!(origin.as_deref(), None);
            }
            _ => panic!("expected Forward PasskeyCancel without origin"),
        }

        // Fallback client_request_id binding and origin-scoped local cancellation
        let mut req = AgentRequest::PasskeyAssert {
            req: json!({
                "rp_id": "example.com",
                "challenge": "AQID",
                "origin": "https://example.com"
            }),
        };
        let meta = bind_passkey_client_request_id(&mut req, &json!(7)).expect("bind fallback");
        assert_eq!(meta, ("7".to_string(), "https://example.com".to_string()));
        if let AgentRequest::PasskeyAssert { req: body } = &req {
            assert_eq!(body["client_request_id"], "7");
        }

        let mut tasks = HashMap::new();
        let (tx, mut rx) = oneshot::channel();
        tasks.insert(
            1,
            NmPendingPasskeyTask {
                client_request_id: "7".to_string(),
                origin: "https://example.com".to_string(),
                cancel_tx: Some(tx),
            },
        );
        assert!(matches!(
            cancel_local_passkey_task(&mut tasks, "7", "https://evil.example"),
            LocalCancelOutcome::ForbiddenOrigin
        ));
        assert_eq!(tasks.len(), 1);
        assert!(rx.try_recv().is_err());

        assert!(matches!(
            cancel_local_passkey_task(&mut tasks, "7", "https://example.com"),
            LocalCancelOutcome::Cancelled
        ));
        assert!(tasks.is_empty());
        assert!(rx.try_recv().is_ok());
    }
}
