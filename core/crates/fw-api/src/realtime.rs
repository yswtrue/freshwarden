use crate::config::{origin_matches, BitwardenApiClient};
use crate::error::{map_reqwest_error, ApiError};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::Value;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderValue, AUTHORIZATION};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{
    connect_async_tls_with_config, Connector, MaybeTlsStream, WebSocketStream,
};
use url::Url;
use zeroize::Zeroizing;

const SIGNALR_RECORD_SEPARATOR: char = '\x1e';
const SIGNALR_HANDSHAKE_JSON: &str = "{\"protocol\":\"json\",\"version\":1}\x1e";
const SIGNALR_PING_JSON: &str = "{\"type\":6}\x1e";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_POLL_BACKOFF_SECS: u64 = 5;

/// Parsed Bitwarden SignalR push notification event.
#[derive(Debug, Clone, PartialEq)]
pub enum NotificationEvent {
    SyncCipherUpdate {
        cipher_id: Option<String>,
        user_id: Option<String>,
        revision_date: Option<String>,
    },
    SyncCipherCreate {
        cipher_id: Option<String>,
        user_id: Option<String>,
        revision_date: Option<String>,
    },
    SyncCipherDelete {
        cipher_id: Option<String>,
        user_id: Option<String>,
        revision_date: Option<String>,
    },
    SyncLoginDelete {
        cipher_id: Option<String>,
        user_id: Option<String>,
    },
    SyncFolderCreate {
        folder_id: Option<String>,
        user_id: Option<String>,
    },
    SyncFolderUpdate {
        folder_id: Option<String>,
        user_id: Option<String>,
    },
    SyncFolderDelete {
        folder_id: Option<String>,
        user_id: Option<String>,
    },
    SyncVault,
    SyncCiphers,
    SyncOrgKeys,
    Logout,
    Other {
        message_type: Option<u8>,
        raw: Value,
    },
}

/// Active SignalR-over-WebSocket notification stream.
#[derive(Debug)]
pub struct WebSocketNotificationStream {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    pending: VecDeque<NotificationEvent>,
    closed: bool,
}

impl WebSocketNotificationStream {
    /// Waits for the next notification event. Returns `Ok(None)` when the server closes cleanly.
    pub async fn next_event(&mut self) -> Result<Option<NotificationEvent>, ApiError> {
        loop {
            if let Some(ev) = self.pending.pop_front() {
                return Ok(Some(ev));
            }
            if self.closed {
                return Ok(None);
            }

            let Some(frame) = self.ws.next().await else {
                self.closed = true;
                return Ok(None);
            };
            let msg = frame.map_err(|err| ApiError::NetworkUnavailable(err.to_string()))?;

            match msg {
                Message::Text(text) => {
                    process_signalr_records(
                        &mut self.ws,
                        text.split(SIGNALR_RECORD_SEPARATOR),
                        &mut self.pending,
                        &mut self.closed,
                    )
                    .await?;
                }
                Message::Ping(payload) => {
                    let _ = self.ws.send(Message::Pong(payload)).await;
                }
                Message::Close(_) => {
                    self.closed = true;
                    return Ok(None);
                }
                _ => {}
            }
        }
    }
}

/// Result of attempting to subscribe to Bitwarden's SignalR notifications hub.
#[derive(Debug)]
pub enum NotificationStream {
    /// Connected SignalR WebSocket push channel.
    WebSocket(Box<WebSocketNotificationStream>),
    /// Push channel unavailable; caller should fall back to exponential-backoff polling.
    PollingFallback {
        reason: String,
        suggested_backoff_secs: u64,
    },
}

impl NotificationStream {
    pub fn is_polling_fallback(&self) -> bool {
        matches!(self, Self::PollingFallback { .. })
    }
}

#[derive(Debug, Deserialize)]
struct NegotiateResponse {
    #[serde(rename = "connectionToken", alias = "ConnectionToken", default)]
    connection_token: Option<String>,
    #[serde(rename = "connectionId", alias = "ConnectionId", default)]
    connection_id: Option<String>,
    #[serde(rename = "availableTransports", alias = "AvailableTransports", default)]
    available_transports: Option<Vec<AvailableTransport>>,
    #[serde(rename = "url", alias = "Url", default)]
    url: Option<String>,
    #[serde(
        rename = "accessToken",
        alias = "AccessToken",
        alias = "access_token",
        default
    )]
    access_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AvailableTransport {
    #[serde(rename = "transport", alias = "Transport", default)]
    transport: String,
}

impl BitwardenApiClient {
    /// Negotiates a SignalR notification session and upgrades to WebSocket.
    ///
    /// Returns [`ApiError::Unauthorized`] when the bearer token is rejected (`401`). All other
    /// negotiation, transport, TLS, or handshake failures degrade gracefully to
    /// [`NotificationStream::PollingFallback`] so callers can run exponential-backoff polling.
    pub async fn subscribe_notifications(
        &self,
        access_token: &str,
    ) -> Result<NotificationStream, ApiError> {
        self.subscribe_notifications_with_connect_timeout(access_token, CONNECT_TIMEOUT)
            .await
    }

    async fn subscribe_notifications_with_connect_timeout(
        &self,
        access_token: &str,
        connect_timeout: Duration,
    ) -> Result<NotificationStream, ApiError> {
        let mut negotiate_url = self.notifications_url_for(&["hub", "negotiate"])?;
        negotiate_url
            .query_pairs_mut()
            .append_pair("negotiateVersion", "1");

        let resp = match self
            .http
            .post(negotiate_url)
            .bearer_auth(access_token)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                return Ok(polling_fallback(format!(
                    "SignalR negotiate request failed: {}",
                    map_reqwest_error(err)
                )));
            }
        };

        let status = resp.status();
        if status.as_u16() == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !status.is_success() {
            return Ok(polling_fallback(format!(
                "SignalR negotiate returned HTTP {}",
                status.as_u16()
            )));
        }

        let body = match resp.text().await {
            Ok(body) => body,
            Err(err) => {
                return Ok(polling_fallback(format!(
                    "failed to read SignalR negotiate response: {err}"
                )));
            }
        };
        let negotiate: NegotiateResponse = match serde_json::from_str(&body) {
            Ok(neg) => neg,
            Err(err) => {
                return Ok(polling_fallback(format!(
                    "invalid SignalR negotiate JSON: {err}"
                )));
            }
        };

        if let Some(transports) = &negotiate.available_transports {
            if !transports
                .iter()
                .any(|t| t.transport.eq_ignore_ascii_case("WebSockets"))
            {
                return Ok(polling_fallback(
                    "SignalR server does not advertise WebSockets transport".to_string(),
                ));
            }
        }

        let (ws_url, ws_bearer) = match self.build_ws_target(&negotiate, access_token) {
            Ok(target) => target,
            Err(reason) => return Ok(polling_fallback(reason)),
        };

        let tls_config = match self.endpoints.build_tls_client_config() {
            Ok(cfg) => cfg,
            Err(err) => return Ok(polling_fallback(format!("TLS setup failed: {err}"))),
        };

        let mut req = match ws_url.as_str().into_client_request() {
            Ok(req) => req,
            Err(err) => {
                return Ok(polling_fallback(format!(
                    "failed to build WebSocket request: {err}"
                )));
            }
        };
        if let Some(token) = ws_bearer {
            if let Ok(value) = HeaderValue::from_str(&format!("Bearer {}", token.as_str())) {
                req.headers_mut().insert(AUTHORIZATION, value);
            }
        }

        let (mut ws, _) = match tokio::time::timeout(
            connect_timeout,
            connect_async_tls_with_config(
                req,
                None,
                false,
                Some(Connector::Rustls(Arc::new(tls_config))),
            ),
        )
        .await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                return Ok(polling_fallback(format!(
                    "WebSocket connection failed: {err}"
                )));
            }
            Err(_) => {
                return Ok(polling_fallback(
                    "WebSocket connection timed out".to_string(),
                ));
            }
        };

        let handshake = match perform_signalr_handshake(&mut ws).await {
            Ok(state) => state,
            Err(err) => return Ok(polling_fallback(err)),
        };

        Ok(NotificationStream::WebSocket(Box::new(
            WebSocketNotificationStream {
                ws,
                pending: handshake.pending,
                closed: handshake.closed,
            },
        )))
    }

    fn build_ws_target(
        &self,
        negotiate: &NegotiateResponse,
        vault_access_token: &str,
    ) -> Result<(Url, Option<Zeroizing<String>>), String> {
        let base_hub_url = self
            .notifications_url_for(&["hub"])
            .map_err(|err| format!("invalid notifications URL: {err}"))?;
        let base_is_secure = matches!(base_hub_url.scheme(), "https" | "wss");

        let (mut url, bearer) = if let Some(redirect) = &negotiate.url {
            let parsed = Url::parse(redirect)
                .map_err(|err| format!("invalid SignalR redirect URL: {err}"))?;
            let token = if let Some(redirect_token) = &negotiate.access_token {
                Some(Zeroizing::new(redirect_token.clone()))
            } else if hub_origin_matches(&base_hub_url, &parsed) {
                Some(Zeroizing::new(vault_access_token.to_string()))
            } else {
                None
            };
            (parsed, token)
        } else {
            (
                base_hub_url,
                Some(Zeroizing::new(vault_access_token.to_string())),
            )
        };

        match url.scheme() {
            "http" => {
                if base_is_secure {
                    return Err(
                        "refusing insecure ws:// downgrade from https:// notifications endpoint"
                            .to_string(),
                    );
                }
                url.set_scheme("ws")
                    .map_err(|()| "failed to switch scheme to ws".to_string())?;
            }
            "https" => {
                url.set_scheme("wss")
                    .map_err(|()| "failed to switch scheme to wss".to_string())?;
            }
            "ws" => {
                if base_is_secure {
                    return Err(
                        "refusing insecure ws:// downgrade from https:// notifications endpoint"
                            .to_string(),
                    );
                }
            }
            "wss" => {}
            other => return Err(format!("unsupported notification scheme: {other}")),
        }

        if let Some(id) = negotiate
            .connection_token
            .as_deref()
            .or(negotiate.connection_id.as_deref())
        {
            if !id.is_empty() {
                url.query_pairs_mut().append_pair("id", id);
            }
        }

        Ok((url, bearer))
    }
}

fn hub_origin_matches(base_http: &Url, target: &Url) -> bool {
    let scheme_ok = origin_matches(base_http, target)
        || (base_http.scheme() == "https" && target.scheme() == "wss")
        || (base_http.scheme() == "http" && target.scheme() == "ws");
    scheme_ok
        && base_http.host_str() == target.host_str()
        && base_http.port_or_known_default() == target.port_or_known_default()
}

struct HandshakeState {
    pending: VecDeque<NotificationEvent>,
    closed: bool,
}

async fn process_signalr_records<'a, I>(
    ws: &mut WebSocketStream<MaybeTlsStream<TcpStream>>,
    records: I,
    pending: &mut VecDeque<NotificationEvent>,
    closed: &mut bool,
) -> Result<(), ApiError>
where
    I: IntoIterator<Item = &'a str>,
{
    for record in records {
        if record.trim().is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(record)
            .map_err(|err| ApiError::Decode(format!("invalid SignalR frame JSON: {err}")))?;
        match val.get("type").and_then(Value::as_u64) {
            // SignalR Invocation
            Some(1) => {
                if let Some(args) = val.get("arguments").and_then(Value::as_array) {
                    for arg in args {
                        pending.push_back(decode_notification(arg));
                    }
                }
            }
            // SignalR Ping
            Some(6) => {
                let _ = ws.send(Message::Text(SIGNALR_PING_JSON.into())).await;
            }
            // SignalR Close
            Some(7) => {
                *closed = true;
                break;
            }
            _ => {}
        }
    }
    Ok(())
}

async fn perform_signalr_handshake(
    ws: &mut WebSocketStream<MaybeTlsStream<TcpStream>>,
) -> Result<HandshakeState, String> {
    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    tokio::time::timeout_at(
        deadline,
        ws.send(Message::Text(SIGNALR_HANDSHAKE_JSON.into())),
    )
    .await
    .map_err(|_| "SignalR handshake timed out".to_string())?
    .map_err(|err| format!("SignalR handshake send failed: {err}"))?;

    let text = loop {
        let frame = tokio::time::timeout_at(deadline, ws.next())
            .await
            .map_err(|_| "SignalR handshake timed out".to_string())?
            .ok_or_else(|| "SignalR handshake closed before response".to_string())?
            .map_err(|err| format!("SignalR handshake read failed: {err}"))?;

        match frame {
            Message::Text(text) => break text,
            Message::Ping(payload) => {
                tokio::time::timeout_at(deadline, ws.send(Message::Pong(payload)))
                    .await
                    .map_err(|_| "SignalR handshake timed out".to_string())?
                    .map_err(|err| format!("SignalR handshake pong send failed: {err}"))?;
            }
            Message::Pong(_) => {}
            Message::Close(_) => {
                return Err("SignalR handshake closed before response".to_string());
            }
            other => return Err(format!("unexpected SignalR handshake frame: {other:?}")),
        }
    };

    let mut records = text
        .split(SIGNALR_RECORD_SEPARATOR)
        .filter(|s| !s.trim().is_empty());
    let first_record = records
        .next()
        .ok_or_else(|| "empty SignalR handshake response".to_string())?;
    let val: Value = serde_json::from_str(first_record)
        .map_err(|err| format!("invalid SignalR handshake JSON: {err}"))?;
    if let Some(err_msg) = val.get("error").and_then(Value::as_str) {
        if !err_msg.is_empty() {
            return Err(format!("SignalR handshake rejected: {err_msg}"));
        }
    }

    let mut pending = VecDeque::new();
    let mut closed = false;
    tokio::time::timeout_at(
        deadline,
        process_signalr_records(ws, records, &mut pending, &mut closed),
    )
    .await
    .map_err(|_| "SignalR handshake timed out".to_string())?
    .map_err(|err| format!("invalid SignalR frame coalesced with handshake: {err}"))?;

    Ok(HandshakeState { pending, closed })
}

fn polling_fallback(reason: String) -> NotificationStream {
    NotificationStream::PollingFallback {
        reason,
        suggested_backoff_secs: DEFAULT_POLL_BACKOFF_SECS,
    }
}

fn decode_notification(raw: &Value) -> NotificationEvent {
    let msg_type = raw
        .get("type")
        .or_else(|| raw.get("Type"))
        .and_then(Value::as_u64)
        .and_then(|v| u8::try_from(v).ok());
    let payload = raw.get("payload").or_else(|| raw.get("Payload"));
    let field = |name: &str, pascal: &str| {
        payload
            .and_then(|p| p.get(name).or_else(|| p.get(pascal)))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
    };

    match msg_type {
        Some(0) => NotificationEvent::SyncCipherUpdate {
            cipher_id: field("id", "Id"),
            user_id: field("userId", "UserId"),
            revision_date: field("revisionDate", "RevisionDate"),
        },
        Some(1) => NotificationEvent::SyncCipherCreate {
            cipher_id: field("id", "Id"),
            user_id: field("userId", "UserId"),
            revision_date: field("revisionDate", "RevisionDate"),
        },
        Some(2) => NotificationEvent::SyncLoginDelete {
            cipher_id: field("id", "Id"),
            user_id: field("userId", "UserId"),
        },
        Some(3) => NotificationEvent::SyncFolderDelete {
            folder_id: field("id", "Id"),
            user_id: field("userId", "UserId"),
        },
        Some(4) => NotificationEvent::SyncCiphers,
        Some(5) => NotificationEvent::SyncVault,
        Some(6) => NotificationEvent::SyncOrgKeys,
        Some(7) => NotificationEvent::SyncFolderCreate {
            folder_id: field("id", "Id"),
            user_id: field("userId", "UserId"),
        },
        Some(8) => NotificationEvent::SyncFolderUpdate {
            folder_id: field("id", "Id"),
            user_id: field("userId", "UserId"),
        },
        Some(9) => NotificationEvent::SyncCipherDelete {
            cipher_id: field("id", "Id"),
            user_id: field("userId", "UserId"),
            revision_date: field("revisionDate", "RevisionDate"),
        },
        Some(11) => NotificationEvent::Logout,
        other => NotificationEvent::Other {
            message_type: other,
            raw: raw.clone(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ServerEndpoints;
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_async;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_signalr_drains_pending_events_before_close_in_same_frame() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ws");
        let ws_addr = listener.local_addr().expect("local_addr");

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept tcp");
            let mut ws = accept_async(tcp).await.expect("accept ws");

            // Consume SignalR client handshake and respond with `{}\x1e`.
            let handshake = ws.next().await.expect("handshake frame").expect("ok frame");
            assert!(matches!(handshake, Message::Text(_)));
            ws.send(Message::Text("{}\x1e".into()))
                .await
                .expect("send handshake ack");

            // Send two invocations + SignalR Close (`type: 7`) in the same text frame.
            let combined = concat!(
                "{\"type\":1,\"target\":\"ReceiveMessage\",\"arguments\":[{\"type\":5},{\"type\":11}]}\x1e",
                "{\"type\":7}\x1e"
            );
            ws.send(Message::Text(combined.into()))
                .await
                .expect("send combined frame");
        });

        let http_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/notifications/hub/negotiate"))
            .and(query_param("negotiateVersion", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "connectionToken": "conn-drain",
                "availableTransports": [
                    { "transport": "WebSockets", "transferFormats": ["Text"] }
                ],
                "url": format!("http://{ws_addr}/hub"),
                "accessToken": "ws-tok"
            })))
            .expect(1)
            .mount(&http_server)
            .await;

        let endpoints = ServerEndpoints::self_hosted(&http_server.uri(), None).expect("endpoints");
        let client =
            BitwardenApiClient::new(endpoints, "dev-ws".into(), "FreshWarden".into()).unwrap();
        let stream = client
            .subscribe_notifications("tok-ws")
            .await
            .expect("subscribe");
        let NotificationStream::WebSocket(mut ws_stream) = stream else {
            panic!("expected WebSocket notification stream");
        };

        assert_eq!(
            ws_stream.next_event().await.expect("first event"),
            Some(NotificationEvent::SyncVault)
        );
        assert_eq!(
            ws_stream.next_event().await.expect("second event"),
            Some(NotificationEvent::Logout)
        );
        assert_eq!(ws_stream.next_event().await.expect("closed"), None);
        // Subsequent calls remain closed without hanging.
        assert_eq!(ws_stream.next_event().await.expect("still closed"), None);

        server_task.await.expect("server task");
    }

    #[tokio::test]
    async fn test_signalr_handshake_replies_to_pre_handshake_ping() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ws");
        let ws_addr = listener.local_addr().expect("local_addr");

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept tcp");
            let mut ws = accept_async(tcp).await.expect("accept ws");

            // Consume SignalR client handshake.
            let handshake = ws.next().await.expect("handshake frame").expect("ok frame");
            assert!(matches!(handshake, Message::Text(_)));

            // Send WebSocket Ping before the handshake Text ack and expect matching Pong.
            ws.send(Message::Ping(b"pre-hs-ping".to_vec().into()))
                .await
                .expect("send ping");
            let pong = ws.next().await.expect("pong frame").expect("ok pong");
            match pong {
                Message::Pong(payload) => assert_eq!(payload.as_ref(), b"pre-hs-ping"),
                other => panic!("expected Pong before handshake ack, got {other:?}"),
            }

            // Complete handshake and emit a notification event.
            ws.send(Message::Text("{}\x1e".into()))
                .await
                .expect("send handshake ack");
            ws.send(Message::Text(
                "{\"type\":1,\"target\":\"ReceiveMessage\",\"arguments\":[{\"type\":4}]}\x1e"
                    .into(),
            ))
            .await
            .expect("send invocation");
            ws.send(Message::Text("{\"type\":7}\x1e".into()))
                .await
                .expect("send close");
        });

        let http_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/notifications/hub/negotiate"))
            .and(query_param("negotiateVersion", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "connectionToken": "conn-ping",
                "availableTransports": [
                    { "transport": "WebSockets", "transferFormats": ["Text"] }
                ],
                "url": format!("http://{ws_addr}/hub"),
                "accessToken": "ws-tok"
            })))
            .expect(1)
            .mount(&http_server)
            .await;

        let endpoints = ServerEndpoints::self_hosted(&http_server.uri(), None).expect("endpoints");
        let client =
            BitwardenApiClient::new(endpoints, "dev-ws-ping".into(), "FreshWarden".into()).unwrap();
        let stream = client
            .subscribe_notifications("tok-ws")
            .await
            .expect("subscribe");
        let NotificationStream::WebSocket(mut ws_stream) = stream else {
            panic!("expected WebSocket stream after pre-handshake Ping");
        };

        assert_eq!(
            ws_stream.next_event().await.expect("sync ciphers"),
            Some(NotificationEvent::SyncCiphers)
        );
        assert_eq!(ws_stream.next_event().await.expect("closed"), None);

        server_task.await.expect("server task");
    }

    #[tokio::test]
    async fn test_signalr_handshake_preserves_coalesced_invocation_and_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ws");
        let ws_addr = listener.local_addr().expect("local_addr");

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept tcp");
            let mut ws = accept_async(tcp).await.expect("accept ws");

            let handshake = ws.next().await.expect("handshake frame").expect("ok frame");
            assert!(matches!(handshake, Message::Text(_)));

            // Coalesce handshake ack + invocation + SignalR Close into one WebSocket text frame.
            let combined = concat!(
                "{}\x1e",
                "{\"type\":1,\"target\":\"ReceiveMessage\",\"arguments\":[{\"type\":5},{\"type\":11}]}\x1e",
                "{\"type\":7}\x1e"
            );
            ws.send(Message::Text(combined.into()))
                .await
                .expect("send coalesced handshake frame");
        });

        let http_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/notifications/hub/negotiate"))
            .and(query_param("negotiateVersion", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "connectionToken": "conn-coalesced",
                "availableTransports": [
                    { "transport": "WebSockets", "transferFormats": ["Text"] }
                ],
                "url": format!("http://{ws_addr}/hub"),
                "accessToken": "ws-tok"
            })))
            .expect(1)
            .mount(&http_server)
            .await;

        let endpoints = ServerEndpoints::self_hosted(&http_server.uri(), None).expect("endpoints");
        let client =
            BitwardenApiClient::new(endpoints, "dev-ws-coal".into(), "FreshWarden".into()).unwrap();
        let stream = client
            .subscribe_notifications("tok-ws")
            .await
            .expect("subscribe");
        let NotificationStream::WebSocket(mut ws_stream) = stream else {
            panic!("expected WebSocket stream for coalesced handshake frame");
        };

        assert_eq!(
            ws_stream.next_event().await.expect("first coalesced event"),
            Some(NotificationEvent::SyncVault)
        );
        assert_eq!(
            ws_stream
                .next_event()
                .await
                .expect("second coalesced event"),
            Some(NotificationEvent::Logout)
        );
        assert_eq!(ws_stream.next_event().await.expect("closed"), None);
        assert_eq!(ws_stream.next_event().await.expect("still closed"), None);

        server_task.await.expect("server task");
    }

    #[tokio::test]
    async fn test_subscribe_notifications_ws_connect_timeout_falls_back_to_polling() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
        let ws_addr = listener.local_addr().expect("local_addr");
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

        let server_task = tokio::spawn(async move {
            let (_tcp, _) = listener.accept().await.expect("accept tcp");
            // Hold the TCP connection open without replying to the HTTP 101 WebSocket upgrade.
            let _ = release_rx.await;
        });

        let http_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/notifications/hub/negotiate"))
            .and(query_param("negotiateVersion", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "connectionToken": "conn-stalled-ws",
                "availableTransports": [
                    { "transport": "WebSockets", "transferFormats": ["Text"] }
                ],
                "url": format!("http://{ws_addr}/hub"),
                "accessToken": "ws-tok"
            })))
            .expect(1)
            .mount(&http_server)
            .await;

        let endpoints = ServerEndpoints::self_hosted(&http_server.uri(), None).expect("endpoints");
        let client =
            BitwardenApiClient::new(endpoints, "dev-ws-timeout".into(), "FreshWarden".into())
                .unwrap();

        let started = tokio::time::Instant::now();
        let stream = client
            .subscribe_notifications_with_connect_timeout("tok-ws", Duration::from_millis(100))
            .await
            .expect("subscribe falls back cleanly on connect timeout");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "stalled WebSocket connect must time out promptly"
        );

        match stream {
            NotificationStream::PollingFallback {
                reason,
                suggested_backoff_secs,
            } => {
                assert_eq!(reason, "WebSocket connection timed out");
                assert_eq!(suggested_backoff_secs, DEFAULT_POLL_BACKOFF_SECS);
            }
            NotificationStream::WebSocket(_) => {
                panic!("expected PollingFallback when WebSocket connect stalls");
            }
        }

        let _ = release_tx.send(());
        server_task.await.expect("server task");
    }

    #[test]
    fn test_build_ws_target_blocks_tls_downgrade_and_preserves_wss_same_origin_auth() {
        let endpoints = ServerEndpoints::self_hosted("https://vault.example.test", None)
            .expect("https endpoints");
        let client =
            BitwardenApiClient::new(endpoints, "dev-ws-tls".into(), "FreshWarden".into()).unwrap();

        let neg_http = NegotiateResponse {
            connection_token: Some("c1".into()),
            connection_id: None,
            available_transports: None,
            url: Some("http://vault.example.test/notifications/hub".into()),
            access_token: Some("redirect-secret".into()),
        };
        assert!(client.build_ws_target(&neg_http, "vault-tok").is_err());

        let neg_ws = NegotiateResponse {
            connection_token: Some("c1".into()),
            connection_id: None,
            available_transports: None,
            url: Some("ws://vault.example.test/notifications/hub".into()),
            access_token: Some("redirect-secret".into()),
        };
        assert!(client.build_ws_target(&neg_ws, "vault-tok").is_err());

        let neg_wss = NegotiateResponse {
            connection_token: Some("c1".into()),
            connection_id: None,
            available_transports: None,
            url: Some("wss://vault.example.test/notifications/hub".into()),
            access_token: None,
        };
        let (url, bearer) = client
            .build_ws_target(&neg_wss, "vault-tok")
            .expect("wss allowed");
        assert_eq!(url.scheme(), "wss");
        assert_eq!(bearer.as_deref().map(String::as_str), Some("vault-tok"));
    }
}
