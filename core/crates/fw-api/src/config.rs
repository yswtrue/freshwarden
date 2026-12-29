use crate::error::{map_reqwest_error, map_status_error, ApiError};
use rustls::RootCertStore;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use serde::de::DeserializeOwned;
use std::sync::Arc;
use std::time::Duration;
use url::Url;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_USER_AGENT: &str = "FreshWarden/0.1";
const DEFAULT_CLIENT_NAME: &str = "desktop";
/// Default `Bitwarden-Client-Version` derived from `core/bitwarden-protocol.json`
/// (computed from the pinned Bitwarden SDK commit date and latest desktop release tag).
pub const DEFAULT_BITWARDEN_CLIENT_VERSION: &str = env!("FW_DEFAULT_BITWARDEN_CLIENT_VERSION");
/// Pinned `bitwarden/sdk-internal` workspace crate SemVer (`Cargo.toml`).
pub const PINNED_BITWARDEN_SDK_VERSION: &str = env!("FW_BITWARDEN_SDK_VERSION");
/// Pinned `bitwarden/sdk-internal` git commit SHA (40 hex chars).
pub const PINNED_BITWARDEN_SDK_REV: &str = env!("FW_BITWARDEN_SDK_REV");
const DEFAULT_CLIENT_VERSION: &str = DEFAULT_BITWARDEN_CLIENT_VERSION;

/// Returns the effective `Bitwarden-Client-Version` string (honoring a valid
/// `FW_BITWARDEN_CLIENT_VERSION` override when set).
pub fn effective_client_version() -> String {
    if let Ok(raw) = std::env::var("FW_BITWARDEN_CLIENT_VERSION") {
        let trimmed = raw.trim();
        if !trimmed.is_empty()
            && trimmed.len() <= 64
            && reqwest::header::HeaderValue::from_str(trimmed).is_ok()
        {
            return trimmed.to_string();
        }
    }
    DEFAULT_CLIENT_VERSION.to_string()
}

fn resolved_client_version() -> reqwest::header::HeaderValue {
    let ver = effective_client_version();
    reqwest::header::HeaderValue::from_str(&ver)
        .unwrap_or_else(|_| reqwest::header::HeaderValue::from_static(DEFAULT_CLIENT_VERSION))
}

/// Endpoint configuration for official Bitwarden cloud regions or self-hosted servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerEndpoints {
    api_url: String,
    identity_url: String,
    notifications_url: String,
    custom_ca_pem: Option<Vec<u8>>,
}

impl ServerEndpoints {
    /// Official Bitwarden US cloud endpoints.
    pub fn official_us() -> Self {
        Self {
            api_url: "https://api.bitwarden.com".to_string(),
            identity_url: "https://identity.bitwarden.com".to_string(),
            notifications_url: "https://notifications.bitwarden.com".to_string(),
            custom_ca_pem: None,
        }
    }

    /// Official Bitwarden EU cloud endpoints.
    pub fn official_eu() -> Self {
        Self {
            api_url: "https://api.bitwarden.eu".to_string(),
            identity_url: "https://identity.bitwarden.eu".to_string(),
            notifications_url: "https://notifications.bitwarden.eu".to_string(),
            custom_ca_pem: None,
        }
    }

    /// Builds endpoints for a self-hosted Bitwarden or Vaultwarden server.
    ///
    /// When `custom_ca_pem` is provided, its PEM certificate bundle is validated immediately
    /// and trusted by both HTTP requests and TLS WebSocket notification connections.
    pub fn self_hosted(base_url: &str, custom_ca_pem: Option<&[u8]>) -> Result<Self, ApiError> {
        let parsed = Url::parse(base_url.trim())
            .map_err(|err| ApiError::Decode(format!("invalid base_url: {err}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(ApiError::Decode(format!(
                "unsupported URL scheme: {}",
                parsed.scheme()
            )));
        }
        if parsed.host_str().is_none() {
            return Err(ApiError::Decode("base_url must include a host".to_string()));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ApiError::Decode(
                "base_url must not contain embedded credentials".to_string(),
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(ApiError::Decode(
                "base_url must not contain query parameters or fragments".to_string(),
            ));
        }

        let normalized = parsed.as_str().trim_end_matches('/').to_string();
        let validated_ca = match custom_ca_pem {
            Some(pem) => {
                parse_ca_bundle(pem)?;
                Some(pem.to_vec())
            }
            None => None,
        };

        Ok(Self {
            api_url: format!("{normalized}/api"),
            identity_url: format!("{normalized}/identity"),
            notifications_url: format!("{normalized}/notifications"),
            custom_ca_pem: validated_ca,
        })
    }

    pub fn api_url(&self) -> &str {
        &self.api_url
    }

    pub fn identity_url(&self) -> &str {
        &self.identity_url
    }

    pub fn notifications_url(&self) -> &str {
        &self.notifications_url
    }

    pub fn custom_ca_pem(&self) -> Option<&[u8]> {
        self.custom_ca_pem.as_deref()
    }

    pub(crate) fn build_http_client(&self) -> Result<reqwest::Client, ApiError> {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::HeaderName::from_static("bitwarden-client-name"),
            reqwest::header::HeaderValue::from_static(DEFAULT_CLIENT_NAME),
        );
        headers.insert(
            reqwest::header::HeaderName::from_static("bitwarden-client-version"),
            resolved_client_version(),
        );
        self.build_reqwest_client(Some(headers), false)
    }

    pub(crate) fn build_external_http_client(&self) -> Result<reqwest::Client, ApiError> {
        self.build_reqwest_client(None, true)
    }

    fn build_reqwest_client(
        &self,
        default_headers: Option<reqwest::header::HeaderMap>,
        allow_cross_origin_redirects: bool,
    ) -> Result<reqwest::Client, ApiError> {
        install_rustls_ring_provider();

        let allow_http = self.api_url.starts_with("http://");
        let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("too many redirects");
            }
            let next = attempt.url();
            if next.scheme() != "https" && !(allow_http && next.scheme() == "http") {
                return attempt.error("disallowed redirect scheme or TLS downgrade");
            }
            if let Some(prev) = attempt.previous().last() {
                if prev.scheme() == "https" && next.scheme() != "https" {
                    return attempt.error("TLS downgrade redirect blocked");
                }
                if !allow_cross_origin_redirects && !origin_matches(prev, next) {
                    return attempt.error("cross-origin redirect blocked");
                }
            }
            attempt.follow()
        });

        let mut builder = reqwest::Client::builder()
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .pool_idle_timeout(Duration::from_secs(5))
            .user_agent(DEFAULT_USER_AGENT)
            .redirect(redirect_policy);

        if let Some(headers) = default_headers {
            builder = builder.default_headers(headers);
        }

        if let Some(pem) = &self.custom_ca_pem {
            let certs = reqwest::Certificate::from_pem_bundle(pem)
                .map_err(|err| ApiError::Decode(format!("invalid custom CA PEM: {err}")))?;
            if certs.is_empty() {
                return Err(ApiError::Decode(
                    "custom CA PEM bundle contains no certificates".to_string(),
                ));
            }
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }

        builder.build().map_err(|err| {
            ApiError::NetworkUnavailable(format!("failed to build HTTP client: {err}"))
        })
    }

    pub(crate) fn build_tls_client_config(&self) -> Result<rustls::ClientConfig, ApiError> {
        install_rustls_ring_provider();

        let mut root_store = RootCertStore::empty();
        for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned() {
            root_store
                .add(cert)
                .map_err(|err| ApiError::Decode(format!("invalid bundled root cert: {err}")))?;
        }

        if let Some(pem) = &self.custom_ca_pem {
            for cert in parse_ca_bundle(pem)? {
                root_store
                    .add(cert)
                    .map_err(|err| ApiError::Decode(format!("invalid CA certificate: {err}")))?;
            }
        }

        let provider = Arc::new(ring_crypto_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| ApiError::NetworkUnavailable(format!("TLS config error: {err}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth();

        Ok(config)
    }
}

// Reuse the workspace's existing `ring` crypto backend instead of adding `aws-lc-sys`.
#[allow(deprecated)]
fn ring_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn install_rustls_ring_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = ring_crypto_provider().install_default();
    }
}

fn parse_ca_bundle(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, ApiError> {
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem) {
        let cert = item.map_err(|err| ApiError::Decode(format!("invalid custom CA PEM: {err}")))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(ApiError::Decode(
            "custom CA PEM bundle contains no certificates".to_string(),
        ));
    }
    Ok(certs)
}

/// Asynchronous HTTP, Identity, and SignalR client for Bitwarden and Vaultwarden servers.
#[derive(Debug, Clone)]
pub struct BitwardenApiClient {
    pub(crate) http: reqwest::Client,
    pub(crate) external_http: reqwest::Client,
    pub(crate) endpoints: ServerEndpoints,
    pub(crate) device_id: String,
    pub(crate) device_name: String,
}

impl BitwardenApiClient {
    /// Creates a new API client bound to `endpoints` and device metadata.
    pub fn new(
        endpoints: ServerEndpoints,
        device_id: String,
        device_name: String,
    ) -> Result<Self, ApiError> {
        let http = endpoints.build_http_client()?;
        let external_http = endpoints.build_external_http_client()?;
        Ok(Self {
            http,
            external_http,
            endpoints,
            device_id,
            device_name,
        })
    }

    pub fn endpoints(&self) -> &ServerEndpoints {
        &self.endpoints
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    pub(crate) fn api_url_for(&self, segments: &[&str]) -> Result<Url, ApiError> {
        build_url(self.endpoints.api_url(), segments)
    }

    pub(crate) fn identity_url_for(&self, segments: &[&str]) -> Result<Url, ApiError> {
        build_url(self.endpoints.identity_url(), segments)
    }

    pub(crate) fn notifications_url_for(&self, segments: &[&str]) -> Result<Url, ApiError> {
        build_url(self.endpoints.notifications_url(), segments)
    }

    pub(crate) fn resolve_api_relative(&self, raw: &str) -> Result<Url, ApiError> {
        if raw.starts_with("//") {
            return Err(ApiError::Decode(format!(
                "protocol-relative URL not allowed: '{raw}'"
            )));
        }
        let base = Url::parse(&format!(
            "{}/",
            self.endpoints.api_url().trim_end_matches('/')
        ))
        .map_err(|err| ApiError::Decode(format!("invalid api_url: {err}")))?;
        let allow_http = base.scheme() == "http";
        if let Ok(abs) = Url::parse(raw) {
            if !abs.username().is_empty() || abs.password().is_some() {
                return Err(ApiError::Decode(
                    "URL must not contain embedded credentials".to_string(),
                ));
            }
            return match abs.scheme() {
                "https" => Ok(abs),
                "http" if allow_http => Ok(abs),
                other => Err(ApiError::Decode(format!(
                    "disallowed URL scheme or TLS downgrade: '{other}'"
                ))),
            };
        }
        let api_path = base.path().trim_end_matches('/');
        let target = if raw.starts_with('/') {
            let already_prefixed = !api_path.is_empty()
                && (raw == api_path || raw.starts_with(&format!("{api_path}/")));
            if already_prefixed {
                raw
            } else if api_path.ends_with("/api") && (raw == "/api" || raw.starts_with("/api/")) {
                raw.strip_prefix("/api")
                    .unwrap_or(raw)
                    .trim_start_matches('/')
            } else {
                // Bitwarden and Vaultwarden return direct-upload URLs such as
                // `/ciphers/{id}/attachment/{att}` relative to `api_url`, not the origin root.
                raw.trim_start_matches('/')
            }
        } else {
            raw
        };
        base.join(target)
            .map_err(|err| ApiError::Decode(format!("invalid URL '{raw}': {err}")))
    }

    pub(crate) fn is_same_origin_as_api(&self, target: &Url) -> bool {
        let Ok(api) = Url::parse(self.endpoints.api_url()) else {
            return false;
        };
        origin_matches(&api, target)
    }

    pub(crate) async fn send_json<T: DeserializeOwned>(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<T, ApiError> {
        let start = std::time::Instant::now();
        let built = req.build().map_err(map_reqwest_error)?;
        let method = built.method().clone();
        let path = built.url().path().to_string();
        tracing::debug!(method = %method, path = %path, "http request start");
        let resp = self.http.execute(built).await.map_err(|err| {
            let err = err.without_url();
            tracing::warn!(
                method = %method,
                path = %path,
                elapsed_ms = start.elapsed().as_millis() as u64,
                error = %err,
                "http request failed"
            );
            map_reqwest_error(err)
        })?;
        let status = resp.status();
        let body = resp.text().await.map_err(map_reqwest_error)?;
        let elapsed_ms = start.elapsed().as_millis() as u64;
        if !status.is_success() {
            tracing::warn!(
                method = %method,
                path = %path,
                status = status.as_u16(),
                elapsed_ms,
                "http request error status"
            );
            return Err(map_status_error(status.as_u16(), &body));
        }
        tracing::debug!(
            method = %method,
            path = %path,
            status = status.as_u16(),
            elapsed_ms,
            "http request ok"
        );
        serde_json::from_str(&body)
            .map_err(|err| ApiError::Decode(format!("invalid JSON response: {err}")))
    }

    pub(crate) async fn send_empty(&self, req: reqwest::RequestBuilder) -> Result<(), ApiError> {
        let start = std::time::Instant::now();
        let built = req.build().map_err(map_reqwest_error)?;
        let method = built.method().clone();
        let path = built.url().path().to_string();
        tracing::debug!(method = %method, path = %path, "http request start");
        let resp = self.http.execute(built).await.map_err(|err| {
            let err = err.without_url();
            tracing::warn!(
                method = %method,
                path = %path,
                elapsed_ms = start.elapsed().as_millis() as u64,
                error = %err,
                "http request failed"
            );
            map_reqwest_error(err)
        })?;
        let status = resp.status();
        let elapsed_ms = start.elapsed().as_millis() as u64;
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            tracing::warn!(
                method = %method,
                path = %path,
                status = status.as_u16(),
                elapsed_ms,
                "http request error status"
            );
            return Err(map_status_error(status.as_u16(), &body));
        }
        tracing::debug!(
            method = %method,
            path = %path,
            status = status.as_u16(),
            elapsed_ms,
            "http request ok"
        );
        Ok(())
    }

    pub(crate) async fn send_empty_external(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<(), ApiError> {
        let start = std::time::Instant::now();
        let built = req.build().map_err(map_reqwest_error)?;
        let method = built.method().clone();
        let path = built.url().path().to_string();
        tracing::debug!(method = %method, path = %path, "http external request start");
        let resp = self.external_http.execute(built).await.map_err(|err| {
            let err = err.without_url();
            tracing::warn!(
                method = %method,
                path = %path,
                elapsed_ms = start.elapsed().as_millis() as u64,
                error = %err,
                "http external request failed"
            );
            map_reqwest_error(err)
        })?;
        let status = resp.status();
        let elapsed_ms = start.elapsed().as_millis() as u64;
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            tracing::warn!(
                method = %method,
                path = %path,
                status = status.as_u16(),
                elapsed_ms,
                "http external request error status"
            );
            if status.as_u16() == 401 {
                return Err(ApiError::HttpStatus(
                    401,
                    crate::error::sanitize_error_body(&body),
                ));
            }
            return Err(map_status_error(status.as_u16(), &body));
        }
        Ok(())
    }
}

pub(crate) fn origin_matches(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

fn build_url(base: &str, segments: &[&str]) -> Result<Url, ApiError> {
    let mut url =
        Url::parse(base).map_err(|err| ApiError::Decode(format!("invalid endpoint URL: {err}")))?;
    {
        let mut path_segments = url
            .path_segments_mut()
            .map_err(|()| ApiError::Decode("endpoint URL cannot be a base".to_string()))?;
        path_segments.pop_if_empty();
        for segment in segments {
            path_segments.push(segment);
        }
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_self_hosted_rejects_embedded_credentials() {
        let err = ServerEndpoints::self_hosted("https://user:pass@vault.example.test", None)
            .expect_err("embedded credentials must be rejected");
        assert!(matches!(err, ApiError::Decode(_)));

        let err_user_only = ServerEndpoints::self_hosted("https://token@vault.example.test", None)
            .expect_err("embedded username must be rejected");
        assert!(matches!(err_user_only, ApiError::Decode(_)));
    }

    #[test]
    fn test_resolve_api_relative_blocks_downgrade_and_non_web_schemes_and_dedups_subpath() {
        let endpoints =
            ServerEndpoints::self_hosted("https://vault.example.test/vw", None).expect("endpoints");
        let client =
            BitwardenApiClient::new(endpoints, "dev-1".into(), "FreshWarden".into()).expect("cli");

        assert!(client
            .resolve_api_relative("http://vault.example.test/blob")
            .is_err());
        assert!(client.resolve_api_relative("file:///etc/passwd").is_err());
        assert!(client
            .resolve_api_relative("//evil.example.test/att")
            .is_err());
        assert!(client
            .resolve_api_relative("https://user:pass@blob.example.test/att")
            .is_err());
        assert!(client
            .resolve_api_relative("https://token@blob.example.test/att")
            .is_err());

        let resolved_abs = client
            .resolve_api_relative("https://blob.example.test/att?sig=abc")
            .expect("https absolute allowed");
        assert_eq!(
            resolved_abs.as_str(),
            "https://blob.example.test/att?sig=abc"
        );

        let resolved_sub = client
            .resolve_api_relative("/api/ciphers/c1/attachment/a1")
            .expect("subpath /api dedup");
        assert_eq!(
            resolved_sub.as_str(),
            "https://vault.example.test/vw/api/ciphers/c1/attachment/a1"
        );

        let resolved_already = client
            .resolve_api_relative("/vw/api/ciphers/c1/attachment/a1")
            .expect("already prefixed");
        assert_eq!(
            resolved_already.as_str(),
            "https://vault.example.test/vw/api/ciphers/c1/attachment/a1"
        );
    }

    #[tokio::test]
    async fn test_external_401_maps_to_http_status_not_unauthorized() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/blob"))
            .respond_with(ResponseTemplate::new(401).set_body_string("expired sas"))
            .expect(1)
            .mount(&server)
            .await;

        let endpoints = ServerEndpoints::self_hosted(&server.uri(), None).expect("endpoints");
        let client =
            BitwardenApiClient::new(endpoints, "dev-ext".into(), "FreshWarden".into()).unwrap();
        let err = client
            .send_empty_external(client.external_http.put(format!("{}/blob", server.uri())))
            .await
            .expect_err("external 401 must error");
        assert!(matches!(err, ApiError::HttpStatus(401, _)));
    }

    #[tokio::test]
    async fn test_http_blocks_cross_origin_redirect_while_external_http_allows_without_auth() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let origin_server = MockServer::start().await;
        let target_server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/redir"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/final", target_server.uri())),
            )
            .mount(&origin_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/final"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&target_server)
            .await;

        let endpoints =
            ServerEndpoints::self_hosted(&origin_server.uri(), None).expect("endpoints");
        let client =
            BitwardenApiClient::new(endpoints, "dev-redir".into(), "FreshWarden".into()).unwrap();

        let err = client
            .send_empty(
                client
                    .http
                    .get(format!("{}/redir", origin_server.uri()))
                    .bearer_auth("secret-tok"),
            )
            .await
            .expect_err("shared http must block cross-origin redirect");
        assert!(matches!(err, ApiError::NetworkUnavailable(_)));

        client
            .send_empty_external(
                client
                    .external_http
                    .get(format!("{}/redir", origin_server.uri())),
            )
            .await
            .expect("external_http must follow cross-origin redirect");

        let reqs = target_server
            .received_requests()
            .await
            .expect("target requests");
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0].headers.get("authorization").is_none());
    }
}
