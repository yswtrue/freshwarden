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
        if !trimmed.is_empty() && reqwest::header::HeaderValue::from_str(trimmed).is_ok() {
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
        install_rustls_ring_provider();

        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::HeaderName::from_static("bitwarden-client-name"),
            reqwest::header::HeaderValue::from_static(DEFAULT_CLIENT_NAME),
        );
        headers.insert(
            reqwest::header::HeaderName::from_static("bitwarden-client-version"),
            resolved_client_version(),
        );

        let mut builder = reqwest::Client::builder()
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .pool_idle_timeout(Duration::from_secs(5))
            .user_agent(DEFAULT_USER_AGENT)
            .default_headers(headers);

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
        Ok(Self {
            http,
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
        if let Ok(abs) = Url::parse(raw) {
            return Ok(abs);
        }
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
        let api_path = base.path().trim_end_matches('/');
        let target = if raw.starts_with('/') {
            let already_prefixed = !api_path.is_empty()
                && (raw == api_path || raw.starts_with(&format!("{api_path}/")));
            if already_prefixed {
                raw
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
