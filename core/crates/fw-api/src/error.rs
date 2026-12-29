use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Bitwarden / Vaultwarden two-factor authentication provider codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum TwoFactorProvider {
    Authenticator = 0,
    Email = 1,
    Duo = 2,
    YubiKey = 3,
    U2f = 4,
    Remember = 5,
    OrganizationDuo = 6,
    WebAuthn = 7,
}

impl TwoFactorProvider {
    /// Converts a raw Bitwarden numeric provider code into a [`TwoFactorProvider`].
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Authenticator),
            1 => Some(Self::Email),
            2 => Some(Self::Duo),
            3 => Some(Self::YubiKey),
            4 => Some(Self::U2f),
            5 => Some(Self::Remember),
            6 => Some(Self::OrganizationDuo),
            7 => Some(Self::WebAuthn),
            _ => None,
        }
    }

    /// Parses a stringified provider ID (e.g. `"0"`, `"7"`) returned by Identity endpoints.
    pub fn parse_code(code: &str) -> Option<Self> {
        code.trim().parse::<u8>().ok().and_then(Self::from_u8)
    }
}

/// Errors produced by [`crate::BitwardenApiClient`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ApiError {
    #[error("network unavailable: {0}")]
    NetworkUnavailable(String),
    #[error("unauthorized")]
    Unauthorized,
    #[error("two-factor authentication required: {0:?}")]
    TwoFactorRequired(Vec<TwoFactorProvider>),
    #[error("new device verification required")]
    NewDeviceVerificationRequired,
    #[error("revision conflict")]
    RevisionConflict,
    #[error("forbidden")]
    Forbidden,
    #[error("unexpected HTTP status {0}: {1}")]
    HttpStatus(u16, String),
    #[error("decode error: {0}")]
    Decode(String),
}

const MAX_ERROR_BODY_BYTES: usize = 512;

pub(crate) fn sanitize_error_body(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.len() <= MAX_ERROR_BODY_BYTES {
        return trimmed.to_string();
    }
    let mut end = MAX_ERROR_BODY_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &trimmed[..end])
}

pub(crate) fn map_status_error(status: u16, body: &str) -> ApiError {
    match status {
        401 => ApiError::Unauthorized,
        403 => ApiError::Forbidden,
        409 => ApiError::RevisionConflict,
        _ => ApiError::HttpStatus(status, sanitize_error_body(body)),
    }
}

pub(crate) fn map_reqwest_error(err: reqwest::Error) -> ApiError {
    ApiError::NetworkUnavailable(err.without_url().to_string())
}
