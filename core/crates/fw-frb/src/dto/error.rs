#[cfg(not(any(target_os = "android", target_os = "ios")))]
use fw_agent::AgentError;
use fw_api::ApiError;
use fw_core::CoreError;
use serde_json::Value;

use super::{EncryptionProfileDto, FrbError};

impl FrbError {
    /// Stable PascalCase error code aligned with `FreshWardenErrorCode` on the Dart side.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Locked { .. } => "Locked",
            Self::NetworkRequired { .. } => "NetworkRequired",
            Self::DowngradeConfirmationRequired { .. } => "DowngradeConfirmationRequired",
            Self::ReadOnlyCollection { .. } => "ReadOnlyCollection",
            Self::SignatureInvalid { .. } => "SignatureInvalid",
            Self::TwoFactorRequired { .. } => "TwoFactorRequired",
            Self::NewDeviceVerificationRequired { .. } => "NewDeviceVerificationRequired",
            Self::Unauthorized { .. } => "Unauthorized",
            Self::VersionMismatch { .. } => "VersionMismatch",
            Self::PlatformUnavailable { .. } => "PlatformUnavailable",
            Self::InvalidInput { .. } => "InvalidInput",
            Self::NotFound { .. } => "NotFound",
            Self::Conflict { .. } => "Conflict",
            Self::Internal { .. } => "Internal",
        }
    }

    /// Returns the human-readable error message.
    pub fn message(&self) -> &str {
        match self {
            Self::Locked { message }
            | Self::NetworkRequired { message }
            | Self::DowngradeConfirmationRequired { message, .. }
            | Self::ReadOnlyCollection { message }
            | Self::SignatureInvalid { message }
            | Self::TwoFactorRequired { message }
            | Self::NewDeviceVerificationRequired { message }
            | Self::Unauthorized { message }
            | Self::VersionMismatch { message }
            | Self::PlatformUnavailable { message }
            | Self::InvalidInput { message }
            | Self::NotFound { message }
            | Self::Conflict { message }
            | Self::Internal { message } => message,
        }
    }

    /// Maps an `fw-agent` wire error code and message into a typed [`FrbError`].
    pub fn from_agent_error_code(code: &str, message: String) -> Self {
        Self::from_agent_error_with_details(code, message, None)
    }

    /// Maps an `fw-agent` wire error code, message, and optional structured details JSON into a
    /// typed [`FrbError`].
    pub fn from_agent_error_with_details(
        code: &str,
        message: String,
        details: Option<&Value>,
    ) -> Self {
        match code {
            "LOCKED" => Self::Locked { message },
            "NETWORK_REQUIRED" => Self::NetworkRequired { message },
            "DOWNGRADE_CONFIRMATION_REQUIRED" => {
                let structured_from = details
                    .and_then(|d| d.get("downgrade_from"))
                    .and_then(parse_profile_json);
                let structured_to = details
                    .and_then(|d| d.get("downgrade_to"))
                    .and_then(parse_profile_json);
                let (downgrade_from, downgrade_to) =
                    if structured_from.is_some() || structured_to.is_some() {
                        (structured_from, structured_to)
                    } else {
                        parse_downgrade_profiles_from_message(&message)
                    };
                Self::DowngradeConfirmationRequired {
                    message,
                    downgrade_from,
                    downgrade_to,
                }
            }
            "READ_ONLY_COLLECTION" => Self::ReadOnlyCollection { message },
            "SIGNATURE_INVALID" => Self::SignatureInvalid { message },
            "TWO_FACTOR_REQUIRED" => Self::TwoFactorRequired { message },
            "NEW_DEVICE_OTP_REQUIRED" => Self::NewDeviceVerificationRequired { message },
            "UNAUTHORIZED" | "AUTH_REQUIRED" | "INVALID_MASTER_PASSWORD" => {
                Self::Unauthorized { message }
            }
            "API_ERROR" if message.trim().eq_ignore_ascii_case("unauthorized") => {
                Self::Unauthorized { message }
            }
            "VERSION_MISMATCH" => Self::VersionMismatch { message },
            "INVALID_INPUT" | "INVALID_REQUEST" => Self::InvalidInput { message },
            "NOT_FOUND" => Self::NotFound { message },
            "CONFLICT" => Self::Conflict { message },
            "NOT_IMPLEMENTED" | "PLATFORM_UNAVAILABLE" => Self::PlatformUnavailable { message },
            other => Self::Internal {
                message: format!("{other}: {message}"),
            },
        }
    }
}

fn parse_profile_json(value: &Value) -> Option<EncryptionProfileDto> {
    match value {
        Value::String(s) if s.eq_ignore_ascii_case("v1") => Some(EncryptionProfileDto::V1),
        Value::String(s) if s.eq_ignore_ascii_case("v2") => Some(EncryptionProfileDto::V2),
        Value::Object(map) => map
            .get("unknown")
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty())
            .map(|tag| EncryptionProfileDto::Unknown {
                tag: tag.to_string(),
            }),
        _ => None,
    }
}

fn parse_profile_token(token: &str) -> Option<EncryptionProfileDto> {
    let trimmed = token
        .trim()
        .trim_matches(|c: char| matches!(c, '.' | ',' | ';' | ')'));
    if trimmed.eq_ignore_ascii_case("v1") {
        Some(EncryptionProfileDto::V1)
    } else if trimmed.eq_ignore_ascii_case("v2") {
        Some(EncryptionProfileDto::V2)
    } else if let Some(rest) = trimmed.strip_prefix("Unknown(") {
        let tag = rest
            .trim_matches('"')
            .trim_end_matches(')')
            .trim_matches('"');
        if tag.is_empty() {
            None
        } else {
            Some(EncryptionProfileDto::Unknown {
                tag: tag.to_string(),
            })
        }
    } else {
        None
    }
}

fn parse_downgrade_profiles_from_message(
    message: &str,
) -> (Option<EncryptionProfileDto>, Option<EncryptionProfileDto>) {
    let lower = message.to_ascii_lowercase();
    let Some(from_idx) = lower.find("from ") else {
        return (None, None);
    };
    let after_from = &message[from_idx + "from ".len()..];
    let after_from_lower = after_from.to_ascii_lowercase();
    let Some(to_rel) = after_from_lower.find(" to ") else {
        return (None, None);
    };
    let from_raw = after_from[..to_rel].trim();
    let to_raw = after_from[to_rel + " to ".len()..]
        .split_whitespace()
        .next()
        .unwrap_or("");
    (parse_profile_token(from_raw), parse_profile_token(to_raw))
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl From<AgentError> for FrbError {
    fn from(err: AgentError) -> Self {
        match err {
            AgentError::ProtocolVersionMismatch { expected, got } => Self::VersionMismatch {
                message: format!("protocol version mismatch: expected {expected}, got {got}"),
            },
            AgentError::Remote { code, message } => Self::from_agent_error_code(&code, message),
            AgentError::InvalidFrame(msg) => Self::InvalidInput { message: msg },
            AgentError::FrameTooLarge { len, max } => Self::InvalidInput {
                message: format!("frame length {len} exceeds maximum {max} bytes"),
            },
            AgentError::Io(io_err) => Self::PlatformUnavailable {
                message: format!("agent IPC unavailable: {io_err}"),
            },
            AgentError::ConnectionClosed => Self::PlatformUnavailable {
                message: "agent IPC connection closed".to_string(),
            },
            AgentError::InsecureEndpoint(msg) => Self::PlatformUnavailable { message: msg },
            AgentError::PeerVerificationFailed(msg) => Self::PlatformUnavailable { message: msg },
            AgentError::Json(e) => Self::Internal {
                message: format!("invalid agent JSON payload: {e}"),
            },
        }
    }
}

impl From<CoreError> for FrbError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::Locked => Self::Locked {
                message: "vault is locked".to_string(),
            },
            CoreError::NetworkRequired => Self::NetworkRequired {
                message: "network connection required".to_string(),
            },
            CoreError::DowngradeConfirmationRequired { from, to } => {
                let downgrade_from = match &from {
                    fw_crypto::EncryptionProfile::V1 => Some(EncryptionProfileDto::V1),
                    fw_crypto::EncryptionProfile::V2 => Some(EncryptionProfileDto::V2),
                    fw_crypto::EncryptionProfile::Unknown(tag) => {
                        Some(EncryptionProfileDto::Unknown { tag: tag.clone() })
                    }
                };
                let downgrade_to = match &to {
                    fw_crypto::EncryptionProfile::V1 => Some(EncryptionProfileDto::V1),
                    fw_crypto::EncryptionProfile::V2 => Some(EncryptionProfileDto::V2),
                    fw_crypto::EncryptionProfile::Unknown(tag) => {
                        Some(EncryptionProfileDto::Unknown { tag: tag.clone() })
                    }
                };
                Self::DowngradeConfirmationRequired {
                    message: format!(
                        "explicit confirmation required to downgrade encryption from {from:?} to {to:?}"
                    ),
                    downgrade_from,
                    downgrade_to,
                }
            }
            CoreError::ReadOnlyCollection => Self::ReadOnlyCollection {
                message: "collection is read-only".to_string(),
            },
            CoreError::SignatureInvalid => Self::SignatureInvalid {
                message: "item signature is invalid".to_string(),
            },
            CoreError::NotFound => Self::NotFound {
                message: "item not found".to_string(),
            },
            CoreError::Conflict => Self::Conflict {
                message: "revision conflict".to_string(),
            },
            CoreError::InvalidInput(message) => Self::InvalidInput { message },
            CoreError::Api(ApiError::TwoFactorRequired(providers)) => {
                let names: Vec<String> = providers
                    .iter()
                    .map(|p| format!("{p:?} ({})", *p as u8))
                    .collect();
                let message = if names.is_empty() {
                    "two-factor authentication required".to_string()
                } else {
                    format!(
                        "two-factor authentication required; providers: {}",
                        names.join(", ")
                    )
                };
                Self::TwoFactorRequired { message }
            }
            CoreError::Api(ApiError::NewDeviceVerificationRequired) => {
                Self::NewDeviceVerificationRequired {
                    message: "new device verification required; supply a new-device OTP"
                        .to_string(),
                }
            }
            CoreError::Api(ApiError::Unauthorized) => Self::Unauthorized {
                message: "unauthorized".to_string(),
            },
            other => Self::Internal {
                message: other.to_string(),
            },
        }
    }
}
