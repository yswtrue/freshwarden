//! FreshWarden CLI library (`fw`) and browser Native Messaging bridge.

pub mod commands;
pub mod native_messaging;
pub mod nm_manifest;
pub mod output;

use thiserror::Error;

pub use commands::{
    parse_cli_from, run_cli, sort_summary_list, AgentSubcommand, Cli, Command, ListSort,
    NativeMessagingSubcommand, SshAgentSubcommand,
};
pub use native_messaging::BROWSER_PROTOCOL_VERSION;
pub use nm_manifest::{BrowserTarget, NM_HOST_NAME, NM_MANIFEST_FILE};

/// Unified error type returned by `fw-cli` commands and the Native Messaging bridge.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("agent IPC error: {0}")]
    Agent(#[from] fw_agent::AgentError),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("remote error ({code}): {message}")]
    Remote { code: String, message: String },
    #[error("agent protocol version mismatch: expected {expected}, got {got}")]
    VersionMismatch { expected: u32, got: u32 },
    #[error("not implemented: {0}")]
    NotImplemented(String),
}

impl CliError {
    /// Returns a stable machine-readable error code for `--json` stderr output.
    pub fn code(&self) -> &str {
        match self {
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
            Self::Agent(err) => match err {
                fw_agent::AgentError::FrameTooLarge { .. } => "FRAME_TOO_LARGE",
                fw_agent::AgentError::InvalidFrame(_) => "INVALID_FRAME",
                fw_agent::AgentError::ProtocolVersionMismatch { .. } => "AGENT_VERSION_MISMATCH",
                fw_agent::AgentError::InsecureEndpoint(_) => "INSECURE_ENDPOINT",
                fw_agent::AgentError::PeerVerificationFailed(_) => "PEER_VERIFICATION_FAILED",
                fw_agent::AgentError::ConnectionClosed => "CONNECTION_CLOSED",
                fw_agent::AgentError::Remote { code, .. } => code.as_str(),
                fw_agent::AgentError::Io(_) => "AGENT_IO_ERROR",
                fw_agent::AgentError::Json(_) => "AGENT_JSON_ERROR",
            },
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::InvalidInput(_) => "INVALID_INPUT",
            Self::Remote { code, .. } => code.as_str(),
            Self::VersionMismatch { .. } => "AGENT_VERSION_MISMATCH",
            Self::NotImplemented(_) => "NOT_IMPLEMENTED",
        }
    }

    /// Returns a stable process exit code for interactive and scripted CLI callers.
    pub fn exit_code(&self) -> u8 {
        match self.code() {
            "TWO_FACTOR_REQUIRED" => 10,
            "NEW_DEVICE_OTP_REQUIRED" => 11,
            _ => 1,
        }
    }
}
