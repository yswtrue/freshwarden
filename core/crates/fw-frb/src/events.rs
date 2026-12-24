use std::fmt;

use fw_agent::AgentEvent;
use tokio::sync::mpsc;

/// Asynchronous UI events pushed from `fw-agent` through `fw-frb`.
#[derive(Clone, PartialEq, Eq)]
pub enum VaultUiEvent {
    Locked,
    Unlocked,
    SyncCompleted,
    DesktopEditRequested {
        draft_json: String,
    },
    SshApprovalRequested {
        request_id: String,
        key_name: String,
        host: String,
    },
    Disconnected,
}

impl fmt::Debug for VaultUiEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locked => f.write_str("Locked"),
            Self::Unlocked => f.write_str("Unlocked"),
            Self::SyncCompleted => f.write_str("SyncCompleted"),
            Self::DesktopEditRequested { .. } => f
                .debug_struct("DesktopEditRequested")
                .field("draft_json", &"[REDACTED]")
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
            Self::Disconnected => f.write_str("Disconnected"),
        }
    }
}

impl From<AgentEvent> for VaultUiEvent {
    fn from(event: AgentEvent) -> Self {
        match event {
            AgentEvent::Locked => Self::Locked,
            AgentEvent::Unlocked => Self::Unlocked,
            AgentEvent::SyncCompleted => Self::SyncCompleted,
            AgentEvent::DesktopEditRequested { draft } => Self::DesktopEditRequested {
                draft_json: serde_json::to_string(&draft).unwrap_or_else(|_| "{}".to_string()),
            },
            AgentEvent::SshApprovalRequested {
                request_id,
                key_name,
                host,
            } => Self::SshApprovalRequested {
                request_id,
                key_name,
                host,
            },
        }
    }
}

/// Async stream of [`VaultUiEvent`] notifications backed by a bounded channel.
pub struct VaultEventStream {
    rx: mpsc::Receiver<VaultUiEvent>,
}

impl VaultEventStream {
    pub(crate) fn new(rx: mpsc::Receiver<VaultUiEvent>) -> Self {
        Self { rx }
    }

    /// Awaits the next event, returning `None` after the forwarding task terminates.
    pub async fn next(&mut self) -> Option<VaultUiEvent> {
        self.rx.recv().await
    }

    /// Consumes this wrapper and returns the underlying `mpsc::Receiver`.
    pub fn into_receiver(self) -> mpsc::Receiver<VaultUiEvent> {
        self.rx
    }
}
