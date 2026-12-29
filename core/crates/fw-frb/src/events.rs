use std::fmt;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use fw_agent::AgentEvent;
use tokio::sync::mpsc;

/// Asynchronous UI events pushed from `fw-agent` through `fw-frb`.
#[derive(Clone, PartialEq, Eq)]
pub enum VaultUiEvent {
    Locked,
    Unlocked,
    SyncCompleted,
    ItemUsed {
        id: String,
        last_used_utc: i64,
    },
    DesktopEditRequested {
        draft_json: String,
    },
    SshApprovalRequested {
        request_id: String,
        key_name: String,
        host: String,
    },
    PasskeyUvRequested {
        request_id: String,
        rp_id: String,
        origin: String,
        action: String,
        user_name: Option<String>,
        persist_mode: Option<String>,
        target_item_name: Option<String>,
        uv_required: bool,
    },
    PasskeyUvCancelled {
        request_id: String,
    },
    DesktopUnlockRequested {
        reason: String,
    },
    Disconnected,
}

impl fmt::Debug for VaultUiEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locked => f.write_str("Locked"),
            Self::Unlocked => f.write_str("Unlocked"),
            Self::SyncCompleted => f.write_str("SyncCompleted"),
            Self::ItemUsed { id, last_used_utc } => f
                .debug_struct("ItemUsed")
                .field("id", id)
                .field("last_used_utc", last_used_utc)
                .finish(),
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
            Self::PasskeyUvRequested {
                request_id,
                rp_id,
                origin,
                action,
                user_name,
                persist_mode,
                target_item_name,
                uv_required,
            } => f
                .debug_struct("PasskeyUvRequested")
                .field("request_id", request_id)
                .field("rp_id", rp_id)
                .field("origin", origin)
                .field("action", action)
                .field("user_name", user_name)
                .field("persist_mode", persist_mode)
                .field("target_item_name", target_item_name)
                .field("uv_required", uv_required)
                .finish(),
            Self::PasskeyUvCancelled { request_id } => f
                .debug_struct("PasskeyUvCancelled")
                .field("request_id", request_id)
                .finish(),
            Self::DesktopUnlockRequested { reason } => f
                .debug_struct("DesktopUnlockRequested")
                .field("reason", reason)
                .finish(),
            Self::Disconnected => f.write_str("Disconnected"),
        }
    }
}

impl VaultUiEvent {
    /// Converts an [`AgentEvent`] into a [`VaultUiEvent`].
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub(crate) fn from_agent_event(event: AgentEvent) -> Option<Self> {
        match event {
            AgentEvent::Locked => Some(Self::Locked),
            AgentEvent::Unlocked => Some(Self::Unlocked),
            AgentEvent::SyncCompleted => Some(Self::SyncCompleted),
            AgentEvent::ItemUsed { id, last_used_utc } => {
                Some(Self::ItemUsed { id, last_used_utc })
            }
            AgentEvent::DesktopEditRequested { draft } => Some(Self::DesktopEditRequested {
                draft_json: serde_json::to_string(&draft).unwrap_or_else(|_| "{}".to_string()),
            }),
            AgentEvent::SshApprovalRequested {
                request_id,
                key_name,
                host,
            } => Some(Self::SshApprovalRequested {
                request_id,
                key_name,
                host,
            }),
            AgentEvent::PasskeyUvRequested {
                request_id,
                rp_id,
                origin,
                action,
                user_name,
                persist_mode,
                target_item_name,
                uv_required,
            } => Some(Self::PasskeyUvRequested {
                request_id,
                rp_id,
                origin,
                action,
                user_name,
                persist_mode,
                target_item_name,
                uv_required,
            }),
            AgentEvent::PasskeyUvCancelled { request_id } => {
                Some(Self::PasskeyUvCancelled { request_id })
            }
            AgentEvent::DesktopUnlockRequested { reason } => {
                Some(Self::DesktopUnlockRequested { reason })
            }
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
