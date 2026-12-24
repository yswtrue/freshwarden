//! FreshWarden headless dual-endpoint local IPC agent library.

pub mod nm_scope;
pub mod protocol;
pub mod server;
pub mod ssh_agent;
pub mod ssh_transport;
pub mod transport;

pub use protocol::{
    AgentError, AgentEvent, AgentFrame, AgentRequest, AgentResponse, EndpointKind, TwoFactorDto,
    AGENT_PROTOCOL_VERSION, MAX_FRAME_LEN,
};
pub use server::{AgentClient, AgentConfig, AgentServer, EventStream};
pub use ssh_agent::SshIdentitySummary;
pub use ssh_transport::{SshAgentConfig, SshEndpointInfo};
