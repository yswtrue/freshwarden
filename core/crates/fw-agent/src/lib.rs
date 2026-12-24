//! FreshWarden headless dual-endpoint local IPC agent library.

pub mod nm_scope;
pub mod protocol;
pub mod server;
pub mod transport;

pub use protocol::{
    AGENT_PROTOCOL_VERSION, AgentError, AgentEvent, AgentFrame, AgentRequest, AgentResponse,
    EndpointKind, MAX_FRAME_LEN,
};
pub use server::{AgentClient, AgentConfig, AgentServer, EventStream};
