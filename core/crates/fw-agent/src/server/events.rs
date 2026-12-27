use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio::sync::{broadcast, watch, Mutex};

use crate::nm_scope::is_event_allowed;
use crate::protocol::{
    write_frame, AgentError, AgentEvent, AgentFrame, AgentResponse, EndpointKind,
    AGENT_PROTOCOL_VERSION,
};
use crate::transport::LocalStream;

use super::SessionGuardState;

pub(crate) const IPC_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct PrimarySubscriberGuard {
    pub(crate) session_state: Arc<Mutex<SessionGuardState>>,
    pub(crate) armed: bool,
}

impl Drop for PrimarySubscriberGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut state) = self.session_state.try_lock() {
            state.primary_subscribers = state.primary_subscribers.saturating_sub(1);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let session_state = self.session_state.clone();
            handle.spawn(async move {
                let mut state = session_state.lock().await;
                state.primary_subscribers = state.primary_subscribers.saturating_sub(1);
            });
        }
    }
}

pub(crate) async fn write_frame_timed<W, T>(
    writer: &mut W,
    frame: &AgentFrame<T>,
) -> Result<(), AgentError>
where
    W: tokio::io::AsyncWrite + Unpin,
    T: serde::Serialize,
{
    write_frame_with_timeout(writer, frame, IPC_WRITE_TIMEOUT).await
}

pub(crate) async fn write_frame_with_timeout<W, T>(
    writer: &mut W,
    frame: &AgentFrame<T>,
    timeout_duration: Duration,
) -> Result<(), AgentError>
where
    W: tokio::io::AsyncWrite + Unpin,
    T: serde::Serialize,
{
    match tokio::time::timeout(timeout_duration, write_frame(writer, frame)).await {
        Ok(res) => res,
        Err(_) => Err(AgentError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out writing IPC frame to client",
        ))),
    }
}

pub(crate) async fn handle_subscribe_events(
    stream: &mut LocalStream,
    endpoint: EndpointKind,
    request_id: u64,
    session_state: &Arc<Mutex<SessionGuardState>>,
    events_tx: &broadcast::Sender<AgentEvent>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), AgentError> {
    // Subscribe (and drain queued desktop-edit drafts for the first primary subscriber)
    // before sending the acknowledgement so callers cannot miss or duplicate events.
    let (mut rx, replayed_drafts) = if endpoint == EndpointKind::PrimaryUser {
        let mut state = session_state.lock().await;
        let rx = events_tx.subscribe();
        state.primary_subscribers += 1;
        state.prune_expired_desktop_edits();
        let drafts: Vec<Value> = state
            .pending_desktop_edits
            .drain(..)
            .map(|entry| entry.draft)
            .collect();
        (rx, drafts)
    } else {
        (events_tx.subscribe(), Vec::new())
    };
    let mut sub_guard = PrimarySubscriberGuard {
        session_state: session_state.clone(),
        armed: endpoint == EndpointKind::PrimaryUser,
    };
    let ack = AgentFrame {
        protocol_version: AGENT_PROTOCOL_VERSION,
        request_id,
        payload: AgentResponse::Ok(json!({ "subscribed": true })),
    };
    let write_res = async {
        write_frame_timed(stream, &ack).await?;
        for draft in replayed_drafts {
            let frame = AgentFrame {
                protocol_version: AGENT_PROTOCOL_VERSION,
                request_id,
                payload: AgentResponse::Event(Box::new(AgentEvent::DesktopEditRequested { draft })),
            };
            write_frame_timed(stream, &frame).await?;
        }
        stream_events(stream, endpoint, request_id, &mut rx, shutdown_rx).await
    }
    .await;
    if endpoint == EndpointKind::PrimaryUser {
        let mut state = session_state.lock().await;
        state.primary_subscribers = state.primary_subscribers.saturating_sub(1);
        sub_guard.armed = false;
    }
    write_res
}

async fn stream_events(
    stream: &mut LocalStream,
    endpoint: EndpointKind,
    request_id: u64,
    rx: &mut broadcast::Receiver<AgentEvent>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), AgentError> {
    let mut probe = [0u8; 1];
    loop {
        if *shutdown_rx.borrow_and_update() {
            drain_pending_events(stream, endpoint, request_id, rx).await?;
            return Ok(());
        }
        tokio::select! {
            biased;
            event = rx.recv() => match event {
                Ok(ev) => {
                    if !is_event_allowed(endpoint, &ev) {
                        continue;
                    }
                    let frame = AgentFrame {
                        protocol_version: AGENT_PROTOCOL_VERSION,
                        request_id,
                        payload: AgentResponse::Event(Box::new(ev)),
                    };
                    write_frame_timed(stream, &frame).await?;
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
            },
            _ = shutdown_rx.changed() => {
                drain_pending_events(stream, endpoint, request_id, rx).await?;
                return Ok(());
            }
            read_res = stream.read(&mut probe) => match read_res {
                Ok(0) => return Ok(()),
                Ok(_) => {
                    return Err(AgentError::InvalidFrame(
                        "unexpected client data on event stream".into(),
                    ));
                }
                Err(err) => return Err(AgentError::Io(err)),
            }
        }
    }
}

async fn drain_pending_events(
    stream: &mut LocalStream,
    endpoint: EndpointKind,
    request_id: u64,
    rx: &mut broadcast::Receiver<AgentEvent>,
) -> Result<(), AgentError> {
    loop {
        match rx.try_recv() {
            Ok(ev) => {
                if !is_event_allowed(endpoint, &ev) {
                    continue;
                }
                let frame = AgentFrame {
                    protocol_version: AGENT_PROTOCOL_VERSION,
                    request_id,
                    payload: AgentResponse::Event(Box::new(ev)),
                };
                write_frame_timed(stream, &frame).await?;
            }
            Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
            Err(broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed) => {
                return Ok(());
            }
        }
    }
}
