use std::env;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::protocol::AgentError;
use crate::transport::{self, LocalListener, LocalStream};

/// Default approval wait timeout for SSH signing requests.
pub const DEFAULT_SSH_APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);

/// Configuration for the built-in OpenSSH agent listener.
#[derive(Debug, Clone)]
pub struct SshAgentConfig {
    /// Explicit socket/pipe path override. When `None`, uses platform defaults
    /// (with automatic fallback on Windows if `\\.\pipe\openssh-ssh-agent` is occupied).
    pub socket_path: Option<PathBuf>,
    /// Maximum time to wait for interactive approval of a signing request.
    pub approval_timeout: Duration,
}

impl Default for SshAgentConfig {
    fn default() -> Self {
        Self {
            socket_path: None,
            approval_timeout: DEFAULT_SSH_APPROVAL_TIMEOUT,
        }
    }
}

/// Metadata describing the active SSH agent endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshEndpointInfo {
    pub socket_path: String,
    pub using_fallback: bool,
}

/// Returns the default Unix domain socket path for `fw-agent`'s SSH agent.
#[cfg(unix)]
pub fn default_ssh_socket_path() -> Result<PathBuf, AgentError> {
    let runtime_dir = env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .unwrap_or_else(|| PathBuf::from(".freshwarden"))
        .join("freshwarden");
    Ok(runtime_dir.join("ssh-agent.sock"))
}

/// Returns the default primary Windows named pipe path (OpenSSH standard pipe).
#[cfg(windows)]
pub fn default_ssh_socket_path() -> Result<PathBuf, AgentError> {
    Ok(PathBuf::from(r"\\.\pipe\openssh-ssh-agent"))
}

/// Returns the per-user fallback Windows named pipe path used when the OpenSSH pipe is occupied.
#[cfg(windows)]
pub fn default_ssh_fallback_pipe_path() -> Result<PathBuf, AgentError> {
    let sid = transport::current_user_sid()?;
    let sanitized: String = sid
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    Ok(PathBuf::from(format!(
        r"\\.\pipe\freshwarden-ssh-agent-{sanitized}"
    )))
}

/// Attempts to bind `primary` and falls back to `fallback` when `should_fallback` returns `true`.
pub fn resolve_ssh_endpoint_with_probe<T, F>(
    primary: &Path,
    fallback: &Path,
    mut try_bind: F,
    should_fallback: impl Fn(&AgentError) -> bool,
) -> Result<(T, SshEndpointInfo), AgentError>
where
    F: FnMut(&Path) -> Result<T, AgentError>,
{
    match try_bind(primary) {
        Ok(listener) => Ok((
            listener,
            SshEndpointInfo {
                socket_path: primary.to_string_lossy().into_owned(),
                using_fallback: false,
            },
        )),
        Err(err) if should_fallback(&err) => {
            let listener = try_bind(fallback)?;
            Ok((
                listener,
                SshEndpointInfo {
                    socket_path: fallback.to_string_lossy().into_owned(),
                    using_fallback: true,
                },
            ))
        }
        Err(err) => Err(err),
    }
}

#[cfg(windows)]
fn is_pipe_occupied_error(err: &AgentError) -> bool {
    match err {
        AgentError::Io(io_err) => {
            matches!(
                io_err.kind(),
                std::io::ErrorKind::AddrInUse
                    | std::io::ErrorKind::AlreadyExists
                    | std::io::ErrorKind::PermissionDenied
            ) || matches!(io_err.raw_os_error(), Some(5 | 183 | 231))
        }
        AgentError::InsecureEndpoint(_) => true,
        _ => false,
    }
}

/// Binds the SSH agent listener using the exact same user-only permission and peer-check rules
/// as the main `fw-agent` IPC endpoints.
pub fn bind_ssh_endpoint(
    requested: Option<&Path>,
) -> Result<(LocalListener, SshEndpointInfo), AgentError> {
    if let Some(explicit) = requested {
        let listener = transport::bind(explicit)?;
        return Ok((
            listener,
            SshEndpointInfo {
                socket_path: explicit.to_string_lossy().into_owned(),
                using_fallback: false,
            },
        ));
    }

    #[cfg(unix)]
    {
        let primary = default_ssh_socket_path()?;
        let listener = transport::bind(&primary)?;
        Ok((
            listener,
            SshEndpointInfo {
                socket_path: primary.to_string_lossy().into_owned(),
                using_fallback: false,
            },
        ))
    }

    #[cfg(windows)]
    {
        let primary = default_ssh_socket_path()?;
        let fallback = default_ssh_fallback_pipe_path()?;
        resolve_ssh_endpoint_with_probe(
            &primary,
            &fallback,
            transport::bind,
            is_pipe_occupied_error,
        )
    }
}

/// Connects to a local SSH agent endpoint and verifies peer UID/SID identity.
pub async fn connect(path: &Path) -> Result<LocalStream, AgentError> {
    transport::connect(path).await
}
