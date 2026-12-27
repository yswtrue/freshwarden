use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command as ProcessCommand, Stdio};
use std::time::{Duration, Instant};

use clap::Subcommand;
use fw_agent::{AgentClient, AgentError, AgentRequest};
use serde_json::json;

use crate::output::{print_output, OutputKind};
use crate::CliError;

use super::call_agent;

const AUTO_SPAWN_TIMEOUT: Duration = Duration::from_secs(3);
const STOP_WAIT_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Subcommand)]
pub enum AgentSubcommand {
    /// Start the `fw-agent` daemon in the background
    Start {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        server_url: Option<String>,
        #[arg(long)]
        idle_timeout_secs: Option<u64>,
    },
    /// Stop the running `fw-agent` daemon
    Stop,
    /// Report whether `fw-agent` is running
    Status,
}

pub(crate) struct DefaultEndpoints {
    pub(crate) primary: PathBuf,
    pub(crate) nm: PathBuf,
}

pub(crate) fn default_endpoints() -> Result<DefaultEndpoints, CliError> {
    Ok(DefaultEndpoints {
        primary: fw_agent::transport::default_primary_endpoint()?,
        nm: fw_agent::transport::default_nm_endpoint()?,
    })
}

/// Derives distinct custom `--nm` and `--ssh-socket` endpoints paired with a custom `--socket`.
pub fn derive_custom_agent_endpoints(primary: &Path) -> (PathBuf, PathBuf) {
    #[cfg(unix)]
    {
        let parent = primary
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let stem = primary
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("agent");
        (
            parent.join(format!("{stem}-nm.sock")),
            parent.join(format!("{stem}-ssh.sock")),
        )
    }
    #[cfg(windows)]
    {
        let base = primary.to_string_lossy();
        (
            PathBuf::from(format!("{base}-nm")),
            PathBuf::from(format!("{base}-ssh")),
        )
    }
}

pub(super) async fn run_agent_subcommand(
    json_mode: bool,
    debug: bool,
    action: AgentSubcommand,
    primary: &Path,
    custom_socket: bool,
    default_nm: Option<&Path>,
) -> Result<(), CliError> {
    match action {
        AgentSubcommand::Status => {
            let payload = match AgentClient::connect(primary).await {
                Ok(mut client) => match call_agent(&mut client, AgentRequest::Status).await {
                    Ok(status) => json!({
                        "running": true,
                        "endpoint": primary.display().to_string(),
                        "unlocked": status["unlocked"],
                        "protocol_version": status["protocol_version"],
                    }),
                    Err(_) => json!({
                        "running": false,
                        "endpoint": primary.display().to_string(),
                    }),
                },
                Err(_) => json!({
                    "running": false,
                    "endpoint": primary.display().to_string(),
                }),
            };
            print_output(json_mode, OutputKind::AgentStatus, &payload)
        }
        AgentSubcommand::Start {
            db,
            server_url,
            idle_timeout_secs,
        } => {
            if AgentClient::connect(primary).await.is_ok() {
                let payload = json!({
                    "started": false,
                    "already_running": true,
                    "endpoint": primary.display().to_string(),
                });
                return print_output(json_mode, OutputKind::AgentStart, &payload);
            }
            let (custom_nm, custom_ssh) = if custom_socket {
                let (nm_path, ssh_path) = derive_custom_agent_endpoints(primary);
                (Some(nm_path), Some(ssh_path))
            } else {
                (None, None)
            };
            let nm_ref = custom_nm.as_deref().or(default_nm);
            let ssh_ref = custom_ssh.as_deref();
            let pid = spawn_and_wait_agent(
                primary,
                nm_ref,
                ssh_ref,
                db.as_deref(),
                server_url.as_deref(),
                idle_timeout_secs,
                debug,
            )
            .await?;
            let payload = json!({
                "started": true,
                "already_running": false,
                "endpoint": primary.display().to_string(),
                "pid": pid,
            });
            print_output(json_mode, OutputKind::AgentStart, &payload)
        }
        AgentSubcommand::Stop => {
            let mut was_running = false;
            let mut stopped_via_ipc = false;
            if let Ok(mut client) = AgentClient::connect(primary).await {
                was_running = true;
                if call_agent(&mut client, AgentRequest::Shutdown)
                    .await
                    .is_ok()
                {
                    stopped_via_ipc = true;
                } else {
                    let _ = call_agent(&mut client, AgentRequest::Lock).await;
                }
            }

            let stopped = if !was_running {
                // Never signal any PID when the IPC endpoint is not running (stale PID file).
                let _ = fs::remove_file(pid_file_path(primary));
                false
            } else if stopped_via_ipc {
                // IPC shutdown succeeded: wait for the endpoint to close and unlink the PID file
                // without signaling any PID (avoids PID-recycling races).
                wait_for_endpoint_close(primary, STOP_WAIT_TIMEOUT).await;
                let _ = fs::remove_file(pid_file_path(primary));
                true
            } else {
                // Fallback when IPC Shutdown failed on a live endpoint: verify executable is
                // `fw-agent` before signaling the recorded PID.
                stop_agent_by_pid_file(primary).await?
            };

            if was_running && !stopped {
                return Err(CliError::InvalidInput(format!(
                    "fw-agent at {} is running without a managed PID file; stop it manually",
                    primary.display()
                )));
            }
            let payload = json!({
                "stopped": stopped,
                "was_running": was_running,
                "endpoint": primary.display().to_string(),
            });
            print_output(json_mode, OutputKind::AgentStop, &payload)
        }
    }
}

async fn wait_for_endpoint_close(primary: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    let mut delay = Duration::from_millis(15);
    loop {
        if AgentClient::connect(primary).await.is_err() {
            return;
        }
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        tokio::time::sleep(delay.min(deadline - now)).await;
        delay = (delay * 2).min(Duration::from_millis(100));
    }
}

fn pid_file_path(primary: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        primary.with_extension("pid")
    }
    #[cfg(windows)]
    {
        let base = env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(env::temp_dir)
            .join("freshwarden");
        let name = primary
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("agent");
        base.join(format!("{name}.pid"))
    }
}

pub(super) async fn connect_client(
    primary: &Path,
    allow_auto_spawn: bool,
    default_nm: Option<&Path>,
    debug: bool,
) -> Result<AgentClient, CliError> {
    match AgentClient::connect(primary).await {
        Ok(client) => Ok(client),
        Err(err) if allow_auto_spawn && is_unreachable_agent_error(&err) => {
            spawn_and_wait_agent(primary, default_nm, None, None, None, None, debug).await?;
            Ok(AgentClient::connect(primary).await?)
        }
        Err(err) => Err(CliError::Agent(err)),
    }
}

pub(crate) fn is_unreachable_agent_error(err: &AgentError) -> bool {
    match err {
        AgentError::Io(io_err) => matches!(
            io_err.kind(),
            std::io::ErrorKind::NotFound
                | std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::ConnectionReset
        ),
        _ => false,
    }
}

fn find_agent_binary() -> PathBuf {
    if let Some(explicit) = env::var_os("FW_AGENT_BIN") {
        return PathBuf::from(explicit);
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(format!("fw-agent{}", env::consts::EXE_SUFFIX));
            if sibling.exists() {
                return sibling;
            }
        }
    }
    PathBuf::from(format!("fw-agent{}", env::consts::EXE_SUFFIX))
}

#[allow(clippy::too_many_arguments)]
fn spawn_agent_process(
    primary: &Path,
    nm: Option<&Path>,
    ssh_socket: Option<&Path>,
    db: Option<&Path>,
    server_url: Option<&str>,
    idle_timeout_secs: Option<u64>,
    debug: bool,
) -> Result<Child, CliError> {
    let bin = find_agent_binary();
    let mut cmd = ProcessCommand::new(&bin);
    cmd.arg("--primary").arg(primary);
    if let Some(nm_path) = nm {
        cmd.arg("--nm").arg(nm_path);
    }
    if let Some(ssh_path) = ssh_socket {
        cmd.arg("--ssh-socket").arg(ssh_path);
    }
    if let Some(db_path) = db {
        cmd.arg("--db").arg(db_path);
    }
    if let Some(url) = server_url {
        cmd.arg("--server-url").arg(url);
    }
    if let Some(timeout) = idle_timeout_secs {
        cmd.arg("--idle-timeout-secs").arg(timeout.to_string());
    }
    if debug {
        cmd.arg("--debug");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `setsid` is async-signal-safe and detaches the background daemon from
        // the caller's controlling terminal session.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
    }

    cmd.spawn().map_err(|err| {
        CliError::Io(std::io::Error::new(
            err.kind(),
            format!("failed to spawn fw-agent ({}): {err}", bin.display()),
        ))
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn spawn_and_wait_agent(
    primary: &Path,
    nm: Option<&Path>,
    ssh_socket: Option<&Path>,
    db: Option<&Path>,
    server_url: Option<&str>,
    idle_timeout_secs: Option<u64>,
    debug: bool,
) -> Result<u32, CliError> {
    let mut child = spawn_agent_process(
        primary,
        nm,
        ssh_socket,
        db,
        server_url,
        idle_timeout_secs,
        debug,
    )?;
    let pid = child.id();

    let deadline = Instant::now() + AUTO_SPAWN_TIMEOUT;
    let mut delay = Duration::from_millis(15);

    loop {
        let primary_ready = AgentClient::connect(primary).await.is_ok();
        let nm_ready = match nm {
            Some(nm_path) => AgentClient::connect(nm_path).await.is_ok(),
            None => true,
        };
        if primary_ready && nm_ready {
            // Write the PID file only after our child (or a racing peer) is listening
            // so `fw-agent` has already created the private runtime directory (0700).
            if let Ok(None) = child.try_wait() {
                write_pid_file(primary, pid);
            }
            return Ok(pid);
        }
        if let Ok(Some(status)) = child.try_wait() {
            // Another concurrent fw-agent may have won the bind race.
            let nm_ready = match nm {
                Some(nm_path) => AgentClient::connect(nm_path).await.is_ok(),
                None => true,
            };
            if AgentClient::connect(primary).await.is_ok() && nm_ready {
                return Ok(pid);
            }
            return Err(CliError::Protocol(format!(
                "fw-agent exited early during startup with status {status}"
            )));
        }
        let now = Instant::now();
        if now >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let mut missing = Vec::new();
            if !primary_ready {
                missing.push(format!("primary ({})", primary.display()));
            }
            if let Some(nm_path) = nm {
                if !nm_ready {
                    missing.push(format!("nm ({})", nm_path.display()));
                }
            }
            let detail = if missing.is_empty() {
                primary.display().to_string()
            } else {
                missing.join(", ")
            };
            return Err(CliError::Protocol(format!(
                "timed out waiting for fw-agent to listen at {detail}"
            )));
        }
        tokio::time::sleep(delay.min(deadline - now)).await;
        delay = (delay * 2).min(Duration::from_millis(200));
    }
}

fn write_pid_file(primary: &Path, pid: u32) {
    let path = pid_file_path(primary);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if !parent.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            let _ = builder.create(parent);
        }
    }
    let _ = fs::write(&path, format!("{pid}\n"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
}

pub(super) fn is_fw_agent_exe_name(name: &str) -> bool {
    let trimmed = name.trim();
    let without_deleted = trimmed.strip_suffix(" (deleted)").unwrap_or(trimmed);
    let stem = without_deleted
        .strip_suffix(".exe")
        .or_else(|| without_deleted.strip_suffix(".EXE"))
        .unwrap_or(without_deleted);
    stem == "fw-agent"
}

pub(super) fn is_fw_agent_process(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe")) else {
            return false;
        };
        exe.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_fw_agent_exe_name)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let Ok(output) = ProcessCommand::new("ps")
            .args(["-p", &pid.to_string(), "-o", "comm="])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        else {
            return false;
        };
        if !output.status.success() {
            return false;
        }
        let comm = String::from_utf8_lossy(&output.stdout);
        let comm = comm.trim();
        Path::new(comm)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_fw_agent_exe_name)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
        };

        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return false;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) != 0 };
        unsafe {
            CloseHandle(handle);
        }
        if !ok || len == 0 {
            return false;
        }
        let image_path = String::from_utf16_lossy(&buf[..len as usize]);
        Path::new(&image_path)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_fw_agent_exe_name)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

async fn stop_agent_by_pid_file(primary: &Path) -> Result<bool, CliError> {
    let path = pid_file_path(primary);
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(CliError::Io(err)),
    };
    let pid: u32 = match raw.trim().parse::<u32>().ok().filter(|&p| p > 0) {
        Some(p) => p,
        None => {
            let _ = fs::remove_file(&path);
            return Ok(false);
        }
    };

    if !is_fw_agent_process(pid) {
        let _ = fs::remove_file(&path);
        return Ok(false);
    }

    let terminated = terminate_pid(pid).await?;
    let _ = fs::remove_file(&path);
    Ok(terminated)
}

#[cfg(unix)]
async fn terminate_pid(pid: u32) -> Result<bool, CliError> {
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return Ok(false);
    };
    if raw_pid <= 0 {
        return Ok(false);
    }
    // SAFETY: `raw_pid` is strictly positive, so `kill` targets only that single process.
    let rc = unsafe { libc::kill(raw_pid, libc::SIGTERM) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(false);
        }
        return Err(CliError::Io(err));
    }

    for _ in 0..40 {
        // SAFETY: `kill(pid, 0)` probes whether the process still exists.
        let alive = unsafe { libc::kill(raw_pid, 0) };
        if alive != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Ok(true)
}

#[cfg(windows)]
async fn terminate_pid(pid: u32) -> Result<bool, CliError> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if handle.is_null() {
        return Ok(false);
    }
    let ok = unsafe { TerminateProcess(handle, 0) };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        return Err(CliError::Io(std::io::Error::last_os_error()));
    }
    Ok(true)
}
