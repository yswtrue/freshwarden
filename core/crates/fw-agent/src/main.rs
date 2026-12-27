use std::env;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use fw_agent::{AgentConfig, AgentLogController, AgentServer, SshAgentConfig};
use fw_api::{BitwardenApiClient, ServerEndpoints};
use fw_core::{SystemClock, VaultCore};
use fw_crypto::DefaultCryptoEngine;
use fw_storage::{OsSecretStore, VaultStore};
use tokio::sync::Mutex;

const DEFAULT_LOCK_CHECK_INTERVAL_MS: u64 = 1_000;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 900;

struct CliArgs {
    primary_endpoint: PathBuf,
    nm_endpoint: PathBuf,
    ssh_socket: Option<PathBuf>,
    disable_ssh_agent: bool,
    db_path: PathBuf,
    server_url: Option<String>,
    lock_check_interval_ms: u64,
    idle_timeout_secs: u64,
    parent_pid: Option<u32>,
    debug: bool,
}

fn default_db_path() -> PathBuf {
    #[cfg(unix)]
    {
        env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".local/share"))
            })
            .unwrap_or_else(|| PathBuf::from(".freshwarden"))
            .join("freshwarden")
            .join("vault.db")
    }
    #[cfg(windows)]
    {
        env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
            .join("freshwarden")
            .join("vault.db")
    }
}

fn parse_args() -> Result<CliArgs, String> {
    let mut primary_endpoint: Option<PathBuf> = None;
    let mut nm_endpoint: Option<PathBuf> = None;
    let mut db_path = default_db_path();
    let mut ssh_socket = None;
    let mut disable_ssh_agent = false;
    let mut server_url = None;
    let mut lock_check_interval_ms = DEFAULT_LOCK_CHECK_INTERVAL_MS;
    let mut idle_timeout_secs = DEFAULT_IDLE_TIMEOUT_SECS;
    let mut parent_pid = None;
    let mut debug = false;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--primary" => {
                primary_endpoint = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| "--primary requires a path".to_string())?,
                ));
            }
            "--nm" => {
                nm_endpoint = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| "--nm requires a path".to_string())?,
                ));
            }
            "--ssh-socket" => {
                ssh_socket = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| "--ssh-socket requires a path".to_string())?,
                ));
            }
            "--disable-ssh-agent" => {
                disable_ssh_agent = true;
            }
            "--debug" => {
                debug = true;
            }
            "--db" => {
                db_path = PathBuf::from(
                    args.next()
                        .ok_or_else(|| "--db requires a path".to_string())?,
                );
            }
            "--server-url" => {
                server_url = Some(
                    args.next()
                        .ok_or_else(|| "--server-url requires a URL".to_string())?,
                );
            }
            "--lock-check-interval-ms" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--lock-check-interval-ms requires a number".to_string())?;
                lock_check_interval_ms = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --lock-check-interval-ms value: {raw}"))?;
            }
            "--idle-timeout-secs" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--idle-timeout-secs requires a number".to_string())?;
                idle_timeout_secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --idle-timeout-secs value: {raw}"))?;
            }
            "--parent-pid" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--parent-pid requires a PID".to_string())?;
                let parsed = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --parent-pid value: {raw}"))?;
                if parsed == 0 {
                    return Err("--parent-pid must be > 0".to_string());
                }
                parent_pid = Some(parsed);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    if disable_ssh_agent && ssh_socket.is_some() {
        return Err("--ssh-socket cannot be combined with --disable-ssh-agent".to_string());
    }

    let primary_endpoint = match primary_endpoint {
        Some(path) => path,
        None => fw_agent::transport::default_primary_endpoint()
            .map_err(|err| format!("failed to determine default primary endpoint: {err}"))?,
    };
    let nm_endpoint = match nm_endpoint {
        Some(path) => path,
        None => fw_agent::transport::default_nm_endpoint()
            .map_err(|err| format!("failed to determine default NM endpoint: {err}"))?,
    };

    Ok(CliArgs {
        primary_endpoint,
        nm_endpoint,
        ssh_socket,
        disable_ssh_agent,
        db_path,
        server_url,
        lock_check_interval_ms,
        idle_timeout_secs,
        parent_pid,
        debug,
    })
}

async fn wait_for_parent_exit(ppid: u32, cancel: Arc<AtomicBool>) {
    #[cfg(target_os = "linux")]
    {
        let _ = cancel;
        let stat_path = format!("/proc/{ppid}/stat");
        let mut ticker = tokio::time::interval(std::time::Duration::from_millis(500));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let Ok(contents) = std::fs::read_to_string(&stat_path) else {
                return;
            };
            if let Some(rparen) = contents.rfind(')') {
                let state = contents[rparen + 1..].trim_start().chars().next();
                if matches!(state, Some('Z') | Some('X') | None) {
                    return;
                }
            }
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let _ = cancel;
        let Ok(raw_pid) = libc::pid_t::try_from(ppid) else {
            return;
        };
        if raw_pid <= 0 {
            return;
        }
        let mut ticker = tokio::time::interval(std::time::Duration::from_millis(500));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            // SAFETY: `kill(raw_pid, 0)` probes process liveness without delivering a signal.
            let rc = unsafe { libc::kill(raw_pid, 0) };
            let alive =
                rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
            if !alive {
                return;
            }
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
        use windows_sys::Win32::System::Threading::{
            OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
        };

        const POLL_MS: u32 = 500;

        struct WinHandle(HANDLE);
        impl Drop for WinHandle {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    // SAFETY: `self.0` is an owned Win32 handle returned by `OpenProcess`.
                    unsafe {
                        let _ = CloseHandle(self.0);
                    }
                }
            }
        }

        let _ = tokio::task::spawn_blocking(move || {
            // SAFETY: `OpenProcess(PROCESS_SYNCHRONIZE, 0, ppid)` returns a waitable handle or
            // null if the parent process has already exited or cannot be opened.
            let raw = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, ppid) };
            if raw.is_null() {
                return;
            }
            let handle = WinHandle(raw);
            loop {
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                // SAFETY: `handle.0` is a valid non-null process handle with `PROCESS_SYNCHRONIZE`.
                let status = unsafe { WaitForSingleObject(handle.0, POLL_MS) };
                if status == WAIT_OBJECT_0 {
                    return;
                }
                if status != WAIT_TIMEOUT {
                    tracing::warn!(ppid, status, "WaitForSingleObject on parent PID failed");
                    return;
                }
            }
        })
        .await;
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("fw-agent error: {msg}");
            std::process::exit(2);
        }
    };

    let logger = AgentLogController::init_global(args.debug, args.debug);
    tracing::info!(
        primary = %args.primary_endpoint.display(),
        nm = %args.nm_endpoint.display(),
        db = %args.db_path.display(),
        client_version = %fw_api::effective_client_version(),
        parent_pid = ?args.parent_pid,
        debug_mode = logger.is_debug_mode(),
        log_file = ?logger.log_file_path(),
        "fw-agent starting"
    );

    if let Some(parent) = args.db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if !parent.exists() {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            if let Err(err) = builder.create(parent) {
                eprintln!("fw-agent error: failed to create database directory: {err}");
                std::process::exit(1);
            }
        }
    }

    let store = match VaultStore::open(&args.db_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("fw-agent error: failed to open vault store: {err}");
            std::process::exit(1);
        }
    };

    let endpoints = match args.server_url.as_deref() {
        Some(url) => match ServerEndpoints::self_hosted(url, None) {
            Ok(ep) => ep,
            Err(err) => {
                eprintln!("fw-agent error: invalid server URL: {err}");
                std::process::exit(2);
            }
        },
        None => ServerEndpoints::official_us(),
    };

    let api = match BitwardenApiClient::new(
        endpoints,
        "freshwarden-agent".to_string(),
        "FreshWarden".to_string(),
    ) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("fw-agent error: failed to initialize API client: {err}");
            std::process::exit(1);
        }
    };

    let core = Arc::new(Mutex::new(VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        store,
        Arc::new(OsSecretStore::new("freshwarden")),
        api,
        Arc::new(SystemClock),
        args.idle_timeout_secs,
    )));

    let ssh_config = if args.disable_ssh_agent {
        None
    } else {
        Some(SshAgentConfig {
            socket_path: args.ssh_socket,
            ..SshAgentConfig::default()
        })
    };

    let server = match AgentServer::bind_with_ssh(
        AgentConfig {
            primary_endpoint: args.primary_endpoint,
            nm_endpoint: args.nm_endpoint,
            lock_check_interval_ms: args.lock_check_interval_ms,
        },
        ssh_config,
        core,
    ) {
        Ok(s) => Arc::new(s),
        Err(err) => {
            eprintln!("fw-agent error: failed to bind IPC endpoints: {err}");
            std::process::exit(1);
        }
    };

    let shutdown_task = tokio::spawn({
        let server = server.clone();
        async move {
            wait_for_shutdown_signal().await;
            server.shutdown();
        }
    });

    let parent_watch_cancel = Arc::new(AtomicBool::new(false));
    let parent_watch_task = args.parent_pid.map(|ppid| {
        let server = server.clone();
        let cancel = Arc::clone(&parent_watch_cancel);
        tokio::spawn(async move {
            wait_for_parent_exit(ppid, cancel).await;
            server.shutdown();
        })
    });

    if let Err(err) = server.run().await {
        eprintln!("fw-agent error: server exited with error: {err}");
        parent_watch_cancel.store(true, Ordering::SeqCst);
        shutdown_task.abort();
        if let Some(task) = parent_watch_task {
            task.abort();
        }
        std::process::exit(1);
    }
    parent_watch_cancel.store(true, Ordering::SeqCst);
    shutdown_task.abort();
    if let Some(task) = parent_watch_task {
        task.abort();
    }
}
