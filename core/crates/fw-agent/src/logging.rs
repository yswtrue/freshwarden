use std::collections::VecDeque;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::reload;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Registry};

pub const INFO_FILTER: &str = "fw_api=info,fw_core=info,fw_agent=info,fw_frb=info,warn";
pub const DEBUG_FILTER: &str = "fw_api=debug,fw_core=debug,fw_agent=debug,fw_frb=debug,info";
const MAX_RING_ENTRIES: usize = 500;
const MAX_LOG_FILE_BYTES: u64 = 2 * 1024 * 1024;
const DEBUG_MARKER_FILE: &str = "debug-mode";

struct LogBuffer {
    entries: VecDeque<String>,
    log_file: Option<PathBuf>,
    write_stderr: bool,
}

impl LogBuffer {
    fn push_line(&mut self, line: &str) {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return;
        }
        if self.entries.len() >= MAX_RING_ENTRIES {
            self.entries.pop_front();
        }
        self.entries.push_back(trimmed.to_string());

        if let Some(ref path) = self.log_file {
            append_line_0600(path, trimmed);
        }
        if self.write_stderr {
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "{trimmed}");
        }
    }
}

struct SharedState {
    debug_enabled: AtomicBool,
    buffer: Mutex<LogBuffer>,
    marker_path: Option<PathBuf>,
    reload_handle: Mutex<Option<reload::Handle<EnvFilter, Registry>>>,
}

#[derive(Clone)]
struct RingMakeWriter(Arc<SharedState>);

struct RingWriter {
    state: Arc<SharedState>,
    pending: Vec<u8>,
}

impl<'a> MakeWriter<'a> for RingMakeWriter {
    type Writer = RingWriter;

    fn make_writer(&'a self) -> Self::Writer {
        RingWriter {
            state: Arc::clone(&self.0),
            pending: Vec::new(),
        }
    }
}

impl Write for RingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.pending.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&self.pending).into_owned();
        self.pending.clear();
        if let Ok(mut guard) = self.state.buffer.lock() {
            for line in text.lines() {
                guard.push_line(line);
            }
        }
        Ok(())
    }
}

impl Drop for RingWriter {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

/// Controls `fw-agent` structured tracing level, ring buffer, and optional `0600` log file.
#[derive(Clone)]
pub struct AgentLogController {
    state: Arc<SharedState>,
}

static GLOBAL_LOGGER: OnceLock<AgentLogController> = OnceLock::new();

#[cfg(any(unix, test))]
fn resolve_state_dir_unix(
    xdg_state_home: Option<std::ffi::OsString>,
    xdg_data_home: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
    temp_dir: PathBuf,
) -> PathBuf {
    xdg_state_home
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| xdg_data_home.filter(|v| !v.is_empty()).map(PathBuf::from))
        .or_else(|| {
            home.filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".local/state"))
        })
        .unwrap_or(temp_dir)
        .join("freshwarden")
}

#[cfg(any(windows, test))]
fn resolve_state_dir_windows(
    local_app_data: Option<std::ffi::OsString>,
    temp_dir: PathBuf,
) -> PathBuf {
    local_app_data
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or(temp_dir)
        .join("FreshWarden")
}

/// Resolves the FreshWarden state directory used for non-secret log files and the debug marker.
pub fn default_state_dir() -> PathBuf {
    #[cfg(unix)]
    {
        resolve_state_dir_unix(
            env::var_os("XDG_STATE_HOME"),
            env::var_os("XDG_DATA_HOME"),
            env::var_os("HOME"),
            env::temp_dir(),
        )
    }
    #[cfg(windows)]
    {
        resolve_state_dir_windows(env::var_os("LOCALAPPDATA"), env::temp_dir())
    }
    #[cfg(not(any(unix, windows)))]
    {
        env::temp_dir().join("freshwarden")
    }
}

/// Returns whether debug mode was requested via `FW_DEBUG=1` or the state marker file.
pub fn env_or_marker_debug_enabled() -> bool {
    if matches!(
        env::var("FW_DEBUG").ok().as_deref(),
        Some("1" | "true" | "TRUE" | "yes")
    ) {
        return true;
    }
    default_state_dir().join(DEBUG_MARKER_FILE).exists()
}

/// Appends a single sanitized line to `path` with mode `0600` on Unix and size capping.
pub fn append_line_0600(path: &Path, line: &str) {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        let _ = builder.create(parent);
    }

    let truncate = fs::metadata(path)
        .map(|m| m.len() >= MAX_LOG_FILE_BYTES)
        .unwrap_or(false);

    let mut opts = OpenOptions::new();
    opts.create(true).write(true);
    if truncate {
        opts.truncate(true);
    } else {
        opts.append(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    if let Ok(mut file) = opts.open(path) {
        let _ = writeln!(file, "{line}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
    }
}

impl AgentLogController {
    /// Initializes (once per process) the global `tracing` subscriber backed by a ring buffer
    /// and `$XDG_STATE_HOME/freshwarden/logs/fw-agent.log`.
    pub fn init_global(initial_debug: bool, write_stderr: bool) -> Self {
        if let Some(existing) = GLOBAL_LOGGER.get() {
            if initial_debug {
                existing.set_debug_mode(true);
            }
            return existing.clone();
        }

        let state_dir = default_state_dir();
        let log_file = state_dir.join("logs").join("fw-agent.log");
        let marker_path = state_dir.join(DEBUG_MARKER_FILE);
        let debug_on = initial_debug || env_or_marker_debug_enabled();

        let filter_spec = env::var("FW_LOG")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                if debug_on {
                    DEBUG_FILTER.to_string()
                } else {
                    INFO_FILTER.to_string()
                }
            });
        let env_filter = EnvFilter::try_new(&filter_spec)
            .unwrap_or_else(|_| EnvFilter::new(if debug_on { DEBUG_FILTER } else { INFO_FILTER }));
        let (filter_layer, reload_handle) = reload::Layer::new(env_filter);

        let state = Arc::new(SharedState {
            debug_enabled: AtomicBool::new(debug_on),
            buffer: Mutex::new(LogBuffer {
                entries: VecDeque::with_capacity(MAX_RING_ENTRIES),
                log_file: Some(log_file),
                write_stderr,
            }),
            marker_path: Some(marker_path),
            reload_handle: Mutex::new(Some(reload_handle)),
        });

        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_target(true)
            .with_thread_ids(false)
            .with_writer(RingMakeWriter(Arc::clone(&state)));

        let _ = tracing_subscriber::registry()
            .with(filter_layer)
            .with(fmt_layer)
            .try_init();

        let controller = Self { state };
        if debug_on {
            controller.sync_marker(true);
        }
        let _ = GLOBAL_LOGGER.set(controller.clone());
        controller
    }

    /// Returns a standalone controller safe for unit/IPC tests (does not touch global files).
    pub fn standalone() -> Self {
        static STANDALONE_LOGGER: OnceLock<AgentLogController> = OnceLock::new();
        GLOBAL_LOGGER.get().cloned().unwrap_or_else(|| {
            STANDALONE_LOGGER
                .get_or_init(|| Self {
                    state: Arc::new(SharedState {
                        debug_enabled: AtomicBool::new(false),
                        buffer: Mutex::new(LogBuffer {
                            entries: VecDeque::with_capacity(MAX_RING_ENTRIES),
                            log_file: None,
                            write_stderr: false,
                        }),
                        marker_path: None,
                        reload_handle: Mutex::new(None),
                    }),
                })
                .clone()
        })
    }

    /// Dynamically toggles debug verbosity and updates the `debug-mode` marker file.
    pub fn set_debug_mode(&self, enabled: bool) {
        self.state.debug_enabled.store(enabled, Ordering::SeqCst);
        let spec = if enabled { DEBUG_FILTER } else { INFO_FILTER };
        if let Ok(guard) = self.state.reload_handle.lock() {
            if let Some(ref handle) = *guard {
                if let Ok(new_filter) = EnvFilter::try_new(spec) {
                    let _ = handle.reload(new_filter);
                }
            }
        }
        if let Ok(mut buf) = self.state.buffer.lock() {
            buf.write_stderr = enabled;
            let level = if enabled { "DEBUG" } else { "INFO" };
            buf.push_line(&format!(
                "fw_agent::logging: debug mode set to {enabled} (filter={level})"
            ));
        }
        self.sync_marker(enabled);
    }

    /// Returns whether debug mode is currently enabled.
    pub fn is_debug_mode(&self) -> bool {
        self.state.debug_enabled.load(Ordering::SeqCst)
    }

    /// Returns up to `limit` most recent log lines in chronological order.
    pub fn recent_entries(&self, limit: usize) -> Vec<String> {
        let max_items = limit.clamp(1, MAX_RING_ENTRIES);
        let Ok(buf) = self.state.buffer.lock() else {
            return Vec::new();
        };
        let skip = buf.entries.len().saturating_sub(max_items);
        buf.entries.iter().skip(skip).cloned().collect()
    }

    /// Clears the in-memory log buffer and truncates the on-disk log file (if configured).
    pub fn clear_entries(&self) {
        if let Ok(mut buf) = self.state.buffer.lock() {
            buf.entries.clear();
            if let Some(ref path) = buf.log_file {
                if let Ok(file) = OpenOptions::new().write(true).truncate(true).open(path) {
                    drop(file);
                }
            }
        }
    }

    /// Returns the path of the agent log file, when file logging is active.
    pub fn log_file_path(&self) -> Option<String> {
        self.state.buffer.lock().ok().and_then(|buf| {
            buf.log_file
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
        })
    }

    fn sync_marker(&self, enabled: bool) {
        let Some(ref path) = self.state.marker_path else {
            return;
        };
        if enabled {
            append_line_0600(path, "1");
        } else {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_set_debug_mode_resets_write_stderr() {
        let controller = AgentLogController {
            state: Arc::new(SharedState {
                debug_enabled: AtomicBool::new(false),
                buffer: Mutex::new(LogBuffer {
                    entries: VecDeque::with_capacity(MAX_RING_ENTRIES),
                    log_file: None,
                    write_stderr: false,
                }),
                marker_path: None,
                reload_handle: Mutex::new(None),
            }),
        };

        assert!(!controller.is_debug_mode());
        assert!(!controller.state.buffer.lock().unwrap().write_stderr);

        controller.set_debug_mode(true);
        assert!(controller.is_debug_mode());
        assert!(controller.state.buffer.lock().unwrap().write_stderr);

        controller.set_debug_mode(false);
        assert!(!controller.is_debug_mode());
        assert!(!controller.state.buffer.lock().unwrap().write_stderr);
    }

    #[test]
    fn test_default_state_dir_ignores_empty_env_vars() {
        use std::ffi::OsString;

        let tmp = PathBuf::from("/tmp/fallback");
        assert_eq!(
            resolve_state_dir_unix(
                Some(OsString::from("")),
                Some(OsString::from("/data")),
                Some(OsString::from("/home/alice")),
                tmp.clone(),
            ),
            PathBuf::from("/data/freshwarden")
        );
        assert_eq!(
            resolve_state_dir_unix(
                Some(OsString::from("")),
                Some(OsString::from("")),
                Some(OsString::from("/home/alice")),
                tmp.clone(),
            ),
            PathBuf::from("/home/alice/.local/state/freshwarden")
        );
        assert_eq!(
            resolve_state_dir_unix(
                Some(OsString::from("")),
                Some(OsString::from("")),
                Some(OsString::from("")),
                tmp.clone(),
            ),
            PathBuf::from("/tmp/fallback/freshwarden")
        );
        assert_eq!(
            resolve_state_dir_windows(Some(OsString::from("")), tmp.clone()),
            PathBuf::from("/tmp/fallback/FreshWarden")
        );
        assert_eq!(
            resolve_state_dir_windows(Some(OsString::from(r"C:\Users\alice\AppData\Local")), tmp),
            PathBuf::from(r"C:\Users\alice\AppData\Local").join("FreshWarden")
        );
    }
}
