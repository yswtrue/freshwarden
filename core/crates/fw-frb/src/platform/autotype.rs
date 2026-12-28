//! Cross-platform Auto-Type adapter with explicit Wayland degradation.
//!
//! Secrets are never passed via process command-line arguments (`argv`).

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::dto::FrbError;

/// Structured errors returned by [`AutoTypeProvider::type_sequence`].
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum AutoTypeError {
    /// Wayland session restricts cross-window synthetic input without a configured backend.
    #[error("Auto-Type restricted under Wayland: {0}")]
    WaylandRestricted(String),
    /// OS denied accessibility/input-injection permission.
    #[error("Auto-Type permission denied: {0}")]
    PermissionDenied(String),
    /// Required platform backend or display session is unavailable.
    #[error("Auto-Type unavailable: {0}")]
    Unavailable(String),
}

impl From<AutoTypeError> for FrbError {
    fn from(err: AutoTypeError) -> Self {
        let message = match err {
            AutoTypeError::WaylandRestricted(msg) => format!("WaylandRestricted: {msg}"),
            AutoTypeError::PermissionDenied(msg) => format!("PermissionDenied: {msg}"),
            AutoTypeError::Unavailable(msg) => format!("Unavailable: {msg}"),
        };
        FrbError::PlatformUnavailable { message }
    }
}

/// Non-secret availability report for Auto-Type UI hints (Settings / Quick Access).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoTypeStatus {
    pub available: bool,
    pub session: String,
    pub notice: Option<String>,
}

/// Types credential sequences into the currently focused window.
pub trait AutoTypeProvider: Send + Sync {
    /// Types `username`, presses Tab (when `username` is non-empty), types `password`,
    /// and optionally presses Enter when `submit` is `true`.
    fn type_sequence(
        &self,
        username: &str,
        password: &str,
        submit: bool,
    ) -> Result<(), AutoTypeError>;
}

/// Detected Linux display server session type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinuxSessionType {
    Wayland,
    X11,
    Unknown,
}

/// Selected Linux Auto-Type backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinuxAutoTypeBackend {
    Xdotool,
    Ydotool,
}

/// Classifies a Linux desktop session from display environment variables.
///
/// `WAYLAND_DISPLAY` (or `XDG_SESSION_TYPE=wayland`) always takes precedence over `DISPLAY`
/// because XWayland exposes `DISPLAY` even when native Wayland windows block `xdotool`.
pub fn detect_linux_session_type(
    wayland_display: Option<&str>,
    display: Option<&str>,
    xdg_session_type: Option<&str>,
) -> LinuxSessionType {
    let has_wayland = wayland_display.is_some_and(|v| !v.trim().is_empty());
    let has_display = display.is_some_and(|v| !v.trim().is_empty());
    let is_xdg_wayland = xdg_session_type.is_some_and(|v| v.trim().eq_ignore_ascii_case("wayland"));
    let is_xdg_x11 = xdg_session_type.is_some_and(|v| v.trim().eq_ignore_ascii_case("x11"));

    if has_wayland || is_xdg_wayland {
        LinuxSessionType::Wayland
    } else if has_display || is_xdg_x11 {
        LinuxSessionType::X11
    } else {
        LinuxSessionType::Unknown
    }
}

/// Resolves the Linux Auto-Type backend or returns a structured degradation error.
pub fn resolve_linux_autotype_backend(
    session: LinuxSessionType,
    has_xdotool: bool,
    has_ydotool: bool,
    has_ydotool_socket: bool,
) -> Result<LinuxAutoTypeBackend, AutoTypeError> {
    match session {
        LinuxSessionType::Wayland => {
            if has_ydotool && has_ydotool_socket {
                Ok(LinuxAutoTypeBackend::Ydotool)
            } else {
                Err(AutoTypeError::WaylandRestricted(
                    "Wayland compositor blocks cross-window synthetic input without an active \
                     ydotool daemon or desktop portal. Use copy-to-clipboard instead."
                        .to_string(),
                ))
            }
        }
        LinuxSessionType::X11 => {
            if has_xdotool {
                Ok(LinuxAutoTypeBackend::Xdotool)
            } else {
                Err(AutoTypeError::Unavailable(
                    "X11 Auto-Type requires `xdotool` to be installed.".to_string(),
                ))
            }
        }
        LinuxSessionType::Unknown => Err(AutoTypeError::Unavailable(
            "no active Wayland or X11 display session detected".to_string(),
        )),
    }
}

/// Linux Auto-Type provider with injectable session environment for deterministic testing.
#[derive(Debug, Clone)]
pub struct LinuxAutoTypeProvider {
    wayland_display: Option<String>,
    display: Option<String>,
    xdg_session_type: Option<String>,
    has_xdotool: bool,
    has_ydotool: bool,
    has_ydotool_socket: bool,
}

impl LinuxAutoTypeProvider {
    /// Creates a provider with explicitly injected session metadata (used in tests).
    pub fn with_env(
        wayland_display: Option<String>,
        display: Option<String>,
        xdg_session_type: Option<String>,
        has_xdotool: bool,
        has_ydotool: bool,
        has_ydotool_socket: bool,
    ) -> Self {
        Self {
            wayland_display,
            display,
            xdg_session_type,
            has_xdotool,
            has_ydotool,
            has_ydotool_socket,
        }
    }

    /// Probes the live Linux session environment.
    #[cfg(target_os = "linux")]
    pub fn from_env() -> Self {
        let has_ydotool_socket = std::env::var_os("YDOTOOL_SOCKET")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .into_iter()
            .chain(
                std::env::var_os("XDG_RUNTIME_DIR")
                    .filter(|v| !v.is_empty())
                    .map(|d| std::path::PathBuf::from(d).join(".ydotool_socket")),
            )
            .chain(std::iter::once(std::path::PathBuf::from(
                "/tmp/.ydotool_socket",
            )))
            .any(|path| path.exists());

        Self {
            wayland_display: std::env::var("WAYLAND_DISPLAY").ok(),
            display: std::env::var("DISPLAY").ok(),
            xdg_session_type: std::env::var("XDG_SESSION_TYPE").ok(),
            has_xdotool: super::command_exists("xdotool"),
            has_ydotool: super::command_exists("ydotool"),
            has_ydotool_socket,
        }
    }

    /// Returns the detected session type.
    pub fn session_type(&self) -> LinuxSessionType {
        detect_linux_session_type(
            self.wayland_display.as_deref(),
            self.display.as_deref(),
            self.xdg_session_type.as_deref(),
        )
    }

    /// Resolves the active backend or returns a structured [`AutoTypeError`].
    pub fn resolve_backend(&self) -> Result<LinuxAutoTypeBackend, AutoTypeError> {
        resolve_linux_autotype_backend(
            self.session_type(),
            self.has_xdotool,
            self.has_ydotool,
            self.has_ydotool_socket,
        )
    }

    /// Builds a non-secret [`AutoTypeStatus`] summary for UI display.
    pub fn status(&self) -> AutoTypeStatus {
        let session = match self.session_type() {
            LinuxSessionType::Wayland => "wayland",
            LinuxSessionType::X11 => "x11",
            LinuxSessionType::Unknown => "unknown",
        };
        match self.resolve_backend() {
            Ok(_) => AutoTypeStatus {
                available: true,
                session: session.to_string(),
                notice: None,
            },
            Err(err) => AutoTypeStatus {
                available: false,
                session: session.to_string(),
                notice: Some(err.to_string()),
            },
        }
    }
}

impl AutoTypeProvider for LinuxAutoTypeProvider {
    fn type_sequence(
        &self,
        username: &str,
        password: &str,
        submit: bool,
    ) -> Result<(), AutoTypeError> {
        let backend = self.resolve_backend()?;
        #[cfg(target_os = "linux")]
        {
            match backend {
                LinuxAutoTypeBackend::Xdotool => run_xdotool_sequence(username, password, submit),
                LinuxAutoTypeBackend::Ydotool => run_ydotool_sequence(username, password, submit),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (backend, username, password, submit);
            Err(AutoTypeError::Unavailable(
                "Linux Auto-Type backends are only executable on Linux".to_string(),
            ))
        }
    }
}

/// Default OS-specific [`AutoTypeProvider`].
#[flutter_rust_bridge::frb(opaque)]
#[derive(Debug, Default)]
pub struct SystemAutoTypeProvider;

impl SystemAutoTypeProvider {
    /// Probes Auto-Type availability on the current desktop OS without sending keystrokes.
    pub fn probe_status(&self) -> AutoTypeStatus {
        #[cfg(target_os = "linux")]
        {
            LinuxAutoTypeProvider::from_env().status()
        }
        #[cfg(target_os = "macos")]
        {
            AutoTypeStatus {
                available: true,
                session: "macos".to_string(),
                notice: Some(
                    "Requires macOS Accessibility permission for sending keystrokes.".to_string(),
                ),
            }
        }
        #[cfg(target_os = "windows")]
        {
            AutoTypeStatus {
                available: true,
                session: "windows".to_string(),
                notice: None,
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            AutoTypeStatus {
                available: false,
                session: "unsupported".to_string(),
                notice: Some("Auto-Type is not supported on this platform.".to_string()),
            }
        }
    }
}

impl AutoTypeProvider for SystemAutoTypeProvider {
    fn type_sequence(
        &self,
        username: &str,
        password: &str,
        submit: bool,
    ) -> Result<(), AutoTypeError> {
        #[cfg(target_os = "linux")]
        {
            LinuxAutoTypeProvider::from_env().type_sequence(username, password, submit)
        }
        #[cfg(target_os = "macos")]
        {
            run_macos_osascript_sequence(username, password, submit)
        }
        #[cfg(target_os = "windows")]
        {
            run_windows_sendkeys_sequence(username, password, submit)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = (username, password, submit);
            Err(AutoTypeError::Unavailable(
                "Auto-Type is not supported on this platform".to_string(),
            ))
        }
    }
}

#[cfg(target_os = "linux")]
fn run_xdotool_sequence(username: &str, password: &str, submit: bool) -> Result<(), AutoTypeError> {
    if !username.is_empty() {
        pipe_autotype_stdin(
            "xdotool",
            &["type", "--clearmodifiers", "--delay", "12", "--file", "-"],
            username.as_bytes(),
            false,
        )?;
        run_autotype_key("xdotool", &["key", "--clearmodifiers", "Tab"], false)?;
    }
    if !password.is_empty() {
        pipe_autotype_stdin(
            "xdotool",
            &["type", "--clearmodifiers", "--delay", "12", "--file", "-"],
            password.as_bytes(),
            false,
        )?;
    }
    if submit {
        run_autotype_key("xdotool", &["key", "--clearmodifiers", "Return"], false)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_ydotool_sequence(username: &str, password: &str, submit: bool) -> Result<(), AutoTypeError> {
    if !username.is_empty() {
        pipe_autotype_stdin(
            "ydotool",
            &["type", "--file", "-"],
            username.as_bytes(),
            true,
        )?;
        run_autotype_key("ydotool", &["key", "15:1", "15:0"], true)?;
    }
    if !password.is_empty() {
        pipe_autotype_stdin(
            "ydotool",
            &["type", "--file", "-"],
            password.as_bytes(),
            true,
        )?;
    }
    if submit {
        run_autotype_key("ydotool", &["key", "28:1", "28:0"], true)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn pipe_autotype_stdin(
    program: &str,
    args: &[&str],
    input: &[u8],
    is_wayland: bool,
) -> Result<(), AutoTypeError> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| AutoTypeError::Unavailable(format!("failed to launch {program}: {err}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        let write_res = stdin.write_all(input);
        drop(stdin);
        if let Err(err) = write_res {
            let _ = child.wait();
            return Err(AutoTypeError::Unavailable(format!(
                "failed to write to {program} stdin: {err}"
            )));
        }
    }

    let output = child.wait_with_output().map_err(|err| {
        AutoTypeError::Unavailable(format!("failed waiting for {program}: {err}"))
    })?;
    if !output.status.success() {
        return Err(classify_linux_tool_error(
            program,
            &String::from_utf8_lossy(&output.stderr),
            is_wayland,
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_autotype_key(program: &str, args: &[&str], is_wayland: bool) -> Result<(), AutoTypeError> {
    let output = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output()
        .map_err(|err| AutoTypeError::Unavailable(format!("failed to launch {program}: {err}")))?;
    if !output.status.success() {
        return Err(classify_linux_tool_error(
            program,
            &String::from_utf8_lossy(&output.stderr),
            is_wayland,
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn classify_linux_tool_error(program: &str, stderr: &str, is_wayland: bool) -> AutoTypeError {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("permission") || lower.contains("eacces") || lower.contains("denied") {
        AutoTypeError::PermissionDenied(format!("{program} was denied permission to inject input"))
    } else if is_wayland {
        AutoTypeError::WaylandRestricted(format!(
            "{program} could not inject input under Wayland; use copy-to-clipboard instead"
        ))
    } else {
        AutoTypeError::Unavailable(format!("{program} exited with an error"))
    }
}

/// Escapes arbitrary text into an AppleScript string expression without allowing quote breakout.
#[cfg(any(target_os = "macos", test))]
fn escape_applescript_string(text: &str) -> zeroize::Zeroizing<String> {
    let mut expr = zeroize::Zeroizing::new(String::with_capacity(text.len() + 2));
    expr.push('"');
    for ch in text.chars() {
        match ch {
            '\\' => expr.push_str("\\\\"),
            '"' => expr.push_str("\\\""),
            '\r' => expr.push_str("\" & return & \""),
            '\n' => expr.push_str("\" & linefeed & \""),
            '\t' => expr.push_str("\" & tab & \""),
            c if c.is_control() => {}
            c => expr.push(c),
        }
    }
    expr.push('"');
    expr
}

#[cfg(target_os = "macos")]
fn run_macos_osascript_sequence(
    username: &str,
    password: &str,
    submit: bool,
) -> Result<(), AutoTypeError> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    use zeroize::Zeroizing;

    // Pass the script over stdin so neither username nor password ever appears in argv or env.
    let mut script = Zeroizing::new(String::from("tell application \"System Events\"\n"));
    if !username.is_empty() {
        let user_expr = escape_applescript_string(username);
        script.push_str("  keystroke ");
        script.push_str(user_expr.as_str());
        script.push('\n');
        script.push_str("  key code 48\n"); // Tab
    }
    if !password.is_empty() {
        let pass_expr = escape_applescript_string(password);
        script.push_str("  keystroke ");
        script.push_str(pass_expr.as_str());
        script.push('\n');
    }
    if submit {
        script.push_str("  key code 36\n"); // Return
    }
    script.push_str("end tell\n");

    let mut child = Command::new("/usr/bin/osascript")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| AutoTypeError::Unavailable(format!("failed to launch osascript: {err}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        let write_res = stdin.write_all(script.as_bytes());
        drop(stdin);
        if let Err(err) = write_res {
            let _ = child.wait();
            return Err(AutoTypeError::Unavailable(format!(
                "failed to write script to osascript: {err}"
            )));
        }
    }

    let output = child.wait_with_output().map_err(|err| {
        AutoTypeError::Unavailable(format!("failed waiting for osascript: {err}"))
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
        if stderr.contains("not allowed to send keystrokes")
            || stderr.contains("assistive access")
            || stderr.contains("not authorized to send apple events")
            || stderr.contains("-1743")
            || stderr.contains("-1719")
            || stderr.contains("1002")
        {
            return Err(AutoTypeError::PermissionDenied(
                "grant Accessibility permission in System Settings > Privacy & Security"
                    .to_string(),
            ));
        }
        return Err(AutoTypeError::Unavailable(
            "osascript failed to send keystrokes".to_string(),
        ));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn run_windows_sendkeys_sequence(
    username: &str,
    password: &str,
    submit: bool,
) -> Result<(), AutoTypeError> {
    use std::io::Write;
    use std::process::Stdio;
    use zeroize::Zeroizing;

    // Pass Base64-encoded UTF-8 username/password via stdin lines so secrets never appear in argv
    // or environment variables and arbitrary newlines/metacharacters round-trip safely.
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    let user_b64 = Zeroizing::new(STANDARD.encode(username.as_bytes()));
    let pass_b64 = Zeroizing::new(STANDARD.encode(password.as_bytes()));
    let submit_flag = if submit { "1" } else { "0" };

    let script = "Add-Type -AssemblyName System.Windows.Forms; \
                  function Esc($s) { return ($s -replace '([+^%~(){}\\[\\]])', '{$1}') }; \
                  $ub = [Console]::In.ReadLine(); \
                  $pb = [Console]::In.ReadLine(); \
                  $sub = [Console]::In.ReadLine(); \
                  $u = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($ub)); \
                  $p = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($pb)); \
                  if ($u.Length -gt 0) { [System.Windows.Forms.SendKeys]::SendWait((Esc $u)); [System.Windows.Forms.SendKeys]::SendWait('{TAB}') }; \
                  if ($p.Length -gt 0) { [System.Windows.Forms.SendKeys]::SendWait((Esc $p)) }; \
                  if ($sub -eq '1') { [System.Windows.Forms.SendKeys]::SendWait('{ENTER}') }";

    let mut payload = Zeroizing::new(String::with_capacity(user_b64.len() + pass_b64.len() + 6));
    payload.push_str(user_b64.as_str());
    payload.push('\n');
    payload.push_str(pass_b64.as_str());
    payload.push('\n');
    payload.push_str(submit_flag);
    payload.push('\n');

    let mut child = super::no_window_command("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-STA", "-Command", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            AutoTypeError::Unavailable(format!("failed to launch PowerShell SendKeys: {err}"))
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        let write_res = stdin.write_all(payload.as_bytes());
        drop(stdin);
        if let Err(err) = write_res {
            let _ = child.wait();
            return Err(AutoTypeError::Unavailable(format!(
                "failed to pipe Auto-Type payload: {err}"
            )));
        }
    }

    let output = child.wait_with_output().map_err(|err| {
        AutoTypeError::Unavailable(format!("failed waiting for PowerShell SendKeys: {err}"))
    })?;
    if !output.status.success() {
        return Err(AutoTypeError::Unavailable(
            "Windows SendKeys failed to type credentials".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::escape_applescript_string;

    #[test]
    fn escapes_applescript_quotes_backslashes_and_controls() {
        let escaped = escape_applescript_string("a\"b\\c\nd\te");
        assert_eq!(
            escaped.as_str(),
            "\"a\\\"b\\\\c\" & linefeed & \"d\" & tab & \"e\""
        );
    }
}
