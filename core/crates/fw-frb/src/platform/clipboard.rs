//! SHA-256-guarded clipboard adapter that never retains plaintext secrets in Rust RAM.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ring::digest::{digest, SHA256};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::dto::FrbError;

/// Default auto-clear timeout for sensitive clipboard entries (30 seconds).
pub const DEFAULT_CLIPBOARD_CLEAR_SECS: u64 = 30;

/// OS clipboard backend abstraction.
///
/// Implementations must never pass sensitive values through process argv.
pub trait ClipboardProvider: Send + Sync {
    /// Copies sensitive plaintext to the OS clipboard.
    fn copy_sensitive(&self, text: &str) -> Result<(), FrbError>;

    /// Reads the current clipboard text wrapped in [`Zeroizing`], or `None` if empty.
    fn get_text(&self) -> Result<Option<Zeroizing<String>>, FrbError>;

    /// Clears the OS clipboard.
    fn clear(&self) -> Result<(), FrbError>;
}

struct GuardState {
    digest: Option<Zeroizing<[u8; 32]>>,
    generation: u64,
}

/// Tracks only the SHA-256 digest and monotonic generation of the last copied secret.
///
/// When clearing on expiry, the clipboard is cleared **only** if both the generation token
/// (when checked by a timer) and the SHA-256 digest of current clipboard content still match,
/// ensuring unrelated content copied afterward by the user is never wiped.
pub struct ClipboardGuard {
    provider: Arc<dyn ClipboardProvider>,
    state: Mutex<GuardState>,
}

impl fmt::Debug for ClipboardGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (has_tracked_secret, generation) = self
            .state
            .lock()
            .map(|s| (s.digest.is_some(), s.generation))
            .unwrap_or((false, 0));
        f.debug_struct("ClipboardGuard")
            .field("has_tracked_secret", &has_tracked_secret)
            .field("generation", &generation)
            .finish()
    }
}

impl ClipboardGuard {
    /// Creates a new guard backed by `provider`.
    pub fn new(provider: Arc<dyn ClipboardProvider>) -> Self {
        Self {
            provider,
            state: Mutex::new(GuardState {
                digest: None,
                generation: 0,
            }),
        }
    }

    /// Returns `true` if a copied secret digest is currently tracked for auto-clear.
    pub fn has_tracked_secret(&self) -> bool {
        self.state
            .lock()
            .map(|s| s.digest.is_some())
            .unwrap_or(false)
    }

    /// Copies `text` to the clipboard and records only its SHA-256 digest.
    pub fn copy_sensitive(&self, text: &str) -> Result<(), FrbError> {
        let _ = self.copy_sensitive_tracked(text)?;
        Ok(())
    }

    /// Copies `text`, records its SHA-256 digest, and spawns a timer task that clears the
    /// clipboard after `ttl` only if the generation and SHA-256 digest still match.
    ///
    /// The spawned task never captures plaintext `text`.
    pub fn copy_sensitive_with_ttl(
        self: &Arc<Self>,
        text: &str,
        ttl: Duration,
    ) -> Result<JoinHandle<Result<bool, FrbError>>, FrbError> {
        let generation = self.copy_sensitive_tracked(text)?;
        let guard = Arc::clone(self);
        Ok(tokio::spawn(async move {
            tokio::time::sleep(ttl).await;
            tokio::task::spawn_blocking(move || guard.clear_if_generation_matches(generation))
                .await
                .map_err(|err| FrbError::Internal {
                    message: format!("clipboard auto-clear task failed: {err}"),
                })?
        }))
    }

    /// Clears the clipboard only if its current SHA-256 digest still matches the last copy.
    pub fn clear_if_unchanged(&self) -> Result<bool, FrbError> {
        self.clear_if_matching(None)
    }

    /// Clears the clipboard only if `generation` is still current and the SHA-256 digest matches.
    pub fn clear_if_generation_matches(&self, generation: u64) -> Result<bool, FrbError> {
        self.clear_if_matching(Some(generation))
    }

    pub(crate) fn copy_sensitive_tracked(&self, text: &str) -> Result<u64, FrbError> {
        let mut state = self.state.lock().map_err(|_| FrbError::Internal {
            message: "clipboard guard lock poisoned".to_string(),
        })?;
        self.provider.copy_sensitive(text)?;
        let next_gen = state.generation.wrapping_add(1);
        state.generation = next_gen;
        state.digest = Some(Zeroizing::new(sha256_digest(text.as_bytes())));
        Ok(next_gen)
    }

    fn clear_if_matching(&self, expected_gen: Option<u64>) -> Result<bool, FrbError> {
        let mut state = self.state.lock().map_err(|_| FrbError::Internal {
            message: "clipboard guard lock poisoned".to_string(),
        })?;
        if let Some(gen) = expected_gen {
            if state.generation != gen {
                return Ok(false);
            }
        }
        let Some(expected_digest) = state.digest.as_ref() else {
            return Ok(false);
        };

        let current = self.provider.get_text()?;
        let Some(current_text) = current else {
            state.digest = None;
            return Ok(false);
        };

        let current_digest = Zeroizing::new(sha256_digest(current_text.as_bytes()));
        drop(current_text);

        if ct_eq_32(expected_digest, &current_digest) {
            self.provider.clear()?;
            state.digest = None;
            Ok(true)
        } else {
            state.digest = None;
            Ok(false)
        }
    }
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn sha256_digest(bytes: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Default OS-specific [`ClipboardProvider`].
#[flutter_rust_bridge::frb(opaque)]
#[derive(Debug, Default)]
pub struct SystemClipboardProvider;

impl ClipboardProvider for SystemClipboardProvider {
    fn copy_sensitive(&self, text: &str) -> Result<(), FrbError> {
        #[cfg(target_os = "linux")]
        {
            if is_env_nonempty("WAYLAND_DISPLAY") && super::command_exists("wl-copy") {
                return pipe_to_command_detached(
                    "wl-copy",
                    &["--type", "text/plain;charset=utf-8"],
                    text.as_bytes(),
                );
            }
            if is_env_nonempty("DISPLAY") && super::command_exists("xclip") {
                return pipe_to_command_detached(
                    "xclip",
                    &["-selection", "clipboard", "-in"],
                    text.as_bytes(),
                );
            }
            if is_env_nonempty("DISPLAY") && super::command_exists("xsel") {
                return pipe_to_command_detached(
                    "xsel",
                    &["--clipboard", "--input"],
                    text.as_bytes(),
                );
            }
            Err(FrbError::PlatformUnavailable {
                message:
                    "no clipboard utility found (install wl-clipboard for Wayland, or xclip/xsel for X11)"
                        .to_string(),
            })
        }
        #[cfg(target_os = "macos")]
        {
            let bytes = text.as_bytes();
            // SAFETY: macos_clipboard.m borrows bytes synchronously during the call.
            let ok = unsafe { fw_macos_clipboard_copy_sensitive(bytes.as_ptr(), bytes.len()) };
            if ok {
                Ok(())
            } else {
                Err(FrbError::PlatformUnavailable {
                    message: "NSPasteboard failed to store sensitive clipboard content".to_string(),
                })
            }
        }
        #[cfg(target_os = "windows")]
        {
            let script = "Add-Type -AssemblyName System.Windows.Forms; \
                          $sr = [System.IO.StreamReader]::new([Console]::OpenStandardInput(), [System.Text.Encoding]::UTF8); \
                          $t = $sr.ReadToEnd(); \
                          if ($t.Length -eq 0) { [System.Windows.Forms.Clipboard]::Clear() } else { Set-Clipboard -Value $t }";
            pipe_to_command_detached(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-STA", "-Command", script],
                text.as_bytes(),
            )
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = text;
            Err(FrbError::PlatformUnavailable {
                message: "clipboard access is not supported on this platform".to_string(),
            })
        }
    }

    fn get_text(&self) -> Result<Option<Zeroizing<String>>, FrbError> {
        #[cfg(target_os = "linux")]
        {
            if is_env_nonempty("WAYLAND_DISPLAY") && super::command_exists("wl-paste") {
                let output = std::process::Command::new("wl-paste")
                    .arg("--no-newline")
                    .stdin(std::process::Stdio::null())
                    .output()
                    .map_err(|err| FrbError::PlatformUnavailable {
                        message: format!("failed to run wl-paste: {err}"),
                    })?;
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if is_wl_paste_empty_stderr(&stderr) {
                        return Ok(None);
                    }
                    return Err(FrbError::PlatformUnavailable {
                        message: "wl-paste failed to read clipboard".to_string(),
                    });
                }
                return bytes_to_optional_zeroizing_string(output.stdout);
            }
            if is_env_nonempty("DISPLAY") && super::command_exists("xclip") {
                let output = std::process::Command::new("xclip")
                    .args(["-selection", "clipboard", "-out"])
                    .stdin(std::process::Stdio::null())
                    .output()
                    .map_err(|err| FrbError::PlatformUnavailable {
                        message: format!("failed to run xclip: {err}"),
                    })?;
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
                    if stderr.contains("target string not available")
                        || stderr.contains("clipboard is empty")
                    {
                        return Ok(None);
                    }
                    return Err(FrbError::PlatformUnavailable {
                        message: "xclip failed to read clipboard".to_string(),
                    });
                }
                return bytes_to_optional_zeroizing_string(output.stdout);
            }
            if is_env_nonempty("DISPLAY") && super::command_exists("xsel") {
                let output = std::process::Command::new("xsel")
                    .args(["--clipboard", "--output"])
                    .stdin(std::process::Stdio::null())
                    .output()
                    .map_err(|err| FrbError::PlatformUnavailable {
                        message: format!("failed to run xsel: {err}"),
                    })?;
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
                    if stderr.contains("nothing is copied")
                        || stderr.contains("clipboard is empty")
                        || stderr.contains("not available")
                    {
                        return Ok(None);
                    }
                    return Err(FrbError::PlatformUnavailable {
                        message: "xsel failed to read clipboard".to_string(),
                    });
                }
                return bytes_to_optional_zeroizing_string(output.stdout);
            }
            Err(FrbError::PlatformUnavailable {
                message:
                    "no clipboard utility found (install wl-clipboard for Wayland, or xclip/xsel for X11)"
                        .to_string(),
            })
        }
        #[cfg(target_os = "macos")]
        {
            let mut out_ptr: *mut u8 = std::ptr::null_mut();
            let mut out_len: usize = 0;
            // SAFETY: macos_clipboard.m writes a malloc-owned buffer or leaves out_len == 0.
            let status = unsafe { fw_macos_clipboard_get_text(&mut out_ptr, &mut out_len) };
            let raw = if status != 0 {
                if !out_ptr.is_null() {
                    // SAFETY: Clean up any buffer unexpectedly returned on error.
                    unsafe { fw_macos_clipboard_free(out_ptr, out_len) };
                }
                return Err(FrbError::PlatformUnavailable {
                    message: "NSPasteboard failed to read clipboard".to_string(),
                });
            } else if out_len == 0 {
                if !out_ptr.is_null() {
                    // SAFETY: Release non-null empty buffer.
                    unsafe { fw_macos_clipboard_free(out_ptr, 0) };
                }
                Vec::new()
            } else if out_ptr.is_null() {
                return Err(FrbError::PlatformUnavailable {
                    message: "NSPasteboard returned NULL pointer with non-zero length".to_string(),
                });
            } else {
                // SAFETY: Copy out bytes, then let macOS free and memset_s the allocation.
                unsafe {
                    let copied = std::slice::from_raw_parts(out_ptr, out_len).to_vec();
                    fw_macos_clipboard_free(out_ptr, out_len);
                    copied
                }
            };
            bytes_to_optional_zeroizing_string(raw)
        }
        #[cfg(target_os = "windows")]
        {
            let script = "$v = Get-Clipboard -Raw; if ($null -ne $v) { $b = [System.Text.Encoding]::UTF8.GetBytes($v); [Console]::OpenStandardOutput().Write($b, 0, $b.Length) }";
            let output = super::no_window_command("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-STA", "-Command", script])
                .stdin(std::process::Stdio::null())
                .output()
                .map_err(|err| FrbError::PlatformUnavailable {
                    message: format!("failed to read Windows clipboard: {err}"),
                })?;
            if !output.status.success() {
                return Err(FrbError::PlatformUnavailable {
                    message: "Get-Clipboard failed to read clipboard".to_string(),
                });
            }
            bytes_to_optional_zeroizing_string(output.stdout)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            Err(FrbError::PlatformUnavailable {
                message: "clipboard access is not supported on this platform".to_string(),
            })
        }
    }

    fn clear(&self) -> Result<(), FrbError> {
        #[cfg(target_os = "linux")]
        {
            if is_env_nonempty("WAYLAND_DISPLAY") && super::command_exists("wl-copy") {
                return run_status_command("wl-copy", &["--clear"]);
            }
            if is_env_nonempty("DISPLAY") && super::command_exists("xclip") {
                return pipe_to_command_detached("xclip", &["-selection", "clipboard", "-in"], &[]);
            }
            if is_env_nonempty("DISPLAY") && super::command_exists("xsel") {
                return run_status_command("xsel", &["--clipboard", "--clear"]);
            }
            Err(FrbError::PlatformUnavailable {
                message:
                    "no clipboard utility found (install wl-clipboard for Wayland, or xclip/xsel for X11)"
                        .to_string(),
            })
        }
        #[cfg(target_os = "macos")]
        {
            // SAFETY: Thread-safe ObjC wrapper around [NSPasteboard generalPasteboard].
            let ok = unsafe { fw_macos_clipboard_clear() };
            if ok {
                Ok(())
            } else {
                Err(FrbError::PlatformUnavailable {
                    message: "NSPasteboard failed to clear clipboard".to_string(),
                })
            }
        }
        #[cfg(target_os = "windows")]
        {
            run_status_command(
                "powershell.exe",
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-STA",
                    "-Command",
                    "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Clipboard]::Clear()",
                ],
            )
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            Err(FrbError::PlatformUnavailable {
                message: "clipboard access is not supported on this platform".to_string(),
            })
        }
    }
}

/// Classifies `wl-paste` stderr indicating an empty or non-text clipboard selection.
pub fn is_wl_paste_empty_stderr(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("nothing is copied")
        || lower.contains("clipboard is empty")
        || lower.contains("no suitable type")
}

#[cfg(target_os = "linux")]
fn is_env_nonempty(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.is_empty())
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn bytes_to_optional_zeroizing_string(raw: Vec<u8>) -> Result<Option<Zeroizing<String>>, FrbError> {
    if raw.is_empty() {
        return Ok(None);
    }
    match String::from_utf8(raw) {
        Ok(text) => Ok(Some(Zeroizing::new(text))),
        Err(err) => {
            use zeroize::Zeroize;
            err.into_bytes().zeroize();
            Err(FrbError::InvalidInput {
                message: "clipboard content is not valid UTF-8".to_string(),
            })
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn new_platform_command(program: &str) -> std::process::Command {
    #[cfg(target_os = "windows")]
    {
        super::no_window_command(program)
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::process::Command::new(program)
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn pipe_to_command_detached(program: &str, args: &[&str], input: &[u8]) -> Result<(), FrbError> {
    use std::io::Write;
    use std::process::Stdio;

    // Keep stdout/stderr attached to /dev/null so daemonizing clipboard tools like wl-copy
    // cannot hang wait() on inherited pipes.
    let mut child = new_platform_command(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| FrbError::PlatformUnavailable {
            message: format!("failed to launch {program}: {err}"),
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        let write_res = stdin.write_all(input);
        drop(stdin);
        if let Err(err) = write_res {
            let _ = child.wait();
            return Err(FrbError::PlatformUnavailable {
                message: format!("failed to write to {program} stdin: {err}"),
            });
        }
    }

    let status = child.wait().map_err(|err| FrbError::PlatformUnavailable {
        message: format!("failed waiting for {program}: {err}"),
    })?;
    if !status.success() {
        return Err(FrbError::PlatformUnavailable {
            message: format!("{program} failed to update clipboard"),
        });
    }
    Ok(())
}

#[cfg(target_os = "macos")]
extern "C" {
    fn fw_macos_clipboard_copy_sensitive(ptr: *const u8, len: usize) -> bool;
    fn fw_macos_clipboard_get_text(out_ptr: *mut *mut u8, out_len: *mut usize) -> i32;
    fn fw_macos_clipboard_free(ptr: *mut u8, len: usize);
    fn fw_macos_clipboard_clear() -> bool;
    #[cfg(test)]
    fn fw_macos_clipboard_test_unique_roundtrip(ptr: *const u8, len: usize) -> bool;
}

#[cfg(all(target_os = "macos", test))]
mod tests {
    use super::fw_macos_clipboard_test_unique_roundtrip;

    #[test]
    fn test_macos_nspasteboard_concealed_markers_and_clear() {
        for sample in ["s3cr3t-ascii-password!", "密码测试-🔐-UTF8", ""] {
            let bytes = sample.as_bytes();
            // SAFETY: sample bytes remain valid for the synchronous call.
            let ok =
                unsafe { fw_macos_clipboard_test_unique_roundtrip(bytes.as_ptr(), bytes.len()) };
            assert!(ok, "unique NSPasteboard roundtrip failed for {sample:?}");
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn run_status_command(program: &str, args: &[&str]) -> Result<(), FrbError> {
    let status = new_platform_command(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|err| FrbError::PlatformUnavailable {
            message: format!("failed to run {program}: {err}"),
        })?;
    if !status.success() {
        return Err(FrbError::PlatformUnavailable {
            message: format!("{program} failed to clear clipboard"),
        });
    }
    Ok(())
}
