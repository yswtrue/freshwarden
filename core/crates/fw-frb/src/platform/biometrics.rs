//! Platform biometric capability probing and interactive verification adapters.

use serde::{Deserialize, Serialize};

use crate::dto::{BiometricStatusDto, FrbError};

/// Security assurance level of the platform biometric unlock mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BiometricAssurance {
    /// Backed by hardware-enforced OS authentication (Touch ID / Windows Hello).
    HardwareBound,
    /// Software-gated OS authentication (e.g., Linux `fprintd`/Polkit).
    SoftwareGated,
    /// Biometric unlock is unavailable on this device or session.
    Unavailable,
}

/// Combined biometric availability, user opt-in state, assurance level, and notice copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BiometricCapability {
    pub available: bool,
    pub enabled_by_user: bool,
    pub assurance: BiometricAssurance,
    pub notice: Option<String>,
}

/// Mandatory user-facing warning for Linux Polkit/fingerprint system authentication.
pub const LINUX_SOFTWARE_GATED_NOTICE: &str =
    "Linux Polkit/fingerprint system authentication is software-gated and provides lower security \
     assurance than hardware-bound biometrics (Touch ID / Windows Hello). It is disabled by \
     default and requires explicit opt-in.";

/// Preferred Polkit action ID installed by FreshWarden Linux packages (`auth_self`).
pub const LINUX_POLKIT_ACTION_ID: &str = "com.freshwarden.unlock";

/// Built-in fallback Polkit action ID used when FreshWarden's policy file is not registered.
/// Checking this action never executes a privileged command; it only asks Polkit to prompt
/// for authentication of the calling process.
pub const LINUX_POLKIT_FALLBACK_ACTION_ID: &str = "org.freedesktop.policykit.exec";

/// Honest unavailability notice while macOS `LocalAuthentication` native plugin verification is pending.
pub const MACOS_NATIVE_BRIDGE_PENDING_NOTICE: &str =
    "macOS LocalAuthentication native bridge is not yet enabled. Unlock with your master password \
     until M3.";

/// Abstraction over platform biometric capability probing and user verification.
pub trait BiometricProvider: Send + Sync {
    /// Probes the OS biometric backend and returns capability metadata with `enabled_by_user = false`.
    fn probe_capability(&self) -> BiometricCapability;

    /// Combines the OS capability report with `fw-agent`'s persisted opt-in state.
    fn capability_with_status(&self, status: &BiometricStatusDto) -> BiometricCapability {
        combine_biometric_capability(self.probe_capability(), status)
    }

    /// Runs interactive OS biometric verification. Must never succeed without genuine verification.
    fn authenticate(&self, reason: &str) -> Result<bool, FrbError>;
}

/// Builds Linux system authentication capability metadata from Polkit (`pkcheck`) availability.
///
/// Always defaults `enabled_by_user` to `false` and marks available backends as
/// [`BiometricAssurance::SoftwareGated`] with [`LINUX_SOFTWARE_GATED_NOTICE`].
/// `fprintd_available` is retained for signature compatibility; Polkit supports both system
/// password and configured `fprintd` fingerprint prompts without requiring `fprintd-verify`.
pub fn linux_biometric_capability(
    _fprintd_available: bool,
    polkit_available: bool,
) -> BiometricCapability {
    if polkit_available {
        BiometricCapability {
            available: true,
            enabled_by_user: false,
            assurance: BiometricAssurance::SoftwareGated,
            notice: Some(LINUX_SOFTWARE_GATED_NOTICE.to_string()),
        }
    } else {
        BiometricCapability {
            available: false,
            enabled_by_user: false,
            assurance: BiometricAssurance::Unavailable,
            notice: Some(format!(
                "Linux system authentication unavailable (requires Polkit pkcheck). {LINUX_SOFTWARE_GATED_NOTICE}"
            )),
        }
    }
}

/// Selects the preferred `auth_self` Polkit action when registered, else falls back to the
/// built-in `org.freedesktop.policykit.exec` action (packaged builds install
/// `com.freshwarden.unlock`, but AppImage/dev/user-profile runs cannot register system actions).
///
/// Fails closed with [`FrbError::PlatformUnavailable`] when neither action is registered.
pub fn resolve_linux_polkit_action(
    has_custom_action: bool,
    has_fallback_action: bool,
) -> Result<&'static str, FrbError> {
    if has_custom_action {
        Ok(LINUX_POLKIT_ACTION_ID)
    } else if has_fallback_action {
        Ok(LINUX_POLKIT_FALLBACK_ACTION_ID)
    } else {
        Err(FrbError::PlatformUnavailable {
            message: format!(
                "No usable Polkit authentication action is registered (`{LINUX_POLKIT_ACTION_ID}` \
                 or `{LINUX_POLKIT_FALLBACK_ACTION_ID}`)"
            ),
        })
    }
}

/// Rejects Polkit biometric unlock when running as root (`uid == Some(0)`).
pub fn validate_linux_polkit_uid(uid: Option<u32>) -> Result<(), FrbError> {
    if uid == Some(0) {
        return Err(FrbError::PlatformUnavailable {
            message:
                "Linux Polkit system authentication is unavailable when running as root (uid 0)"
                    .to_string(),
        });
    }
    Ok(())
}

/// Parses field 22 (`starttime`) from Linux `/proc/<pid>/stat`, tolerating spaces and
/// parentheses inside the process `comm` field.
pub fn parse_linux_proc_stat_start_time(stat_content: &str) -> Option<u64> {
    let close_paren = stat_content.rfind(')')?;
    let after_comm = stat_content.get(close_paren + 1..)?;
    after_comm.split_ascii_whitespace().nth(19)?.parse().ok()
}

/// Parses the real UID from the `Uid:` line in Linux `/proc/<pid>/status`.
pub fn parse_linux_proc_status_uid(status_content: &str) -> Option<u32> {
    for line in status_content.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_ascii_whitespace().next()?.parse().ok();
        }
    }
    None
}

/// Formats the `--process` argument passed to `pkcheck`.
pub fn build_linux_pkcheck_process_arg(
    pid: u32,
    start_time: Option<u64>,
    uid: Option<u32>,
) -> String {
    match (start_time, uid) {
        (Some(st), Some(u)) => format!("{pid},{st},{u}"),
        _ => pid.to_string(),
    }
}

/// Classifies `pkcheck --allow-user-interaction` outcome into verified, denied/cancelled,
/// or unavailable (missing authentication agent / unreachable `polkitd`).
pub fn classify_linux_pkcheck_output(success: bool, stderr: &str) -> Result<bool, FrbError> {
    if success {
        return Ok(true);
    }
    let lower = stderr.to_ascii_lowercase();
    const UNAVAILABLE_MARKERS: &[&str] = &[
        "no authentication agent",
        "no agent is available",
        "serviceunknown",
        "could not connect",
        "failed to open connection",
        "cannot determine",
        "polkitd",
        "not running",
        "error getting authority",
        "error checking for authorization",
        "is not registered",
    ];
    if UNAVAILABLE_MARKERS.iter().any(|m| lower.contains(m)) {
        let trimmed = stderr.trim();
        let detail = if trimmed.is_empty() {
            "Polkit authentication agent is unavailable".to_string()
        } else {
            format!("Polkit authentication unavailable: {trimmed}")
        };
        return Err(FrbError::PlatformUnavailable { message: detail });
    }
    Ok(false)
}

/// Builds macOS `LocalAuthentication` capability metadata.
pub fn macos_biometric_capability(available: bool) -> BiometricCapability {
    if available {
        BiometricCapability {
            available: true,
            enabled_by_user: false,
            assurance: BiometricAssurance::HardwareBound,
            notice: None,
        }
    } else {
        BiometricCapability {
            available: false,
            enabled_by_user: false,
            assurance: BiometricAssurance::Unavailable,
            notice: Some("Touch ID / LocalAuthentication is unavailable on this Mac.".to_string()),
        }
    }
}

/// Capability returned by [`SystemBiometricProvider`] on macOS until the native
/// `LocalAuthentication` bridge is enabled in M3.
pub fn macos_system_biometric_capability() -> BiometricCapability {
    BiometricCapability {
        available: false,
        enabled_by_user: false,
        assurance: BiometricAssurance::Unavailable,
        notice: Some(MACOS_NATIVE_BRIDGE_PENDING_NOTICE.to_string()),
    }
}

/// Builds Windows Hello capability metadata.
pub fn windows_biometric_capability(available: bool) -> BiometricCapability {
    if available {
        BiometricCapability {
            available: true,
            enabled_by_user: false,
            assurance: BiometricAssurance::HardwareBound,
            notice: None,
        }
    } else {
        BiometricCapability {
            available: false,
            enabled_by_user: false,
            assurance: BiometricAssurance::Unavailable,
            notice: Some("Windows Hello is unavailable on this device.".to_string()),
        }
    }
}

/// Merges OS biometric capability with `fw-agent`'s persisted [`BiometricStatusDto`].
pub fn combine_biometric_capability(
    platform: BiometricCapability,
    status: &BiometricStatusDto,
) -> BiometricCapability {
    let available = platform.available
        && platform.assurance != BiometricAssurance::Unavailable
        && status.available;
    if !available {
        return BiometricCapability {
            available: false,
            enabled_by_user: false,
            assurance: BiometricAssurance::Unavailable,
            notice: platform
                .notice
                .or_else(|| Some("Biometric unlock is unavailable on this device.".to_string())),
        };
    }

    BiometricCapability {
        available: true,
        enabled_by_user: status.enabled_by_user,
        assurance: platform.assurance,
        notice: platform.notice,
    }
}

/// Default OS-specific [`BiometricProvider`].
#[flutter_rust_bridge::frb(opaque)]
#[derive(Debug, Default)]
pub struct SystemBiometricProvider;

#[cfg(target_os = "linux")]
fn has_linux_polkit_action(action_id: &str) -> bool {
    super::command_exists("pkaction")
        && std::process::Command::new("pkaction")
            .args(["--action-id", action_id])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
}

impl BiometricProvider for SystemBiometricProvider {
    fn probe_capability(&self) -> BiometricCapability {
        #[cfg(target_os = "linux")]
        {
            let uid = std::fs::read_to_string("/proc/self/status")
                .ok()
                .as_deref()
                .and_then(parse_linux_proc_status_uid);
            let has_polkit = validate_linux_polkit_uid(uid).is_ok()
                && super::command_exists("pkcheck")
                && (has_linux_polkit_action(LINUX_POLKIT_ACTION_ID)
                    || has_linux_polkit_action(LINUX_POLKIT_FALLBACK_ACTION_ID));
            let has_fprintd = super::command_exists("fprintd-verify");
            linux_biometric_capability(has_fprintd, has_polkit)
        }
        #[cfg(target_os = "macos")]
        {
            macos_system_biometric_capability()
        }
        #[cfg(target_os = "windows")]
        {
            let script = "Add-Type -AssemblyName System.Runtime.WindowsRuntime; \
                          $null = [Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime]; \
                          $op = [Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync(); \
                          $asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]; \
                          $task = $asTask.MakeGenericMethod([Windows.Security.Credentials.UI.UserConsentVerifierAvailability]).Invoke($null, @($op)); \
                          $task.Wait(); \
                          Write-Output $task.Result";
            let output = super::no_window_command("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", script])
                .stdin(std::process::Stdio::null())
                .output();
            let available = output
                .map(|out| {
                    out.status.success()
                        && String::from_utf8_lossy(&out.stdout).trim() == "Available"
                })
                .unwrap_or(false);
            windows_biometric_capability(available)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            BiometricCapability {
                available: false,
                enabled_by_user: false,
                assurance: BiometricAssurance::Unavailable,
                notice: Some("Biometric unlock is not supported on this platform.".to_string()),
            }
        }
    }

    fn authenticate(&self, reason: &str) -> Result<bool, FrbError> {
        #[cfg(target_os = "linux")]
        {
            let _ = reason;
            if !super::command_exists("pkcheck") {
                return Err(FrbError::PlatformUnavailable {
                    message: "Linux system authentication requires Polkit pkcheck".to_string(),
                });
            }
            let stat = std::fs::read_to_string("/proc/self/stat").ok();
            let status = std::fs::read_to_string("/proc/self/status").ok();
            let start_time = stat.as_deref().and_then(parse_linux_proc_stat_start_time);
            let uid = status.as_deref().and_then(parse_linux_proc_status_uid);
            validate_linux_polkit_uid(uid)?;

            let action = resolve_linux_polkit_action(
                has_linux_polkit_action(LINUX_POLKIT_ACTION_ID),
                has_linux_polkit_action(LINUX_POLKIT_FALLBACK_ACTION_ID),
            )?;
            let process_arg = build_linux_pkcheck_process_arg(std::process::id(), start_time, uid);

            // Never pass --enable-internal-agent; fail closed when no desktop Polkit agent exists.
            let output = std::process::Command::new("pkcheck")
                .args([
                    "--action-id",
                    action,
                    "--process",
                    &process_arg,
                    "--allow-user-interaction",
                ])
                .stdin(std::process::Stdio::null())
                .output()
                .map_err(|err| FrbError::PlatformUnavailable {
                    message: format!("failed to run pkcheck: {err}"),
                })?;
            let stderr = String::from_utf8_lossy(&output.stderr);
            classify_linux_pkcheck_output(output.status.success(), &stderr)
        }
        #[cfg(target_os = "macos")]
        {
            let _ = reason;
            Err(FrbError::PlatformUnavailable {
                message: MACOS_NATIVE_BRIDGE_PENDING_NOTICE.to_string(),
            })
        }
        #[cfg(target_os = "windows")]
        {
            let script = "Add-Type -AssemblyName System.Runtime.WindowsRuntime; \
                          $null = [Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime]; \
                          $op = [Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync($env:FW_BIO_REASON); \
                          $asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]; \
                          $task = $asTask.MakeGenericMethod([Windows.Security.Credentials.UI.UserConsentVerificationResult]).Invoke($null, @($op)); \
                          $task.Wait(); \
                          Write-Output $task.Result";
            let output = super::no_window_command("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", script])
                .env("FW_BIO_REASON", reason)
                .stdin(std::process::Stdio::null())
                .output()
                .map_err(|err| FrbError::PlatformUnavailable {
                    message: format!("failed to invoke Windows Hello: {err}"),
                })?;
            if !output.status.success() {
                return Err(FrbError::PlatformUnavailable {
                    message: "Windows Hello verification failed to start".to_string(),
                });
            }
            let result = String::from_utf8_lossy(&output.stdout).trim().to_string();
            match result.as_str() {
                "Verified" => Ok(true),
                "DeviceNotPresent" | "NotConfiguredForUser" | "DisabledByPolicy" | "DeviceBusy" => {
                    Err(FrbError::PlatformUnavailable {
                        message: format!("Windows Hello unavailable: {result}"),
                    })
                }
                _ => Ok(false),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = reason;
            Err(FrbError::PlatformUnavailable {
                message: "Biometric unlock is not supported on this platform.".to_string(),
            })
        }
    }
}
