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

/// Mandatory user-facing warning for Linux `fprintd`/Polkit biometric unlock.
pub const LINUX_SOFTWARE_GATED_NOTICE: &str =
    "Linux fingerprint/Polkit biometric unlock is software-gated and provides lower security \
     assurance than hardware-bound biometrics (Touch ID / Windows Hello). It is disabled by \
     default and requires explicit opt-in.";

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

/// Builds Linux biometric capability metadata from `fprintd` and Polkit availability.
///
/// Always defaults `enabled_by_user` to `false` and marks available backends as
/// [`BiometricAssurance::SoftwareGated`] with [`LINUX_SOFTWARE_GATED_NOTICE`].
pub fn linux_biometric_capability(
    fprintd_available: bool,
    polkit_available: bool,
) -> BiometricCapability {
    if fprintd_available && polkit_available {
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
                "Linux biometric unlock unavailable (requires fprintd and Polkit). {LINUX_SOFTWARE_GATED_NOTICE}"
            )),
        }
    }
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

impl BiometricProvider for SystemBiometricProvider {
    fn probe_capability(&self) -> BiometricCapability {
        #[cfg(target_os = "linux")]
        {
            let has_fprintd = super::command_exists("fprintd-verify");
            let has_polkit = super::command_exists("pkexec");
            linux_biometric_capability(has_fprintd, has_polkit)
        }
        #[cfg(target_os = "macos")]
        {
            let output = std::process::Command::new("/usr/bin/osascript")
                .args([
                    "-l",
                    "JavaScript",
                    "-e",
                    "ObjC.import('LocalAuthentication'); \
                     var ctx = $.LAContext.alloc.init; \
                     ctx.canEvaluatePolicyError($.LAPolicyDeviceOwnerAuthenticationWithBiometrics, null) ? 'true' : 'false';",
                ])
                .stdin(std::process::Stdio::null())
                .output();
            let available = output
                .map(|out| {
                    out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "true"
                })
                .unwrap_or(false);
            macos_biometric_capability(available)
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
            if !super::command_exists("fprintd-verify") || !super::command_exists("pkexec") {
                return Err(FrbError::PlatformUnavailable {
                    message: "Linux biometric unlock requires fprintd-verify and pkexec"
                        .to_string(),
                });
            }
            let output = std::process::Command::new("fprintd-verify")
                .stdin(std::process::Stdio::null())
                .output()
                .map_err(|err| FrbError::PlatformUnavailable {
                    message: format!("failed to run fprintd-verify: {err}"),
                })?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            if output.status.success() && stdout.contains("verify-match") {
                return Ok(true);
            }
            let combined_lower = format!("{stdout}\n{stderr}").to_ascii_lowercase();
            if combined_lower.contains("no devices available")
                || combined_lower.contains("no fingers enrolled")
                || combined_lower.contains("failed to connect")
            {
                return Err(FrbError::PlatformUnavailable {
                    message: "fprintd has no enrolled fingerprint device available".to_string(),
                });
            }
            Ok(false)
        }
        #[cfg(target_os = "macos")]
        {
            let _ = reason;
            Err(FrbError::PlatformUnavailable {
                message: "macOS LocalAuthentication verification requires the native desktop plugin bridge".to_string(),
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
