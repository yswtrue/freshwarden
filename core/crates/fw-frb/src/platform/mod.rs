//! Desktop OS native adapters for biometrics, SHA-256-guarded clipboard,
//! region screenshot capture, and Auto-Type with Wayland degradation.

pub mod autotype;
pub mod biometrics;
pub mod clipboard;
pub mod screenshot;

pub use autotype::{
    detect_linux_session_type, resolve_linux_autotype_backend, AutoTypeError, AutoTypeProvider,
    AutoTypeStatus, LinuxAutoTypeBackend, LinuxAutoTypeProvider, LinuxSessionType,
    SystemAutoTypeProvider,
};
pub use biometrics::{
    combine_biometric_capability, linux_biometric_capability, macos_biometric_capability,
    windows_biometric_capability, BiometricAssurance, BiometricCapability, BiometricProvider,
    SystemBiometricProvider, LINUX_SOFTWARE_GATED_NOTICE,
};
pub use clipboard::{
    ClipboardGuard, ClipboardProvider, SystemClipboardProvider, DEFAULT_CLIPBOARD_CLEAR_SECS,
};
pub use screenshot::{scan_qr_from_screenshot, ScreenshotProvider, SystemScreenshotProvider};

/// Checks whether an executable named `program` exists on `PATH`.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn command_exists(program: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| {
        let candidate = dir.join(program);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(&candidate)
                .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
                .unwrap_or(false)
        }
        #[cfg(windows)]
        {
            candidate.is_file()
        }
    })
}
