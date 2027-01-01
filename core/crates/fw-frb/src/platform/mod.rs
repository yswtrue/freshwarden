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
    build_linux_pkcheck_process_arg, classify_linux_pkcheck_output, combine_biometric_capability,
    linux_biometric_capability, macos_biometric_capability, macos_system_biometric_capability,
    parse_linux_proc_stat_start_time, parse_linux_proc_status_uid, resolve_linux_polkit_action,
    validate_linux_polkit_uid, windows_biometric_capability, BiometricAssurance,
    BiometricCapability, BiometricProvider, SystemBiometricProvider, LINUX_POLKIT_ACTION_ID,
    LINUX_POLKIT_FALLBACK_ACTION_ID, LINUX_SOFTWARE_GATED_NOTICE,
    MACOS_NATIVE_BRIDGE_PENDING_NOTICE,
};
pub use clipboard::{
    is_wl_paste_empty_stderr, ClipboardGuard, ClipboardProvider, SystemClipboardProvider,
    DEFAULT_CLIPBOARD_CLEAR_SECS,
};
pub use screenshot::{scan_qr_from_screenshot, ScreenshotProvider, SystemScreenshotProvider};

/// Checks whether an executable named `program` exists on `PATH`.
#[cfg(target_os = "linux")]
pub(crate) fn command_exists(program: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;

    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| {
        let candidate = dir.join(program);
        std::fs::metadata(&candidate)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
    })
}

/// Constructs a `Command` with `CREATE_NO_WINDOW` on Windows to avoid console flash and focus theft.
#[cfg(target_os = "windows")]
pub(crate) fn no_window_command(program: &str) -> std::process::Command {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = std::process::Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}
