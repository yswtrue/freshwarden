//! Interactive screen-region capture adapter and QR decoding bridge.

use zeroize::Zeroizing;

use crate::dto::{FrbError, OtpAuthSpecDto};
use crate::qr::decode_otpauth_qr_png;

/// Captures a user-selected screen region as PNG bytes.
pub trait ScreenshotProvider: Send + Sync {
    /// Captures a screen region and returns raw PNG bytes.
    fn capture_region_png(&self) -> Result<Vec<u8>, FrbError>;
}

/// Captures a screen region via `provider` and decodes an `otpauth://` QR code in-memory.
///
/// Captured PNG bytes are immediately wrapped in [`Zeroizing`] and wiped after decoding.
pub fn scan_qr_from_screenshot(
    provider: &dyn ScreenshotProvider,
) -> Result<OtpAuthSpecDto, FrbError> {
    let png = Zeroizing::new(provider.capture_region_png()?);
    decode_otpauth_qr_png(png.as_slice())
}

/// Default OS-specific [`ScreenshotProvider`].
#[flutter_rust_bridge::frb(opaque)]
#[derive(Debug, Default)]
pub struct SystemScreenshotProvider;

impl ScreenshotProvider for SystemScreenshotProvider {
    fn capture_region_png(&self) -> Result<Vec<u8>, FrbError> {
        #[cfg(target_os = "linux")]
        {
            use crate::qr::MAX_QR_PNG_BYTES;

            let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
            let x11 = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());

            let output = if wayland {
                if !super::command_exists("grim") {
                    return Err(FrbError::PlatformUnavailable {
                        message: "Wayland screen capture requires `grim` (and `slurp` for region selection)".to_string(),
                    });
                }
                if super::command_exists("slurp") {
                    let slurp = std::process::Command::new("slurp")
                        .stdin(std::process::Stdio::null())
                        .output()
                        .map_err(|err| FrbError::PlatformUnavailable {
                            message: format!("failed to run slurp: {err}"),
                        })?;
                    if !slurp.status.success() {
                        return Err(FrbError::PlatformUnavailable {
                            message: "screen capture cancelled or slurp failed".to_string(),
                        });
                    }
                    let geometry = String::from_utf8_lossy(&slurp.stdout).trim().to_string();
                    if geometry.is_empty() {
                        return Err(FrbError::PlatformUnavailable {
                            message: "screen capture cancelled".to_string(),
                        });
                    }
                    std::process::Command::new("grim")
                        .args(["-g", &geometry, "-"])
                        .stdin(std::process::Stdio::null())
                        .output()
                        .map_err(|err| FrbError::PlatformUnavailable {
                            message: format!("failed to run grim: {err}"),
                        })?
                } else {
                    std::process::Command::new("grim")
                        .arg("-")
                        .stdin(std::process::Stdio::null())
                        .output()
                        .map_err(|err| FrbError::PlatformUnavailable {
                            message: format!("failed to run grim: {err}"),
                        })?
                }
            } else if x11 {
                if super::command_exists("maim") {
                    std::process::Command::new("maim")
                        .arg("-s")
                        .stdin(std::process::Stdio::null())
                        .output()
                        .map_err(|err| FrbError::PlatformUnavailable {
                            message: format!("failed to run maim: {err}"),
                        })?
                } else if super::command_exists("import") {
                    std::process::Command::new("import")
                        .arg("png:-")
                        .stdin(std::process::Stdio::null())
                        .output()
                        .map_err(|err| FrbError::PlatformUnavailable {
                            message: format!("failed to run ImageMagick import: {err}"),
                        })?
                } else {
                    return Err(FrbError::PlatformUnavailable {
                        message: "X11 screen capture requires `maim` or ImageMagick `import`"
                            .to_string(),
                    });
                }
            } else {
                return Err(FrbError::PlatformUnavailable {
                    message: "no active Wayland or X11 display session detected".to_string(),
                });
            };

            if !output.status.success() {
                use zeroize::Zeroize;
                let mut stdout = Zeroizing::new(output.stdout);
                stdout.zeroize();
                return Err(FrbError::PlatformUnavailable {
                    message: "screen capture cancelled or failed".to_string(),
                });
            }
            if output.stdout.len() > MAX_QR_PNG_BYTES {
                use zeroize::Zeroize;
                let mut stdout = Zeroizing::new(output.stdout);
                stdout.zeroize();
                return Err(FrbError::InvalidInput {
                    message: format!("captured PNG exceeds maximum {MAX_QR_PNG_BYTES} bytes"),
                });
            }
            Ok(output.stdout)
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::OpenOptionsExt;

            use crate::qr::MAX_QR_PNG_BYTES;
            use ring::rand::{SecureRandom, SystemRandom};

            struct TempFileGuard(std::path::PathBuf);
            impl Drop for TempFileGuard {
                fn drop(&mut self) {
                    let _ = std::fs::remove_file(&self.0);
                }
            }

            let mut nonce = [0u8; 16];
            SystemRandom::new()
                .fill(&mut nonce)
                .map_err(|_| FrbError::Internal {
                    message: "failed to generate temporary screenshot path".to_string(),
                })?;
            let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
            let path = std::env::temp_dir().join(format!("freshwarden-qr-{hex}.png"));
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(|err| FrbError::PlatformUnavailable {
                    message: format!("failed to allocate temporary screenshot file: {err}"),
                })?;
            let _cleanup = TempFileGuard(path.clone());

            let status = std::process::Command::new("/usr/sbin/screencapture")
                .args(["-i", "-t", "png"])
                .arg(&path)
                .stdin(std::process::Stdio::null())
                .status()
                .map_err(|err| FrbError::PlatformUnavailable {
                    message: format!("failed to run screencapture: {err}"),
                })?;
            if !status.success() {
                return Err(FrbError::PlatformUnavailable {
                    message: "screen capture cancelled or failed".to_string(),
                });
            }
            let meta = std::fs::metadata(&path).map_err(|err| FrbError::PlatformUnavailable {
                message: format!("failed to inspect captured screenshot: {err}"),
            })?;
            if meta.len() == 0 {
                return Err(FrbError::PlatformUnavailable {
                    message: "screen capture cancelled".to_string(),
                });
            }
            if meta.len() > MAX_QR_PNG_BYTES as u64 {
                return Err(FrbError::InvalidInput {
                    message: format!("captured PNG exceeds maximum {MAX_QR_PNG_BYTES} bytes"),
                });
            }
            std::fs::read(&path).map_err(|err| FrbError::PlatformUnavailable {
                message: format!("failed to read captured screenshot: {err}"),
            })
        }
        #[cfg(target_os = "windows")]
        {
            Err(FrbError::PlatformUnavailable {
                message: "interactive region screenshot capture on Windows requires the desktop shell capture overlay".to_string(),
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            Err(FrbError::PlatformUnavailable {
                message: "screen capture is not supported on this platform".to_string(),
            })
        }
    }
}
