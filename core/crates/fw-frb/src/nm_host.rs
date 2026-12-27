//! Desktop helper for inspecting and installing browser Native Messaging host manifests.

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::dto::NativeMessagingBrowserStatusDto;
use crate::dto::{FrbError, NativeMessagingStatusDto};

#[cfg(not(any(target_os = "android", target_os = "ios")))]
const NM_MANIFEST_FILE: &str = "com.freshwarden.nm.json";

#[cfg(not(any(target_os = "android", target_os = "ios")))]
const SUPPORTED_BROWSERS: &[&str] = &["chromium", "chrome", "brave", "edge", "firefox"];

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn locate_fw_binary() -> Option<std::path::PathBuf> {
    let bin_name = if cfg!(windows) { "fw.exe" } else { "fw" };

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(bin_name);
            if sibling.is_file() {
                return Some(sibling);
            }
            #[cfg(debug_assertions)]
            for ancestor in dir.ancestors().take(7) {
                for profile in ["debug", "release"] {
                    let candidate = ancestor.join("target").join(profile).join(bin_name);
                    if candidate.is_file() {
                        return Some(candidate);
                    }
                }
            }
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn manifest_path_for(browser: &str) -> Option<std::path::PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)?;
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        let dir = match browser {
            "chrome" => config.join("google-chrome/NativeMessagingHosts"),
            "chromium" => config.join("chromium/NativeMessagingHosts"),
            "edge" => config.join("microsoft-edge/NativeMessagingHosts"),
            "brave" => config.join("BraveSoftware/Brave-Browser/NativeMessagingHosts"),
            "firefox" => home.join(".mozilla/native-messaging-hosts"),
            _ => return None,
        };
        Some(dir.join(NM_MANIFEST_FILE))
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME").map(std::path::PathBuf::from)?;
        let app_support = home.join("Library/Application Support");
        let dir = match browser {
            "chrome" => app_support.join("Google/Chrome/NativeMessagingHosts"),
            "chromium" => app_support.join("Chromium/NativeMessagingHosts"),
            "edge" => app_support.join("Microsoft Edge/NativeMessagingHosts"),
            "brave" => app_support.join("BraveSoftware/Brave-Browser/NativeMessagingHosts"),
            "firefox" => app_support.join("Mozilla/NativeMessagingHosts"),
            _ => return None,
        };
        Some(dir.join(NM_MANIFEST_FILE))
    }
    #[cfg(windows)]
    {
        let local = std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from)?;
        let roaming = std::env::var_os("APPDATA")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| local.clone());
        let dir = match browser {
            "chrome" => local.join(r"FreshWarden\NativeMessagingHosts\chrome"),
            "chromium" => local.join(r"FreshWarden\NativeMessagingHosts\chromium"),
            "edge" => local.join(r"FreshWarden\NativeMessagingHosts\edge"),
            "brave" => local.join(r"FreshWarden\NativeMessagingHosts\brave"),
            "firefox" => roaming.join(r"FreshWarden\NativeMessagingHosts\firefox"),
            _ => return None,
        };
        Some(dir.join(NM_MANIFEST_FILE))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = browser;
        None
    }
}

/// Inspects installed browser Native Messaging manifests on desktop hosts.
pub fn get_native_messaging_status() -> Result<NativeMessagingStatusDto, FrbError> {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        Err(FrbError::PlatformUnavailable {
            message: "Browser Native Messaging is only available on desktop platforms".to_string(),
        })
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let fw_binary_path = locate_fw_binary().map(|p| p.to_string_lossy().into_owned());
        let mut browsers = Vec::with_capacity(SUPPORTED_BROWSERS.len());

        for &browser in SUPPORTED_BROWSERS {
            let manifest_path = manifest_path_for(browser)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let path = std::path::Path::new(&manifest_path);
            let mut installed = false;
            let mut host_path = None;
            let mut host_executable_exists = false;
            let mut allowed_ids = Vec::new();

            if !manifest_path.is_empty() && path.is_file() {
                if let Ok(raw) = std::fs::read_to_string(path) {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                        installed = true;
                        if let Some(hp) = val.get("path").and_then(serde_json::Value::as_str) {
                            host_path = Some(hp.to_string());
                            host_executable_exists = std::path::Path::new(hp).is_file();
                        }
                        if let Some(origins) = val
                            .get("allowed_origins")
                            .and_then(serde_json::Value::as_array)
                        {
                            for origin in origins {
                                if let Some(s) = origin.as_str() {
                                    allowed_ids.push(s.to_string());
                                }
                            }
                        }
                        if let Some(exts) = val
                            .get("allowed_extensions")
                            .and_then(serde_json::Value::as_array)
                        {
                            for ext in exts {
                                if let Some(s) = ext.as_str() {
                                    allowed_ids.push(s.to_string());
                                }
                            }
                        }
                    }
                }
            }

            browsers.push(NativeMessagingBrowserStatusDto {
                browser: browser.to_string(),
                installed,
                manifest_path,
                host_path,
                host_executable_exists,
                allowed_ids,
            });
        }

        Ok(NativeMessagingStatusDto {
            fw_binary_path,
            browsers,
        })
    }
}

/// Invokes the bundled `fw` binary to install or update a browser Native Messaging manifest.
pub async fn install_native_messaging_manifest(
    browser: String,
    extension_id: String,
) -> Result<NativeMessagingStatusDto, FrbError> {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = (browser, extension_id);
        Err(FrbError::PlatformUnavailable {
            message: "Browser Native Messaging is only available on desktop platforms".to_string(),
        })
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let browser_norm = browser.trim().to_ascii_lowercase();
        if !SUPPORTED_BROWSERS.contains(&browser_norm.as_str()) {
            return Err(FrbError::InvalidInput {
                message: format!(
                    "unsupported browser '{browser_norm}' (expected chromium, chrome, brave, edge, or firefox)"
                ),
            });
        }
        let ext_id = extension_id.trim();
        if ext_id.is_empty() {
            return Err(FrbError::InvalidInput {
                message: "extension ID must not be empty".to_string(),
            });
        }
        let fw_path = locate_fw_binary().ok_or_else(|| FrbError::PlatformUnavailable {
            message: "FreshWarden CLI binary (`fw`) was not found next to the app or in PATH"
                .to_string(),
        })?;

        let output = tokio::process::Command::new(&fw_path)
            .args([
                "--json",
                "native-messaging",
                "install-manifest",
                "--browser",
                &browser_norm,
                "--extension-id",
                ext_id,
            ])
            .output()
            .await
            .map_err(|err| FrbError::PlatformUnavailable {
                message: format!("failed to run {}: {err}", fw_path.display()),
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(FrbError::InvalidInput {
                message: if stderr.is_empty() {
                    format!(
                        "fw native-messaging install-manifest exited with {}",
                        output.status
                    )
                } else {
                    stderr
                },
            });
        }

        tracing::info!(
            browser = %browser_norm,
            fw_path = %fw_path.display(),
            "installed browser native messaging manifest"
        );
        get_native_messaging_status()
    }
}
