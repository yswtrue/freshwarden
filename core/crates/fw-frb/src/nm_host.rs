//! Desktop helper for inspecting and installing browser Native Messaging host manifests.

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use fw_agent::nm_manifest::{install_manifests_for_exe, NmManifestError, SingleBrowser};

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::dto::NativeMessagingBrowserStatusDto;
use crate::dto::{FrbError, NativeMessagingStatusDto};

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
        let mut browsers = Vec::with_capacity(SingleBrowser::ALL.len());

        for &browser in SingleBrowser::ALL {
            let manifest_path = browser
                .default_manifest_path()
                .ok()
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
                browser: browser.as_str().to_string(),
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

/// Installs or updates a browser Native Messaging manifest directly via [`fw_agent::nm_manifest`].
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
        let target = SingleBrowser::from_name(&browser_norm).ok_or_else(|| FrbError::InvalidInput {
            message: format!(
                "unsupported browser '{browser_norm}' (expected chromium, chrome, brave, edge, or firefox)"
            ),
        })?;
        let ext_id = extension_id.trim().to_string();
        if ext_id.is_empty() {
            return Err(FrbError::InvalidInput {
                message: "extension ID must not be empty".to_string(),
            });
        }
        let fw_path = locate_fw_binary().ok_or_else(|| FrbError::PlatformUnavailable {
            message: "FreshWarden CLI binary (`fw`) was not found next to the app or in PATH"
                .to_string(),
        })?;

        let fw_path_for_task = fw_path.clone();
        tokio::task::spawn_blocking(move || {
            install_manifests_for_exe(
                &fw_path_for_task,
                target.into_target(),
                &ext_id,
                None,
                None,
                false,
            )
        })
        .await
        .map_err(|err| FrbError::Internal {
            message: format!("native messaging manifest install task failed: {err}"),
        })?
        .map_err(|err| match err {
            NmManifestError::InvalidInput(message) => FrbError::InvalidInput { message },
            NmManifestError::Io(io_err) => FrbError::PlatformUnavailable {
                message: format!("failed to install native messaging manifest: {io_err}"),
            },
            NmManifestError::Json(json_err) => FrbError::Internal {
                message: format!("failed to serialize native messaging manifest: {json_err}"),
            },
        })?;

        tracing::info!(
            browser = %browser_norm,
            fw_path = %fw_path.display(),
            "installed browser native messaging manifest"
        );
        get_native_messaging_status()
    }
}
