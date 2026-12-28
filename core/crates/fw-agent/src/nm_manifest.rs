//! Shared browser Native Messaging host manifest generation and installation helpers.
//!
//! Used directly by both `fw-cli` (`fw native-messaging install-manifest`) and `fw-frb`
//! (`nm_host.rs`) without requiring `clap` or spawning a `fw` subprocess from the GUI.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use thiserror::Error;

/// Reverse-DNS Native Messaging host identifier shared across Chromium and Firefox.
pub const NM_HOST_NAME: &str = "com.freshwarden.nm";

/// Standard manifest filename expected by browsers for [`NM_HOST_NAME`].
pub const NM_MANIFEST_FILE: &str = "com.freshwarden.nm.json";

/// Official Chrome Web Store extension ID (also used for Chromium / Brave / Edge Web Store installs).
pub const OFFICIAL_CHROME_EXTENSION_ID: &str = "mklhjhmjolnhbfimjnnicbgejncfgjjk";

/// Official Microsoft Edge Add-ons extension ID.
pub const OFFICIAL_EDGE_EXTENSION_ID: &str = "hcjnikmmbnbbaocapgdkcclhmboccelp";

/// Official Firefox Add-ons (AMO) Gecko extension ID.
pub const OFFICIAL_FIREFOX_EXTENSION_ID: &str = "freshwarden@yswtrue.github.io";

/// Errors returned while validating, inspecting, or installing Native Messaging manifests.
#[derive(Debug, Error)]
pub enum NmManifestError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Target browser family for Native Messaging manifest installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserTarget {
    Chrome,
    Chromium,
    Edge,
    Brave,
    Firefox,
    All,
}

/// A single concrete browser target supported for Native Messaging manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SingleBrowser {
    Chrome,
    Chromium,
    Edge,
    Brave,
    Firefox,
}

impl SingleBrowser {
    /// Canonical list of all supported desktop browsers.
    pub const ALL: &'static [SingleBrowser] = &[
        Self::Chromium,
        Self::Chrome,
        Self::Brave,
        Self::Edge,
        Self::Firefox,
    ];

    /// Parses a case-insensitive single browser name.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "chrome" => Some(Self::Chrome),
            "chromium" => Some(Self::Chromium),
            "edge" => Some(Self::Edge),
            "brave" => Some(Self::Brave),
            "firefox" => Some(Self::Firefox),
            _ => None,
        }
    }

    /// Returns the lowercase canonical browser identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Chromium => "chromium",
            Self::Edge => "edge",
            Self::Brave => "brave",
            Self::Firefox => "firefox",
        }
    }

    /// Returns `true` when this browser uses the Firefox/Gecko manifest format.
    pub fn is_firefox(self) -> bool {
        matches!(self, Self::Firefox)
    }

    /// Returns the primary official store extension ID for this browser.
    pub fn official_extension_id(self) -> &'static str {
        match self {
            Self::Edge => OFFICIAL_EDGE_EXTENSION_ID,
            Self::Firefox => OFFICIAL_FIREFOX_EXTENSION_ID,
            Self::Chrome | Self::Chromium | Self::Brave => OFFICIAL_CHROME_EXTENSION_ID,
        }
    }

    /// Returns all official store extension IDs accepted for this browser.
    ///
    /// Edge accepts both Edge Add-ons and Chrome Web Store installs.
    pub fn official_extension_ids(self) -> &'static [&'static str] {
        match self {
            Self::Edge => &[OFFICIAL_EDGE_EXTENSION_ID, OFFICIAL_CHROME_EXTENSION_ID],
            Self::Firefox => &[OFFICIAL_FIREFOX_EXTENSION_ID],
            Self::Chrome | Self::Chromium | Self::Brave => &[OFFICIAL_CHROME_EXTENSION_ID],
        }
    }

    /// Converts a single browser into the corresponding [`BrowserTarget`].
    pub fn into_target(self) -> BrowserTarget {
        match self {
            Self::Chrome => BrowserTarget::Chrome,
            Self::Chromium => BrowserTarget::Chromium,
            Self::Edge => BrowserTarget::Edge,
            Self::Brave => BrowserTarget::Brave,
            Self::Firefox => BrowserTarget::Firefox,
        }
    }

    /// Returns the OS-standard directory where this browser looks for Native Messaging manifests.
    pub fn default_manifest_dir(self) -> Result<PathBuf, NmManifestError> {
        #[cfg(target_os = "linux")]
        {
            let home = env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| NmManifestError::InvalidInput("HOME is not set".into()))?;
            let config = env::var_os("XDG_CONFIG_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".config"));
            let path = match self {
                Self::Chrome => config.join("google-chrome/NativeMessagingHosts"),
                Self::Chromium => config.join("chromium/NativeMessagingHosts"),
                Self::Edge => config.join("microsoft-edge/NativeMessagingHosts"),
                Self::Brave => config.join("BraveSoftware/Brave-Browser/NativeMessagingHosts"),
                Self::Firefox => home.join(".mozilla/native-messaging-hosts"),
            };
            Ok(path)
        }
        #[cfg(target_os = "macos")]
        {
            let home = env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| NmManifestError::InvalidInput("HOME is not set".into()))?;
            let app_support = home.join("Library/Application Support");
            let path = match self {
                Self::Chrome => app_support.join("Google/Chrome/NativeMessagingHosts"),
                Self::Chromium => app_support.join("Chromium/NativeMessagingHosts"),
                Self::Edge => app_support.join("Microsoft Edge/NativeMessagingHosts"),
                Self::Brave => app_support.join("BraveSoftware/Brave-Browser/NativeMessagingHosts"),
                Self::Firefox => app_support.join("Mozilla/NativeMessagingHosts"),
            };
            Ok(path)
        }
        #[cfg(windows)]
        {
            let local = env::var_os("LOCALAPPDATA")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| NmManifestError::InvalidInput("LOCALAPPDATA is not set".into()))?;
            let roaming = env::var_os("APPDATA")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| local.clone());
            let path = match self {
                Self::Chrome => local.join(r"FreshWarden\NativeMessagingHosts\chrome"),
                Self::Chromium => local.join(r"FreshWarden\NativeMessagingHosts\chromium"),
                Self::Edge => local.join(r"FreshWarden\NativeMessagingHosts\edge"),
                Self::Brave => local.join(r"FreshWarden\NativeMessagingHosts\brave"),
                Self::Firefox => roaming.join(r"FreshWarden\NativeMessagingHosts\firefox"),
            };
            Ok(path)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            Err(NmManifestError::InvalidInput(
                "unsupported OS for default Native Messaging manifest directory; pass --output-dir"
                    .into(),
            ))
        }
    }

    /// Returns the OS-standard manifest file path for this browser.
    pub fn default_manifest_path(self) -> Result<PathBuf, NmManifestError> {
        Ok(self.default_manifest_dir()?.join(NM_MANIFEST_FILE))
    }

    /// Returns the HKCU registry key used on Windows for this browser's Native Messaging host.
    pub fn windows_registry_key(self) -> String {
        let base = match self {
            Self::Chrome => r"HKCU\Software\Google\Chrome\NativeMessagingHosts",
            Self::Chromium => r"HKCU\Software\Chromium\NativeMessagingHosts",
            Self::Edge => r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts",
            Self::Brave => r"HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
            Self::Firefox => r"HKCU\Software\Mozilla\NativeMessagingHosts",
        };
        format!(r"{base}\{NM_HOST_NAME}")
    }
}

fn expand_browsers(target: BrowserTarget) -> &'static [SingleBrowser] {
    match target {
        BrowserTarget::Chrome => &[SingleBrowser::Chrome],
        BrowserTarget::Chromium => &[SingleBrowser::Chromium],
        BrowserTarget::Edge => &[SingleBrowser::Edge],
        BrowserTarget::Brave => &[SingleBrowser::Brave],
        BrowserTarget::Firefox => &[SingleBrowser::Firefox],
        BrowserTarget::All => &[
            SingleBrowser::Chrome,
            SingleBrowser::Chromium,
            SingleBrowser::Edge,
            SingleBrowser::Brave,
            SingleBrowser::Firefox,
        ],
    }
}

const MAX_EXTENSION_ID_LEN: usize = 256;

fn is_valid_chromium_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'a'..=b'p'))
}

fn is_valid_gecko_uuid(id: &str) -> bool {
    let Some(inner) = id.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return false;
    };
    let parts: Vec<&str> = inner.split('-').collect();
    if parts.len() != 5 {
        return false;
    }
    let expected_lens = [8, 4, 4, 4, 12];
    parts
        .iter()
        .zip(expected_lens)
        .all(|(part, len)| part.len() == len && part.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_valid_gecko_email_id(id: &str) -> bool {
    let Some((local, domain)) = id.split_once('@') else {
        return false;
    };
    if domain.contains('@')
        || local.is_empty()
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Validates an extension identifier for the target browser family.
pub fn validate_extension_id(
    browser: SingleBrowser,
    extension_id: &str,
) -> Result<(), NmManifestError> {
    if extension_id.is_empty() {
        return Err(NmManifestError::InvalidInput(
            "`--extension-id` must not be empty".into(),
        ));
    }
    if extension_id.len() > MAX_EXTENSION_ID_LEN {
        return Err(NmManifestError::InvalidInput(format!(
            "`--extension-id` exceeds maximum length ({MAX_EXTENSION_ID_LEN} bytes)"
        )));
    }
    if extension_id == "." || extension_id == ".." || extension_id.contains("..") {
        return Err(NmManifestError::InvalidInput(
            "`--extension-id` must not contain dot segments or `..`".into(),
        ));
    }
    let valid = if browser.is_firefox() {
        is_valid_gecko_uuid(extension_id) || is_valid_gecko_email_id(extension_id)
    } else {
        is_valid_chromium_extension_id(extension_id)
    };
    if !valid {
        let expected = if browser.is_firefox() {
            "a Gecko add-on ID (`name@domain.tld` or `{UUID}`)"
        } else {
            "a 32-character lowercase Chromium extension ID (`a`–`p`)"
        };
        return Err(NmManifestError::InvalidInput(format!(
            "invalid `--extension-id` `{extension_id}` for {}: expected {expected}",
            browser.as_str()
        )));
    }
    Ok(())
}

fn absolutize(path: &Path) -> Result<PathBuf, NmManifestError> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(env::current_dir()?.join(path))
    }
}

fn wrapper_filename() -> &'static str {
    #[cfg(unix)]
    {
        "freshwarden-nm-host.sh"
    }
    #[cfg(windows)]
    {
        "freshwarden-nm-host.cmd"
    }
}

fn render_wrapper_script(fw_exe: &Path) -> Result<String, NmManifestError> {
    let exe_str = fw_exe.to_str().ok_or_else(|| {
        NmManifestError::InvalidInput("current executable path is not valid UTF-8".into())
    })?;
    #[cfg(unix)]
    {
        let escaped = exe_str.replace('\'', "'\\''");
        Ok(format!(
            "#!/bin/sh\nexec '{escaped}' native-messaging \"$@\"\n"
        ))
    }
    #[cfg(windows)]
    {
        if exe_str.contains('"') || exe_str.contains('\r') || exe_str.contains('\n') {
            return Err(NmManifestError::InvalidInput(
                "current executable path contains unsupported characters for .cmd wrapper".into(),
            ));
        }
        let escaped = exe_str.replace('%', "%%");
        Ok(format!(
            "@echo off\r\n\"{escaped}\" native-messaging %*\r\n"
        ))
    }
}

/// Builds the `reg.exe` arguments to write `(Default) = manifest_path` under `registry_key`.
pub fn build_windows_reg_add_args(
    registry_key: &str,
    manifest_path: &Path,
) -> Result<Vec<String>, NmManifestError> {
    if registry_key.trim().is_empty()
        || registry_key.contains('\0')
        || registry_key.contains('\r')
        || registry_key.contains('\n')
    {
        return Err(NmManifestError::InvalidInput(
            "invalid Windows registry key for Native Messaging host".into(),
        ));
    }
    let manifest_str = manifest_path.to_str().ok_or_else(|| {
        NmManifestError::InvalidInput(
            "manifest path is not valid UTF-8 for Windows registry".into(),
        )
    })?;
    if manifest_str.is_empty()
        || manifest_str.contains('\0')
        || manifest_str.contains('\r')
        || manifest_str.contains('\n')
    {
        return Err(NmManifestError::InvalidInput(
            "manifest path contains unsupported characters for Windows registry".into(),
        ));
    }
    Ok(vec![
        "add".to_string(),
        registry_key.to_string(),
        "/ve".to_string(),
        "/t".to_string(),
        "REG_SZ".to_string(),
        "/d".to_string(),
        manifest_str.to_string(),
        "/f".to_string(),
    ])
}

#[cfg(any(windows, test))]
fn register_windows_manifest_with<F>(
    registry_key: &str,
    manifest_path: &Path,
    runner: F,
) -> Result<(), NmManifestError>
where
    F: FnOnce(&[String]) -> Result<(), NmManifestError>,
{
    let args = build_windows_reg_add_args(registry_key, manifest_path)?;
    runner(&args)
}

#[cfg(windows)]
fn register_windows_manifest(
    registry_key: &str,
    manifest_path: &Path,
) -> Result<(), NmManifestError> {
    register_windows_manifest_with(registry_key, manifest_path, |args| {
        let output = std::process::Command::new("reg")
            .args(args)
            .output()
            .map_err(|err| {
                NmManifestError::Io(std::io::Error::new(
                    err.kind(),
                    format!(
                        "failed to execute `reg` to register Native Messaging host `{registry_key}`: {err}"
                    ),
                ))
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let detail = if !stderr.trim().is_empty() {
                stderr.trim()
            } else {
                stdout.trim()
            };
            return Err(NmManifestError::Io(std::io::Error::other(format!(
                "failed to register Windows Native Messaging registry key `{registry_key}` (exit {:?}): {detail}",
                output.status.code()
            ))));
        }
        Ok(())
    })
}

/// Builds the browser-specific Native Messaging manifest JSON object for one or more extension IDs.
pub fn build_manifest_for_ids(
    browser: SingleBrowser,
    wrapper_path: &Path,
    extension_ids: &[&str],
) -> Value {
    let path_str = wrapper_path.to_string_lossy();
    if browser.is_firefox() {
        json!({
            "name": NM_HOST_NAME,
            "description": "FreshWarden Native Messaging Host",
            "path": path_str,
            "type": "stdio",
            "allowed_extensions": extension_ids,
        })
    } else {
        let origins: Vec<String> = extension_ids
            .iter()
            .map(|id| format!("chrome-extension://{id}/"))
            .collect();
        json!({
            "name": NM_HOST_NAME,
            "description": "FreshWarden Native Messaging Host",
            "path": path_str,
            "type": "stdio",
            "allowed_origins": origins,
        })
    }
}

/// Builds the browser-specific Native Messaging manifest JSON object.
pub fn build_manifest(browser: SingleBrowser, wrapper_path: &Path, extension_id: &str) -> Value {
    build_manifest_for_ids(browser, wrapper_path, &[extension_id])
}

#[cfg(any(windows, test))]
fn should_register_windows_manifest(dry_run: bool, output_dir: Option<&Path>) -> bool {
    !dry_run && output_dir.is_none()
}

/// Generates (and unless `dry_run` is set, writes) Native Messaging host manifests and wrapper
/// scripts pointing at `fw_exe`. When `extension_id` is `None` or empty, official FreshWarden
/// store IDs are used automatically (with Edge accepting both Edge Add-ons and Chrome Web Store IDs).
pub fn install_manifests_for_exe_optional(
    fw_exe: &Path,
    target: BrowserTarget,
    extension_id: Option<&str>,
    firefox_extension_id: Option<&str>,
    output_dir: Option<&Path>,
    dry_run: bool,
) -> Result<Value, NmManifestError> {
    let trimmed_ext = extension_id.map(str::trim).filter(|s| !s.is_empty());
    if let Some(explicit_id) = trimmed_ext {
        return install_manifests_for_exe(
            fw_exe,
            target,
            explicit_id,
            firefox_extension_id,
            output_dir,
            dry_run,
        );
    }

    if target != BrowserTarget::All && firefox_extension_id.is_some() {
        return Err(NmManifestError::InvalidInput(
            "`--firefox-extension-id` is only valid with `--browser all`".into(),
        ));
    }

    let browsers = expand_browsers(target);
    let firefox_id = firefox_extension_id
        .map(str::trim)
        .filter(|s| !s.is_empty());
    for &browser in browsers {
        if browser.is_firefox() && target == BrowserTarget::All {
            if let Some(id) = firefox_id {
                validate_extension_id(browser, id)?;
            } else {
                for &id in browser.official_extension_ids() {
                    validate_extension_id(browser, id)?;
                }
            }
        } else {
            for &id in browser.official_extension_ids() {
                validate_extension_id(browser, id)?;
            }
        }
    }

    let wrapper_script = render_wrapper_script(fw_exe)?;
    let mut entries = Vec::with_capacity(browsers.len());

    for &browser in browsers {
        let owned_ff: Vec<&str>;
        let effective_ids: &[&str] = if browser.is_firefox() && target == BrowserTarget::All {
            if let Some(id) = firefox_id {
                owned_ff = vec![id];
                &owned_ff
            } else {
                browser.official_extension_ids()
            }
        } else {
            browser.official_extension_ids()
        };
        let base_dir = match output_dir {
            Some(custom) => {
                let abs = absolutize(custom)?;
                if target == BrowserTarget::All {
                    abs.join(browser.as_str())
                } else {
                    abs
                }
            }
            None => browser.default_manifest_dir()?,
        };
        let wrapper_path = base_dir.join(wrapper_filename());
        let manifest_path = base_dir.join(NM_MANIFEST_FILE);
        let manifest = build_manifest_for_ids(browser, &wrapper_path, effective_ids);

        if !dry_run {
            fs::create_dir_all(&base_dir)?;
            fs::write(&wrapper_path, wrapper_script.as_bytes())?;
            let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
            fs::write(&manifest_path, manifest_bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&wrapper_path, fs::Permissions::from_mode(0o755))?;
                fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o644))?;
            }
            #[cfg(windows)]
            if should_register_windows_manifest(dry_run, output_dir) {
                let reg_key = browser.windows_registry_key();
                register_windows_manifest(&reg_key, &manifest_path)?;
            }
        }

        #[cfg(not(windows))]
        let entry = json!({
            "browser": browser.as_str(),
            "manifest_path": manifest_path.display().to_string(),
            "wrapper_path": wrapper_path.display().to_string(),
            "written": !dry_run,
            "manifest": manifest,
        });
        #[cfg(windows)]
        let entry = json!({
            "browser": browser.as_str(),
            "manifest_path": manifest_path.display().to_string(),
            "wrapper_path": wrapper_path.display().to_string(),
            "written": !dry_run,
            "manifest": manifest,
            "registry_key": browser.windows_registry_key(),
            "registry_written": should_register_windows_manifest(dry_run, output_dir),
        });
        entries.push(entry);
    }

    Ok(json!({
        "host_name": NM_HOST_NAME,
        "dry_run": dry_run,
        "manifests": entries,
    }))
}

/// Generates (and unless `dry_run` is set, writes) Native Messaging host manifests and wrapper
/// scripts pointing at `fw_exe` for the requested browser(s).
///
/// On Windows, HKCU registry keys are only written when `!dry_run && output_dir.is_none()` so
/// staging builds and tests targeting a custom `output_dir` never mutate live registry state.
pub fn install_manifests_for_exe(
    fw_exe: &Path,
    target: BrowserTarget,
    extension_id: &str,
    firefox_extension_id: Option<&str>,
    output_dir: Option<&Path>,
    dry_run: bool,
) -> Result<Value, NmManifestError> {
    if target != BrowserTarget::All && firefox_extension_id.is_some() {
        return Err(NmManifestError::InvalidInput(
            "`--firefox-extension-id` is only valid with `--browser all`".into(),
        ));
    }

    let browsers = expand_browsers(target);
    let extension_id = extension_id.trim();
    let firefox_id = firefox_extension_id.map(str::trim);
    for &browser in browsers {
        let effective_id = if browser.is_firefox() && target == BrowserTarget::All {
            match firefox_id {
                Some(id) => id,
                None => {
                    validate_extension_id(browser, extension_id).map_err(|_| {
                        NmManifestError::InvalidInput(
                            "`--browser all` requires `--firefox-extension-id` when `--extension-id` is not a valid Gecko add-on ID"
                                .into(),
                        )
                    })?;
                    extension_id
                }
            }
        } else {
            extension_id
        };
        validate_extension_id(browser, effective_id)?;
    }

    let wrapper_script = render_wrapper_script(fw_exe)?;
    let mut entries = Vec::with_capacity(browsers.len());

    for &browser in browsers {
        let effective_id = if browser.is_firefox() && target == BrowserTarget::All {
            firefox_id.unwrap_or(extension_id)
        } else {
            extension_id
        };
        let base_dir = match output_dir {
            Some(custom) => {
                let abs = absolutize(custom)?;
                if target == BrowserTarget::All {
                    abs.join(browser.as_str())
                } else {
                    abs
                }
            }
            None => browser.default_manifest_dir()?,
        };
        let wrapper_path = base_dir.join(wrapper_filename());
        let manifest_path = base_dir.join(NM_MANIFEST_FILE);
        let manifest = build_manifest(browser, &wrapper_path, effective_id);

        if !dry_run {
            fs::create_dir_all(&base_dir)?;
            fs::write(&wrapper_path, wrapper_script.as_bytes())?;
            let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
            fs::write(&manifest_path, manifest_bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&wrapper_path, fs::Permissions::from_mode(0o755))?;
                fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o644))?;
            }
            #[cfg(windows)]
            if should_register_windows_manifest(dry_run, output_dir) {
                let reg_key = browser.windows_registry_key();
                register_windows_manifest(&reg_key, &manifest_path)?;
            }
        }

        #[cfg(not(windows))]
        let entry = json!({
            "browser": browser.as_str(),
            "manifest_path": manifest_path.display().to_string(),
            "wrapper_path": wrapper_path.display().to_string(),
            "written": !dry_run,
            "manifest": manifest,
        });
        #[cfg(windows)]
        let entry = json!({
            "browser": browser.as_str(),
            "manifest_path": manifest_path.display().to_string(),
            "wrapper_path": wrapper_path.display().to_string(),
            "written": !dry_run,
            "manifest": manifest,
            "registry_key": browser.windows_registry_key(),
            "registry_written": should_register_windows_manifest(dry_run, output_dir),
        });
        entries.push(entry);
    }

    Ok(json!({
        "host_name": NM_HOST_NAME,
        "dry_run": dry_run,
        "manifests": entries,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_windows_registry_keys_for_all_browsers() {
        assert_eq!(
            SingleBrowser::Chrome.windows_registry_key(),
            r"HKCU\Software\Google\Chrome\NativeMessagingHosts\com.freshwarden.nm"
        );
        assert_eq!(
            SingleBrowser::Chromium.windows_registry_key(),
            r"HKCU\Software\Chromium\NativeMessagingHosts\com.freshwarden.nm"
        );
        assert_eq!(
            SingleBrowser::Edge.windows_registry_key(),
            r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts\com.freshwarden.nm"
        );
        assert_eq!(
            SingleBrowser::Brave.windows_registry_key(),
            r"HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\com.freshwarden.nm"
        );
        assert_eq!(
            SingleBrowser::Firefox.windows_registry_key(),
            r"HKCU\Software\Mozilla\NativeMessagingHosts\com.freshwarden.nm"
        );
    }

    #[test]
    fn test_build_windows_reg_add_args_and_register_helper() {
        let key = SingleBrowser::Chrome.windows_registry_key();
        let manifest = Path::new(
            r"C:\Users\alice\AppData\Local\FreshWarden\NativeMessagingHosts\chrome\com.freshwarden.nm.json",
        );

        let args = build_windows_reg_add_args(&key, manifest).expect("build reg args");
        assert_eq!(
            args,
            vec![
                "add",
                r"HKCU\Software\Google\Chrome\NativeMessagingHosts\com.freshwarden.nm",
                "/ve",
                "/t",
                "REG_SZ",
                "/d",
                r"C:\Users\alice\AppData\Local\FreshWarden\NativeMessagingHosts\chrome\com.freshwarden.nm.json",
                "/f",
            ]
        );

        let mut captured = Vec::new();
        register_windows_manifest_with(&key, manifest, |passed| {
            captured = passed.to_vec();
            Ok(())
        })
        .expect("register helper ok");
        assert_eq!(captured, args);

        let err = register_windows_manifest_with(&key, manifest, |_| {
            Err(NmManifestError::Io(std::io::Error::other("reg failed")))
        })
        .expect_err("runner error must propagate");
        assert!(err.to_string().contains("reg failed"));

        assert!(build_windows_reg_add_args(&key, Path::new("bad\npath.json")).is_err());
        assert!(build_windows_reg_add_args("", manifest).is_err());
    }

    #[test]
    fn test_should_register_windows_manifest_skips_custom_output_dir_and_dry_run() {
        assert!(should_register_windows_manifest(false, None));
        assert!(!should_register_windows_manifest(true, None));
        assert!(!should_register_windows_manifest(
            false,
            Some(Path::new("/tmp/staging"))
        ));
        assert!(!should_register_windows_manifest(
            true,
            Some(Path::new("/tmp/staging"))
        ));
    }

    #[test]
    fn test_official_extension_ids_and_optional_install() {
        assert_eq!(
            SingleBrowser::Chrome.official_extension_id(),
            OFFICIAL_CHROME_EXTENSION_ID
        );
        assert_eq!(
            SingleBrowser::Edge.official_extension_ids(),
            &[OFFICIAL_EDGE_EXTENSION_ID, OFFICIAL_CHROME_EXTENSION_ID]
        );
        assert_eq!(
            SingleBrowser::Firefox.official_extension_ids(),
            &[OFFICIAL_FIREFOX_EXTENSION_ID]
        );

        let fw_exe = Path::new("/Applications/FreshWarden.app/Contents/MacOS/fw");
        let tmp = std::env::temp_dir().join("fw-nm-official-dry-run");

        let single = install_manifests_for_exe_optional(
            fw_exe,
            BrowserTarget::Edge,
            None,
            None,
            Some(&tmp),
            true,
        )
        .expect("edge optional dry-run");
        assert_eq!(
            single["manifests"][0]["manifest"]["allowed_origins"],
            json!([
                format!("chrome-extension://{OFFICIAL_EDGE_EXTENSION_ID}/"),
                format!("chrome-extension://{OFFICIAL_CHROME_EXTENSION_ID}/"),
            ])
        );

        let all = install_manifests_for_exe_optional(
            fw_exe,
            BrowserTarget::All,
            Some("   "),
            None,
            Some(&tmp),
            true,
        )
        .expect("all optional dry-run");
        let manifests = all["manifests"].as_array().expect("manifests array");
        assert_eq!(manifests.len(), 5);
        assert_eq!(
            manifests[0]["manifest"]["allowed_origins"],
            json!([format!(
                "chrome-extension://{OFFICIAL_CHROME_EXTENSION_ID}/"
            )])
        );
        assert_eq!(
            manifests[2]["manifest"]["allowed_origins"],
            json!([
                format!("chrome-extension://{OFFICIAL_EDGE_EXTENSION_ID}/"),
                format!("chrome-extension://{OFFICIAL_CHROME_EXTENSION_ID}/"),
            ])
        );
        assert_eq!(
            manifests[4]["manifest"]["allowed_extensions"],
            json!([OFFICIAL_FIREFOX_EXTENSION_ID])
        );
    }
}
