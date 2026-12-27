use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde_json::{json, Value};

use crate::CliError;

/// Reverse-DNS Native Messaging host identifier shared across Chromium and Firefox.
pub const NM_HOST_NAME: &str = "com.freshwarden.nm";

/// Standard manifest filename expected by browsers for [`NM_HOST_NAME`].
pub const NM_MANIFEST_FILE: &str = "com.freshwarden.nm.json";

/// Target browser family for Native Messaging manifest installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BrowserTarget {
    Chrome,
    Chromium,
    Edge,
    Brave,
    Firefox,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SingleBrowser {
    Chrome,
    Chromium,
    Edge,
    Brave,
    Firefox,
}

impl SingleBrowser {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Chromium => "chromium",
            Self::Edge => "edge",
            Self::Brave => "brave",
            Self::Firefox => "firefox",
        }
    }

    pub fn is_firefox(self) -> bool {
        matches!(self, Self::Firefox)
    }

    pub fn default_manifest_dir(self) -> Result<PathBuf, CliError> {
        #[cfg(target_os = "linux")]
        {
            let home = env::var_os("HOME")
                .map(PathBuf::from)
                .ok_or_else(|| CliError::InvalidInput("HOME is not set".into()))?;
            let config = env::var_os("XDG_CONFIG_HOME")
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
                .map(PathBuf::from)
                .ok_or_else(|| CliError::InvalidInput("HOME is not set".into()))?;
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
                .map(PathBuf::from)
                .ok_or_else(|| CliError::InvalidInput("LOCALAPPDATA is not set".into()))?;
            let roaming = env::var_os("APPDATA")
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
            Err(CliError::InvalidInput(
                "unsupported OS for default Native Messaging manifest directory; pass --output-dir"
                    .into(),
            ))
        }
    }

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

pub fn validate_extension_id(browser: SingleBrowser, extension_id: &str) -> Result<(), CliError> {
    if extension_id.is_empty() {
        return Err(CliError::InvalidInput(
            "`--extension-id` must not be empty".into(),
        ));
    }
    if extension_id.len() > MAX_EXTENSION_ID_LEN {
        return Err(CliError::InvalidInput(format!(
            "`--extension-id` exceeds maximum length ({MAX_EXTENSION_ID_LEN} bytes)"
        )));
    }
    if extension_id == "." || extension_id == ".." || extension_id.contains("..") {
        return Err(CliError::InvalidInput(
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
        return Err(CliError::InvalidInput(format!(
            "invalid `--extension-id` `{extension_id}` for {}: expected {expected}",
            browser.as_str()
        )));
    }
    Ok(())
}

fn absolutize(path: &Path) -> Result<PathBuf, CliError> {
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

fn render_wrapper_script(fw_exe: &Path) -> Result<String, CliError> {
    let exe_str = fw_exe.to_str().ok_or_else(|| {
        CliError::InvalidInput("current executable path is not valid UTF-8".into())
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
            return Err(CliError::InvalidInput(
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
) -> Result<Vec<String>, CliError> {
    if registry_key.trim().is_empty()
        || registry_key.contains('\0')
        || registry_key.contains('\r')
        || registry_key.contains('\n')
    {
        return Err(CliError::InvalidInput(
            "invalid Windows registry key for Native Messaging host".into(),
        ));
    }
    let manifest_str = manifest_path.to_str().ok_or_else(|| {
        CliError::InvalidInput("manifest path is not valid UTF-8 for Windows registry".into())
    })?;
    if manifest_str.is_empty()
        || manifest_str.contains('\0')
        || manifest_str.contains('\r')
        || manifest_str.contains('\n')
    {
        return Err(CliError::InvalidInput(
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
) -> Result<(), CliError>
where
    F: FnOnce(&[String]) -> Result<(), CliError>,
{
    let args = build_windows_reg_add_args(registry_key, manifest_path)?;
    runner(&args)
}

#[cfg(windows)]
fn register_windows_manifest(registry_key: &str, manifest_path: &Path) -> Result<(), CliError> {
    register_windows_manifest_with(registry_key, manifest_path, |args| {
        let output = std::process::Command::new("reg")
            .args(args)
            .output()
            .map_err(|err| {
                CliError::Io(std::io::Error::new(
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
            return Err(CliError::Io(std::io::Error::other(format!(
                "failed to register Windows Native Messaging registry key `{registry_key}` (exit {:?}): {detail}",
                output.status.code()
            ))));
        }
        Ok(())
    })
}

/// Builds the browser-specific Native Messaging manifest JSON object.
pub fn build_manifest(browser: SingleBrowser, wrapper_path: &Path, extension_id: &str) -> Value {
    let path_str = wrapper_path.to_string_lossy();
    if browser.is_firefox() {
        json!({
            "name": NM_HOST_NAME,
            "description": "FreshWarden Native Messaging Host",
            "path": path_str,
            "type": "stdio",
            "allowed_extensions": [extension_id],
        })
    } else {
        json!({
            "name": NM_HOST_NAME,
            "description": "FreshWarden Native Messaging Host",
            "path": path_str,
            "type": "stdio",
            "allowed_origins": [format!("chrome-extension://{extension_id}/")],
        })
    }
}

/// Generates (and unless `dry_run` is set, writes) Native Messaging host manifests and wrapper
/// scripts for the requested browser(s).
pub fn install_manifests(
    target: BrowserTarget,
    extension_id: &str,
    firefox_extension_id: Option<&str>,
    output_dir: Option<&Path>,
    dry_run: bool,
) -> Result<Value, CliError> {
    if target != BrowserTarget::All && firefox_extension_id.is_some() {
        return Err(CliError::InvalidInput(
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
                        CliError::InvalidInput(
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

    let fw_exe = env::current_exe()?;
    let wrapper_script = render_wrapper_script(&fw_exe)?;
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
            {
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
            "registry_written": !dry_run,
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
            Err(CliError::Io(std::io::Error::other("reg failed")))
        })
        .expect_err("runner error must propagate");
        assert!(err.to_string().contains("reg failed"));

        assert!(build_windows_reg_add_args(&key, Path::new("bad\npath.json")).is_err());
        assert!(build_windows_reg_add_args("", manifest).is_err());
    }
}
