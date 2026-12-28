//! Thin `clap::ValueEnum` wrapper around [`fw_agent::nm_manifest`].

use std::env;
use std::path::Path;

use clap::ValueEnum;
use fw_agent::nm_manifest as shared;
use serde_json::Value;

use crate::CliError;

pub use shared::{
    build_manifest, build_manifest_for_ids, SingleBrowser, NM_HOST_NAME, NM_MANIFEST_FILE,
    OFFICIAL_CHROME_EXTENSION_ID, OFFICIAL_EDGE_EXTENSION_ID, OFFICIAL_FIREFOX_EXTENSION_ID,
};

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

impl From<BrowserTarget> for shared::BrowserTarget {
    fn from(target: BrowserTarget) -> Self {
        match target {
            BrowserTarget::Chrome => Self::Chrome,
            BrowserTarget::Chromium => Self::Chromium,
            BrowserTarget::Edge => Self::Edge,
            BrowserTarget::Brave => Self::Brave,
            BrowserTarget::Firefox => Self::Firefox,
            BrowserTarget::All => Self::All,
        }
    }
}

fn map_nm_err(err: shared::NmManifestError) -> CliError {
    match err {
        shared::NmManifestError::InvalidInput(msg) => CliError::InvalidInput(msg),
        shared::NmManifestError::Io(err) => CliError::Io(err),
        shared::NmManifestError::Json(err) => CliError::Json(err),
    }
}

pub fn validate_extension_id(browser: SingleBrowser, extension_id: &str) -> Result<(), CliError> {
    shared::validate_extension_id(browser, extension_id).map_err(map_nm_err)
}

/// Builds the `reg.exe` arguments to write `(Default) = manifest_path` under `registry_key`.
pub fn build_windows_reg_add_args(
    registry_key: &str,
    manifest_path: &Path,
) -> Result<Vec<String>, CliError> {
    shared::build_windows_reg_add_args(registry_key, manifest_path).map_err(map_nm_err)
}

/// Generates (and unless `dry_run` is set, writes) Native Messaging host manifests and wrapper
/// scripts for the requested browser(s), defaulting to official store IDs when `extension_id` is `None`.
pub fn install_manifests_optional(
    target: BrowserTarget,
    extension_id: Option<&str>,
    firefox_extension_id: Option<&str>,
    output_dir: Option<&Path>,
    dry_run: bool,
) -> Result<Value, CliError> {
    let fw_exe = env::current_exe()?;
    shared::install_manifests_for_exe_optional(
        &fw_exe,
        target.into(),
        extension_id,
        firefox_extension_id,
        output_dir,
        dry_run,
    )
    .map_err(map_nm_err)
}

/// Generates (and unless `dry_run` is set, writes) Native Messaging host manifests and wrapper
/// scripts for the requested browser(s).
#[allow(dead_code)]
pub fn install_manifests(
    target: BrowserTarget,
    extension_id: &str,
    firefox_extension_id: Option<&str>,
    output_dir: Option<&Path>,
    dry_run: bool,
) -> Result<Value, CliError> {
    let fw_exe = env::current_exe()?;
    shared::install_manifests_for_exe(
        &fw_exe,
        target.into(),
        extension_id,
        firefox_extension_id,
        output_dir,
        dry_run,
    )
    .map_err(map_nm_err)
}
