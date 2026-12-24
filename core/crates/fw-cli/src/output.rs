use std::io::Write as _;

use serde_json::{json, Value};

use crate::CliError;

/// Selects how human-readable output formats a command's JSON payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputKind {
    Status,
    Login,
    Logout,
    Unlock,
    Lock,
    Sync,
    List,
    Item,
    Delete,
    Restore,
    Totp,
    GeneratePassword,
    AgentStatus,
    AgentStart,
    AgentStop,
    NmManifest,
}

/// Prints a successful command result to stdout in JSON or human-readable format.
pub fn print_output(json_mode: bool, kind: OutputKind, value: &Value) -> Result<(), CliError> {
    let mut stdout = std::io::stdout().lock();
    if json_mode {
        let formatted = serde_json::to_string_pretty(value)?;
        writeln!(stdout, "{formatted}")?;
        return Ok(());
    }

    match kind {
        OutputKind::Status => {
            let unlocked = value["unlocked"].as_bool().unwrap_or(false);
            let version = value["protocol_version"].as_u64().unwrap_or(0);
            let state = if unlocked { "unlocked" } else { "locked" };
            writeln!(stdout, "Vault: {state} (agent protocol v{version})")?;
        }
        OutputKind::Login => {
            let account_id = value["account_id"].as_str().unwrap_or("-");
            if value["unlocked"].as_bool().unwrap_or(false) {
                writeln!(stdout, "Logged in and unlocked account {account_id}.")?;
            } else {
                writeln!(
                    stdout,
                    "Logged in with API key for account {account_id} (vault locked; run `fw unlock {account_id}`)."
                )?;
            }
        }
        OutputKind::Logout => {
            writeln!(stdout, "Logged out.")?;
        }
        OutputKind::Unlock => {
            writeln!(stdout, "Vault unlocked.")?;
        }
        OutputKind::Lock => {
            writeln!(stdout, "Vault locked.")?;
        }
        OutputKind::Sync => {
            writeln!(stdout, "Sync completed.")?;
        }
        OutputKind::List => {
            let items = value.as_array().map(Vec::as_slice).unwrap_or(&[]);
            if items.is_empty() {
                writeln!(stdout, "No items found.")?;
            } else {
                for item in items {
                    let id = item["id"].as_str().unwrap_or("-");
                    let name = item["name"].as_str().unwrap_or("<unnamed>");
                    let subtitle = item["subtitle"].as_str().unwrap_or("");
                    if subtitle.is_empty() {
                        writeln!(stdout, "{id}\t{name}")?;
                    } else {
                        writeln!(stdout, "{id}\t{name}\t({subtitle})")?;
                    }
                }
            }
        }
        OutputKind::Item | OutputKind::Restore => {
            let formatted = serde_json::to_string_pretty(value)?;
            writeln!(stdout, "{formatted}")?;
        }
        OutputKind::Delete => {
            let id = value["id"].as_str().unwrap_or("-");
            if value["deleted"].as_bool().unwrap_or(false) {
                writeln!(stdout, "Permanently deleted item {id}.")?;
            } else {
                writeln!(stdout, "Moved item {id} to trash.")?;
            }
        }
        OutputKind::Totp => {
            let code = value["code"].as_str().unwrap_or("");
            let remaining = value["remaining_secs"].as_u64().unwrap_or(0);
            writeln!(stdout, "{code} (expires in {remaining}s)")?;
        }
        OutputKind::GeneratePassword => {
            let pw = value["password"].as_str().unwrap_or("");
            writeln!(stdout, "{pw}")?;
        }
        OutputKind::AgentStatus => {
            let running = value["running"].as_bool().unwrap_or(false);
            let endpoint = value["endpoint"].as_str().unwrap_or("-");
            if running {
                let unlocked = value["unlocked"].as_bool().unwrap_or(false);
                let state = if unlocked { "unlocked" } else { "locked" };
                writeln!(stdout, "fw-agent is running on {endpoint} ({state}).")?;
            } else {
                writeln!(stdout, "fw-agent is not running on {endpoint}.")?;
            }
        }
        OutputKind::AgentStart => {
            let endpoint = value["endpoint"].as_str().unwrap_or("-");
            if value["already_running"].as_bool().unwrap_or(false) {
                writeln!(stdout, "fw-agent is already running on {endpoint}.")?;
            } else {
                writeln!(stdout, "fw-agent started on {endpoint}.")?;
            }
        }
        OutputKind::AgentStop => {
            let endpoint = value["endpoint"].as_str().unwrap_or("-");
            if value["stopped"].as_bool().unwrap_or(false) {
                writeln!(stdout, "fw-agent stopped ({endpoint}).")?;
            } else {
                writeln!(stdout, "fw-agent is not running ({endpoint}).")?;
            }
        }
        OutputKind::NmManifest => {
            let dry_run = value["dry_run"].as_bool().unwrap_or(false);
            let manifests = value["manifests"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            for entry in manifests {
                let browser = entry["browser"].as_str().unwrap_or("-");
                let path = entry["manifest_path"].as_str().unwrap_or("-");
                if dry_run {
                    writeln!(stdout, "[dry-run] {browser}: {path}")?;
                } else {
                    writeln!(stdout, "Installed {browser} manifest: {path}")?;
                }
            }
        }
    }

    Ok(())
}

/// Prints a command error to stderr in JSON or human-readable format.
pub fn print_error(json_mode: bool, err: &CliError) {
    let mut stderr = std::io::stderr().lock();
    if json_mode {
        let payload = json!({
            "ok": false,
            "error": {
                "code": err.code(),
                "message": err.to_string(),
            }
        });
        let _ = writeln!(stderr, "{payload}");
    } else {
        let _ = writeln!(stderr, "error: {err}");
        match err.code() {
            "TWO_FACTOR_REQUIRED" => {
                let _ = writeln!(
                    stderr,
                    "hint: retry with --two-factor <CODE> [--two-factor-provider <ID>]"
                );
            }
            "NEW_DEVICE_OTP_REQUIRED" => {
                let _ = writeln!(stderr, "hint: retry with --new-device-otp <OTP>");
            }
            _ => {}
        }
    }
}
