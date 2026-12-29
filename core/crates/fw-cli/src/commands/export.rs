use std::path::{Path, PathBuf};

use clap::Args;
use fw_agent::{AgentClient, AgentRequest};
use serde_json::json;

use crate::output::{print_output, OutputKind};
use crate::CliError;

use super::auth::{read_password_secure, read_two_passwords_secure};
use super::call_agent;

#[derive(Debug, Args)]
pub struct ExportArgs {
    /// Export format: json, csv, or encrypted-json
    #[arg(long, default_value = "json")]
    pub format: String,
    /// Write export payload to a file (mode 0600 on Unix) instead of stdout
    #[arg(long, value_name = "PATH")]
    pub output: Option<PathBuf>,
    /// Read master password (line 1) and optional export password (line 2 for encrypted-json) from stdin
    #[arg(long)]
    pub password_stdin: bool,
}

#[derive(Debug, Args)]
pub struct ChangePasswordArgs {
    /// Optional new master password hint
    #[arg(long)]
    pub hint: Option<String>,
    /// Read current password (line 1) and new password (line 2) from stdin
    #[arg(long)]
    pub password_stdin: bool,
}

#[derive(Debug, Args)]
pub struct DeleteAccountArgs {
    /// Confirm permanent, irreversible account deletion
    #[arg(long)]
    pub confirm: bool,
    /// Read master password from stdin
    #[arg(long)]
    pub password_stdin: bool,
}

pub(super) async fn run_export_command(
    json_mode: bool,
    client: &mut AgentClient,
    args: ExportArgs,
) -> Result<(), CliError> {
    let normalized = args.format.trim().to_ascii_lowercase();
    let needs_export_pw = matches!(normalized.as_str(), "encrypted_json" | "encrypted-json");
    let (master_password, export_password) = if needs_export_pw {
        let (mp, ep) = read_two_passwords_secure(
            "Master password: ",
            "Export password: ",
            args.password_stdin,
        )?;
        (mp, Some(ep))
    } else {
        let mp = read_password_secure("Master password: ", args.password_stdin)?;
        (mp, None)
    };
    let val = call_agent(
        client,
        AgentRequest::ExportVault {
            master_password,
            format: args.format,
            export_password,
        },
    )
    .await?;
    if let Some(output_path) = args.output {
        let data = val["data"].as_str().ok_or_else(|| {
            CliError::Protocol("export response missing string `data` field".into())
        })?;
        write_sensitive_file(&output_path, data.as_bytes())?;
        let summary = json!({
            "format": val["format"],
            "output": output_path.to_string_lossy(),
            "bytes": data.len(),
        });
        print_output(json_mode, OutputKind::ExportVault, &summary)
    } else {
        print_output(json_mode, OutputKind::ExportVault, &val)
    }
}

pub(super) async fn run_change_password_command(
    json_mode: bool,
    client: &mut AgentClient,
    args: ChangePasswordArgs,
) -> Result<(), CliError> {
    let (current_password, new_password) = if args.password_stdin {
        read_two_passwords_secure("Current master password: ", "New master password: ", true)?
    } else {
        let cur = read_password_secure("Current master password: ", false)?;
        let new_pw = read_password_secure("New master password: ", false)?;
        let confirm = read_password_secure("Confirm new master password: ", false)?;
        if new_pw.as_str() != confirm.as_str() {
            return Err(CliError::InvalidInput(
                "new master passwords do not match".into(),
            ));
        }
        (cur, new_pw)
    };
    let val = call_agent(
        client,
        AgentRequest::ChangeMasterPassword {
            current_password,
            new_password,
            new_hint: args.hint,
        },
    )
    .await?;
    print_output(json_mode, OutputKind::ChangePassword, &val)
}

pub(super) async fn run_delete_account_command(
    json_mode: bool,
    client: &mut AgentClient,
    args: DeleteAccountArgs,
) -> Result<(), CliError> {
    if !args.confirm {
        return Err(CliError::InvalidInput(
            "pass --confirm to permanently delete your account".into(),
        ));
    }
    let master_password = read_password_secure("Master password: ", args.password_stdin)?;
    let val = call_agent(client, AgentRequest::DeleteAccount { master_password }).await?;
    print_output(json_mode, OutputKind::DeleteAccount, &val)
}

pub(crate) fn write_sensitive_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    fw_storage::write_atomic_0600(path, bytes).map_err(CliError::Io)
}
