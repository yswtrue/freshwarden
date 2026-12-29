//! CLI argument parsing and subcommand dispatch.

mod agent;
mod auth;
mod export;
mod vault;

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use fw_agent::{
    append_line_0600, default_state_dir, env_or_marker_debug_enabled, AgentClient, AgentRequest,
    AgentResponse, AGENT_PROTOCOL_VERSION,
};
use serde_json::Value;

use crate::native_messaging;
use crate::nm_manifest::{self, BrowserTarget};
use crate::output::{print_output, OutputKind};
use crate::CliError;

pub(crate) use agent::{default_endpoints, is_unreachable_agent_error, spawn_and_wait_agent};
pub use agent::{derive_custom_agent_endpoints, AgentSubcommand};
pub use auth::{LoginArgs, UnlockArgs};
pub use export::{ChangePasswordArgs, DeleteAccountArgs, ExportArgs};
pub use vault::{AddArgs, EditArgs, GenArgs};

use self::agent::{connect_client, run_agent_subcommand};
use self::auth::{load_custom_ca_pem, run_login_command, validate_login_args};
use self::vault::run_vault_command;

fn cli_debug_log(debug: bool, message: &str) {
    if !debug && !env_or_marker_debug_enabled() {
        return;
    }
    let path = default_state_dir().join("logs").join("fw-cli.log");
    append_line_0600(&path, message);
}

/// Top-level `fw` CLI parser.
#[derive(Debug, Parser)]
#[command(
    name = "fw",
    version,
    about = "FreshWarden password manager CLI and Native Messaging host"
)]
pub struct Cli {
    /// Emit machine-readable JSON on stdout/stderr
    #[arg(long, global = true)]
    pub json: bool,

    /// Enable verbose diagnostic logging (also honors FW_DEBUG=1)
    #[arg(long, global = true)]
    pub debug: bool,

    /// Override the fw-agent IPC endpoint path
    #[arg(long, global = true, value_name = "PATH")]
    pub socket: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

/// Sort ordering for `fw list` and `fw search`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ListSort {
    Name,
    Recent,
    Modified,
}

/// Supported `fw` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Authenticate a FreshWarden account (online login)
    Login(LoginArgs),
    /// Log out and clear active session state
    Logout,
    /// Unlock an already-synced local account with its master password
    Unlock(UnlockArgs),
    /// Lock the vault and zeroize in-memory keys
    Lock,
    /// Query vault lock status and agent protocol version
    Status,
    /// Sync encrypted vault state with the server
    Sync,
    /// List decrypted vault item summaries
    List {
        #[arg(long, value_enum, default_value_t = ListSort::Name)]
        sort: ListSort,
    },
    /// Search decrypted vault items
    Search {
        query: String,
        #[arg(long, value_enum, default_value_t = ListSort::Name)]
        sort: ListSort,
    },
    /// Fetch full details of a single vault item by ID
    Get { id: String },
    /// Add a new vault item
    Add(AddArgs),
    /// Edit an existing vault item
    Edit(EditArgs),
    /// Trash or permanently delete a vault item
    Delete {
        id: String,
        #[arg(long)]
        permanent: bool,
    },
    /// Restore a trashed vault item
    Restore { id: String },
    /// Compute a live TOTP code for an item ID, otpauth URI, or Base32 secret
    Totp {
        #[arg(required_unless_present = "secret_stdin")]
        target: Option<String>,
        /// Treat `target` directly as a raw Base32 secret or otpauth:// URI (deprecated: prefer --secret-stdin)
        #[arg(long, conflicts_with = "secret_stdin")]
        secret: bool,
        /// Read raw Base32 secret or otpauth:// URI from stdin
        #[arg(long, conflicts_with = "secret", conflicts_with = "target")]
        secret_stdin: bool,
    },
    /// Generate a random password
    Gen(GenArgs),
    /// Export the unlocked vault (requires master password re-verification)
    Export(ExportArgs),
    /// Change the authenticated account's master password
    ChangePassword(ChangePasswordArgs),
    /// Permanently delete the authenticated account and purge local vault data
    DeleteAccount(DeleteAccountArgs),
    /// Manage the background `fw-agent` daemon
    Agent {
        #[command(subcommand)]
        action: AgentSubcommand,
    },
    /// Inspect and configure the built-in FreshWarden SSH Agent
    SshAgent {
        #[command(subcommand)]
        action: SshAgentSubcommand,
    },
    /// Run the browser Native Messaging stdio bridge (4-byte LE framing), or manage NM manifests
    #[command(args_conflicts_with_subcommands = true)]
    NativeMessaging {
        #[command(subcommand)]
        action: Option<NativeMessagingSubcommand>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
        _browser_args: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum NativeMessagingSubcommand {
    /// Install browser Native Messaging host manifest(s) for FreshWarden
    InstallManifest {
        /// Target browser (chrome, chromium, edge, brave, firefox, or all)
        #[arg(long, value_enum)]
        browser: BrowserTarget,
        /// Browser extension ID (omit to use the official FreshWarden store IDs)
        #[arg(long)]
        extension_id: Option<String>,
        /// Optional Firefox Gecko add-on ID when using `--browser all`
        #[arg(long)]
        firefox_extension_id: Option<String>,
        /// Override the manifest output directory
        #[arg(long, value_name = "DIR")]
        output_dir: Option<PathBuf>,
        /// Print target paths and manifest JSON without writing files
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum SshAgentSubcommand {
    /// Report built-in SSH Agent status, socket/pipe path, and fallback state
    Status,
    /// Print shell export command for SSH_AUTH_SOCK
    Env,
    /// List public SSH keys currently exposed by the SSH Agent
    List,
}

/// Parses CLI arguments from an iterator (useful in tests).
pub fn parse_cli_from<I, T>(args: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    Cli::try_parse_from(args)
}

/// Executes a parsed [`Cli`] command.
pub async fn run_cli(cli: Cli) -> Result<(), CliError> {
    let json_mode = cli.json;
    let debug = cli.debug;
    native_messaging::set_cli_debug(debug);
    let custom_socket = cli.socket.is_some();

    match cli.command {
        Command::NativeMessaging {
            action:
                Some(NativeMessagingSubcommand::InstallManifest {
                    browser,
                    extension_id,
                    firefox_extension_id,
                    output_dir,
                    dry_run,
                }),
            ..
        } => {
            cli_debug_log(
                debug,
                &format!("fw-cli native-messaging install-manifest dry_run={dry_run}"),
            );
            let payload = nm_manifest::install_manifests_optional(
                browser,
                extension_id.as_deref(),
                firefox_extension_id.as_deref(),
                output_dir.as_deref(),
                dry_run,
            )?;
            print_output(json_mode, OutputKind::NmManifest, &payload)
        }
        Command::NativeMessaging {
            action: None,
            _browser_args,
        } => {
            native_messaging::validate_browser_origin_args(&_browser_args)?;
            let nm_endpoint = match cli.socket {
                Some(path) => path,
                None => default_endpoints()?.nm,
            };
            cli_debug_log(
                debug,
                &format!(
                    "fw-cli native-messaging stdio endpoint={}",
                    nm_endpoint.display()
                ),
            );
            native_messaging::run_stdio_bridge(
                tokio::io::stdin(),
                tokio::io::stdout(),
                &nm_endpoint,
            )
            .await
        }
        Command::Agent { action } => {
            let (primary, default_nm) = match cli.socket {
                Some(path) => (path, default_endpoints().ok().map(|d| d.nm)),
                None => {
                    let defaults = default_endpoints()?;
                    (defaults.primary, Some(defaults.nm))
                }
            };
            cli_debug_log(
                debug,
                &format!("fw-cli agent endpoint={} debug={debug}", primary.display()),
            );
            run_agent_subcommand(
                json_mode,
                debug,
                action,
                &primary,
                custom_socket,
                default_nm.as_deref(),
            )
            .await
        }
        Command::Login(args) => {
            validate_login_args(&args)?;
            let custom_ca_pem = load_custom_ca_pem(args.ca_cert.as_deref())?;
            let (primary, default_nm) = match cli.socket {
                Some(path) => (path, None),
                None => {
                    let defaults = default_endpoints()?;
                    (defaults.primary, Some(defaults.nm))
                }
            };
            cli_debug_log(
                debug,
                &format!(
                    "fw-cli login endpoint={} api_key={}",
                    primary.display(),
                    args.api_key
                ),
            );
            let mut client =
                connect_client(&primary, !custom_socket, default_nm.as_deref(), debug).await?;
            run_login_command(json_mode, &mut client, args, custom_ca_pem).await
        }
        other => {
            let (primary, default_nm) = match cli.socket {
                Some(path) => (path, None),
                None => {
                    let defaults = default_endpoints()?;
                    (defaults.primary, Some(defaults.nm))
                }
            };
            cli_debug_log(
                debug,
                &format!("fw-cli command endpoint={}", primary.display()),
            );
            let mut client =
                connect_client(&primary, !custom_socket, default_nm.as_deref(), debug).await?;
            run_vault_command(json_mode, &mut client, other).await
        }
    }
}

pub(super) async fn call_agent(
    client: &mut AgentClient,
    req: AgentRequest,
) -> Result<Value, CliError> {
    match client.call(req).await? {
        AgentResponse::Ok(val) => Ok(val),
        AgentResponse::Err { code, message, .. } => Err(CliError::Remote { code, message }),
        AgentResponse::VersionMismatch { expected, got } => {
            Err(CliError::VersionMismatch { expected, got })
        }
        AgentResponse::Event(_) => Err(CliError::Protocol(format!(
            "unexpected event frame on request-response call (protocol v{AGENT_PROTOCOL_VERSION})"
        ))),
    }
}

pub fn sort_summary_list(value: &mut Value, sort: ListSort) {
    let Some(items) = value.as_array_mut() else {
        return;
    };
    let name_id_cmp = |a: &Value, b: &Value| {
        let a_name = a.get("name").and_then(Value::as_str).unwrap_or("");
        let b_name = b.get("name").and_then(Value::as_str).unwrap_or("");
        let a_id = a.get("id").and_then(Value::as_str).unwrap_or("");
        let b_id = b.get("id").and_then(Value::as_str).unwrap_or("");
        a_name.cmp(b_name).then_with(|| a_id.cmp(b_id))
    };
    match sort {
        ListSort::Name => {}
        ListSort::Recent => {
            items.sort_by(|a, b| {
                let a_used = a.get("last_used_utc").and_then(Value::as_i64);
                let b_used = b.get("last_used_utc").and_then(Value::as_i64);
                b_used.cmp(&a_used).then_with(|| name_id_cmp(a, b))
            });
        }
        ListSort::Modified => {
            items.sort_by(|a, b| {
                let a_rev = a.get("revision_date").and_then(Value::as_str);
                let b_rev = b.get("revision_date").and_then(Value::as_str);
                b_rev.cmp(&a_rev).then_with(|| name_id_cmp(a, b))
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::agent::{is_fw_agent_exe_name, is_fw_agent_process};
    use super::export::write_sensitive_file;
    use super::*;

    #[test]
    fn test_is_fw_agent_exe_name_matches_expected_variants() {
        assert!(is_fw_agent_exe_name("fw-agent"));
        assert!(is_fw_agent_exe_name("fw-agent.exe"));
        assert!(is_fw_agent_exe_name("fw-agent.EXE"));
        assert!(is_fw_agent_exe_name("fw-agent (deleted)"));
        assert!(!is_fw_agent_exe_name("fw"));
        assert!(!is_fw_agent_exe_name("fw-agent-helper"));
        assert!(!is_fw_agent_exe_name("sleep"));
        assert!(!is_fw_agent_exe_name(""));
    }

    #[test]
    fn test_current_test_process_is_not_fw_agent() {
        assert!(!is_fw_agent_process(std::process::id()));
    }

    #[test]
    fn test_derive_custom_agent_endpoints_are_distinct() {
        #[cfg(unix)]
        {
            let primary = Path::new("/tmp/custom-fw/my-agent.sock");
            let (nm, ssh) = derive_custom_agent_endpoints(primary);
            assert_eq!(nm, PathBuf::from("/tmp/custom-fw/my-agent-nm.sock"));
            assert_eq!(ssh, PathBuf::from("/tmp/custom-fw/my-agent-ssh.sock"));
            assert_ne!(primary, nm);
            assert_ne!(primary, ssh);
            assert_ne!(nm, ssh);
        }
        #[cfg(windows)]
        {
            let primary = Path::new(r"\\.\pipe\custom-agent");
            let (nm, ssh) = derive_custom_agent_endpoints(primary);
            assert_eq!(nm, PathBuf::from(r"\\.\pipe\custom-agent-nm"));
            assert_eq!(ssh, PathBuf::from(r"\\.\pipe\custom-agent-ssh"));
        }
    }

    #[test]
    fn test_parse_add_totp_stdin_and_conflict_with_totp() {
        let parsed = parse_cli_from(["fw", "add", "--name", "GitHub", "--totp-stdin"])
            .expect("parse --totp-stdin");
        match parsed.command {
            Command::Add(args) => {
                assert!(args.totp_stdin);
                assert!(args.totp.is_none());
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let conflict = parse_cli_from([
            "fw",
            "add",
            "--name",
            "GitHub",
            "--totp",
            "JBSWY3DPEHPK3PXP",
            "--totp-stdin",
        ]);
        assert!(conflict.is_err(), "--totp and --totp-stdin must conflict");
    }

    #[test]
    fn test_parse_totp_secret_stdin_and_notes_stdin_conflicts() {
        let parsed = parse_cli_from(["fw", "totp", "--secret-stdin"]).expect("totp --secret-stdin");
        match parsed.command {
            Command::Totp {
                target,
                secret,
                secret_stdin,
            } => {
                assert!(target.is_none());
                assert!(!secret);
                assert!(secret_stdin);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        assert!(parse_cli_from(["fw", "totp", "--secret-stdin", "--secret", "ABC"]).is_err());
        assert!(
            parse_cli_from(["fw", "add", "--name", "N", "--notes", "a", "--notes-stdin"]).is_err()
        );
        assert!(parse_cli_from(["fw", "edit", "id-1", "--notes", "a", "--notes-stdin"]).is_err());
    }

    #[test]
    fn test_write_sensitive_file_atomic_0600_and_tightens_existing_permissions() {
        let temp = tempfile::tempdir().expect("tempdir");
        let target = temp.path().join("export.json");

        // Pre-create with permissive 0644 mode to confirm atomic replacement tightens to 0600.
        fs::write(&target, b"old-public-content").expect("seed old file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        }

        write_sensitive_file(&target, b"top-secret-export").expect("write sensitive file");
        assert_eq!(
            fs::read(&target).expect("read target"),
            b"top-secret-export"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "sensitive file must have mode 0600");
        }

        // No leftover temp files in directory.
        let entries: Vec<_> = fs::read_dir(temp.path())
            .expect("read_dir")
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["export.json".to_string()]);
    }
}
