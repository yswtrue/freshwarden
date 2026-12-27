use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead as _, IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command as ProcessCommand, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};
use fw_agent::{
    append_line_0600, default_state_dir, env_or_marker_debug_enabled, AgentClient, AgentError,
    AgentRequest, AgentResponse, TwoFactorDto, AGENT_PROTOCOL_VERSION,
};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::native_messaging;
use crate::nm_manifest::{self, BrowserTarget};
use crate::output::{print_output, OutputKind};
use crate::CliError;

const AUTO_SPAWN_TIMEOUT: Duration = Duration::from_secs(3);
const STOP_WAIT_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_CA_CERT_BYTES: u64 = 1024 * 1024;
static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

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
        target: String,
        /// Treat `target` directly as a raw Base32 secret or otpauth:// URI
        #[arg(long)]
        secret: bool,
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
        /// Browser extension ID (32-char Chromium ID for Chromium browsers / `all`, or Gecko ID for `firefox`)
        #[arg(long)]
        extension_id: String,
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

#[derive(Debug, Args)]
pub struct LoginArgs {
    /// Account email address (required for master password login)
    #[arg(long)]
    pub email: Option<String>,
    /// Authenticate using a personal API key instead of master password
    #[arg(long)]
    pub api_key: bool,
    /// Personal API key client ID (required with --api-key)
    #[arg(long)]
    pub client_id: Option<String>,
    /// Self-hosted Bitwarden / Vaultwarden base URL
    #[arg(long)]
    pub server_url: Option<String>,
    /// Path to a custom PEM CA certificate file for self-hosted servers
    #[arg(long, value_name = "PATH")]
    pub ca_cert: Option<PathBuf>,
    /// Two-factor verification code
    #[arg(long)]
    pub two_factor: Option<String>,
    /// Bitwarden two-factor provider code (0=Authenticator, 1=Email, ...)
    #[arg(long, default_value_t = 0)]
    pub two_factor_provider: u8,
    /// Remember two-factor device
    #[arg(long)]
    pub two_factor_remember: bool,
    /// New-device verification OTP code
    #[arg(long)]
    pub new_device_otp: Option<String>,
    /// Read master password (or API client secret) from stdin
    #[arg(long)]
    pub password_stdin: bool,
}

#[derive(Debug, Args)]
pub struct UnlockArgs {
    /// Account ID to unlock
    #[arg(value_name = "ACCOUNT_ID")]
    pub account: Option<String>,
    /// Account ID to unlock (alternative flag form)
    #[arg(
        long = "account",
        value_name = "ACCOUNT_ID",
        conflicts_with = "account"
    )]
    pub account_flag: Option<String>,
    /// Read master password from stdin
    #[arg(long)]
    pub password_stdin: bool,
}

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

#[derive(Debug, Args)]
pub struct AddArgs {
    /// JSON payload or `@path` / `-` for stdin
    #[arg(long, value_name = "JSON_OR_FILE")]
    pub from_json: Option<String>,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long, default_value = "login")]
    pub item_type: String,
    #[arg(long)]
    pub username: Option<String>,
    #[arg(long)]
    pub password_stdin: bool,
    #[arg(long)]
    pub totp: Option<String>,
    /// Read TOTP secret or otpauth:// URI from stdin (line 2 when combined with --password-stdin)
    #[arg(long, conflicts_with = "totp")]
    pub totp_stdin: bool,
    #[arg(long = "uri")]
    pub uris: Vec<String>,
    #[arg(long)]
    pub notes: Option<String>,
    #[arg(long)]
    pub folder_id: Option<String>,
    #[arg(long)]
    pub favorite: bool,
}

#[derive(Debug, Args)]
pub struct EditArgs {
    pub id: String,
    /// Full replacement JSON payload or `@path` / `-` for stdin
    #[arg(long, value_name = "JSON_OR_FILE")]
    pub from_json: Option<String>,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub username: Option<String>,
    #[arg(long)]
    pub password_stdin: bool,
    #[arg(long)]
    pub notes: Option<String>,
    #[arg(long)]
    pub favorite: Option<bool>,
}

#[derive(Debug, Args)]
pub struct GenArgs {
    #[arg(long)]
    pub length: Option<usize>,
    #[arg(long)]
    pub uppercase: bool,
    #[arg(long, conflicts_with = "uppercase")]
    pub no_uppercase: bool,
    #[arg(long)]
    pub lowercase: bool,
    #[arg(long, conflicts_with = "lowercase")]
    pub no_lowercase: bool,
    #[arg(long)]
    pub numbers: bool,
    #[arg(long, conflicts_with = "numbers")]
    pub no_numbers: bool,
    #[arg(long)]
    pub special: bool,
    #[arg(long, conflicts_with = "special")]
    pub no_special: bool,
    #[arg(long)]
    pub min_numbers: Option<usize>,
    #[arg(long)]
    pub min_special: Option<usize>,
    #[arg(long)]
    pub avoid_ambiguous: bool,
}

#[derive(Debug, Subcommand)]
pub enum AgentSubcommand {
    /// Start the `fw-agent` daemon in the background
    Start {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        server_url: Option<String>,
        #[arg(long)]
        idle_timeout_secs: Option<u64>,
    },
    /// Stop the running `fw-agent` daemon
    Stop,
    /// Report whether `fw-agent` is running
    Status,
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
    let defaults = default_endpoints()?;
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
            let payload = nm_manifest::install_manifests(
                browser,
                &extension_id,
                firefox_extension_id.as_deref(),
                output_dir.as_deref(),
                dry_run,
            )?;
            print_output(json_mode, OutputKind::NmManifest, &payload)
        }
        Command::NativeMessaging { action: None, .. } => {
            let nm_endpoint = cli.socket.unwrap_or_else(|| defaults.nm.clone());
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
            let primary = cli.socket.unwrap_or_else(|| defaults.primary.clone());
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
                &defaults.nm,
            )
            .await
        }
        Command::Login(args) => {
            validate_login_args(&args)?;
            let custom_ca_pem = load_custom_ca_pem(args.ca_cert.as_deref())?;
            let primary = cli.socket.unwrap_or_else(|| defaults.primary.clone());
            cli_debug_log(
                debug,
                &format!(
                    "fw-cli login endpoint={} api_key={}",
                    primary.display(),
                    args.api_key
                ),
            );
            let mut client =
                connect_client(&primary, !custom_socket, Some(&defaults.nm), debug).await?;
            run_login_command(json_mode, &mut client, args, custom_ca_pem).await
        }
        other => {
            let primary = cli.socket.unwrap_or_else(|| defaults.primary.clone());
            cli_debug_log(
                debug,
                &format!("fw-cli command endpoint={}", primary.display()),
            );
            let mut client =
                connect_client(&primary, !custom_socket, Some(&defaults.nm), debug).await?;
            run_vault_command(json_mode, &mut client, other).await
        }
    }
}

fn validate_login_args(args: &LoginArgs) -> Result<(), CliError> {
    if args.api_key {
        if args
            .client_id
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
        {
            return Err(CliError::InvalidInput(
                "`--client-id` is required when using `--api-key`".into(),
            ));
        }
        if args.two_factor.is_some() || args.new_device_otp.is_some() {
            return Err(CliError::InvalidInput(
                "`--two-factor` and `--new-device-otp` cannot be used with `--api-key`".into(),
            ));
        }
        return Ok(());
    }
    if args.email.as_deref().is_none_or(|s| s.trim().is_empty()) {
        return Err(CliError::InvalidInput(
            "`--email` is required for master password login".into(),
        ));
    }
    if args.two_factor_provider > 7 {
        return Err(CliError::InvalidInput(format!(
            "unsupported `--two-factor-provider` value: {}",
            args.two_factor_provider
        )));
    }
    Ok(())
}

fn load_custom_ca_pem(path: Option<&Path>) -> Result<Option<String>, CliError> {
    let Some(path) = path else {
        return Ok(None);
    };
    let file = fs::File::open(path).map_err(|err| {
        CliError::InvalidInput(format!(
            "failed to read --ca-cert '{}': {err}",
            path.display()
        ))
    })?;
    let meta = file.metadata().map_err(|err| {
        CliError::InvalidInput(format!(
            "failed to inspect --ca-cert '{}': {err}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(CliError::InvalidInput(format!(
            "--ca-cert '{}' must be a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_CA_CERT_BYTES {
        return Err(CliError::InvalidInput(format!(
            "--ca-cert '{}' exceeds maximum size ({MAX_CA_CERT_BYTES} bytes)",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CA_CERT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| {
            CliError::InvalidInput(format!(
                "failed to read --ca-cert '{}': {err}",
                path.display()
            ))
        })?;
    if (bytes.len() as u64) > MAX_CA_CERT_BYTES {
        return Err(CliError::InvalidInput(format!(
            "--ca-cert '{}' exceeds maximum size ({MAX_CA_CERT_BYTES} bytes)",
            path.display()
        )));
    }
    let pem = String::from_utf8(bytes).map_err(|_| {
        CliError::InvalidInput(format!(
            "--ca-cert '{}' must contain valid UTF-8 PEM data",
            path.display()
        ))
    })?;
    if !pem.contains("-----BEGIN CERTIFICATE-----") {
        return Err(CliError::InvalidInput(format!(
            "--ca-cert '{}' does not contain a valid PEM certificate",
            path.display()
        )));
    }
    Ok(Some(pem))
}

/// Derives distinct custom `--nm` and `--ssh-socket` endpoints paired with a custom `--socket`.
pub fn derive_custom_agent_endpoints(primary: &Path) -> (PathBuf, PathBuf) {
    #[cfg(unix)]
    {
        let parent = primary
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let stem = primary
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("agent");
        (
            parent.join(format!("{stem}-nm.sock")),
            parent.join(format!("{stem}-ssh.sock")),
        )
    }
    #[cfg(windows)]
    {
        let base = primary.to_string_lossy();
        (
            PathBuf::from(format!("{base}-nm")),
            PathBuf::from(format!("{base}-ssh")),
        )
    }
}

async fn run_agent_subcommand(
    json_mode: bool,
    debug: bool,
    action: AgentSubcommand,
    primary: &Path,
    custom_socket: bool,
    default_nm: &Path,
) -> Result<(), CliError> {
    match action {
        AgentSubcommand::Status => {
            let payload = match AgentClient::connect(primary).await {
                Ok(mut client) => match call_agent(&mut client, AgentRequest::Status).await {
                    Ok(status) => json!({
                        "running": true,
                        "endpoint": primary.display().to_string(),
                        "unlocked": status["unlocked"],
                        "protocol_version": status["protocol_version"],
                    }),
                    Err(_) => json!({
                        "running": false,
                        "endpoint": primary.display().to_string(),
                    }),
                },
                Err(_) => json!({
                    "running": false,
                    "endpoint": primary.display().to_string(),
                }),
            };
            print_output(json_mode, OutputKind::AgentStatus, &payload)
        }
        AgentSubcommand::Start {
            db,
            server_url,
            idle_timeout_secs,
        } => {
            if AgentClient::connect(primary).await.is_ok() {
                let payload = json!({
                    "started": false,
                    "already_running": true,
                    "endpoint": primary.display().to_string(),
                });
                return print_output(json_mode, OutputKind::AgentStart, &payload);
            }
            let (custom_nm, custom_ssh) = if custom_socket {
                let (nm_path, ssh_path) = derive_custom_agent_endpoints(primary);
                (Some(nm_path), Some(ssh_path))
            } else {
                (None, None)
            };
            let nm_ref = custom_nm.as_deref().or(Some(default_nm));
            let ssh_ref = custom_ssh.as_deref();
            let pid = spawn_and_wait_agent(
                primary,
                nm_ref,
                ssh_ref,
                db.as_deref(),
                server_url.as_deref(),
                idle_timeout_secs,
                debug,
            )
            .await?;
            let payload = json!({
                "started": true,
                "already_running": false,
                "endpoint": primary.display().to_string(),
                "pid": pid,
            });
            print_output(json_mode, OutputKind::AgentStart, &payload)
        }
        AgentSubcommand::Stop => {
            let mut was_running = false;
            let mut stopped_via_ipc = false;
            if let Ok(mut client) = AgentClient::connect(primary).await {
                was_running = true;
                if call_agent(&mut client, AgentRequest::Shutdown)
                    .await
                    .is_ok()
                {
                    stopped_via_ipc = true;
                } else {
                    let _ = call_agent(&mut client, AgentRequest::Lock).await;
                }
            }

            let stopped = if !was_running {
                // Never signal any PID when the IPC endpoint is not running (stale PID file).
                let _ = fs::remove_file(pid_file_path(primary));
                false
            } else if stopped_via_ipc {
                // IPC shutdown succeeded: wait for the endpoint to close and unlink the PID file
                // without signaling any PID (avoids PID-recycling races).
                wait_for_endpoint_close(primary, STOP_WAIT_TIMEOUT).await;
                let _ = fs::remove_file(pid_file_path(primary));
                true
            } else {
                // Fallback when IPC Shutdown failed on a live endpoint: verify executable is
                // `fw-agent` before signaling the recorded PID.
                stop_agent_by_pid_file(primary)?
            };

            if was_running && !stopped {
                return Err(CliError::InvalidInput(format!(
                    "fw-agent at {} is running without a managed PID file; stop it manually",
                    primary.display()
                )));
            }
            let payload = json!({
                "stopped": stopped,
                "was_running": was_running,
                "endpoint": primary.display().to_string(),
            });
            print_output(json_mode, OutputKind::AgentStop, &payload)
        }
    }
}

async fn wait_for_endpoint_close(primary: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    let mut delay = Duration::from_millis(15);
    loop {
        if AgentClient::connect(primary).await.is_err() {
            return;
        }
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        tokio::time::sleep(delay.min(deadline - now)).await;
        delay = (delay * 2).min(Duration::from_millis(100));
    }
}

async fn run_login_command(
    json_mode: bool,
    client: &mut AgentClient,
    args: LoginArgs,
    custom_ca_pem: Option<String>,
) -> Result<(), CliError> {
    let server_url = args.server_url.unwrap_or_default();
    let req = if args.api_key {
        let client_id = args.client_id.ok_or_else(|| {
            CliError::InvalidInput("`--client-id` is required when using `--api-key`".into())
        })?;
        let client_secret = read_password_secure("API client secret: ", args.password_stdin)?;
        AgentRequest::LoginApiKey {
            server_url,
            custom_ca_pem,
            client_id,
            client_secret,
        }
    } else {
        let email = args.email.ok_or_else(|| {
            CliError::InvalidInput("`--email` is required for master password login".into())
        })?;
        let password = read_password_secure("Master password: ", args.password_stdin)?;
        let two_factor = args.two_factor.map(|code| TwoFactorDto {
            provider: args.two_factor_provider,
            token: Zeroizing::new(code),
            remember: args.two_factor_remember,
        });
        AgentRequest::LoginPassword {
            server_url,
            custom_ca_pem,
            email,
            password,
            two_factor,
            new_device_otp: args.new_device_otp,
        }
    };
    let val = call_agent(client, req).await?;
    print_output(json_mode, OutputKind::Login, &val)
}

async fn run_vault_command(
    json_mode: bool,
    client: &mut AgentClient,
    command: Command,
) -> Result<(), CliError> {
    match command {
        Command::Login(args) => {
            let custom_ca_pem = load_custom_ca_pem(args.ca_cert.as_deref())?;
            run_login_command(json_mode, client, args, custom_ca_pem).await
        }
        Command::Logout => {
            let val = call_agent(client, AgentRequest::Logout).await?;
            print_output(json_mode, OutputKind::Logout, &val)
        }
        Command::Unlock(args) => {
            let account_id = args.account.or(args.account_flag).ok_or_else(|| {
                CliError::InvalidInput("account ID is required for unlock".into())
            })?;
            let mut password = read_password_secure("Master password: ", args.password_stdin)?;
            let req = AgentRequest::Unlock {
                account_id,
                password: std::mem::take(&mut *password),
            };
            let val = call_agent(client, req).await?;
            print_output(json_mode, OutputKind::Unlock, &val)
        }
        Command::Lock => {
            let val = call_agent(client, AgentRequest::Lock).await?;
            print_output(json_mode, OutputKind::Lock, &val)
        }
        Command::Status => {
            let val = call_agent(client, AgentRequest::Status).await?;
            print_output(json_mode, OutputKind::Status, &val)
        }
        Command::Sync => {
            let val = call_agent(client, AgentRequest::Sync).await?;
            print_output(json_mode, OutputKind::Sync, &val)
        }
        Command::List { sort } => {
            let mut val = call_agent(client, AgentRequest::List).await?;
            sort_summary_list(&mut val, sort);
            print_output(json_mode, OutputKind::List, &val)
        }
        Command::Search { query, sort } => {
            let mut val = call_agent(client, AgentRequest::Search { query }).await?;
            sort_summary_list(&mut val, sort);
            print_output(json_mode, OutputKind::List, &val)
        }
        Command::Get { id } => {
            let val = call_agent(client, AgentRequest::Get { id: id.clone() }).await?;
            let _ = call_agent(
                client,
                AgentRequest::RecordItemUse {
                    id,
                    used_at_ms: None,
                },
            )
            .await;
            print_output(json_mode, OutputKind::Item, &val)
        }
        Command::Add(args) => {
            let item = build_new_item_json(args)?;
            let val = call_agent(client, AgentRequest::Create { item }).await?;
            print_output(json_mode, OutputKind::Item, &val)
        }
        Command::Edit(args) => {
            let id = args.id.clone();
            let item = build_updated_item_json(client, args).await?;
            let val = call_agent(client, AgentRequest::Update { id, item }).await?;
            print_output(json_mode, OutputKind::Item, &val)
        }
        Command::Delete { id, permanent } => {
            let req = if permanent {
                AgentRequest::Delete { id }
            } else {
                AgentRequest::Trash { id }
            };
            let val = call_agent(client, req).await?;
            print_output(json_mode, OutputKind::Delete, &val)
        }
        Command::Restore { id } => {
            let val = call_agent(client, AgentRequest::Restore { id }).await?;
            print_output(json_mode, OutputKind::Restore, &val)
        }
        Command::Totp { target, secret } => {
            let (secret_or_uri, matched_item_id) =
                resolve_totp_target(client, target, secret).await?;
            let val = call_agent(client, AgentRequest::Totp { secret_or_uri }).await?;
            if let Some(id) = matched_item_id {
                let _ = call_agent(
                    client,
                    AgentRequest::RecordItemUse {
                        id,
                        used_at_ms: None,
                    },
                )
                .await;
            }
            print_output(json_mode, OutputKind::Totp, &val)
        }
        Command::Gen(args) => {
            let opts = build_password_gen_opts(&args);
            let val = call_agent(client, AgentRequest::GeneratePassword { opts }).await?;
            print_output(json_mode, OutputKind::GeneratePassword, &val)
        }
        Command::Export(args) => {
            let normalized = args.format.trim().to_ascii_lowercase();
            let needs_export_pw =
                matches!(normalized.as_str(), "encrypted_json" | "encrypted-json");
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
                    master_password: master_password.as_str().to_string(),
                    format: args.format,
                    export_password: export_password.as_ref().map(|p| p.as_str().to_string()),
                },
            )
            .await?;
            if let Some(output_path) = args.output {
                let data = val["data"].as_str().unwrap_or("");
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
        Command::ChangePassword(args) => {
            let (current_password, new_password) = if args.password_stdin {
                read_two_passwords_secure(
                    "Current master password: ",
                    "New master password: ",
                    true,
                )?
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
                    current_password: current_password.as_str().to_string(),
                    new_password: new_password.as_str().to_string(),
                    new_hint: args.hint,
                },
            )
            .await?;
            print_output(json_mode, OutputKind::ChangePassword, &val)
        }
        Command::DeleteAccount(args) => {
            if !args.confirm {
                return Err(CliError::InvalidInput(
                    "pass --confirm to permanently delete your account".into(),
                ));
            }
            let master_password = read_password_secure("Master password: ", args.password_stdin)?;
            let val = call_agent(
                client,
                AgentRequest::DeleteAccount {
                    master_password: master_password.as_str().to_string(),
                },
            )
            .await?;
            print_output(json_mode, OutputKind::DeleteAccount, &val)
        }
        Command::SshAgent { action } => run_ssh_agent_subcommand(json_mode, client, action).await,
        Command::Agent { .. } | Command::NativeMessaging { .. } => {
            unreachable!("handled before run_vault_command")
        }
    }
}

async fn run_ssh_agent_subcommand(
    json_mode: bool,
    client: &mut AgentClient,
    action: SshAgentSubcommand,
) -> Result<(), CliError> {
    let status = call_agent(client, AgentRequest::SshAgentStatus).await?;
    match action {
        SshAgentSubcommand::Status => print_output(json_mode, OutputKind::SshAgentStatus, &status),
        SshAgentSubcommand::Env => {
            let socket_path = require_running_ssh_socket(&status)?;
            let export = format_ssh_auth_sock_export(socket_path);
            let payload = json!({
                "socket_path": socket_path,
                "using_fallback": status["using_fallback"].as_bool().unwrap_or(false),
                "export": export,
            });
            print_output(json_mode, OutputKind::SshAgentEnv, &payload)
        }
        SshAgentSubcommand::List => {
            let socket_path = require_running_ssh_socket(&status)?;
            let identities = fw_agent::ssh_agent::list_identities(Path::new(socket_path)).await?;
            let payload = serde_json::to_value(identities)?;
            print_output(json_mode, OutputKind::SshAgentList, &payload)
        }
    }
}

fn require_running_ssh_socket(status: &Value) -> Result<&str, CliError> {
    if !status["enabled"].as_bool().unwrap_or(false) {
        return Err(CliError::Remote {
            code: "SSH_AGENT_DISABLED".to_string(),
            message: "built-in SSH agent is disabled on this fw-agent instance".to_string(),
        });
    }
    if !status["running"].as_bool().unwrap_or(false) {
        return Err(CliError::Remote {
            code: "SSH_AGENT_NOT_RUNNING".to_string(),
            message: "built-in SSH agent is not running".to_string(),
        });
    }
    status["socket_path"].as_str().ok_or_else(|| {
        CliError::Protocol("SSH agent status did not include a socket_path".to_string())
    })
}

fn format_ssh_auth_sock_export(socket_path: &str) -> String {
    #[cfg(unix)]
    {
        let escaped = socket_path.replace('\'', "'\\''");
        format!("export SSH_AUTH_SOCK='{escaped}'")
    }
    #[cfg(windows)]
    {
        let escaped = socket_path.replace('\'', "''");
        format!("$env:SSH_AUTH_SOCK = '{escaped}'")
    }
}

async fn call_agent(client: &mut AgentClient, req: AgentRequest) -> Result<Value, CliError> {
    match client.call(req).await? {
        AgentResponse::Ok(val) => Ok(val),
        AgentResponse::Err { code, message } => Err(CliError::Remote { code, message }),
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

async fn resolve_totp_target(
    client: &mut AgentClient,
    target: String,
    force_secret: bool,
) -> Result<(String, Option<String>), CliError> {
    if force_secret || target.starts_with("otpauth://") {
        return Ok((target, None));
    }

    match call_agent(client, AgentRequest::Get { id: target.clone() }).await {
        Ok(item) => {
            let totp = item
                .get("data")
                .and_then(|d| d.get("totp"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            totp.map(|s| (s, Some(target.clone()))).ok_or_else(|| {
                CliError::InvalidInput(format!("item `{target}` has no TOTP secret configured"))
            })
        }
        Err(CliError::Remote { code, .. }) if code == "NOT_FOUND" => Ok((target, None)),
        Err(err) => Err(err),
    }
}

fn build_password_gen_opts(args: &GenArgs) -> Value {
    let mut map = Map::new();
    if let Some(len) = args.length {
        map.insert("length".into(), json!(len));
    }
    if args.uppercase {
        map.insert("uppercase".into(), json!(true));
    } else if args.no_uppercase {
        map.insert("uppercase".into(), json!(false));
    }
    if args.lowercase {
        map.insert("lowercase".into(), json!(true));
    } else if args.no_lowercase {
        map.insert("lowercase".into(), json!(false));
    }
    if args.numbers {
        map.insert("numbers".into(), json!(true));
    } else if args.no_numbers {
        map.insert("numbers".into(), json!(false));
    }
    if args.special {
        map.insert("special".into(), json!(true));
    } else if args.no_special {
        map.insert("special".into(), json!(false));
    }
    if let Some(min_num) = args.min_numbers {
        map.insert("min_numbers".into(), json!(min_num));
    }
    if let Some(min_sp) = args.min_special {
        map.insert("min_special".into(), json!(min_sp));
    }
    if args.avoid_ambiguous {
        map.insert("avoid_ambiguous".into(), json!(true));
    }
    Value::Object(map)
}

fn build_new_item_json(args: AddArgs) -> Result<Value, CliError> {
    if let Some(spec) = args.from_json {
        return load_json_arg(&spec);
    }

    let name = args
        .name
        .ok_or_else(|| CliError::InvalidInput("`--name` or `--from-json` is required".into()))?;

    let data = match args.item_type.as_str() {
        "login" => {
            let (password, totp) = match (args.password_stdin, args.totp_stdin) {
                (true, true) => {
                    let (pw, totp_secret) = read_two_passwords_secure(
                        "Item password: ",
                        "TOTP secret or otpauth URI: ",
                        true,
                    )?;
                    (Some((*pw).clone()), Some((*totp_secret).clone()))
                }
                (true, false) => (
                    Some((*read_password_secure("Item password: ", true)?).clone()),
                    args.totp,
                ),
                (false, true) => (
                    None,
                    Some((*read_password_secure("TOTP secret or otpauth URI: ", true)?).clone()),
                ),
                (false, false) => (None, args.totp),
            };
            let uris: Vec<Value> = args
                .uris
                .into_iter()
                .map(|uri| json!({ "uri": uri, "match_type": Value::Null }))
                .collect();
            json!({
                "type": "login",
                "username": args.username,
                "password": password,
                "totp": totp,
                "uris": uris,
                "fido2_credentials": [],
            })
        }
        "secure_note" | "note" => json!({
            "type": "secure_note",
            "note_type": 0,
        }),
        other => {
            return Err(CliError::InvalidInput(format!(
                "unsupported --item-type `{other}` for flag creation; use --from-json for full item schemas"
            )));
        }
    };

    Ok(json!({
        "name": name,
        "notes": args.notes,
        "folder_id": args.folder_id,
        "favorite": args.favorite,
        "data": data,
    }))
}

async fn build_updated_item_json(
    client: &mut AgentClient,
    args: EditArgs,
) -> Result<Value, CliError> {
    if let Some(spec) = args.from_json {
        return load_json_arg(&spec);
    }

    let mut item = call_agent(
        client,
        AgentRequest::Get {
            id: args.id.clone(),
        },
    )
    .await?;

    let obj = item
        .as_object_mut()
        .ok_or_else(|| CliError::Protocol("agent returned non-object item".into()))?;
    if let Some(name) = args.name {
        obj.insert("name".into(), json!(name));
    }
    if let Some(notes) = args.notes {
        obj.insert("notes".into(), json!(notes));
    }
    if let Some(fav) = args.favorite {
        obj.insert("favorite".into(), json!(fav));
    }

    let new_pw = if args.password_stdin {
        Some(read_password_secure("New item password: ", true)?)
    } else {
        None
    };

    if args.username.is_some() || new_pw.is_some() {
        let data = obj
            .get_mut("data")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| CliError::Protocol("item missing `data` object".into()))?;
        if let Some(username) = args.username {
            data.insert("username".into(), json!(username));
        }
        if let Some(pw) = new_pw {
            data.insert("password".into(), json!(&*pw));
        }
    }

    Ok(item)
}

fn load_json_arg(spec: &str) -> Result<Value, CliError> {
    let raw = if spec == "-" {
        let mut buf = Zeroizing::new(String::new());
        std::io::stdin().read_to_string(&mut buf)?;
        buf
    } else if let Some(path) = spec.strip_prefix('@') {
        Zeroizing::new(fs::read_to_string(path)?)
    } else {
        Zeroizing::new(spec.to_owned())
    };
    Ok(serde_json::from_str(&raw)?)
}

/// Reads a secret from stdin without terminal echo when interactive.
fn read_password_secure(prompt: &str, force_stdin: bool) -> Result<Zeroizing<String>, CliError> {
    let stdin = std::io::stdin();
    let is_tty = !force_stdin && stdin.is_terminal();

    if !is_tty {
        let mut buf = Zeroizing::new(String::new());
        let bytes = stdin.lock().read_line(&mut buf)?;
        if bytes == 0 && buf.is_empty() {
            return Err(CliError::InvalidInput(
                "no password provided on stdin".into(),
            ));
        }
        trim_trailing_newline(&mut buf);
        return Ok(buf);
    }

    read_password_no_echo_tty(prompt)
}

fn read_two_passwords_secure(
    prompt1: &str,
    prompt2: &str,
    force_stdin: bool,
) -> Result<(Zeroizing<String>, Zeroizing<String>), CliError> {
    let stdin = std::io::stdin();
    let is_tty = !force_stdin && stdin.is_terminal();

    if !is_tty {
        let mut locked = stdin.lock();
        let mut p1 = Zeroizing::new(String::new());
        let b1 = locked.read_line(&mut p1)?;
        if b1 == 0 && p1.is_empty() {
            return Err(CliError::InvalidInput(
                "no password provided on stdin".into(),
            ));
        }
        trim_trailing_newline(&mut p1);

        let mut p2 = Zeroizing::new(String::new());
        let b2 = locked.read_line(&mut p2)?;
        if b2 == 0 && p2.is_empty() {
            return Err(CliError::InvalidInput(
                "expected second password line on stdin".into(),
            ));
        }
        trim_trailing_newline(&mut p2);
        return Ok((p1, p2));
    }

    let p1 = read_password_no_echo_tty(prompt1)?;
    let p2 = read_password_no_echo_tty(prompt2)?;
    Ok((p1, p2))
}

pub(crate) fn write_sensitive_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)?;

    struct TempCleanup {
        path: PathBuf,
        armed: bool,
    }
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            if self.armed {
                let _ = fs::remove_file(&self.path);
            }
        }
    }

    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("sensitive");
    let pid = std::process::id();

    let mut created = None;
    for _ in 0..64 {
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let candidate = parent.join(format!(".{base_name}.tmp-{pid}-{nanos}-{seq}"));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(CliError::Io(err)),
        }
    }

    let (tmp_path, mut file) = created.ok_or_else(|| {
        CliError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary file for sensitive output",
        ))
    })?;
    let mut cleanup = TempCleanup {
        path: tmp_path.clone(),
        armed: true,
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }

    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    fs::rename(&tmp_path, path)?;
    cleanup.armed = false;
    Ok(())
}

fn trim_trailing_newline(buf: &mut Zeroizing<String>) {
    while buf.ends_with('\n') || buf.ends_with('\r') {
        buf.pop();
    }
}

#[cfg(unix)]
fn read_password_no_echo_tty(prompt: &str) -> Result<Zeroizing<String>, CliError> {
    struct TermiosGuard {
        fd: libc::c_int,
        orig: libc::termios,
    }
    impl Drop for TermiosGuard {
        fn drop(&mut self) {
            // SAFETY: `self.orig` was initialized by `tcgetattr` for `self.fd`.
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
            }
        }
    }

    let fd = libc::STDIN_FILENO;
    let mut orig = std::mem::MaybeUninit::<libc::termios>::uninit();
    // SAFETY: `orig` is valid for writing `termios` for `fd`.
    if unsafe { libc::tcgetattr(fd, orig.as_mut_ptr()) } != 0 {
        return Err(CliError::Io(std::io::Error::last_os_error()));
    }
    // SAFETY: `tcgetattr` succeeded above.
    let orig = unsafe { orig.assume_init() };
    let mut no_echo = orig;
    no_echo.c_lflag &= !libc::ECHO;

    // SAFETY: `no_echo` is a valid modified copy of `orig`.
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &no_echo) } != 0 {
        return Err(CliError::Io(std::io::Error::last_os_error()));
    }
    let _guard = TermiosGuard { fd, orig };

    {
        let mut stderr = std::io::stderr().lock();
        write!(stderr, "{prompt}")?;
        stderr.flush()?;
    }

    let mut buf = Zeroizing::new(String::new());
    let read_res = std::io::stdin().lock().read_line(&mut buf);
    {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr);
    }
    let bytes = read_res?;
    if bytes == 0 && buf.is_empty() {
        return Err(CliError::InvalidInput("no password provided".into()));
    }
    trim_trailing_newline(&mut buf);
    Ok(buf)
}

#[cfg(windows)]
fn read_password_no_echo_tty(prompt: &str) -> Result<Zeroizing<String>, CliError> {
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
    };

    struct ConsoleModeGuard {
        handle: HANDLE,
        orig_mode: u32,
    }
    impl Drop for ConsoleModeGuard {
        fn drop(&mut self) {
            unsafe {
                SetConsoleMode(self.handle, self.orig_mode);
            }
        }
    }

    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(CliError::Io(std::io::Error::last_os_error()));
    }
    let mut orig_mode = 0u32;
    if unsafe { GetConsoleMode(handle, &mut orig_mode) } == 0 {
        return Err(CliError::Io(std::io::Error::last_os_error()));
    }
    if unsafe { SetConsoleMode(handle, orig_mode & !ENABLE_ECHO_INPUT) } == 0 {
        return Err(CliError::Io(std::io::Error::last_os_error()));
    }
    let _guard = ConsoleModeGuard { handle, orig_mode };

    {
        let mut stderr = std::io::stderr().lock();
        write!(stderr, "{prompt}")?;
        stderr.flush()?;
    }

    let mut buf = Zeroizing::new(String::new());
    let read_res = std::io::stdin().lock().read_line(&mut buf);
    {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr);
    }
    let bytes = read_res?;
    if bytes == 0 && buf.is_empty() {
        return Err(CliError::InvalidInput("no password provided".into()));
    }
    trim_trailing_newline(&mut buf);
    Ok(buf)
}

pub(crate) struct DefaultEndpoints {
    pub(crate) primary: PathBuf,
    pub(crate) nm: PathBuf,
}

pub(crate) fn default_endpoints() -> Result<DefaultEndpoints, CliError> {
    #[cfg(unix)]
    {
        let runtime_dir = env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
            .unwrap_or_else(|| PathBuf::from(".freshwarden"))
            .join("freshwarden");
        Ok(DefaultEndpoints {
            primary: runtime_dir.join("agent.sock"),
            nm: runtime_dir.join("nm.sock"),
        })
    }
    #[cfg(windows)]
    {
        let sid = fw_agent::transport::current_user_sid()?;
        let sanitized: String = sid
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        Ok(DefaultEndpoints {
            primary: PathBuf::from(format!(r"\\.\pipe\freshwarden-agent-{sanitized}")),
            nm: PathBuf::from(format!(r"\\.\pipe\freshwarden-nm-{sanitized}")),
        })
    }
}

fn pid_file_path(primary: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        primary.with_extension("pid")
    }
    #[cfg(windows)]
    {
        let base = env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(env::temp_dir)
            .join("freshwarden");
        let name = primary
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("agent");
        base.join(format!("{name}.pid"))
    }
}

async fn connect_client(
    primary: &Path,
    allow_auto_spawn: bool,
    default_nm: Option<&Path>,
    debug: bool,
) -> Result<AgentClient, CliError> {
    match AgentClient::connect(primary).await {
        Ok(client) => Ok(client),
        Err(err) if allow_auto_spawn && is_unreachable_agent_error(&err) => {
            spawn_and_wait_agent(primary, default_nm, None, None, None, None, debug).await?;
            Ok(AgentClient::connect(primary).await?)
        }
        Err(err) => Err(CliError::Agent(err)),
    }
}

pub(crate) fn is_unreachable_agent_error(err: &AgentError) -> bool {
    match err {
        AgentError::Io(io_err) => matches!(
            io_err.kind(),
            std::io::ErrorKind::NotFound
                | std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::ConnectionReset
        ),
        _ => false,
    }
}

fn find_agent_binary() -> PathBuf {
    if let Some(explicit) = env::var_os("FW_AGENT_BIN") {
        return PathBuf::from(explicit);
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(format!("fw-agent{}", env::consts::EXE_SUFFIX));
            if sibling.exists() {
                return sibling;
            }
        }
    }
    PathBuf::from(format!("fw-agent{}", env::consts::EXE_SUFFIX))
}

#[allow(clippy::too_many_arguments)]
fn spawn_agent_process(
    primary: &Path,
    nm: Option<&Path>,
    ssh_socket: Option<&Path>,
    db: Option<&Path>,
    server_url: Option<&str>,
    idle_timeout_secs: Option<u64>,
    debug: bool,
) -> Result<Child, CliError> {
    let bin = find_agent_binary();
    let mut cmd = ProcessCommand::new(&bin);
    cmd.arg("--primary").arg(primary);
    if let Some(nm_path) = nm {
        cmd.arg("--nm").arg(nm_path);
    }
    if let Some(ssh_path) = ssh_socket {
        cmd.arg("--ssh-socket").arg(ssh_path);
    }
    if let Some(db_path) = db {
        cmd.arg("--db").arg(db_path);
    }
    if let Some(url) = server_url {
        cmd.arg("--server-url").arg(url);
    }
    if let Some(timeout) = idle_timeout_secs {
        cmd.arg("--idle-timeout-secs").arg(timeout.to_string());
    }
    if debug {
        cmd.arg("--debug");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `setsid` is async-signal-safe and detaches the background daemon from
        // the caller's controlling terminal session.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
    }

    cmd.spawn().map_err(|err| {
        CliError::Io(std::io::Error::new(
            err.kind(),
            format!("failed to spawn fw-agent ({}): {err}", bin.display()),
        ))
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn spawn_and_wait_agent(
    primary: &Path,
    nm: Option<&Path>,
    ssh_socket: Option<&Path>,
    db: Option<&Path>,
    server_url: Option<&str>,
    idle_timeout_secs: Option<u64>,
    debug: bool,
) -> Result<u32, CliError> {
    let mut child = spawn_agent_process(
        primary,
        nm,
        ssh_socket,
        db,
        server_url,
        idle_timeout_secs,
        debug,
    )?;
    let pid = child.id();

    let deadline = Instant::now() + AUTO_SPAWN_TIMEOUT;
    let mut delay = Duration::from_millis(15);

    loop {
        let primary_ready = AgentClient::connect(primary).await.is_ok();
        let nm_ready = match nm {
            Some(nm_path) => AgentClient::connect(nm_path).await.is_ok(),
            None => true,
        };
        if primary_ready && nm_ready {
            // Write the PID file only after our child (or a racing peer) is listening
            // so `fw-agent` has already created the private runtime directory (0700).
            if let Ok(None) = child.try_wait() {
                write_pid_file(primary, pid);
            }
            return Ok(pid);
        }
        if let Ok(Some(status)) = child.try_wait() {
            // Another concurrent fw-agent may have won the bind race.
            let nm_ready = match nm {
                Some(nm_path) => AgentClient::connect(nm_path).await.is_ok(),
                None => true,
            };
            if AgentClient::connect(primary).await.is_ok() && nm_ready {
                return Ok(pid);
            }
            return Err(CliError::Protocol(format!(
                "fw-agent exited early during startup with status {status}"
            )));
        }
        let now = Instant::now();
        if now >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let mut missing = Vec::new();
            if !primary_ready {
                missing.push(format!("primary ({})", primary.display()));
            }
            if let Some(nm_path) = nm {
                if !nm_ready {
                    missing.push(format!("nm ({})", nm_path.display()));
                }
            }
            let detail = if missing.is_empty() {
                primary.display().to_string()
            } else {
                missing.join(", ")
            };
            return Err(CliError::Protocol(format!(
                "timed out waiting for fw-agent to listen at {detail}"
            )));
        }
        tokio::time::sleep(delay.min(deadline - now)).await;
        delay = (delay * 2).min(Duration::from_millis(200));
    }
}

fn write_pid_file(primary: &Path, pid: u32) {
    let path = pid_file_path(primary);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if !parent.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            let _ = builder.create(parent);
        }
    }
    let _ = fs::write(&path, format!("{pid}\n"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
}

fn is_fw_agent_exe_name(name: &str) -> bool {
    let trimmed = name.trim();
    let without_deleted = trimmed.strip_suffix(" (deleted)").unwrap_or(trimmed);
    let stem = without_deleted
        .strip_suffix(".exe")
        .or_else(|| without_deleted.strip_suffix(".EXE"))
        .unwrap_or(without_deleted);
    stem == "fw-agent"
}

fn is_fw_agent_process(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe")) else {
            return false;
        };
        exe.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_fw_agent_exe_name)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let Ok(output) = ProcessCommand::new("ps")
            .args(["-p", &pid.to_string(), "-o", "comm="])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        else {
            return false;
        };
        if !output.status.success() {
            return false;
        }
        let comm = String::from_utf8_lossy(&output.stdout);
        let comm = comm.trim();
        Path::new(comm)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_fw_agent_exe_name)
    }
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::OpenProcess;

        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

        #[link(name = "kernel32")]
        extern "system" {
            fn QueryFullProcessImageNameW(
                h_process: *mut c_void,
                dw_flags: u32,
                lp_exe_name: *mut u16,
                lpdw_size: *mut u32,
            ) -> i32;
        }

        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return false;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe {
            QueryFullProcessImageNameW(handle.cast(), 0, buf.as_mut_ptr(), &mut len) != 0
        };
        unsafe {
            CloseHandle(handle);
        }
        if !ok || len == 0 {
            return false;
        }
        let image_path = String::from_utf16_lossy(&buf[..len as usize]);
        Path::new(&image_path)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_fw_agent_exe_name)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

fn stop_agent_by_pid_file(primary: &Path) -> Result<bool, CliError> {
    let path = pid_file_path(primary);
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(CliError::Io(err)),
    };
    let pid: u32 = match raw.trim().parse::<u32>().ok().filter(|&p| p > 0) {
        Some(p) => p,
        None => {
            let _ = fs::remove_file(&path);
            return Ok(false);
        }
    };

    if !is_fw_agent_process(pid) {
        let _ = fs::remove_file(&path);
        return Ok(false);
    }

    let terminated = terminate_pid(pid)?;
    let _ = fs::remove_file(&path);
    Ok(terminated)
}

#[cfg(unix)]
fn terminate_pid(pid: u32) -> Result<bool, CliError> {
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return Ok(false);
    };
    if raw_pid <= 0 {
        return Ok(false);
    }
    // SAFETY: `raw_pid` is strictly positive, so `kill` targets only that single process.
    let rc = unsafe { libc::kill(raw_pid, libc::SIGTERM) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(false);
        }
        return Err(CliError::Io(err));
    }

    for _ in 0..40 {
        // SAFETY: `kill(pid, 0)` probes whether the process still exists.
        let alive = unsafe { libc::kill(raw_pid, 0) };
        if alive != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(true)
}

#[cfg(windows)]
fn terminate_pid(pid: u32) -> Result<bool, CliError> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if handle.is_null() {
        return Ok(false);
    }
    let ok = unsafe { TerminateProcess(handle, 0) };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        return Err(CliError::Io(std::io::Error::last_os_error()));
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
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
