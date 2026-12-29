use std::fs;
use std::io::{Read as _, Write as _};
use std::path::Path;

use clap::Args;
use fw_agent::{AgentClient, AgentRequest};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::output::{print_output, OutputKind};
use crate::CliError;

use super::auth::{read_password_secure, read_two_passwords_secure};
use super::export::{run_change_password_command, run_delete_account_command, run_export_command};
use super::{call_agent, sort_summary_list, Command, SshAgentSubcommand};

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
    /// Read item notes from stdin (cannot be combined with other stdin flags)
    #[arg(long, conflicts_with = "notes")]
    pub notes_stdin: bool,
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
    /// Read item notes from stdin (cannot be combined with --password-stdin or --from-json -)
    #[arg(long, conflicts_with = "notes")]
    pub notes_stdin: bool,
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

pub(super) async fn run_vault_command(
    json_mode: bool,
    client: &mut AgentClient,
    command: Command,
) -> Result<(), CliError> {
    match command {
        Command::Logout => {
            let val = call_agent(client, AgentRequest::Logout).await?;
            print_output(json_mode, OutputKind::Logout, &val)
        }
        Command::Unlock(args) => {
            let account_id = args.account.or(args.account_flag).ok_or_else(|| {
                CliError::InvalidInput("account ID is required for unlock".into())
            })?;
            let password = read_password_secure("Master password: ", args.password_stdin)?;
            let req = AgentRequest::Unlock {
                account_id,
                password,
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
        Command::Totp {
            target,
            secret,
            secret_stdin,
        } => {
            let (secret_or_uri, matched_item_id) = if secret_stdin {
                (
                    read_password_secure("TOTP secret or otpauth URI: ", true)?,
                    None,
                )
            } else {
                if secret {
                    warn_deprecated_argv(
                        "warning: --secret exposes TOTP material in process arguments; prefer --secret-stdin",
                    );
                }
                let t = target.ok_or_else(|| {
                    CliError::InvalidInput("item ID or secret is required for totp".into())
                })?;
                resolve_totp_target(client, t, secret).await?
            };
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
        Command::Export(args) => run_export_command(json_mode, client, args).await,
        Command::ChangePassword(args) => run_change_password_command(json_mode, client, args).await,
        Command::DeleteAccount(args) => run_delete_account_command(json_mode, client, args).await,
        Command::SshAgent { action } => run_ssh_agent_subcommand(json_mode, client, action).await,
        Command::Login(_) | Command::Agent { .. } | Command::NativeMessaging { .. } => {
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

async fn resolve_totp_target(
    client: &mut AgentClient,
    target: String,
    force_secret: bool,
) -> Result<(Zeroizing<String>, Option<String>), CliError> {
    if force_secret || target.starts_with("otpauth://") {
        return Ok((Zeroizing::new(target), None));
    }

    match call_agent(client, AgentRequest::Get { id: target.clone() }).await {
        Ok(item) => {
            let totp = item
                .get("data")
                .and_then(|d| d.get("totp"))
                .and_then(Value::as_str)
                .map(|s| Zeroizing::new(s.to_owned()));
            totp.map(|s| (s, Some(target.clone()))).ok_or_else(|| {
                CliError::InvalidInput(format!("item `{target}` has no TOTP secret configured"))
            })
        }
        Err(CliError::Remote { code, .. }) if code == "NOT_FOUND" => {
            Ok((Zeroizing::new(target), None))
        }
        Err(err) => Err(err),
    }
}

fn warn_deprecated_argv(message: &str) {
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{message}");
}

fn read_notes_from_stdin() -> Result<Zeroizing<String>, CliError> {
    let mut buf = Zeroizing::new(String::new());
    std::io::stdin().lock().read_to_string(&mut buf)?;
    Ok(buf)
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
        if args.notes_stdin && spec == "-" {
            return Err(CliError::InvalidInput(
                "`--notes-stdin` cannot be combined with `--from-json -`".into(),
            ));
        }
        return load_json_arg(&spec);
    }

    if args.notes_stdin && (args.password_stdin || args.totp_stdin) {
        return Err(CliError::InvalidInput(
            "`--notes-stdin` cannot be combined with `--password-stdin` or `--totp-stdin`".into(),
        ));
    }
    if args.totp.is_some() {
        warn_deprecated_argv(
            "warning: --totp exposes TOTP material in process arguments; prefer --totp-stdin",
        );
    }
    let notes = if args.notes_stdin {
        Some((*read_notes_from_stdin()?).clone())
    } else {
        if args.notes.is_some() {
            warn_deprecated_argv(
                "warning: --notes may expose sensitive content in process arguments; prefer --notes-stdin",
            );
        }
        args.notes
    };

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
        "notes": notes,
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
        if args.notes_stdin && spec == "-" {
            return Err(CliError::InvalidInput(
                "`--notes-stdin` cannot be combined with `--from-json -`".into(),
            ));
        }
        return load_json_arg(&spec);
    }
    if args.notes_stdin && args.password_stdin {
        return Err(CliError::InvalidInput(
            "`--notes-stdin` cannot be combined with `--password-stdin`".into(),
        ));
    }
    let notes_stdin_val = if args.notes_stdin {
        Some(read_notes_from_stdin()?)
    } else {
        if args.notes.is_some() {
            warn_deprecated_argv(
                "warning: --notes may expose sensitive content in process arguments; prefer --notes-stdin",
            );
        }
        None
    };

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
    } else if let Some(notes_val) = notes_stdin_val {
        obj.insert("notes".into(), json!(&*notes_val));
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
        warn_deprecated_argv(
            "warning: inline --from-json exposes item data in process arguments; prefer --from-json - or --from-json @path",
        );
        Zeroizing::new(spec.to_owned())
    };
    Ok(serde_json::from_str(&raw)?)
}
