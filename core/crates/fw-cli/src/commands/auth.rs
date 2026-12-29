use std::fs;
use std::io::{BufRead as _, IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};

use clap::Args;
use fw_agent::{AgentClient, AgentRequest, TwoFactorDto};
use zeroize::Zeroizing;

use crate::output::{print_output, OutputKind};
use crate::CliError;

use super::call_agent;

const MAX_CA_CERT_BYTES: u64 = 1024 * 1024;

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

pub(super) fn validate_login_args(args: &LoginArgs) -> Result<(), CliError> {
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

pub(super) fn load_custom_ca_pem(path: Option<&Path>) -> Result<Option<String>, CliError> {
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

pub(super) async fn run_login_command(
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
            new_device_otp: args.new_device_otp.map(Zeroizing::new),
        }
    };
    let val = call_agent(client, req).await?;
    print_output(json_mode, OutputKind::Login, &val)
}

/// Reads a secret from stdin without terminal echo when interactive.
pub(super) fn read_password_secure(
    prompt: &str,
    force_stdin: bool,
) -> Result<Zeroizing<String>, CliError> {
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

pub(super) fn read_two_passwords_secure(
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
