use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::protocol::AgentError;

/// Verified peer identity information for an accepted local IPC connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCredentials {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub pid: Option<i32>,
}

/// Cross-platform authenticated local IPC stream.
pub struct LocalStream {
    #[cfg(unix)]
    inner: tokio::net::UnixStream,
    #[cfg(windows)]
    inner: WindowsPipeStream,
}

impl AsyncRead for LocalStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        #[cfg(unix)]
        {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
        #[cfg(windows)]
        {
            match &mut self.inner {
                WindowsPipeStream::Server(s) => Pin::new(s).poll_read(cx, buf),
                WindowsPipeStream::Client(c) => Pin::new(c).poll_read(cx, buf),
            }
        }
    }
}

impl AsyncWrite for LocalStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        #[cfg(unix)]
        {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
        #[cfg(windows)]
        {
            match &mut self.inner {
                WindowsPipeStream::Server(s) => Pin::new(s).poll_write(cx, buf),
                WindowsPipeStream::Client(c) => Pin::new(c).poll_write(cx, buf),
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        #[cfg(unix)]
        {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        #[cfg(windows)]
        {
            match &mut self.inner {
                WindowsPipeStream::Server(s) => Pin::new(s).poll_flush(cx),
                WindowsPipeStream::Client(c) => Pin::new(c).poll_flush(cx),
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        #[cfg(unix)]
        {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
        #[cfg(windows)]
        {
            match &mut self.inner {
                WindowsPipeStream::Server(s) => Pin::new(s).poll_shutdown(cx),
                WindowsPipeStream::Client(c) => Pin::new(c).poll_shutdown(cx),
            }
        }
    }
}

#[cfg(unix)]
pub use self::unix_impl::{bind, connect, current_uid, LocalListener};

#[cfg(windows)]
pub use self::windows_impl::{bind, connect, current_user_sid, LocalListener};

/// Sanitizes a Windows SID string for safe inclusion in a named pipe path.
pub fn sanitize_user_sid(sid: &str) -> String {
    sid.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Returns the sanitized Windows SID of the current process user for named pipe paths.
#[cfg(windows)]
pub fn sanitized_user_sid() -> Result<String, AgentError> {
    let sid = current_user_sid()?;
    Ok(sanitize_user_sid(&sid))
}

/// Returns the default user-private runtime directory for local IPC sockets on Unix.
#[cfg(unix)]
pub fn default_runtime_dir() -> Result<PathBuf, AgentError> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".local/state"))
        })
        .ok_or_else(|| {
            AgentError::InsecureEndpoint("neither XDG_RUNTIME_DIR nor HOME is set".into())
        })?;
    Ok(base.join("freshwarden"))
}

/// Returns the default user-private primary IPC endpoint matching `fw-agent`.
pub fn default_primary_endpoint() -> Result<PathBuf, AgentError> {
    #[cfg(unix)]
    {
        Ok(default_runtime_dir()?.join("agent.sock"))
    }
    #[cfg(windows)]
    {
        let sid = sanitized_user_sid()?;
        Ok(PathBuf::from(format!(r"\\.\pipe\freshwarden-agent-{sid}")))
    }
}

/// Returns the default user-private Native Messaging IPC endpoint matching `fw-agent`.
pub fn default_nm_endpoint() -> Result<PathBuf, AgentError> {
    #[cfg(unix)]
    {
        Ok(default_runtime_dir()?.join("nm.sock"))
    }
    #[cfg(windows)]
    {
        let sid = sanitized_user_sid()?;
        Ok(PathBuf::from(format!(r"\\.\pipe\freshwarden-nm-{sid}")))
    }
}

#[cfg(any(windows, test))]
const WINDOWS_ERROR_PIPE_BUSY: i32 = 231;

#[cfg(any(windows, test))]
const WINDOWS_PIPE_BUSY_DEADLINE: std::time::Duration = std::time::Duration::from_secs(3);

#[cfg(any(windows, test))]
fn is_pipe_busy_error(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(WINDOWS_ERROR_PIPE_BUSY)
}

#[cfg(any(windows, test))]
fn pipe_busy_backoff(attempt: u32, jitter_seed: u64) -> std::time::Duration {
    let base_ms: u64 = match attempt {
        0 => 5,
        1 => 10,
        _ => 25,
    };
    let mixed = jitter_seed
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(u64::from(attempt).wrapping_mul(1_442_695_040_888_963_407));
    let jitter_ms = (mixed >> 32) % 6;
    std::time::Duration::from_millis(base_ms + jitter_ms)
}

#[cfg(any(windows, test))]
async fn retry_pipe_busy<T, F>(
    deadline_duration: std::time::Duration,
    mut open_fn: F,
) -> Result<T, AgentError>
where
    F: FnMut() -> std::io::Result<T>,
{
    let deadline = tokio::time::Instant::now() + deadline_duration;
    let mut attempt: u32 = 0;
    let pid_seed = u64::from(std::process::id());
    loop {
        match open_fn() {
            Ok(val) => return Ok(val),
            Err(err) if is_pipe_busy_error(&err) => {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Err(AgentError::Io(err));
                }
                let time_nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .subsec_nanos();
                let delay = pipe_busy_backoff(attempt, pid_seed ^ u64::from(time_nanos));
                let remaining = deadline.saturating_duration_since(now);
                tokio::time::sleep(delay.min(remaining)).await;
                attempt = attempt.saturating_add(1);
            }
            Err(err) => return Err(AgentError::Io(err)),
        }
    }
}

/// Completes a Windows named-pipe `accept()` transition on `slot`.
///
/// If `connect_result` failed (e.g. `ERROR_NO_DATA` / `ERROR_BROKEN_PIPE` from an early client
/// disconnect), resets `slot` via `disconnect()` — falling back to creating a fresh pipe instance
/// if `disconnect()` fails — so subsequent `ConnectNamedPipe` calls do not spin on a closing handle.
/// If `connect_result` succeeded but allocating the replacement instance fails, disconnects `slot`
/// before propagating the error so it does not remain bound to the already-connected client.
#[cfg(any(windows, test))]
fn finish_pipe_accept<S, FDisconnect, FCreate>(
    slot: &mut S,
    connect_result: std::io::Result<()>,
    disconnect: FDisconnect,
    create_replacement: FCreate,
) -> Result<S, AgentError>
where
    FDisconnect: FnOnce(&S) -> std::io::Result<()>,
    FCreate: FnOnce() -> Result<S, AgentError>,
{
    if let Err(err) = connect_result {
        if disconnect(slot).is_err() {
            *slot = create_replacement()?;
        }
        return Err(AgentError::Io(err));
    }
    let replacement = match create_replacement() {
        Ok(replacement) => replacement,
        Err(err) => {
            let _ = disconnect(slot);
            return Err(err);
        }
    };
    Ok(std::mem::replace(slot, replacement))
}

#[cfg(windows)]
enum WindowsPipeStream {
    Server(tokio::net::windows::named_pipe::NamedPipeServer),
    Client(tokio::net::windows::named_pipe::NamedPipeClient),
}

#[cfg(unix)]
mod unix_impl {
    use std::fs::{self, DirBuilder};
    use std::io::ErrorKind;
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixStream as StdUnixStream;
    use std::path::{Path, PathBuf};

    use tokio::net::{UnixListener, UnixStream};

    use super::{LocalStream, PeerCredentials};
    use crate::protocol::AgentError;

    /// Returns the effective UID of the current process.
    pub fn current_uid() -> u32 {
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        unsafe { libc::geteuid() }
    }

    /// Unix domain socket listener enforcing `0700` parent directory, `0600` socket file,
    /// and same-UID peer checks via `SO_PEERCRED` (Linux) / `getpeereid` (macOS/BSD).
    pub struct LocalListener {
        inner: UnixListener,
        path: PathBuf,
        dev: u64,
        ino: u64,
    }

    impl LocalListener {
        pub async fn accept(&self) -> Result<(LocalStream, PeerCredentials), AgentError> {
            let (stream, _) = self.inner.accept().await?;
            let creds = verify_peer_uid(&stream)?;
            Ok((LocalStream { inner: stream }, creds))
        }
    }

    impl Drop for LocalListener {
        fn drop(&mut self) {
            // Unlink only if the path still refers to the exact socket inode we bound.
            if let Ok(meta) = fs::symlink_metadata(&self.path) {
                if meta.file_type().is_socket() && meta.dev() == self.dev && meta.ino() == self.ino
                {
                    let _ = fs::remove_file(&self.path);
                }
            }
        }
    }

    pub fn bind(path: &Path) -> Result<LocalListener, AgentError> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                AgentError::InsecureEndpoint("socket path must have a parent directory".into())
            })?;
        let my_uid = current_uid();
        ensure_private_parent_dir(parent, my_uid)?;
        remove_stale_socket_if_present(path, my_uid)?;

        let listener = UnixListener::bind(path)?;
        // Parent directory is already user-owned 0700, so no other user can traverse to `path`
        // before chmod completes. Avoid mutating process-global umask.
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;

        let meta = fs::symlink_metadata(path)?;
        if !meta.file_type().is_socket() {
            return Err(AgentError::InsecureEndpoint(format!(
                "bound endpoint {} is not a Unix socket",
                path.display()
            )));
        }
        if meta.uid() != my_uid {
            return Err(AgentError::InsecureEndpoint(format!(
                "socket {} is not owned by current uid {my_uid}",
                path.display()
            )));
        }
        let mode = meta.mode() & 0o777;
        if mode != 0o600 {
            return Err(AgentError::InsecureEndpoint(format!(
                "socket {} has mode {mode:o}, expected 600",
                path.display()
            )));
        }

        Ok(LocalListener {
            inner: listener,
            path: path.to_path_buf(),
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }

    pub async fn connect(path: &Path) -> Result<LocalStream, AgentError> {
        let stream = UnixStream::connect(path).await?;
        let _ = verify_peer_uid(&stream)?;
        Ok(LocalStream { inner: stream })
    }

    fn ensure_private_parent_dir(parent: &Path, my_uid: u32) -> Result<(), AgentError> {
        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(AgentError::InsecureEndpoint(format!(
                        "socket parent {} must be a real directory",
                        parent.display()
                    )));
                }
                if meta.uid() != my_uid {
                    return Err(AgentError::InsecureEndpoint(format!(
                        "socket parent {} is owned by uid {}, expected {my_uid}",
                        parent.display(),
                        meta.uid()
                    )));
                }
                if (meta.mode() & 0o777) != 0o700 {
                    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
            }
            Err(e) => return Err(AgentError::Io(e)),
        }

        let meta = fs::symlink_metadata(parent)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(AgentError::InsecureEndpoint(format!(
                "socket parent {} must be a real directory",
                parent.display()
            )));
        }
        if meta.uid() != my_uid {
            return Err(AgentError::InsecureEndpoint(format!(
                "socket parent {} is owned by uid {}, expected {my_uid}",
                parent.display(),
                meta.uid()
            )));
        }
        let mode = meta.mode() & 0o777;
        if mode != 0o700 {
            return Err(AgentError::InsecureEndpoint(format!(
                "socket parent {} has mode {mode:o}, expected 700",
                parent.display()
            )));
        }
        Ok(())
    }

    fn remove_stale_socket_if_present(path: &Path, my_uid: u32) -> Result<(), AgentError> {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(AgentError::Io(e)),
        };

        if !meta.file_type().is_socket() {
            return Err(AgentError::InsecureEndpoint(format!(
                "refusing to replace non-socket path {}",
                path.display()
            )));
        }
        if meta.uid() != my_uid {
            return Err(AgentError::InsecureEndpoint(format!(
                "refusing to replace socket {} owned by uid {}",
                path.display(),
                meta.uid()
            )));
        }

        match StdUnixStream::connect(path) {
            Ok(_) => Err(AgentError::InsecureEndpoint(format!(
                "socket {} is already active",
                path.display()
            ))),
            Err(e) if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => {
                fs::remove_file(path)?;
                Ok(())
            }
            Err(e) => Err(AgentError::Io(e)),
        }
    }

    fn verify_peer_uid(stream: &UnixStream) -> Result<PeerCredentials, AgentError> {
        // `UnixStream::peer_cred` uses `SO_PEERCRED` on Linux and `getpeereid` on macOS/BSD.
        let cred = stream.peer_cred()?;
        let expected_uid = current_uid();
        if cred.uid() != expected_uid {
            return Err(AgentError::PeerVerificationFailed(format!(
                "peer uid {} does not match current uid {expected_uid}",
                cred.uid()
            )));
        }
        Ok(PeerCredentials {
            uid: Some(cred.uid()),
            gid: Some(cred.gid()),
            pid: cred.pid(),
        })
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr;

    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};
    use tokio::sync::Mutex;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        EqualSid, GetTokenInformation, TokenUser, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::{LocalStream, PeerCredentials, WindowsPipeStream};
    use crate::protocol::AgentError;

    const _: () = assert!(std::mem::align_of::<u64>() >= std::mem::align_of::<TOKEN_USER>());

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    struct OwnedLocalAlloc(*mut core::ffi::c_void);
    impl Drop for OwnedLocalAlloc {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    /// 8-byte-aligned buffer owning a `TOKEN_USER` structure and its referenced SID bytes.
    struct CurrentUserToken {
        buf: Vec<u64>,
    }

    impl CurrentUserToken {
        fn query() -> Result<Self, AgentError> {
            unsafe {
                let mut raw_token: HANDLE = ptr::null_mut();
                if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) == 0 {
                    return Err(AgentError::Io(std::io::Error::last_os_error()));
                }
                let token = OwnedHandle(raw_token);

                let mut needed: u32 = 0;
                GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut needed);
                if needed == 0 {
                    return Err(AgentError::Io(std::io::Error::last_os_error()));
                }
                if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
                    return Err(AgentError::PeerVerificationFailed(
                        "TOKEN_USER response smaller than struct size".into(),
                    ));
                }

                let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
                let mut buf = vec![0u64; words];
                let buf_bytes = (buf.len() * std::mem::size_of::<u64>()) as u32;
                if GetTokenInformation(
                    token.0,
                    TokenUser,
                    buf.as_mut_ptr().cast(),
                    buf_bytes,
                    &mut needed,
                ) == 0
                {
                    return Err(AgentError::Io(std::io::Error::last_os_error()));
                }
                if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
                    return Err(AgentError::PeerVerificationFailed(
                        "TOKEN_USER response smaller than struct size".into(),
                    ));
                }

                Ok(Self { buf })
            }
        }

        fn sid(&self) -> PSID {
            // SAFETY: `buf` is `u64`-aligned (compile-time asserted >= align_of::<TOKEN_USER>())
            // and verified to contain at least `size_of::<TOKEN_USER>()` bytes.
            unsafe { (*(self.buf.as_ptr().cast::<TOKEN_USER>())).User.Sid }
        }
    }

    /// Windows Named Pipe listener restricted by a protected DACL to the current user SID.
    pub struct LocalListener {
        pipe_name: String,
        next_server: Mutex<NamedPipeServer>,
    }

    impl LocalListener {
        pub async fn accept(&self) -> Result<(LocalStream, PeerCredentials), AgentError> {
            let mut guard = self.next_server.lock().await;
            let connect_result = guard.connect().await;
            let connected = super::finish_pipe_accept(
                &mut *guard,
                connect_result,
                NamedPipeServer::disconnect,
                || create_secured_pipe(&self.pipe_name, false),
            )?;
            Ok((
                LocalStream {
                    inner: WindowsPipeStream::Server(connected),
                },
                PeerCredentials {
                    uid: None,
                    gid: None,
                    pid: None,
                },
            ))
        }
    }

    pub fn bind(path: &Path) -> Result<LocalListener, AgentError> {
        let pipe_name = validate_pipe_name(path)?;
        let server = create_secured_pipe(&pipe_name, true)?;
        Ok(LocalListener {
            pipe_name,
            next_server: Mutex::new(server),
        })
    }

    pub async fn connect(path: &Path) -> Result<LocalStream, AgentError> {
        let pipe_name = validate_pipe_name(path)?;
        let client = super::retry_pipe_busy(super::WINDOWS_PIPE_BUSY_DEADLINE, || {
            ClientOptions::new().open(&pipe_name)
        })
        .await?;
        verify_pipe_owner_sid(client.as_raw_handle() as HANDLE)?;
        Ok(LocalStream {
            inner: WindowsPipeStream::Client(client),
        })
    }

    /// Returns the string SID (e.g. `S-1-5-21-...`) of the current process user.
    pub fn current_user_sid() -> Result<String, AgentError> {
        let token = CurrentUserToken::query()?;
        unsafe {
            let mut sid_str_ptr: *mut u16 = ptr::null_mut();
            if ConvertSidToStringSidW(token.sid(), &mut sid_str_ptr) == 0 {
                return Err(AgentError::Io(std::io::Error::last_os_error()));
            }
            let _sid_guard = OwnedLocalAlloc(sid_str_ptr.cast());

            let mut len = 0usize;
            while *sid_str_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(sid_str_ptr, len);
            String::from_utf16(slice)
                .map_err(|_| AgentError::PeerVerificationFailed("invalid UTF-16 user SID".into()))
        }
    }

    fn verify_pipe_owner_sid(handle: HANDLE) -> Result<(), AgentError> {
        let current = CurrentUserToken::query()?;
        unsafe {
            let mut owner_sid: PSID = ptr::null_mut();
            let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
            let status = GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_sid,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            );
            if status != ERROR_SUCCESS {
                return Err(AgentError::Io(std::io::Error::from_raw_os_error(
                    status as i32,
                )));
            }
            let _sd_guard = OwnedLocalAlloc(sd);
            if owner_sid.is_null() || EqualSid(owner_sid, current.sid()) == 0 {
                return Err(AgentError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "named pipe owner SID does not match current user",
                )));
            }
            Ok(())
        }
    }

    fn validate_pipe_name(path: &Path) -> Result<String, AgentError> {
        let s = path
            .to_str()
            .ok_or_else(|| AgentError::InsecureEndpoint("pipe path must be valid UTF-8".into()))?;
        if !s.starts_with(r"\\.\pipe\") {
            return Err(AgentError::InsecureEndpoint(
                r"Windows endpoint must start with \\.\pipe\".into(),
            ));
        }
        Ok(s.to_string())
    }

    fn current_user_sid_sddl() -> Result<String, AgentError> {
        let sid = current_user_sid()?;
        Ok(format!("D:P(A;;GA;;;{sid})"))
    }

    fn create_secured_pipe(pipe_name: &str, first: bool) -> Result<NamedPipeServer, AgentError> {
        let sddl = current_user_sid_sddl()?;
        let sddl_wide: Vec<u16> = OsStr::new(&sddl)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        unsafe {
            let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            ) == 0
            {
                return Err(AgentError::Io(std::io::Error::last_os_error()));
            }
            let _sd_guard = OwnedLocalAlloc(sd);

            let mut sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };

            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(
                    pipe_name,
                    (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
                )
                .map_err(AgentError::Io)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn test_pipe_busy_backoff_progression_and_jitter_bounds() {
        assert_eq!(WINDOWS_PIPE_BUSY_DEADLINE, Duration::from_secs(3));
        for seed in [0u64, 1, 42, u64::MAX, 0xdead_beef_cafe_babe] {
            let d0 = pipe_busy_backoff(0, seed);
            let d1 = pipe_busy_backoff(1, seed);
            let d2 = pipe_busy_backoff(2, seed);
            let d10 = pipe_busy_backoff(10, seed);
            assert!(
                (Duration::from_millis(5)..=Duration::from_millis(10)).contains(&d0),
                "attempt 0 backoff out of range: {d0:?}"
            );
            assert!(
                (Duration::from_millis(10)..=Duration::from_millis(15)).contains(&d1),
                "attempt 1 backoff out of range: {d1:?}"
            );
            assert!(
                (Duration::from_millis(25)..=Duration::from_millis(30)).contains(&d2),
                "attempt 2 backoff out of range: {d2:?}"
            );
            assert!(
                (Duration::from_millis(25)..=Duration::from_millis(30)).contains(&d10),
                "attempt 10 backoff out of range: {d10:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_retry_pipe_busy_succeeds_after_transient_busy_errors() {
        let mut attempts = 0u32;
        let res = retry_pipe_busy(Duration::from_secs(1), || {
            attempts += 1;
            if attempts < 4 {
                Err(std::io::Error::from_raw_os_error(WINDOWS_ERROR_PIPE_BUSY))
            } else {
                Ok("connected")
            }
        })
        .await;
        assert_eq!(res.expect("must succeed after busy retries"), "connected");
        assert_eq!(attempts, 4);
    }

    #[tokio::test]
    async fn test_retry_pipe_busy_fails_immediately_on_non_busy_error() {
        let mut attempts = 0u32;
        let start = tokio::time::Instant::now();
        let err = retry_pipe_busy::<(), _>(Duration::from_secs(1), || {
            attempts += 1;
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "pipe missing",
            ))
        })
        .await
        .expect_err("non-busy error must fail immediately");
        assert_eq!(attempts, 1);
        assert!(start.elapsed() < Duration::from_millis(100));
        match err {
            AgentError::Io(io_err) => assert_eq!(io_err.kind(), std::io::ErrorKind::NotFound),
            other => panic!("expected IO NotFound error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_retry_pipe_busy_respects_deadline_when_permanently_busy() {
        let mut attempts = 0u32;
        let start = tokio::time::Instant::now();
        let err = retry_pipe_busy::<(), _>(Duration::from_millis(60), || {
            attempts += 1;
            Err(std::io::Error::from_raw_os_error(WINDOWS_ERROR_PIPE_BUSY))
        })
        .await
        .expect_err("permanently busy pipe must time out at deadline");
        let elapsed = start.elapsed();
        assert!(
            attempts >= 2,
            "expected retries before deadline, got {attempts}"
        );
        assert!(
            elapsed < Duration::from_millis(300),
            "retry loop must stay bounded by deadline, took {elapsed:?}"
        );
        match err {
            AgentError::Io(io_err) => {
                assert_eq!(io_err.raw_os_error(), Some(WINDOWS_ERROR_PIPE_BUSY))
            }
            other => panic!("expected IO ERROR_PIPE_BUSY, got {other:?}"),
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    struct FakePipe {
        id: u32,
    }

    #[test]
    fn test_finish_pipe_accept_replaces_slot_on_connect_success() {
        let mut slot = FakePipe { id: 1 };
        let mut disconnected = false;
        let connected = finish_pipe_accept(
            &mut slot,
            Ok(()),
            |_| {
                disconnected = true;
                Ok(())
            },
            || Ok(FakePipe { id: 2 }),
        )
        .expect("accept should succeed");
        assert_eq!(connected, FakePipe { id: 1 });
        assert_eq!(slot, FakePipe { id: 2 });
        assert!(!disconnected, "must not disconnect on happy path");
    }

    #[test]
    fn test_finish_pipe_accept_disconnects_slot_when_replacement_creation_fails() {
        let mut slot = FakePipe { id: 1 };
        let mut disconnected_id = None;
        let err = finish_pipe_accept(
            &mut slot,
            Ok(()),
            |pipe| {
                disconnected_id = Some(pipe.id);
                Ok(())
            },
            || {
                Err(AgentError::Io(std::io::Error::new(
                    std::io::ErrorKind::OutOfMemory,
                    "pipe creation failed",
                )))
            },
        )
        .expect_err("replacement failure must return error");
        assert_eq!(disconnected_id, Some(1));
        assert_eq!(slot, FakePipe { id: 1 });
        match err {
            AgentError::Io(io_err) => assert_eq!(io_err.kind(), std::io::ErrorKind::OutOfMemory),
            other => panic!("expected IO OutOfMemory error, got {other:?}"),
        }
    }

    #[test]
    fn test_finish_pipe_accept_disconnects_slot_on_early_client_disconnect() {
        const ERROR_NO_DATA: i32 = 232;
        let mut slot = FakePipe { id: 1 };
        let mut disconnected_id = None;
        let mut create_called = false;
        let err = finish_pipe_accept(
            &mut slot,
            Err(std::io::Error::from_raw_os_error(ERROR_NO_DATA)),
            |pipe| {
                disconnected_id = Some(pipe.id);
                Ok(())
            },
            || {
                create_called = true;
                Ok(FakePipe { id: 2 })
            },
        )
        .expect_err("connect failure must return error");
        assert_eq!(disconnected_id, Some(1));
        assert!(
            !create_called,
            "should reuse disconnected pipe when disconnect succeeds"
        );
        assert_eq!(slot, FakePipe { id: 1 });
        match err {
            AgentError::Io(io_err) => assert_eq!(io_err.raw_os_error(), Some(ERROR_NO_DATA)),
            other => panic!("expected IO ERROR_NO_DATA, got {other:?}"),
        }
    }

    #[test]
    fn test_finish_pipe_accept_recreates_slot_when_disconnect_fails() {
        const ERROR_BROKEN_PIPE: i32 = 109;
        let mut slot = FakePipe { id: 1 };
        let mut disconnected_id = None;
        let err = finish_pipe_accept(
            &mut slot,
            Err(std::io::Error::from_raw_os_error(ERROR_BROKEN_PIPE)),
            |pipe| {
                disconnected_id = Some(pipe.id);
                Err(std::io::Error::other("disconnect failed"))
            },
            || Ok(FakePipe { id: 2 }),
        )
        .expect_err("connect failure must return original error after slot replacement");
        assert_eq!(disconnected_id, Some(1));
        assert_eq!(slot, FakePipe { id: 2 });
        match err {
            AgentError::Io(io_err) => assert_eq!(io_err.raw_os_error(), Some(ERROR_BROKEN_PIPE)),
            other => panic!("expected IO ERROR_BROKEN_PIPE, got {other:?}"),
        }
    }

    #[test]
    fn test_finish_pipe_accept_propagates_create_error_when_disconnect_and_recreate_fail() {
        let mut slot = FakePipe { id: 1 };
        let err = finish_pipe_accept(
            &mut slot,
            Err(std::io::Error::from_raw_os_error(232)),
            |_| Err(std::io::Error::other("disconnect failed")),
            || {
                Err(AgentError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "recreate failed",
                )))
            },
        )
        .expect_err("recreate failure must propagate");
        assert_eq!(slot, FakePipe { id: 1 });
        match err {
            AgentError::Io(io_err) => {
                assert_eq!(io_err.kind(), std::io::ErrorKind::PermissionDenied)
            }
            other => panic!("expected IO PermissionDenied, got {other:?}"),
        }
    }
}
