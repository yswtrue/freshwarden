//! Atomic, restrictive-permission (`0600` on Unix) file writer.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

const MAX_TEMP_CREATE_ATTEMPTS: usize = 16;

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

/// Atomically writes `data` to `path` with restrictive `0o600` permissions on Unix.
///
/// Writes to a CSPRNG-named temporary file in the same directory with `0o600` creation
/// mode + `fchmod`, calls `sync_all()`, cleans up the temp file on any error via a `Drop`
/// guard, and replaces `path` atomically (with Windows-safe existing-file replacement).
pub fn write_atomic_0600(path: &Path, data: &[u8]) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "target path must not be empty",
        ));
    }
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            "target path must include a file name",
        )
    })?;

    if path.is_dir()
        || fs::symlink_metadata(path)
            .map(|m| m.is_dir())
            .unwrap_or(false)
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "target path must not be a directory",
        ));
    }

    let parent_dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            fs::create_dir_all(parent)?;
            parent
        }
        _ => Path::new("."),
    };

    let (mut file, tmp_path) = create_unique_temp_file(parent_dir, file_name)?;
    let mut guard = TempFileGuard::new(tmp_path.clone());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }

    file.write_all(data)?;
    file.sync_all()?;
    drop(file);

    replace_file(&tmp_path, path)?;
    guard.disarm();
    #[cfg(unix)]
    sync_parent_dir(parent_dir)?;
    Ok(())
}

#[cfg(unix)]
fn sync_parent_dir(dir: &Path) -> io::Result<()> {
    let dir_file = fs::File::open(dir)?;
    match dir_file.sync_all() {
        Ok(()) => Ok(()),
        Err(err) if matches!(err.kind(), ErrorKind::InvalidInput | ErrorKind::Unsupported) => {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn create_unique_temp_file(
    parent_dir: &Path,
    file_name: &std::ffi::OsStr,
) -> io::Result<(fs::File, PathBuf)> {
    for _ in 0..MAX_TEMP_CREATE_ATTEMPTS {
        let suffix = random_hex_16()?;
        let mut tmp_name = OsString::from(".");
        tmp_name.push(file_name);
        tmp_name.push(".tmp.");
        tmp_name.push(&suffix);
        let tmp_path = parent_dir.join(tmp_name);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        match opts.open(&tmp_path) {
            Ok(file) => return Ok((file, tmp_path)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }

    Err(io::Error::new(
        ErrorKind::AlreadyExists,
        "failed to allocate unique temporary file name",
    ))
}

fn random_hex_16() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|err| {
        io::Error::other(format!("OS CSPRNG unavailable for temp file name: {err}"))
    })?;
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn replace_file(tmp_path: &Path, target_path: &Path) -> io::Result<()> {
    match fs::rename(tmp_path, target_path) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::AlreadyExists | ErrorKind::PermissionDenied
            ) && target_path.exists()
                && !target_path.is_dir() =>
        {
            // Clear read-only attribute if present and retry replacement on Windows.
            if let Ok(meta) = fs::metadata(target_path) {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(target_path, perms);
                }
            }
            fs::remove_file(target_path)?;
            fs::rename(tmp_path, target_path)
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "fw-atomic-file-{label}-{}-{id}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create test dir");
            Self(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_write_atomic_0600_creates_and_replaces_file() {
        let dir = TestDir::new("create-replace");
        let target = dir.0.join("nested").join("config.json");

        write_atomic_0600(&target, b"first-payload").expect("initial atomic write");
        assert_eq!(fs::read(&target).unwrap(), b"first-payload");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            // Loosen existing target permissions and verify replacement restores 0o600.
            fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        }

        write_atomic_0600(&target, b"second-payload").expect("overwrite atomic write");
        assert_eq!(fs::read(&target).unwrap(), b"second-payload");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Verify no leftover temp files remain.
        let entries: Vec<_> = fs::read_dir(target.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn test_write_atomic_0600_rejects_directory_and_empty_path() {
        let dir = TestDir::new("reject-dir");
        let sub = dir.0.join("subdir");
        fs::create_dir(&sub).unwrap();

        let err = write_atomic_0600(&sub, b"nope").expect_err("directory must be rejected");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(sub.is_dir());

        let err_empty =
            write_atomic_0600(Path::new(""), b"nope").expect_err("empty path must be rejected");
        assert_eq!(err_empty.kind(), ErrorKind::InvalidInput);

        // No temp files leaked in parent directory.
        let entries: Vec<_> = fs::read_dir(&dir.0)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn test_temp_file_guard_cleans_up_on_drop() {
        let dir = TestDir::new("drop-cleanup");
        let tmp_path = dir.0.join(".orphan.tmp.deadbeef");
        fs::write(&tmp_path, b"temp").unwrap();
        {
            let _guard = TempFileGuard::new(tmp_path.clone());
        }
        assert!(!tmp_path.exists());
    }
}
