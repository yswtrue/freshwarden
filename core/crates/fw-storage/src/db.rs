use crate::error::StorageError;
use crate::migrations::run_migrations;
use crate::models::{AccountId, StoredAccountProfile, SyncSnapshot};
use rusqlite::{
    params, Connection, ErrorCode, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_millis(5000);
static BUSY_RETRY_SEED: AtomicU64 = AtomicU64::new(0);

fn is_sqlite_busy(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(e, _)
            if matches!(e.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

/// Retries SQLite bootstrap operations that can bypass the busy handler during
/// concurrent SHARED -> EXCLUSIVE upgrades (such as `PRAGMA journal_mode = WAL;`
/// on a freshly created database).
fn retry_on_busy<T, F>(mut op: F) -> Result<T, rusqlite::Error>
where
    F: FnMut() -> Result<T, rusqlite::Error>,
{
    let deadline = Instant::now() + SQLITE_BUSY_TIMEOUT;
    let mut backoff_ms: u64 = 5;
    loop {
        match op() {
            Err(ref err) if is_sqlite_busy(err) && Instant::now() < deadline => {
                let jitter_ms = BUSY_RETRY_SEED.fetch_add(1, Ordering::Relaxed) % 7;
                let remaining = deadline.saturating_duration_since(Instant::now());
                let sleep_dur = Duration::from_millis(backoff_ms.saturating_add(jitter_ms));
                std::thread::sleep(sleep_dur.min(remaining));
                backoff_ms = (backoff_ms * 2).min(50);
            }
            result => return result,
        }
    }
}

const UPSERT_ACCOUNT_SQL: &str = "
INSERT INTO accounts (
    account_id,
    server_url,
    identity_url,
    email,
    kdf_json,
    encrypted_profile_key,
    encrypted_private_key,
    user_decryption_options_json,
    account_revision,
    encryption_profile_hint,
    last_sync_utc
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
ON CONFLICT(account_id) DO UPDATE SET
    server_url = excluded.server_url,
    identity_url = excluded.identity_url,
    email = excluded.email,
    kdf_json = excluded.kdf_json,
    encrypted_profile_key = excluded.encrypted_profile_key,
    encrypted_private_key = excluded.encrypted_private_key,
    user_decryption_options_json = excluded.user_decryption_options_json,
    account_revision = excluded.account_revision,
    encryption_profile_hint = excluded.encryption_profile_hint,
    last_sync_utc = excluded.last_sync_utc
";

/// `AccountId`-partitioned SQLite mirror storing ciphertext vault payloads.
pub struct VaultStore {
    conn: Connection,
    db_path: Option<PathBuf>,
}

impl VaultStore {
    /// Opens or creates the SQLite mirror at `path`, enforcing WAL mode, foreign keys,
    /// and restrictive `0600` file permissions on Unix.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        let is_memory = path == Path::new(":memory:");
        if !is_memory {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            ensure_secure_file_before_open(path)?;
        }

        let mut conn = Connection::open(path)?;
        // busy_timeout must be active before WAL mode and migrations so concurrent openers wait.
        conn.busy_timeout(SQLITE_BUSY_TIMEOUT)?;
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON;")?;
        // Concurrent connections setting WAL on a fresh DB can trigger SQLITE_BUSY immediately
        // during SHARED -> EXCLUSIVE upgrade without invoking SQLite's busy handler.
        retry_on_busy(|| conn.execute_batch("PRAGMA journal_mode = WAL;"))?;
        retry_on_busy(|| run_migrations(&mut conn))?;

        if !is_memory {
            enforce_restrictive_permissions(path)?;
        }

        Ok(Self {
            conn,
            db_path: (!is_memory).then(|| path.to_path_buf()),
        })
    }

    /// Opens an existing SQLite mirror strictly in read-only mode without running
    /// migrations, creating files, or changing permissions.
    pub fn open_read_only(path: &Path) -> Result<Self, StorageError> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        // Enforce query_only and busy_timeout for safe concurrent WAL reads alongside a writer.
        conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;")?;
        Ok(Self {
            conn,
            db_path: None,
        })
    }

    fn ensure_sidecars_secured(&self) -> Result<(), StorageError> {
        if let Some(ref path) = self.db_path {
            enforce_restrictive_permissions(path)?;
        }
        Ok(())
    }

    /// Returns whether SQLite `PRAGMA query_only` is enabled on this connection.
    pub fn is_query_only(&self) -> Result<bool, StorageError> {
        let flag: i64 = self
            .conn
            .query_row("PRAGMA query_only;", [], |row| row.get(0))?;
        Ok(flag != 0)
    }

    /// Returns the active SQLite `PRAGMA journal_mode` value.
    pub fn journal_mode(&self) -> Result<String, StorageError> {
        let mode: String = self
            .conn
            .query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
        Ok(mode)
    }

    /// Inserts or updates non-secret metadata and encrypted key envelopes for an account.
    pub fn upsert_account_profile(
        &self,
        profile: &StoredAccountProfile,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            UPSERT_ACCOUNT_SQL,
            params![
                profile.account_id.0,
                profile.server_url,
                profile.identity_url,
                profile.email,
                profile.kdf_json,
                profile.encrypted_profile_key,
                profile.encrypted_private_key,
                profile.user_decryption_options_json,
                profile.account_revision,
                profile.encryption_profile_hint,
                profile.last_sync_utc,
            ],
        )?;
        self.ensure_sidecars_secured()?;
        Ok(())
    }

    /// Fetches the stored profile for `account_id`, if present.
    pub fn get_account_profile(
        &self,
        account_id: &AccountId,
    ) -> Result<Option<StoredAccountProfile>, StorageError> {
        let profile = self
            .conn
            .query_row(
                "SELECT account_id, server_url, identity_url, email, kdf_json,
                        encrypted_profile_key, encrypted_private_key,
                        user_decryption_options_json, account_revision,
                        encryption_profile_hint, last_sync_utc
                 FROM accounts
                 WHERE account_id = ?1",
                params![account_id.0],
                |row| {
                    Ok(StoredAccountProfile {
                        account_id: AccountId(row.get(0)?),
                        server_url: row.get(1)?,
                        identity_url: row.get(2)?,
                        email: row.get(3)?,
                        kdf_json: row.get(4)?,
                        encrypted_profile_key: row.get(5)?,
                        encrypted_private_key: row.get(6)?,
                        user_decryption_options_json: row.get(7)?,
                        account_revision: row.get(8)?,
                        encryption_profile_hint: row.get(9)?,
                        last_sync_utc: row.get(10)?,
                    })
                },
            )
            .optional()?;
        Ok(profile)
    }

    /// Atomically replaces an account's sync mirror (profile, ciphers, folders,
    /// collections, organizations) within a single SQLite transaction.
    pub fn replace_sync_snapshot(&mut self, snapshot: &SyncSnapshot) -> Result<(), StorageError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let profile = &snapshot.profile;

        // ON CONFLICT DO UPDATE avoids DELETE+INSERT cascade that would wipe attachments.
        tx.execute(
            UPSERT_ACCOUNT_SQL,
            params![
                profile.account_id.0,
                profile.server_url,
                profile.identity_url,
                profile.email,
                profile.kdf_json,
                profile.encrypted_profile_key,
                profile.encrypted_private_key,
                profile.user_decryption_options_json,
                profile.account_revision,
                profile.encryption_profile_hint,
                profile.last_sync_utc,
            ],
        )?;

        let account_id = &profile.account_id.0;
        replace_partition_items(
            &tx,
            "DELETE FROM ciphers WHERE account_id = ?1",
            "INSERT INTO ciphers (account_id, cipher_id, raw_json) VALUES (?1, ?2, ?3)",
            account_id,
            &snapshot.ciphers,
        )?;
        tx.execute(
            "DELETE FROM cipher_usage
             WHERE account_id = ?1
               AND cipher_id NOT IN (SELECT cipher_id FROM ciphers WHERE account_id = ?1)",
            params![account_id],
        )?;
        tx.execute(
            "DELETE FROM encrypted_attachments
             WHERE account_id = ?1
               AND cipher_id NOT IN (SELECT cipher_id FROM ciphers WHERE account_id = ?1)",
            params![account_id],
        )?;
        replace_partition_items(
            &tx,
            "DELETE FROM folders WHERE account_id = ?1",
            "INSERT INTO folders (account_id, folder_id, raw_json) VALUES (?1, ?2, ?3)",
            account_id,
            &snapshot.folders,
        )?;
        replace_partition_items(
            &tx,
            "DELETE FROM collections WHERE account_id = ?1",
            "INSERT INTO collections (account_id, collection_id, raw_json) VALUES (?1, ?2, ?3)",
            account_id,
            &snapshot.collections,
        )?;
        replace_partition_items(
            &tx,
            "DELETE FROM organizations WHERE account_id = ?1",
            "INSERT INTO organizations (account_id, organization_id, raw_json) VALUES (?1, ?2, ?3)",
            account_id,
            &snapshot.organizations,
        )?;

        tx.commit()?;
        self.ensure_sidecars_secured()?;
        Ok(())
    }

    /// Lists raw ciphertext JSON payloads for all ciphers belonging to `account_id`.
    pub fn list_raw_ciphers(&self, account_id: &AccountId) -> Result<Vec<String>, StorageError> {
        self.list_raw_by_sql(
            "SELECT raw_json FROM ciphers WHERE account_id = ?1 ORDER BY cipher_id ASC",
            account_id,
        )
    }

    /// Inserts or updates a single ciphertext cipher JSON record for `account_id`.
    pub fn upsert_raw_cipher(
        &self,
        account_id: &AccountId,
        cipher_id: &str,
        raw_json: &str,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO ciphers (account_id, cipher_id, raw_json)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(account_id, cipher_id) DO UPDATE SET raw_json = excluded.raw_json",
            params![account_id.0, cipher_id, raw_json],
        )?;
        self.ensure_sidecars_secured()?;
        Ok(())
    }

    /// Atomically deletes a single cipher record and its dependent usage/attachment rows
    /// scoped to `account_id`.
    pub fn delete_raw_cipher(
        &mut self,
        account_id: &AccountId,
        cipher_id: &str,
    ) -> Result<(), StorageError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM encrypted_attachments WHERE account_id = ?1 AND cipher_id = ?2",
            params![account_id.0, cipher_id],
        )?;
        tx.execute(
            "DELETE FROM cipher_usage WHERE account_id = ?1 AND cipher_id = ?2",
            params![account_id.0, cipher_id],
        )?;
        tx.execute(
            "DELETE FROM ciphers WHERE account_id = ?1 AND cipher_id = ?2",
            params![account_id.0, cipher_id],
        )?;
        tx.commit()?;
        self.ensure_sidecars_secured()?;
        Ok(())
    }

    /// Records the last-used Unix timestamp (ms) for a cipher using monotonic MAX semantics.
    pub fn record_cipher_use(
        &self,
        account_id: &AccountId,
        cipher_id: &str,
        last_used_utc: i64,
    ) -> Result<i64, StorageError> {
        self.conn.execute(
            "INSERT INTO cipher_usage (account_id, cipher_id, last_used_utc)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(account_id, cipher_id) DO UPDATE SET
                 last_used_utc = MAX(cipher_usage.last_used_utc, excluded.last_used_utc)",
            params![account_id.0, cipher_id, last_used_utc],
        )?;
        let stored: i64 = self.conn.query_row(
            "SELECT last_used_utc FROM cipher_usage WHERE account_id = ?1 AND cipher_id = ?2",
            params![account_id.0, cipher_id],
            |row| row.get(0),
        )?;
        self.ensure_sidecars_secured()?;
        Ok(stored)
    }

    /// Lists recorded last-used timestamps (ms) for all ciphers belonging to `account_id`.
    ///
    /// Gracefully returns an empty map if the `cipher_usage` table does not yet exist
    /// (e.g., an unmigrated v1 mirror opened via [`Self::open_read_only`]).
    pub fn list_cipher_usage(
        &self,
        account_id: &AccountId,
    ) -> Result<HashMap<String, i64>, StorageError> {
        let has_table: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'cipher_usage')",
            [],
            |row| row.get(0),
        )?;
        if !has_table {
            return Ok(HashMap::new());
        }
        let mut stmt = self
            .conn
            .prepare("SELECT cipher_id, last_used_utc FROM cipher_usage WHERE account_id = ?1")?;
        let rows = stmt.query_map(params![account_id.0], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        let mut usage = HashMap::new();
        for row in rows {
            let (id, ts) = row?;
            usage.insert(id, ts);
        }
        Ok(usage)
    }

    /// Atomically deletes an account and all of its partitioned local rows across every table.
    pub fn delete_account(&mut self, account_id: &AccountId) -> Result<(), StorageError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let id = &account_id.0;
        tx.execute(
            "DELETE FROM cipher_usage WHERE account_id = ?1",
            params![id],
        )?;
        tx.execute(
            "DELETE FROM encrypted_attachments WHERE account_id = ?1",
            params![id],
        )?;
        tx.execute("DELETE FROM ciphers WHERE account_id = ?1", params![id])?;
        tx.execute("DELETE FROM folders WHERE account_id = ?1", params![id])?;
        tx.execute("DELETE FROM collections WHERE account_id = ?1", params![id])?;
        tx.execute(
            "DELETE FROM organizations WHERE account_id = ?1",
            params![id],
        )?;
        tx.execute("DELETE FROM accounts WHERE account_id = ?1", params![id])?;
        tx.commit()?;
        self.ensure_sidecars_secured()?;
        Ok(())
    }

    /// Lists all stored account IDs in deterministic ascending order.
    pub fn list_account_ids(&self) -> Result<Vec<AccountId>, StorageError> {
        let mut stmt = self
            .conn
            .prepare("SELECT account_id FROM accounts ORDER BY account_id ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(AccountId(row?));
        }
        Ok(ids)
    }

    /// Lists raw ciphertext JSON payloads for all folders belonging to `account_id`.
    pub fn list_raw_folders(&self, account_id: &AccountId) -> Result<Vec<String>, StorageError> {
        self.list_raw_by_sql(
            "SELECT raw_json FROM folders WHERE account_id = ?1 ORDER BY folder_id ASC",
            account_id,
        )
    }

    /// Inserts or updates a single ciphertext folder JSON record for `account_id`.
    pub fn upsert_raw_folder(
        &self,
        account_id: &AccountId,
        folder_id: &str,
        raw_json: &str,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO folders (account_id, folder_id, raw_json)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(account_id, folder_id) DO UPDATE SET raw_json = excluded.raw_json",
            params![account_id.0, folder_id, raw_json],
        )?;
        self.ensure_sidecars_secured()?;
        Ok(())
    }

    /// Deletes a single folder record scoped to `account_id`.
    pub fn delete_raw_folder(
        &self,
        account_id: &AccountId,
        folder_id: &str,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "DELETE FROM folders WHERE account_id = ?1 AND folder_id = ?2",
            params![account_id.0, folder_id],
        )?;
        self.ensure_sidecars_secured()?;
        Ok(())
    }

    /// Atomically deletes a folder and updates affected cipher records within a single
    /// `IMMEDIATE` SQLite transaction.
    pub fn delete_raw_folder_and_update_ciphers(
        &mut self,
        account_id: &AccountId,
        folder_id: &str,
        updated_ciphers: &[(String, String)],
    ) -> Result<(), StorageError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM folders WHERE account_id = ?1 AND folder_id = ?2",
            params![account_id.0, folder_id],
        )?;
        if !updated_ciphers.is_empty() {
            let mut stmt = tx.prepare(
                "UPDATE ciphers
                 SET raw_json = ?3
                 WHERE account_id = ?1 AND cipher_id = ?2",
            )?;
            for (cipher_id, raw_json) in updated_ciphers {
                stmt.execute(params![account_id.0, cipher_id, raw_json])?;
            }
        }
        tx.commit()?;
        self.ensure_sidecars_secured()?;
        Ok(())
    }

    /// Lists raw ciphertext JSON payloads for all collections belonging to `account_id`.
    pub fn list_raw_collections(
        &self,
        account_id: &AccountId,
    ) -> Result<Vec<String>, StorageError> {
        self.list_raw_by_sql(
            "SELECT raw_json FROM collections WHERE account_id = ?1 ORDER BY collection_id ASC",
            account_id,
        )
    }

    /// Lists raw ciphertext JSON payloads for all organizations belonging to `account_id`.
    pub fn list_raw_organizations(
        &self,
        account_id: &AccountId,
    ) -> Result<Vec<String>, StorageError> {
        self.list_raw_by_sql(
            "SELECT raw_json FROM organizations WHERE account_id = ?1 ORDER BY organization_id ASC",
            account_id,
        )
    }

    /// Stores encrypted attachment bytes scoped to `(account_id, cipher_id, attachment_id)`.
    pub fn put_encrypted_attachment(
        &self,
        account_id: &AccountId,
        cipher_id: &str,
        attachment_id: &str,
        encrypted_bytes: &[u8],
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO encrypted_attachments (account_id, cipher_id, attachment_id, encrypted_bytes)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(account_id, cipher_id, attachment_id) DO UPDATE SET
                 encrypted_bytes = excluded.encrypted_bytes",
            params![account_id.0, cipher_id, attachment_id, encrypted_bytes],
        )?;
        self.ensure_sidecars_secured()?;
        Ok(())
    }

    /// Fetches encrypted attachment bytes scoped to `(account_id, cipher_id, attachment_id)`.
    pub fn get_encrypted_attachment(
        &self,
        account_id: &AccountId,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let bytes = self
            .conn
            .query_row(
                "SELECT encrypted_bytes
                 FROM encrypted_attachments
                 WHERE account_id = ?1 AND cipher_id = ?2 AND attachment_id = ?3",
                params![account_id.0, cipher_id, attachment_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(bytes)
    }

    fn list_raw_by_sql(
        &self,
        sql: &str,
        account_id: &AccountId,
    ) -> Result<Vec<String>, StorageError> {
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map(params![account_id.0], |row| row.get::<_, String>(0))?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(items)
    }
}

fn replace_partition_items(
    tx: &Transaction<'_>,
    delete_sql: &str,
    insert_sql: &str,
    account_id: &str,
    items: &[(String, String)],
) -> Result<(), StorageError> {
    tx.execute(delete_sql, params![account_id])?;
    if items.is_empty() {
        return Ok(());
    }
    let mut stmt = tx.prepare(insert_sql)?;
    for (item_id, raw_json) in items {
        stmt.execute(params![account_id, item_id, raw_json])?;
    }
    Ok(())
}

#[cfg(unix)]
fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut s = std::ffi::OsString::from(path.as_os_str());
    s.push(suffix);
    PathBuf::from(s)
}

#[cfg(unix)]
fn reject_if_symlink(path: &Path) -> Result<(), StorageError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(StorageError::Io(format!(
            "refusing to open symlinked database file: {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

#[cfg(unix)]
fn ensure_secure_file_before_open(path: &Path) -> Result<(), StorageError> {
    use std::fs::OpenOptions;
    use std::io::ErrorKind;
    use std::os::unix::fs::OpenOptionsExt;

    match OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            reject_if_symlink(path)?;
        }
        Err(err) => return Err(err.into()),
    }
    reject_if_symlink(&sidecar_path(path, "-wal"))?;
    reject_if_symlink(&sidecar_path(path, "-shm"))?;
    Ok(())
}

#[cfg(not(unix))]
fn ensure_secure_file_before_open(_path: &Path) -> Result<(), StorageError> {
    Ok(())
}

#[cfg(unix)]
fn enforce_restrictive_permissions(path: &Path) -> Result<(), StorageError> {
    use std::os::unix::fs::PermissionsExt;

    let set_0600 = |p: &Path| -> Result<(), StorageError> {
        match std::fs::symlink_metadata(p) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(StorageError::Io(format!(
                        "refusing to open symlinked database file: {}",
                        p.display()
                    )));
                }
                if meta.is_file() && (meta.permissions().mode() & 0o777) & !0o600 != 0 {
                    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))?;
                }
                Ok(())
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    };

    set_0600(path)?;
    set_0600(&sidecar_path(path, "-wal"))?;
    set_0600(&sidecar_path(path, "-shm"))?;
    Ok(())
}

#[cfg(not(unix))]
fn enforce_restrictive_permissions(_path: &Path) -> Result<(), StorageError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_profile(account_id: &str) -> StoredAccountProfile {
        StoredAccountProfile {
            account_id: AccountId(account_id.to_string()),
            server_url: "https://vault.example.test/api".to_string(),
            identity_url: "https://vault.example.test/identity".to_string(),
            email: "alice@example.test".to_string(),
            kdf_json: r#"{"kdf":0,"kdfIterations":600000}"#.to_string(),
            encrypted_profile_key: "2.k".to_string(),
            encrypted_private_key: None,
            user_decryption_options_json: None,
            account_revision: None,
            encryption_profile_hint: "v1".to_string(),
            last_sync_utc: Some(1_700_000_000),
        }
    }

    #[test]
    fn test_delete_raw_folder_and_update_ciphers_does_not_resurrect_deleted_cipher() {
        let mut store = VaultStore::open(Path::new(":memory:")).expect("open memory store");
        let acct = AccountId("acct-folder-upd".to_string());
        store
            .replace_sync_snapshot(&SyncSnapshot {
                profile: sample_profile(&acct.0),
                ciphers: vec![(
                    "c-keep".to_string(),
                    r#"{"id":"c-keep","folderId":"f1"}"#.to_string(),
                )],
                folders: vec![("f1".to_string(), r#"{"id":"f1","name":"2.f"}"#.to_string())],
                collections: vec![],
                organizations: vec![],
            })
            .expect("seed snapshot");

        store
            .delete_raw_folder_and_update_ciphers(
                &acct,
                "f1",
                &[
                    (
                        "c-keep".to_string(),
                        r#"{"id":"c-keep","folderId":null}"#.to_string(),
                    ),
                    (
                        "c-deleted".to_string(),
                        r#"{"id":"c-deleted","folderId":null}"#.to_string(),
                    ),
                ],
            )
            .expect("delete folder and update");

        let ciphers = store.list_raw_ciphers(&acct).expect("list ciphers");
        assert_eq!(ciphers.len(), 1);
        assert!(ciphers[0].contains("c-keep"));
        assert!(ciphers[0].contains(r#""folderId":null"#));
        assert!(store
            .list_raw_folders(&acct)
            .expect("list folders")
            .is_empty());
    }

    #[test]
    fn test_migrations_reject_newer_schema_version() {
        let mut conn = Connection::open_in_memory().expect("open memory conn");
        conn.pragma_update(None, "user_version", 999)
            .expect("set future user_version");
        let err = run_migrations(&mut conn).expect_err("newer schema version must fail");
        assert!(err.to_string().contains("newer than supported version"));
    }

    #[cfg(unix)]
    #[test]
    fn test_unix_open_rejects_symlink_db() {
        let dir =
            std::env::temp_dir().join(format!("fw-storage-symlink-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let real_db = dir.join("real.db");
        let link_db = dir.join("link.db");
        std::fs::write(&real_db, b"").expect("create real file");
        std::os::unix::fs::symlink(&real_db, &link_db).expect("create symlink");

        let err = match VaultStore::open(&link_db) {
            Ok(_) => panic!("symlink db must be rejected"),
            Err(err) => err,
        };
        assert!(matches!(err, StorageError::Io(_)));

        for suffix in ["-wal", "-shm"] {
            let db_path = dir.join(format!("with-link{suffix}.db"));
            std::fs::write(&db_path, b"").expect("create db file");
            let sidecar_link = sidecar_path(&db_path, suffix);
            std::os::unix::fs::symlink(&real_db, &sidecar_link).expect("create sidecar symlink");
            let err = match VaultStore::open(&db_path) {
                Ok(_) => panic!("symlink sidecar {suffix} must be rejected"),
                Err(err) => err,
            };
            assert!(matches!(err, StorageError::Io(_)));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_unix_sidecar_permissions_rechecked_on_writes() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("fw-storage-sidecar-perms-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let db_path = dir.join("vault.db");
        let mut store = VaultStore::open(&db_path).expect("open db");
        let acct = AccountId("acct-perms".to_string());
        store
            .upsert_account_profile(&sample_profile(&acct.0))
            .expect("upsert profile");

        let wal = sidecar_path(&db_path, "-wal");
        if wal.exists() {
            std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o644))
                .expect("loosen wal perms");
        }
        store
            .record_cipher_use(&acct, "c1", 100)
            .expect("record cipher use");
        if wal.exists() {
            let mode = std::fs::metadata(&wal)
                .expect("wal meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode & !0o600, 0);
        }
        store.delete_account(&acct).expect("delete account");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
