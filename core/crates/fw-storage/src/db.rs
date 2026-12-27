use crate::error::StorageError;
use crate::migrations::run_migrations;
use crate::models::{AccountId, StoredAccountProfile, SyncSnapshot};
use rusqlite::{
    params, Connection, ErrorCode, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};
use std::collections::HashMap;
use std::path::Path;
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
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        // Concurrent connections setting WAL on a fresh DB can trigger SQLITE_BUSY immediately
        // during SHARED -> EXCLUSIVE upgrade without invoking SQLite's busy handler.
        retry_on_busy(|| conn.execute_batch("PRAGMA journal_mode = WAL;"))?;
        retry_on_busy(|| run_migrations(&mut conn))?;

        if !is_memory {
            enforce_restrictive_permissions(path)?;
        }

        Ok(Self { conn })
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
        Ok(Self { conn })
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
        let tx = self.conn.transaction()?;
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
        let mut stmt = match self
            .conn
            .prepare("SELECT cipher_id, last_used_utc FROM cipher_usage WHERE account_id = ?1")
        {
            Ok(stmt) => stmt,
            Err(rusqlite::Error::SqliteFailure(_, Some(ref msg)))
                if msg.contains("no such table") =>
            {
                return Ok(HashMap::new());
            }
            Err(err) => return Err(err.into()),
        };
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
        let tx = self.conn.transaction()?;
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
                "INSERT INTO ciphers (account_id, cipher_id, raw_json)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(account_id, cipher_id) DO UPDATE SET raw_json = excluded.raw_json",
            )?;
            for (cipher_id, raw_json) in updated_ciphers {
                stmt.execute(params![account_id.0, cipher_id, raw_json])?;
            }
        }
        tx.commit()?;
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
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(err.into()),
    }
}

#[cfg(not(unix))]
fn ensure_secure_file_before_open(_path: &Path) -> Result<(), StorageError> {
    Ok(())
}

#[cfg(unix)]
fn enforce_restrictive_permissions(path: &Path) -> Result<(), StorageError> {
    use std::ffi::OsString;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    let set_0600 = |p: &Path| -> Result<(), StorageError> {
        if p.exists() {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    };

    let sidecar_path = |suffix: &str| -> PathBuf {
        let mut s = OsString::from(path.as_os_str());
        s.push(suffix);
        PathBuf::from(s)
    };

    set_0600(path)?;
    set_0600(&sidecar_path("-wal"))?;
    set_0600(&sidecar_path("-shm"))?;
    Ok(())
}

#[cfg(not(unix))]
fn enforce_restrictive_permissions(_path: &Path) -> Result<(), StorageError> {
    Ok(())
}
