use rusqlite::{Connection, TransactionBehavior};

const CURRENT_SCHEMA_VERSION: i32 = 2;

const SCHEMA_V1: &str = "
CREATE TABLE IF NOT EXISTS accounts (
    account_id TEXT PRIMARY KEY,
    server_url TEXT NOT NULL,
    identity_url TEXT NOT NULL,
    email TEXT NOT NULL,
    kdf_json TEXT NOT NULL,
    encrypted_profile_key TEXT NOT NULL,
    encrypted_private_key TEXT,
    user_decryption_options_json TEXT,
    account_revision TEXT,
    encryption_profile_hint TEXT NOT NULL,
    last_sync_utc INTEGER
);

CREATE TABLE IF NOT EXISTS ciphers (
    account_id TEXT NOT NULL,
    cipher_id TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    PRIMARY KEY (account_id, cipher_id),
    FOREIGN KEY (account_id) REFERENCES accounts(account_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS folders (
    account_id TEXT NOT NULL,
    folder_id TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    PRIMARY KEY (account_id, folder_id),
    FOREIGN KEY (account_id) REFERENCES accounts(account_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS collections (
    account_id TEXT NOT NULL,
    collection_id TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    PRIMARY KEY (account_id, collection_id),
    FOREIGN KEY (account_id) REFERENCES accounts(account_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS organizations (
    account_id TEXT NOT NULL,
    organization_id TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    PRIMARY KEY (account_id, organization_id),
    FOREIGN KEY (account_id) REFERENCES accounts(account_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS encrypted_attachments (
    account_id TEXT NOT NULL,
    cipher_id TEXT NOT NULL,
    attachment_id TEXT NOT NULL,
    encrypted_bytes BLOB NOT NULL,
    PRIMARY KEY (account_id, cipher_id, attachment_id),
    FOREIGN KEY (account_id) REFERENCES accounts(account_id) ON DELETE CASCADE
);
";

const SCHEMA_V2: &str = "
CREATE TABLE IF NOT EXISTS cipher_usage (
    account_id TEXT NOT NULL,
    cipher_id TEXT NOT NULL,
    last_used_utc INTEGER NOT NULL,
    PRIMARY KEY (account_id, cipher_id),
    FOREIGN KEY (account_id) REFERENCES accounts(account_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_cipher_usage_account_last_used
    ON cipher_usage (account_id, last_used_utc DESC);
";

fn unsupported_schema_version(version: i32) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!(
            "database schema version {version} is newer than supported version {CURRENT_SCHEMA_VERSION}"
        ),
    )))
}

/// Applies all pending SQLite schema migrations inside an `IMMEDIATE` transaction.
pub fn run_migrations(conn: &mut Connection) -> Result<(), rusqlite::Error> {
    let version: i32 = conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
    if version > CURRENT_SCHEMA_VERSION {
        return Err(unsupported_schema_version(version));
    }
    if version == CURRENT_SCHEMA_VERSION {
        return Ok(());
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Re-check user_version after acquiring the IMMEDIATE write lock in case a concurrent
    // connection completed migrations while we were waiting.
    let current_version: i32 = tx.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
    if current_version > CURRENT_SCHEMA_VERSION {
        return Err(unsupported_schema_version(current_version));
    }
    if current_version == CURRENT_SCHEMA_VERSION {
        tx.commit()?;
        return Ok(());
    }

    if current_version < 1 {
        tx.execute_batch(SCHEMA_V1)?;
    }
    if current_version < 2 {
        tx.execute_batch(SCHEMA_V2)?;
    }
    tx.pragma_update(None, "user_version", CURRENT_SCHEMA_VERSION)?;
    tx.commit()?;
    Ok(())
}
