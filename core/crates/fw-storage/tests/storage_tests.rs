use fw_storage::{
    AccountId, InMemorySecretStore, OsSecretStore, SecretStore, StorageError, StoredAccountProfile,
    SyncSnapshot, VaultStore,
};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fw-storage-test-{prefix}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("failed to create temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_profile(account_id: &str, email: &str, revision: &str) -> StoredAccountProfile {
    StoredAccountProfile {
        account_id: AccountId(account_id.to_string()),
        server_url: "https://vault.example.test".to_string(),
        identity_url: "https://identity.example.test".to_string(),
        email: email.to_string(),
        kdf_json: r#"{"kdf":0,"iterations":600000}"#.to_string(),
        encrypted_profile_key: format!("2.cipherProfileKeyFor_{account_id}|iv|mac"),
        encrypted_private_key: Some(format!("2.cipherPrivateKeyFor_{account_id}|iv|mac")),
        user_decryption_options_json: Some(r#"{"hasMasterPassword":true}"#.to_string()),
        account_revision: Some(revision.to_string()),
        encryption_profile_hint: "v1".to_string(),
        last_sync_utc: Some(1_735_000_000),
    }
}

#[test]
fn test_account_id_isolation_and_wal_mode() {
    let tmp = TempDir::new("isolation-wal");
    let db_path = tmp.path().join("vault.db");

    let mut store = VaultStore::open(&db_path).expect("open VaultStore");
    assert_eq!(
        store
            .journal_mode()
            .expect("query journal_mode")
            .to_ascii_lowercase(),
        "wal"
    );

    let acc_a = AccountId("acct-alpha".to_string());
    let acc_b = AccountId("acct-beta".to_string());

    let snap_a = SyncSnapshot {
        profile: sample_profile("acct-alpha", "alpha@example.test", "rev-a1"),
        ciphers: vec![
            (
                "shared-cipher-id".to_string(),
                r#"{"id":"shared-cipher-id","name":"2.alpha_name|iv|mac"}"#.to_string(),
            ),
            (
                "alpha-only".to_string(),
                r#"{"id":"alpha-only","name":"2.alpha_only|iv|mac"}"#.to_string(),
            ),
        ],
        folders: vec![(
            "folder-1".to_string(),
            r#"{"id":"folder-1","name":"2.alpha_folder|iv|mac"}"#.to_string(),
        )],
        collections: vec![(
            "col-1".to_string(),
            r#"{"id":"col-1","name":"2.alpha_col|iv|mac"}"#.to_string(),
        )],
        organizations: vec![(
            "org-1".to_string(),
            r#"{"id":"org-1","key":"2.alpha_org_key|iv|mac"}"#.to_string(),
        )],
    };

    let snap_b = SyncSnapshot {
        profile: sample_profile("acct-beta", "beta@example.test", "rev-b1"),
        ciphers: vec![(
            "shared-cipher-id".to_string(),
            r#"{"id":"shared-cipher-id","name":"2.beta_name|iv|mac"}"#.to_string(),
        )],
        folders: vec![(
            "folder-1".to_string(),
            r#"{"id":"folder-1","name":"2.beta_folder|iv|mac"}"#.to_string(),
        )],
        collections: vec![],
        organizations: vec![],
    };

    store
        .replace_sync_snapshot(&snap_a)
        .expect("replace snapshot A");
    store
        .replace_sync_snapshot(&snap_b)
        .expect("replace snapshot B");

    let prof_a = store
        .get_account_profile(&acc_a)
        .expect("get profile A")
        .expect("profile A exists");
    let prof_b = store
        .get_account_profile(&acc_b)
        .expect("get profile B")
        .expect("profile B exists");
    assert_eq!(prof_a.email, "alpha@example.test");
    assert_eq!(prof_b.email, "beta@example.test");

    let ciphers_a = store.list_raw_ciphers(&acc_a).expect("list ciphers A");
    let ciphers_b = store.list_raw_ciphers(&acc_b).expect("list ciphers B");
    assert_eq!(ciphers_a.len(), 2);
    assert_eq!(ciphers_b.len(), 1);
    assert!(ciphers_a.iter().all(|c| !c.contains("beta_name")));
    assert!(ciphers_b.iter().all(|c| !c.contains("alpha_")));

    assert_eq!(store.list_raw_folders(&acc_a).unwrap().len(), 1);
    assert!(store.list_raw_folders(&acc_a).unwrap()[0].contains("alpha_folder"));
    assert_eq!(store.list_raw_folders(&acc_b).unwrap().len(), 1);
    assert!(store.list_raw_folders(&acc_b).unwrap()[0].contains("beta_folder"));

    assert_eq!(store.list_raw_collections(&acc_a).unwrap().len(), 1);
    assert!(store.list_raw_collections(&acc_b).unwrap().is_empty());

    assert_eq!(store.list_raw_organizations(&acc_a).unwrap().len(), 1);
    assert!(store.list_raw_organizations(&acc_b).unwrap().is_empty());
}

#[test]
fn test_offline_reopen_preserves_kdf_and_ciphertext() {
    let tmp = TempDir::new("offline-reopen");
    let db_path = tmp.path().join("vault.db");
    let acc = AccountId("acct-offline".to_string());
    let expected_profile = StoredAccountProfile {
        account_id: acc.clone(),
        server_url: "https://vault.example.test".to_string(),
        identity_url: "https://identity.example.test".to_string(),
        email: "offline@example.test".to_string(),
        kdf_json: r#"{"kdf":1,"iterations":3,"memory":64,"parallelism":4}"#.to_string(),
        encrypted_profile_key: "2.sealedProfileKeyBase64==|iv==|mac==".to_string(),
        encrypted_private_key: Some("2.sealedPrivateKeyBase64==|iv==|mac==".to_string()),
        user_decryption_options_json: Some(r#"{"hasMasterPassword":true}"#.to_string()),
        account_revision: Some("2026-12-24T00:00:00Z".to_string()),
        encryption_profile_hint: "v2".to_string(),
        last_sync_utc: Some(1_766_534_400),
    };
    let cipher_json = r#"{"id":"c1","type":1,"name":"2.encName|iv|mac","login":{"username":"2.encUser|iv|mac","password":"2.encPass|iv|mac"}}"#;
    let folder_json = r#"{"id":"f1","name":"2.encFolder|iv|mac"}"#;
    let collection_json = r#"{"id":"col1","name":"2.encCol|iv|mac"}"#;
    let org_json = r#"{"id":"org1","key":"2.encOrgKey|iv|mac"}"#;

    {
        let mut store = VaultStore::open(&db_path).expect("open VaultStore");
        let snapshot = SyncSnapshot {
            profile: expected_profile.clone(),
            ciphers: vec![("c1".to_string(), cipher_json.to_string())],
            folders: vec![("f1".to_string(), folder_json.to_string())],
            collections: vec![("col1".to_string(), collection_json.to_string())],
            organizations: vec![("org1".to_string(), org_json.to_string())],
        };
        store
            .replace_sync_snapshot(&snapshot)
            .expect("write snapshot");
        store
            .put_encrypted_attachment(&acc, "c1", "att-1", b"ENC_ATTACHMENT_BYTES_V2")
            .expect("write encrypted attachment");
    }

    let reopened = VaultStore::open(&db_path).expect("reopen VaultStore");
    let got_profile = reopened
        .get_account_profile(&acc)
        .expect("get profile")
        .expect("profile persisted");
    assert_eq!(got_profile, expected_profile);
    assert_eq!(
        reopened.list_raw_ciphers(&acc).unwrap(),
        vec![cipher_json.to_string()]
    );
    assert_eq!(
        reopened.list_raw_folders(&acc).unwrap(),
        vec![folder_json.to_string()]
    );
    assert_eq!(
        reopened.list_raw_collections(&acc).unwrap(),
        vec![collection_json.to_string()]
    );
    assert_eq!(
        reopened.list_raw_organizations(&acc).unwrap(),
        vec![org_json.to_string()]
    );
    assert_eq!(
        reopened
            .get_encrypted_attachment(&acc, "c1", "att-1")
            .unwrap(),
        Some(b"ENC_ATTACHMENT_BYTES_V2".to_vec())
    );
}

#[test]
fn test_storage_file_contains_zero_plaintext_secrets() {
    let tmp = TempDir::new("zero-plaintext");
    let db_path = tmp.path().join("vault.db");

    let plaintext_password_sentinel = "SENTINEL_PLAINTEXT_PASSWORD_DO_NOT_PERSIST";
    let plaintext_note_sentinel = "SENTINEL_PLAINTEXT_SECRET_NOTE_DO_NOT_PERSIST";

    let acc = AccountId("acct-zero".to_string());
    let mut store = VaultStore::open(&db_path).expect("open VaultStore");

    let snapshot = SyncSnapshot {
        profile: sample_profile("acct-zero", "zero@example.test", "rev-z1"),
        ciphers: vec![(
            "cipher-z1".to_string(),
            r#"{"id":"cipher-z1","name":"2.opaque_cipher_name|iv|mac","login":{"password":"2.opaque_cipher_pw|iv|mac"},"notes":"2.opaque_cipher_notes|iv|mac"}"#.to_string(),
        )],
        folders: vec![],
        collections: vec![],
        organizations: vec![],
    };
    store
        .replace_sync_snapshot(&snapshot)
        .expect("persist ciphertext snapshot");
    store
        .put_encrypted_attachment(&acc, "cipher-z1", "att-z1", b"OPAQUE_CIPHERTEXT_BLOB")
        .expect("persist encrypted attachment");

    let mem_secrets = InMemorySecretStore::new();
    mem_secrets
        .set_secret(
            &acc,
            "master_password",
            plaintext_password_sentinel.as_bytes(),
        )
        .expect("store ephemeral secret in memory");
    mem_secrets
        .set_secret(&acc, "note_key", plaintext_note_sentinel.as_bytes())
        .expect("store ephemeral note in memory");

    let db_bytes = fs::read(&db_path).expect("read .db file bytes");
    assert!(
        !db_bytes
            .windows(plaintext_password_sentinel.len())
            .any(|w| w == plaintext_password_sentinel.as_bytes()),
        ".db file must never contain plaintext password sentinel"
    );
    assert!(
        !db_bytes
            .windows(plaintext_note_sentinel.len())
            .any(|w| w == plaintext_note_sentinel.as_bytes()),
        ".db file must never contain plaintext note sentinel"
    );

    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    if wal_path.exists() {
        let wal_bytes = fs::read(&wal_path).expect("read -wal file bytes");
        assert!(
            !wal_bytes
                .windows(plaintext_password_sentinel.len())
                .any(|w| w == plaintext_password_sentinel.as_bytes()),
            "-wal file must never contain plaintext password sentinel"
        );
        assert!(
            !wal_bytes
                .windows(plaintext_note_sentinel.len())
                .any(|w| w == plaintext_note_sentinel.as_bytes()),
            "-wal file must never contain plaintext note sentinel"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&db_path)
            .expect("stat db file")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "SQLite db file permissions must be 0600");
    }
}

#[test]
fn test_in_memory_secret_store_account_scoping() {
    let secret_store = InMemorySecretStore::new();
    let acc_a = AccountId("acct-1".to_string());
    let acc_b = AccountId("acct-2".to_string());

    secret_store
        .set_secret(&acc_a, "refresh_token", b"token-for-a")
        .expect("set secret for A");
    secret_store
        .set_secret(&acc_b, "refresh_token", b"token-for-b")
        .expect("set secret for B");

    assert_eq!(
        secret_store
            .get_secret(&acc_a, "refresh_token")
            .expect("get A")
            .as_deref()
            .map(Vec::as_slice),
        Some(b"token-for-a".as_slice())
    );
    assert_eq!(
        secret_store
            .get_secret(&acc_b, "refresh_token")
            .expect("get B")
            .as_deref()
            .map(Vec::as_slice),
        Some(b"token-for-b".as_slice())
    );

    secret_store
        .delete_secret(&acc_a, "refresh_token")
        .expect("delete A");
    assert!(secret_store
        .get_secret(&acc_a, "refresh_token")
        .expect("get A after delete")
        .is_none());
    assert_eq!(
        secret_store
            .get_secret(&acc_b, "refresh_token")
            .expect("B remains intact")
            .as_deref()
            .map(Vec::as_slice),
        Some(b"token-for-b".as_slice())
    );
}

#[test]
fn test_upsert_delete_cipher_and_snapshot_replacement() {
    let tmp = TempDir::new("upsert-delete");
    let db_path = tmp.path().join("vault.db");
    let mut store = VaultStore::open(&db_path).expect("open VaultStore");

    let acc_a = AccountId("acct-a".to_string());
    let acc_b = AccountId("acct-b".to_string());

    store
        .upsert_account_profile(&sample_profile("acct-a", "a@example.test", "r1"))
        .expect("upsert profile A");
    store
        .upsert_account_profile(&sample_profile("acct-b", "b@example.test", "r1"))
        .expect("upsert profile B");

    store
        .upsert_raw_cipher(&acc_a, "c1", r#"{"id":"c1","v":1}"#)
        .expect("insert c1 for A");
    store
        .upsert_raw_cipher(&acc_a, "c1", r#"{"id":"c1","v":2}"#)
        .expect("update c1 for A");
    store
        .upsert_raw_cipher(&acc_b, "c1", r#"{"id":"c1","v":99}"#)
        .expect("insert c1 for B");

    assert_eq!(
        store.list_raw_ciphers(&acc_a).unwrap(),
        vec![r#"{"id":"c1","v":2}"#.to_string()]
    );

    store
        .delete_raw_cipher(&acc_a, "c1")
        .expect("delete c1 for A");
    assert!(store.list_raw_ciphers(&acc_a).unwrap().is_empty());
    assert_eq!(
        store.list_raw_ciphers(&acc_b).unwrap(),
        vec![r#"{"id":"c1","v":99}"#.to_string()]
    );

    let new_snap_b = SyncSnapshot {
        profile: sample_profile("acct-b", "b@example.test", "r2"),
        ciphers: vec![("c2".to_string(), r#"{"id":"c2","v":1}"#.to_string())],
        folders: vec![],
        collections: vec![],
        organizations: vec![],
    };
    store
        .replace_sync_snapshot(&new_snap_b)
        .expect("replace snapshot B");
    assert_eq!(
        store.list_raw_ciphers(&acc_b).unwrap(),
        vec![r#"{"id":"c2","v":1}"#.to_string()]
    );
}

#[test]
fn test_encrypted_attachments_account_and_cipher_isolation() {
    let tmp = TempDir::new("attachments");
    let db_path = tmp.path().join("vault.db");
    let mut store = VaultStore::open(&db_path).expect("open VaultStore");

    let acc_a = AccountId("acct-a".to_string());
    let acc_b = AccountId("acct-b".to_string());
    store
        .upsert_account_profile(&sample_profile("acct-a", "a@example.test", "r1"))
        .expect("upsert profile A");
    store
        .upsert_account_profile(&sample_profile("acct-b", "b@example.test", "r1"))
        .expect("upsert profile B");

    store
        .put_encrypted_attachment(&acc_a, "c1", "att1", b"ENC_A_C1_ATT1")
        .expect("put attachment A");
    store
        .put_encrypted_attachment(&acc_a, "c_orphan", "att_orphan", b"ENC_A_ORPHAN")
        .expect("put orphan attachment A");
    store
        .put_encrypted_attachment(&acc_b, "c1", "att1", b"ENC_B_C1_ATT1")
        .expect("put attachment B");

    // Replacing sync snapshot keeps attachments for surviving ciphers and prunes orphaned ones.
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: sample_profile("acct-a", "a@example.test", "r2"),
            ciphers: vec![("c1".to_string(), r#"{"id":"c1"}"#.to_string())],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .expect("replace snapshot A");

    assert_eq!(
        store
            .get_encrypted_attachment(&acc_a, "c1", "att1")
            .unwrap(),
        Some(b"ENC_A_C1_ATT1".to_vec())
    );
    assert_eq!(
        store
            .get_encrypted_attachment(&acc_a, "c_orphan", "att_orphan")
            .unwrap(),
        None,
        "orphaned attachment must be pruned on replace_sync_snapshot"
    );
    assert_eq!(
        store
            .get_encrypted_attachment(&acc_b, "c1", "att1")
            .unwrap(),
        Some(b"ENC_B_C1_ATT1".to_vec())
    );
    assert_eq!(
        store
            .get_encrypted_attachment(&acc_a, "c1", "missing")
            .unwrap(),
        None
    );

    // Deleting a single cipher atomically prunes its encrypted attachments too.
    store
        .delete_raw_cipher(&acc_a, "c1")
        .expect("delete cipher c1");
    assert_eq!(
        store
            .get_encrypted_attachment(&acc_a, "c1", "att1")
            .unwrap(),
        None,
        "delete_raw_cipher must prune attachments for deleted cipher"
    );
    assert_eq!(
        store
            .get_encrypted_attachment(&acc_b, "c1", "att1")
            .unwrap(),
        Some(b"ENC_B_C1_ATT1".to_vec()),
        "other accounts' attachments must remain intact"
    );
}

#[test]
fn test_callback_secret_store_roundtrip_and_error_propagation() {
    use fw_storage::{CallbackSecretStore, StorageError};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    type CallbackMap = Arc<Mutex<HashMap<(AccountId, String), Vec<u8>>>>;

    let backing: CallbackMap = Arc::new(Mutex::new(HashMap::new()));
    let g_map = Arc::clone(&backing);
    let s_map = Arc::clone(&backing);
    let d_map = Arc::clone(&backing);

    let store = CallbackSecretStore::new(
        move |acct, key| {
            Ok(g_map
                .lock()
                .unwrap()
                .get(&(acct.clone(), key.to_string()))
                .cloned())
        },
        move |acct, key, val| {
            s_map
                .lock()
                .unwrap()
                .insert((acct.clone(), key.to_string()), val.to_vec());
            Ok(())
        },
        move |acct, key| {
            d_map
                .lock()
                .unwrap()
                .remove(&(acct.clone(), key.to_string()));
            Ok(())
        },
    );

    let acc_a = AccountId("acct-cb-a".to_string());
    let acc_b = AccountId("acct-cb-b".to_string());

    assert!(store.get_secret(&acc_a, "k").unwrap().is_none());
    store.set_secret(&acc_a, "k", b"secret-a").unwrap();
    store.set_secret(&acc_b, "k", b"secret-b").unwrap();

    assert_eq!(
        store
            .get_secret(&acc_a, "k")
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(b"secret-a".as_slice())
    );
    assert_eq!(
        store
            .get_secret(&acc_b, "k")
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(b"secret-b".as_slice())
    );

    store.delete_secret(&acc_a, "k").unwrap();
    assert!(store.get_secret(&acc_a, "k").unwrap().is_none());
    assert_eq!(
        store
            .get_secret(&acc_b, "k")
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(b"secret-b".as_slice())
    );

    let failing = CallbackSecretStore::new(
        |_, _| Err(StorageError::SecretStore("get boom".into())),
        |_, _, _| Err(StorageError::SecretStore("set boom".into())),
        |_, _| Err(StorageError::SecretStore("delete boom".into())),
    );
    assert!(matches!(
        failing.get_secret(&acc_a, "k"),
        Err(StorageError::SecretStore(msg)) if msg.contains("get boom")
    ));
    assert!(matches!(
        failing.set_secret(&acc_a, "k", b"v"),
        Err(StorageError::SecretStore(msg)) if msg.contains("set boom")
    ));
    assert!(matches!(
        failing.delete_secret(&acc_a, "k"),
        Err(StorageError::SecretStore(msg)) if msg.contains("delete boom")
    ));
}

#[test]
fn test_os_secret_store_handles_missing_backend_gracefully() {
    let os_store = OsSecretStore::new("freshwarden-test");
    let acc = AccountId("acct-os".to_string());
    for res in [
        os_store.set_secret(&acc, "k", b"v"),
        os_store.get_secret(&acc, "k").map(|_| ()),
        os_store.delete_secret(&acc, "k"),
    ] {
        if let Err(err) = res {
            assert!(
                matches!(err, StorageError::SecretStore(_)),
                "expected StorageError::SecretStore, got {err:?}"
            );
        }
    }
}

#[test]
fn test_delete_account_purges_only_target_account_rows() {
    let dir = TempDir::new("delete-account");
    let db_path = dir.path().join("vault.db");
    let mut store = VaultStore::open(&db_path).expect("open store");

    let acct_a = AccountId("acct-a".to_string());
    let acct_b = AccountId("acct-b".to_string());

    for (acct, email) in [(&acct_a, "a@example.com"), (&acct_b, "b@example.com")] {
        store
            .replace_sync_snapshot(&SyncSnapshot {
                profile: StoredAccountProfile {
                    account_id: acct.clone(),
                    server_url: "https://vw.example.com".to_string(),
                    identity_url: "https://vw.example.com/identity".to_string(),
                    email: email.to_string(),
                    kdf_json: r#"{"kdf":0,"kdfIterations":600000}"#.to_string(),
                    encrypted_profile_key: "2.a|b|c".to_string(),
                    encrypted_private_key: None,
                    user_decryption_options_json: None,
                    account_revision: None,
                    encryption_profile_hint: "v1".to_string(),
                    last_sync_utc: Some(1_700_000_000),
                },
                ciphers: vec![("c1".to_string(), r#"{"id":"c1"}"#.to_string())],
                folders: vec![("f1".to_string(), r#"{"id":"f1"}"#.to_string())],
                collections: vec![("col1".to_string(), r#"{"id":"col1"}"#.to_string())],
                organizations: vec![("org1".to_string(), r#"{"id":"org1"}"#.to_string())],
            })
            .expect("seed snapshot");
        store
            .put_encrypted_attachment(acct, "c1", "att1", b"enc-bytes")
            .expect("seed attachment");
    }

    store.delete_account(&acct_a).expect("delete account a");

    assert!(store.get_account_profile(&acct_a).unwrap().is_none());
    assert!(store.list_raw_ciphers(&acct_a).unwrap().is_empty());
    assert!(store.list_raw_folders(&acct_a).unwrap().is_empty());
    assert!(store.list_raw_collections(&acct_a).unwrap().is_empty());
    assert!(store.list_raw_organizations(&acct_a).unwrap().is_empty());
    assert!(store
        .get_encrypted_attachment(&acct_a, "c1", "att1")
        .unwrap()
        .is_none());

    // Account B remains intact across every table.
    assert!(store.get_account_profile(&acct_b).unwrap().is_some());
    assert_eq!(store.list_raw_ciphers(&acct_b).unwrap().len(), 1);
    assert_eq!(store.list_raw_folders(&acct_b).unwrap().len(), 1);
    assert_eq!(store.list_raw_collections(&acct_b).unwrap().len(), 1);
    assert_eq!(store.list_raw_organizations(&acct_b).unwrap().len(), 1);
    assert_eq!(
        store
            .get_encrypted_attachment(&acct_b, "c1", "att1")
            .unwrap()
            .as_deref(),
        Some(b"enc-bytes".as_slice())
    );
}

#[test]
fn test_cipher_usage_migration_monotonic_prune_and_readonly_v1_compat() {
    let dir = TempDir::new("cipher-usage");
    let db_path = dir.path().join("vault.db");

    // Seed a legacy v1 database (without `cipher_usage` table) and verify open_read_only compat.
    {
        let conn = rusqlite::Connection::open(&db_path).expect("create v1 db");
        conn.execute_batch(
            "CREATE TABLE accounts (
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
            CREATE TABLE ciphers (
                account_id TEXT NOT NULL,
                cipher_id TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                PRIMARY KEY (account_id, cipher_id),
                FOREIGN KEY (account_id) REFERENCES accounts(account_id) ON DELETE CASCADE
            );
            CREATE TABLE folders (
                account_id TEXT NOT NULL,
                folder_id TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                PRIMARY KEY (account_id, folder_id),
                FOREIGN KEY (account_id) REFERENCES accounts(account_id) ON DELETE CASCADE
            );
            CREATE TABLE collections (
                account_id TEXT NOT NULL,
                collection_id TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                PRIMARY KEY (account_id, collection_id),
                FOREIGN KEY (account_id) REFERENCES accounts(account_id) ON DELETE CASCADE
            );
            CREATE TABLE organizations (
                account_id TEXT NOT NULL,
                organization_id TEXT NOT NULL,
                raw_json TEXT NOT NULL,
                PRIMARY KEY (account_id, organization_id),
                FOREIGN KEY (account_id) REFERENCES accounts(account_id) ON DELETE CASCADE
            );
            CREATE TABLE encrypted_attachments (
                account_id TEXT NOT NULL,
                cipher_id TEXT NOT NULL,
                attachment_id TEXT NOT NULL,
                encrypted_bytes BLOB NOT NULL,
                PRIMARY KEY (account_id, cipher_id, attachment_id),
                FOREIGN KEY (account_id) REFERENCES accounts(account_id) ON DELETE CASCADE
            );
            PRAGMA user_version = 1;",
        )
        .expect("init v1 schema");
    }

    let acct_a = AccountId("acct-a".to_string());
    let acct_b = AccountId("acct-b".to_string());

    // Opening v1 DB read-only returns empty usage without error.
    {
        let ro = VaultStore::open_read_only(&db_path).expect("open v1 readonly");
        assert!(ro
            .list_cipher_usage(&acct_a)
            .expect("list empty")
            .is_empty());
    }

    // Opening writable migrates v1 -> v2 cleanly.
    let mut store = VaultStore::open(&db_path).expect("migrate v1 to v2");
    let profile_for = |acct: &AccountId, email: &str| StoredAccountProfile {
        account_id: acct.clone(),
        server_url: "https://vw.example.com".to_string(),
        identity_url: "https://vw.example.com/identity".to_string(),
        email: email.to_string(),
        kdf_json: r#"{"kdf":0,"kdfIterations":600000}"#.to_string(),
        encrypted_profile_key: "2.a|b|c".to_string(),
        encrypted_private_key: None,
        user_decryption_options_json: None,
        account_revision: None,
        encryption_profile_hint: "v1".to_string(),
        last_sync_utc: Some(1_700_000_000),
    };

    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: profile_for(&acct_a, "a@example.com"),
            ciphers: vec![
                ("c1".to_string(), r#"{"id":"c1"}"#.to_string()),
                ("c2".to_string(), r#"{"id":"c2"}"#.to_string()),
                ("c3".to_string(), r#"{"id":"c3"}"#.to_string()),
            ],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .expect("seed acct a");
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: profile_for(&acct_b, "b@example.com"),
            ciphers: vec![("c1".to_string(), r#"{"id":"c1"}"#.to_string())],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .expect("seed acct b");

    // Monotonic MAX semantics.
    assert_eq!(
        store.record_cipher_use(&acct_a, "c1", 5_000).unwrap(),
        5_000
    );
    assert_eq!(
        store.record_cipher_use(&acct_a, "c1", 3_000).unwrap(),
        5_000
    );
    assert_eq!(
        store.record_cipher_use(&acct_a, "c1", 9_000).unwrap(),
        9_000
    );
    assert_eq!(
        store.record_cipher_use(&acct_a, "c2", 7_000).unwrap(),
        7_000
    );
    assert_eq!(
        store.record_cipher_use(&acct_a, "c3", 6_000).unwrap(),
        6_000
    );
    assert_eq!(
        store.record_cipher_use(&acct_b, "c1", 4_000).unwrap(),
        4_000
    );

    // Sync pruning retains surviving ciphers and drops removed ciphers.
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: profile_for(&acct_a, "a@example.com"),
            ciphers: vec![
                ("c1".to_string(), r#"{"id":"c1"}"#.to_string()),
                ("c3".to_string(), r#"{"id":"c3"}"#.to_string()),
            ],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .expect("sync acct a without c2");
    let usage_a = store.list_cipher_usage(&acct_a).unwrap();
    assert_eq!(usage_a.get("c1"), Some(&9_000));
    assert_eq!(usage_a.get("c2"), None);
    assert_eq!(usage_a.get("c3"), Some(&6_000));

    // Read-only view on v2 DB sees recorded timestamps.
    {
        let ro = VaultStore::open_read_only(&db_path).expect("open v2 readonly");
        assert_eq!(
            ro.list_cipher_usage(&acct_a).unwrap().get("c1"),
            Some(&9_000)
        );
    }

    // delete_raw_cipher removes its usage row.
    store.delete_raw_cipher(&acct_a, "c3").unwrap();
    assert_eq!(store.list_cipher_usage(&acct_a).unwrap().get("c3"), None);
    assert_eq!(
        store.list_cipher_usage(&acct_a).unwrap().get("c1"),
        Some(&9_000)
    );

    // delete_account purges only target account's usage rows.
    store.delete_account(&acct_a).unwrap();
    assert!(store.list_cipher_usage(&acct_a).unwrap().is_empty());
    assert_eq!(
        store.list_cipher_usage(&acct_b).unwrap().get("c1"),
        Some(&4_000)
    );
}

#[test]
fn test_concurrent_open_and_migrations_succeed_with_busy_timeout() {
    let tmp = TempDir::new("concurrent-open");
    let db_path = tmp.path().join("vault.db");
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(6));

    let handles: Vec<_> = (0..6)
        .map(|i| {
            let p = db_path.clone();
            let b = std::sync::Arc::clone(&barrier);
            std::thread::spawn(move || {
                b.wait();
                let store = VaultStore::open(&p).expect("concurrent VaultStore::open must succeed");
                let acct = AccountId(format!("acct-thread-{i}"));
                store
                    .upsert_account_profile(&sample_profile(
                        &acct.0,
                        &format!("t{i}@example.test"),
                        "r1",
                    ))
                    .expect("concurrent upsert must succeed under busy_timeout");
            })
        })
        .collect();

    for h in handles {
        h.join().expect("thread must not panic");
    }

    let store = VaultStore::open(&db_path).expect("reopen after concurrent migrations");
    assert_eq!(store.list_account_ids().unwrap().len(), 6);
}
