use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use fw_core::MockClock;
use fw_crypto::{
    generate_xaes256_gcm_key, wrap_user_key_v2, ContainerKey, CryptoEngine, DefaultCryptoEngine,
    EncryptContext, EncryptionProfile, KdfConfig, UserKey,
};
use fw_frb::embedded_core::{EmbeddedCoreClient, EmbeddedCoreConfig};
use fw_frb::{
    CoreClient, FrbError, LoginDataDto, LoginPasswordRequest, LoginUriDto, NewVaultItemDto,
    UnlockRequest, UriMatchTypeDto, VaultItemDataDto, VaultUiEvent,
};
use fw_storage::InMemorySecretStore;
use serde_json::{json, Value};
use tokio::time::timeout;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};
use zeroize::Zeroizing;

const TEST_EMAIL: &str = "mobile@example.com";
const TEST_PASSWORD: &str = "Mobile-Master-Pass-42!";
const TEST_ACCOUNT_ID: &str = "acct-mobile-1";
const TEST_CIPHER_ID: &str = "cipher-mobile-initial";
const TEST_CREATED_CIPHER_ID: &str = "cipher-mobile-created";
const TEST_KDF_ITERATIONS: u32 = 10_000;

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn db_path(&self) -> PathBuf {
        self.0.join("mobile.db")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn mount_mock_server() -> MockServer {
    let mock = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let master_key = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .expect("derive master key");
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_user_key = wrap_user_key_v2(&master_key, &user_key, None)
        .expect("wrap user key v2")
        .0;
    let enc = |pt: &str| {
        engine
            .encrypt_for_container(
                pt.as_bytes(),
                &EncryptContext {
                    container_profile: EncryptionProfile::V2,
                    container_key: ContainerKey::User(&user_key),
                    existing_item_profile: None,
                    cipher_key: None,
                    signing_key: None,
                    allow_explicit_org_v1_downgrade: false,
                },
            )
            .expect("encrypt v2")
            .0
    };

    let initial_cipher = json!({
        "id": TEST_CIPHER_ID,
        "type": 1,
        "name": enc("Seeded Mobile Item"),
        "revisionDate": "2026-12-24T00:00:00.000Z",
        "favorite": false,
        "collectionIds": [],
        "login": {
            "username": enc("mobile-user"),
            "password": enc("initial-mobile-secret"),
            "uris": [{ "uri": enc("https://mobile.example.com"), "match": 0 }]
        }
    });

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-mobile-access",
            "refresh_token": "tok-mobile-refresh",
            "expires_in": 3600,
            "Key": enc_user_key,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": TEST_ACCOUNT_ID,
                "email": TEST_EMAIL,
                "key": enc_user_key
            },
            "ciphers": [initial_cipher],
            "folders": [],
            "collections": [],
            "organizations": []
        })))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(|req: &Request| {
            let mut body: Value = serde_json::from_slice(&req.body).expect("POST cipher json");
            body["id"] = json!(TEST_CREATED_CIPHER_ID);
            body["revisionDate"] = json!("2026-12-24T01:00:00.000Z");
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&mock)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!("/api/ciphers/{TEST_CREATED_CIPHER_ID}")))
        .respond_with(|req: &Request| {
            let mut body: Value = serde_json::from_slice(&req.body).expect("PUT cipher json");
            body["id"] = json!(TEST_CREATED_CIPHER_ID);
            body["revisionDate"] = json!("2026-12-24T02:00:00.000Z");
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&mock)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!(
            "/api/ciphers/{TEST_CREATED_CIPHER_ID}/delete"
        )))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mock)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!(
            "/api/ciphers/{TEST_CREATED_CIPHER_ID}/restore"
        )))
        .respond_with(|req: &Request| {
            let _ = req;
            ResponseTemplate::new(200).set_body_json(json!({
                "id": TEST_CREATED_CIPHER_ID,
                "type": 1,
                "deletedDate": Value::Null,
                "revisionDate": "2026-12-24T03:00:00.000Z"
            }))
        })
        .mount(&mock)
        .await;

    Mock::given(method("DELETE"))
        .and(path(format!("/api/ciphers/{TEST_CREATED_CIPHER_ID}")))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mock)
        .await;

    mock
}

#[tokio::test]
async fn test_embedded_core_client_full_lifecycle_and_idle_lock() {
    let dir = TempDir::new("fw-embedded-core");
    let mock = mount_mock_server().await;
    let clock = Arc::new(MockClock::new(1_766_570_000));
    let secrets = Arc::new(InMemorySecretStore::new());

    let client = EmbeddedCoreClient::open(
        EmbeddedCoreConfig {
            db_path: dir.db_path(),
            server_url: Some(mock.uri()),
            custom_ca_pem: None,
            idle_timeout_secs: 60,
            idle_check_interval: Duration::from_millis(20),
            device_id: "test-mobile-device".to_string(),
            device_name: "Test Mobile".to_string(),
        },
        secrets,
        clock.clone(),
    )
    .expect("open EmbeddedCoreClient");

    let mut events = client.subscribe_events().await.expect("subscribe events");

    let initial_status = client.status().await.expect("initial status");
    assert!(!initial_status.unlocked);
    assert!(!initial_status.online);

    // 1. Login
    let logged_in = client
        .login_password(LoginPasswordRequest {
            server_url: mock.uri(),
            custom_ca_pem: None,
            email: TEST_EMAIL.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
            two_factor: None,
            new_device_otp: None,
        })
        .await
        .expect("login_password");
    assert!(logged_in.unlocked);
    assert!(logged_in.online);
    assert_eq!(logged_in.account_id.as_deref(), Some(TEST_ACCOUNT_ID));
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("unlocked event timeout"),
        Some(VaultUiEvent::Unlocked)
    );

    // 2. Sync
    client.sync().await.expect("sync");
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("sync event timeout"),
        Some(VaultUiEvent::SyncCompleted)
    );

    let items = client.list_items().await.expect("list_items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].id, TEST_CIPHER_ID);

    // 3. CRUD (create -> get -> update -> trash -> restore -> delete)
    let created = client
        .create_item(NewVaultItemDto {
            name: "Created Mobile".to_string(),
            notes: Some("note".to_string()),
            folder_id: None,
            organization_id: None,
            collection_ids: Vec::new(),
            favorite: false,
            reprompt: 0,
            fields: Vec::new(),
            data: VaultItemDataDto::Login(LoginDataDto {
                username: Some("bob".to_string()),
                password: Some("bob-pass-1".to_string()),
                totp: None,
                uris: vec![LoginUriDto {
                    uri: "https://bob-unique.example.org".to_string(),
                    match_type: Some(UriMatchTypeDto::BaseDomain),
                }],
                fido2_credentials: Vec::new(),
            }),
        })
        .await
        .expect("create_item");
    assert_eq!(created.id, TEST_CREATED_CIPHER_ID);
    assert_eq!(created.name, "Created Mobile");

    let fetched = client
        .get_item(TEST_CREATED_CIPHER_ID)
        .await
        .expect("get_item");
    assert_eq!(fetched.name, "Created Mobile");

    let mut updated_req = fetched;
    updated_req.name = "Updated Mobile".to_string();
    let updated = client
        .update_item(TEST_CREATED_CIPHER_ID, updated_req)
        .await
        .expect("update_item");
    assert_eq!(updated.name, "Updated Mobile");

    let matches = client
        .match_uris("https://bob-unique.example.org/signin")
        .await
        .expect("match_uris");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].id, TEST_CREATED_CIPHER_ID);

    client
        .trash_item(TEST_CREATED_CIPHER_ID)
        .await
        .expect("trash_item");
    let restored = client
        .restore_item(TEST_CREATED_CIPHER_ID)
        .await
        .expect("restore_item");
    assert!(restored.deleted_date.is_none());

    client
        .delete_item(TEST_CREATED_CIPHER_ID)
        .await
        .expect("delete_item");
    assert_eq!(client.list_items().await.unwrap().len(), 1);

    // 4. Lock
    client.lock().await.expect("lock");
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("locked event timeout"),
        Some(VaultUiEvent::Locked)
    );
    assert!(matches!(
        client.list_items().await,
        Err(FrbError::Locked { .. })
    ));

    // 5. Offline unlock
    mock.reset().await;
    drop(mock);
    let offline_status = client
        .unlock(UnlockRequest {
            account_id: TEST_ACCOUNT_ID.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
        })
        .await
        .expect("offline unlock");
    assert!(offline_status.unlocked);
    assert!(!offline_status.online);
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("re-unlocked event timeout"),
        Some(VaultUiEvent::Unlocked)
    );
    assert_eq!(client.list_items().await.unwrap().len(), 1);
    assert!(matches!(
        client
            .create_item(NewVaultItemDto {
                name: "Offline Blocked".to_string(),
                notes: None,
                folder_id: None,
                organization_id: None,
                collection_ids: Vec::new(),
                favorite: false,
                reprompt: 0,
                fields: Vec::new(),
                data: VaultItemDataDto::Login(LoginDataDto::default()),
            })
            .await,
        Err(FrbError::NetworkRequired { .. })
    ));

    // 6. Idle timeout auto-lock emitting VaultUiEvent::Locked
    clock.advance_both(Duration::from_secs(61));
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("idle auto-lock event timeout"),
        Some(VaultUiEvent::Locked)
    );
    assert!(!client.status().await.unwrap().unlocked);

    // 7. Mobile SSH Agent unavailable contract
    let ssh = client.ssh_agent_status().await.expect("ssh_agent_status");
    assert!(!ssh.running);
    assert!(ssh.notice.is_some());
    assert!(matches!(
        client.respond_ssh_approval("req-1", true, 0, false).await,
        Err(FrbError::PlatformUnavailable { .. })
    ));
}

#[test]
fn test_frb_error_from_core_error_maps_auth_variants() {
    use fw_api::{ApiError, TwoFactorProvider};
    use fw_core::CoreError;

    assert_eq!(
        FrbError::from(CoreError::Api(ApiError::TwoFactorRequired(vec![
            TwoFactorProvider::Authenticator,
            TwoFactorProvider::WebAuthn,
        ]))),
        FrbError::TwoFactorRequired {
            message:
                "two-factor authentication required; providers: Authenticator (0), WebAuthn (7)"
                    .to_string(),
        }
    );
    assert_eq!(
        FrbError::from(CoreError::Api(ApiError::TwoFactorRequired(vec![]))),
        FrbError::TwoFactorRequired {
            message: "two-factor authentication required".to_string(),
        }
    );
    assert_eq!(
        FrbError::from(CoreError::Api(ApiError::NewDeviceVerificationRequired)),
        FrbError::NewDeviceVerificationRequired {
            message: "new device verification required; supply a new-device OTP".to_string(),
        }
    );
    assert_eq!(
        FrbError::from(CoreError::Api(ApiError::Unauthorized)),
        FrbError::Unauthorized {
            message: "unauthorized".to_string(),
        }
    );
}

#[tokio::test]
async fn test_embedded_core_read_and_write_idle_timeout_emit_locked() {
    let dir = TempDir::new("fw-embedded-idle-rw");
    let mock = mount_mock_server().await;
    let clock = Arc::new(MockClock::new(1_766_570_000));
    let secrets = Arc::new(InMemorySecretStore::new());

    // Set a long background interval so assertions verify synchronous read/write expiry handling.
    let client = EmbeddedCoreClient::open(
        EmbeddedCoreConfig {
            db_path: dir.db_path(),
            server_url: Some(mock.uri()),
            custom_ca_pem: None,
            idle_timeout_secs: 60,
            idle_check_interval: Duration::from_secs(3600),
            device_id: "test-mobile-rw".to_string(),
            device_name: "Test Mobile RW".to_string(),
        },
        secrets,
        clock.clone(),
    )
    .expect("open EmbeddedCoreClient");

    let mut events = client.subscribe_events().await.expect("subscribe events");

    client
        .login_password(LoginPasswordRequest {
            server_url: mock.uri(),
            custom_ca_pem: None,
            email: TEST_EMAIL.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
            two_factor: None,
            new_device_otp: None,
        })
        .await
        .expect("login");
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("unlocked timeout"),
        Some(VaultUiEvent::Unlocked)
    );

    // Expire idle timeout and trigger read path (`list_items`).
    clock.advance_both(Duration::from_secs(61));
    assert!(matches!(
        client.list_items().await,
        Err(FrbError::Locked { .. })
    ));
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("read idle-lock event timeout"),
        Some(VaultUiEvent::Locked)
    );

    // Unlock offline, expire idle timeout again, and trigger write path (`create_item`).
    client
        .unlock(UnlockRequest {
            account_id: TEST_ACCOUNT_ID.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
        })
        .await
        .expect("offline unlock");
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("re-unlocked timeout"),
        Some(VaultUiEvent::Unlocked)
    );

    clock.advance_both(Duration::from_secs(61));
    assert!(matches!(
        client
            .create_item(NewVaultItemDto {
                name: "Expired Write".to_string(),
                notes: None,
                folder_id: None,
                organization_id: None,
                collection_ids: Vec::new(),
                favorite: false,
                reprompt: 0,
                fields: Vec::new(),
                data: VaultItemDataDto::Login(LoginDataDto::default()),
            })
            .await,
        Err(FrbError::Locked { .. })
    ));
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("write idle-lock event timeout"),
        Some(VaultUiEvent::Locked)
    );
}

#[tokio::test]
async fn test_embedded_core_set_auto_lock_timeout_zero_disables_idle_lock() {
    let dir = TempDir::new("fw-embedded-no-autolock");
    let mock = mount_mock_server().await;
    let clock = Arc::new(MockClock::new(1_766_570_000));
    let secrets = Arc::new(InMemorySecretStore::new());

    let client = EmbeddedCoreClient::open(
        EmbeddedCoreConfig {
            db_path: dir.db_path(),
            server_url: Some(mock.uri()),
            custom_ca_pem: None,
            idle_timeout_secs: 60,
            idle_check_interval: Duration::from_secs(3600),
            device_id: "test-mobile-no-lock".to_string(),
            device_name: "Test Mobile No Lock".to_string(),
        },
        secrets,
        clock.clone(),
    )
    .expect("open EmbeddedCoreClient");

    client
        .login_password(LoginPasswordRequest {
            server_url: mock.uri(),
            custom_ca_pem: None,
            email: TEST_EMAIL.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
            two_factor: None,
            new_device_otp: None,
        })
        .await
        .expect("login");

    client
        .set_auto_lock_timeout(0)
        .await
        .expect("disable auto-lock");
    clock.advance_both(Duration::from_secs(86_400));
    let status = client.status().await.expect("status");
    assert!(status.unlocked);
    assert!(client.list_items().await.is_ok());

    client
        .set_auto_lock_timeout(60)
        .await
        .expect("re-enable auto-lock");
    assert!(
        client
            .status()
            .await
            .expect("status after re-enable")
            .unlocked
    );
    clock.advance_both(Duration::from_secs(60));
    assert!(matches!(
        client.list_items().await,
        Err(FrbError::Locked { .. })
    ));
}

#[tokio::test]
async fn test_embedded_core_login_api_key_never_emits_unlocked_and_locks_if_unlocked() {
    use fw_frb::LoginApiKeyRequest;

    let dir = TempDir::new("fw-embedded-apikey");
    let mock = mount_mock_server().await;
    let clock = Arc::new(MockClock::new(1_766_570_000));
    let secrets = Arc::new(InMemorySecretStore::new());

    let client = EmbeddedCoreClient::open(
        EmbeddedCoreConfig {
            db_path: dir.db_path(),
            server_url: Some(mock.uri()),
            custom_ca_pem: None,
            idle_timeout_secs: 300,
            idle_check_interval: Duration::from_secs(3600),
            device_id: "test-mobile-apikey".to_string(),
            device_name: "Test Mobile API Key".to_string(),
        },
        secrets,
        clock,
    )
    .expect("open EmbeddedCoreClient");

    let mut events = client.subscribe_events().await.expect("subscribe events");

    // Login with password first so the vault is unlocked.
    let status = client
        .login_password(LoginPasswordRequest {
            server_url: mock.uri(),
            custom_ca_pem: None,
            email: TEST_EMAIL.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
            two_factor: None,
            new_device_otp: None,
        })
        .await
        .expect("login_password");
    assert!(status.unlocked);
    assert!(status.last_sync_utc.is_some());
    assert!(status.encryption_profile.is_some());
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("unlocked"),
        Some(VaultUiEvent::Unlocked)
    );

    // Same-server API key login must leave vault locked, emit Locked (since was_unlocked && !locked_on_switch),
    // and NEVER emit Unlocked.
    let api_status = client
        .login_api_key(LoginApiKeyRequest {
            server_url: mock.uri(),
            custom_ca_pem: None,
            client_id: "user.test-client".to_string(),
            client_secret: Zeroizing::new("test-client-secret".to_string()),
        })
        .await
        .expect("login_api_key");
    assert!(!api_status.unlocked);
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("locked event after api key login"),
        Some(VaultUiEvent::Locked)
    );
    assert!(
        timeout(Duration::from_millis(100), events.next())
            .await
            .is_err(),
        "login_api_key must NEVER emit Unlocked"
    );
}

#[tokio::test]
async fn test_embedded_core_export_atomic_0600_debug_logs_and_idle_timeout_guards() {
    use fw_frb::ExportFormatDto;

    let dir = TempDir::new("fw-embedded-export-debug");
    let mock = mount_mock_server().await;
    let clock = Arc::new(MockClock::new(1_766_570_000));
    let secrets = Arc::new(InMemorySecretStore::new());

    let client = EmbeddedCoreClient::open(
        EmbeddedCoreConfig {
            db_path: dir.db_path(),
            server_url: Some(mock.uri()),
            custom_ca_pem: None,
            idle_timeout_secs: 60,
            idle_check_interval: Duration::from_millis(20),
            device_id: "test-mobile-export".to_string(),
            device_name: "Test Mobile Export".to_string(),
        },
        secrets,
        clock.clone(),
    )
    .expect("open EmbeddedCoreClient");

    let mut events = client.subscribe_events().await.expect("subscribe events");

    // Persist debug_mode and bounded redacted logs.
    let enabled = client.set_debug_mode(true).await.expect("set_debug_mode");
    assert!(enabled.debug_mode);
    assert!(!enabled.entries.is_empty());
    let fetched = client.get_debug_logs(50).await.expect("get_debug_logs");
    assert!(fetched.debug_mode);
    assert!(!fetched.entries.is_empty());
    let cleared = client.clear_debug_logs().await.expect("clear_debug_logs");
    assert!(cleared.debug_mode);
    assert!(cleared.entries.is_empty());

    // Login and export atomically with 0600 permissions.
    client
        .login_password(LoginPasswordRequest {
            server_url: mock.uri(),
            custom_ca_pem: None,
            email: TEST_EMAIL.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
            two_factor: None,
            new_device_otp: None,
        })
        .await
        .expect("login");
    let _ = timeout(Duration::from_secs(2), events.next()).await;

    let export_path = dir.0.join("nested").join("vault-export.json");
    let format = client
        .export_vault_to_file(
            Zeroizing::new(TEST_PASSWORD.to_string()),
            ExportFormatDto::Json,
            None,
            &export_path,
        )
        .await
        .expect("export_vault_to_file");
    assert_eq!(format, "json");
    assert!(export_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&export_path)
            .expect("stat export")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "exported vault must have 0600 permissions");
    }

    // Shutdown stops idle watcher, and unlocking again re-arms the idle watcher.
    client.shutdown_agent().await.expect("shutdown_agent");
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("locked on shutdown"),
        Some(VaultUiEvent::Locked)
    );
    client
        .unlock(UnlockRequest {
            account_id: TEST_ACCOUNT_ID.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
        })
        .await
        .expect("unlock re-arms idle watcher");
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("unlocked"),
        Some(VaultUiEvent::Unlocked)
    );
    clock.advance_both(Duration::from_secs(61));
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("re-armed idle watcher locks vault"),
        Some(VaultUiEvent::Locked)
    );

    // Unlock and verify synchronous idle timeout emits Locked on export_vault & set_biometric_unlock.
    let client_sync_check = EmbeddedCoreClient::open(
        EmbeddedCoreConfig {
            db_path: dir.db_path(),
            server_url: Some(mock.uri()),
            custom_ca_pem: None,
            idle_timeout_secs: 60,
            idle_check_interval: Duration::from_secs(3600),
            device_id: "test-mobile-sync-idle".to_string(),
            device_name: "Test Mobile Sync Idle".to_string(),
        },
        Arc::new(InMemorySecretStore::new()),
        clock.clone(),
    )
    .expect("open second embedded client");
    let mut events2 = client_sync_check.subscribe_events().await.expect("sub2");
    client_sync_check
        .unlock(UnlockRequest {
            account_id: TEST_ACCOUNT_ID.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
        })
        .await
        .expect("unlock2");
    let _ = timeout(Duration::from_secs(2), events2.next()).await;
    clock.advance_both(Duration::from_secs(61));
    assert!(matches!(
        client_sync_check.set_biometric_unlock(true).await,
        Err(FrbError::Locked { .. })
    ));
    assert_eq!(
        timeout(Duration::from_secs(2), events2.next())
            .await
            .expect("set_biometric_unlock emits Locked"),
        Some(VaultUiEvent::Locked)
    );
}

#[test]
fn test_frb_error_not_found_conflict_and_downgrade_profiles() {
    use fw_core::CoreError;
    use fw_frb::EncryptionProfileDto;

    assert!(matches!(
        FrbError::from(CoreError::NotFound),
        FrbError::NotFound { .. }
    ));
    assert!(matches!(
        FrbError::from(CoreError::Conflict),
        FrbError::Conflict { .. }
    ));
    assert!(matches!(
        FrbError::from_agent_error_code("NOT_FOUND", "missing".to_string()),
        FrbError::NotFound { .. }
    ));
    assert!(matches!(
        FrbError::from_agent_error_code("CONFLICT", "revision conflict".to_string()),
        FrbError::Conflict { .. }
    ));

    let dg_core = FrbError::from(CoreError::DowngradeConfirmationRequired {
        from: EncryptionProfile::V2,
        to: EncryptionProfile::V1,
    });
    assert_eq!(
        dg_core,
        FrbError::DowngradeConfirmationRequired {
            message: "explicit confirmation required to downgrade encryption from V2 to V1"
                .to_string(),
            downgrade_from: Some(EncryptionProfileDto::V2),
            downgrade_to: Some(EncryptionProfileDto::V1),
        }
    );

    let dg_wire = FrbError::from_agent_error_code(
        "DOWNGRADE_CONFIRMATION_REQUIRED",
        "explicit confirmation required to downgrade encryption from V2 to V1".to_string(),
    );
    assert_eq!(dg_wire, dg_core);

    let dg_structured = FrbError::from_agent_error_with_details(
        "DOWNGRADE_CONFIRMATION_REQUIRED",
        "custom opaque message without profile text".to_string(),
        Some(&json!({
            "downgrade_from": "v2",
            "downgrade_to": { "unknown": "v0" },
        })),
    );
    assert_eq!(
        dg_structured,
        FrbError::DowngradeConfirmationRequired {
            message: "custom opaque message without profile text".to_string(),
            downgrade_from: Some(EncryptionProfileDto::V2),
            downgrade_to: Some(EncryptionProfileDto::Unknown {
                tag: "v0".to_string(),
            }),
        }
    );
}

#[test]
fn test_embedded_core_from_core_outside_runtime_spawns_idle_watcher_on_unlock() {
    use fw_api::{BitwardenApiClient, ServerEndpoints};
    use fw_core::VaultCore;
    use fw_crypto::{
        generate_xaes256_gcm_key, wrap_user_key_v2, CryptoEngine as _, DefaultCryptoEngine,
        KdfConfig, UserKey,
    };
    use fw_frb::EncryptionProfileDto;
    use fw_storage::{AccountId, StoredAccountProfile, SyncSnapshot, VaultStore};

    let dir = TempDir::new("fw-emb-no-rt");
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let master_key = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .expect("derive master key");
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_user_key = wrap_user_key_v2(&master_key, &user_key, None)
        .expect("wrap user key v2")
        .0;

    let mut store = VaultStore::open(&dir.db_path()).expect("open store");
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: AccountId(TEST_ACCOUNT_ID.to_string()),
                server_url: "https://vault.example.test/api".to_string(),
                identity_url: "https://vault.example.test/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: json!({
                    "kdf": 0,
                    "kdfIterations": TEST_KDF_ITERATIONS
                })
                .to_string(),
                encrypted_profile_key: enc_user_key,
                encrypted_private_key: None,
                user_decryption_options_json: None,
                account_revision: Some("2026-12-24T00:00:00.000Z".to_string()),
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: Some(1_700_000_000),
            },
            ciphers: vec![],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .expect("seed snapshot");

    let api = BitwardenApiClient::new(
        ServerEndpoints::self_hosted("https://vault.example.test", None).expect("endpoints"),
        "emb-no-rt".to_string(),
        "FreshWarden".to_string(),
    )
    .expect("api");
    let core = Arc::new(tokio::sync::Mutex::new(VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        store,
        Arc::new(InMemorySecretStore::new()),
        api,
        clock.clone(),
        60,
    )));
    // Construct outside any Tokio runtime: `spawn_idle_watcher` returns false so `shutdown_tx`
    // remains `None` and is lazily armed on first unlock inside the runtime.
    let client = EmbeddedCoreClient::from_core(core, Duration::from_millis(20));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build runtime");
    rt.block_on(async move {
        let mut events = client.subscribe_events().await.expect("subscribe");
        let status = client.status().await.expect("status");
        assert_eq!(status.encryption_profile, Some(EncryptionProfileDto::V2));
        assert_eq!(status.last_sync_utc, Some(1_700_000_000));

        client
            .unlock(UnlockRequest {
                account_id: TEST_ACCOUNT_ID.to_string(),
                password: Zeroizing::new(TEST_PASSWORD.to_string()),
            })
            .await
            .expect("unlock arms idle watcher");
        assert_eq!(
            timeout(Duration::from_secs(2), events.next())
                .await
                .expect("unlocked"),
            Some(VaultUiEvent::Unlocked)
        );
        clock.advance_both(Duration::from_secs(61));
        assert_eq!(
            timeout(Duration::from_secs(2), events.next())
                .await
                .expect("idle watcher must have been spawned after unlock"),
            Some(VaultUiEvent::Locked)
        );
    });
}

#[tokio::test]
async fn test_embedded_core_login_api_key_clears_last_sync() {
    use fw_frb::LoginApiKeyRequest;

    let mock = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let master_key = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .expect("derive master key");
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_user_key = wrap_user_key_v2(&master_key, &user_key, None)
        .expect("wrap user key v2")
        .0;

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&mock)
        .await;

    // First token request: password login for account A.
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "pw-access-token",
            "refresh_token": "pw-refresh-token",
            "expires_in": 3600,
            "Key": enc_user_key,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .up_to_n_times(1)
        .mount(&mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": TEST_ACCOUNT_ID,
                "email": TEST_EMAIL,
                "key": enc_user_key
            },
            "ciphers": [],
            "folders": [],
            "collections": [],
            "organizations": []
        })))
        .mount(&mock)
        .await;

    // Second token request: API key login for a different account B (no sync yet).
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "apikey-access-token",
            "expires_in": 3600,
            "Key": enc_user_key,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&mock)
        .await;

    let dir = TempDir::new("fw-emb-apikey-sync");
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let client = EmbeddedCoreClient::open(
        EmbeddedCoreConfig {
            db_path: dir.db_path(),
            server_url: Some(mock.uri()),
            custom_ca_pem: None,
            idle_timeout_secs: 300,
            idle_check_interval: Duration::from_secs(60),
            device_id: "test-mobile-apikey".to_string(),
            device_name: "Test Mobile API Key".to_string(),
        },
        Arc::new(InMemorySecretStore::new()),
        clock.clone(),
    )
    .expect("open embedded client");

    // Password login sets in-memory last_sync_utc and persists account A's snapshot at 1_700_000_000.
    let pw_status = client
        .login_password(LoginPasswordRequest {
            server_url: mock.uri(),
            custom_ca_pem: None,
            email: TEST_EMAIL.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
            two_factor: None,
            new_device_otp: None,
        })
        .await
        .expect("password login");
    assert!(pw_status.unlocked);
    assert_eq!(pw_status.last_sync_utc, Some(1_700_000_000));

    // Advance mock clock before API key login so the new snapshot has a distinct DB timestamp.
    clock.advance_both(Duration::from_secs(5_000));

    // API key login must clear the in-memory last_sync_utc fallback and report the new snapshot's
    // timestamp (not a stale cached timestamp from the prior session).
    let api_status = client
        .login_api_key(LoginApiKeyRequest {
            server_url: mock.uri(),
            custom_ca_pem: None,
            client_id: "user.00000000-0000-0000-0000-000000000099".to_string(),
            client_secret: Zeroizing::new("secret-api-key".to_string()),
        })
        .await
        .expect("api key login");
    assert!(!api_status.unlocked);
    assert_eq!(api_status.last_sync_utc, Some(1_700_005_000));

    let follow_up = client.status().await.expect("status after api key login");
    assert!(!follow_up.unlocked);
    assert_eq!(follow_up.last_sync_utc, Some(1_700_005_000));
}

#[tokio::test]
async fn test_embedded_core_unlock_and_biometric_unlock_idle_expiry_mid_reconnect_fail_closed() {
    use std::sync::atomic::AtomicBool;

    let mock = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let master_key = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .expect("derive master key");
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_user_key = wrap_user_key_v2(&master_key, &user_key, None)
        .expect("wrap user key v2")
        .0;

    let clock = Arc::new(MockClock::new(1_700_000_000));
    let advance_on_sync = Arc::new(AtomicBool::new(false));
    let sync_body = json!({
        "profile": {
            "id": TEST_ACCOUNT_ID,
            "email": TEST_EMAIL,
            "key": enc_user_key
        },
        "ciphers": [],
        "folders": [],
        "collections": [],
        "organizations": []
    });

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "emb-mid-access",
            "refresh_token": "emb-mid-refresh",
            "expires_in": 3600,
            "Key": enc_user_key,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with({
            let clock = Arc::clone(&clock);
            let advance_on_sync = Arc::clone(&advance_on_sync);
            let sync_body = sync_body.clone();
            move |_req: &Request| {
                if advance_on_sync.load(Ordering::SeqCst) {
                    clock.advance_both(Duration::from_secs(61));
                }
                ResponseTemplate::new(200).set_body_json(sync_body.clone())
            }
        })
        .mount(&mock)
        .await;

    let dir = TempDir::new("fw-emb-unlock-mid-idle");
    let client = EmbeddedCoreClient::open(
        EmbeddedCoreConfig {
            db_path: dir.db_path(),
            server_url: Some(mock.uri()),
            custom_ca_pem: None,
            idle_timeout_secs: 60,
            idle_check_interval: Duration::from_secs(60),
            device_id: "test-mobile-mid-idle".to_string(),
            device_name: "Test Mobile Mid Idle".to_string(),
        },
        Arc::new(InMemorySecretStore::new()),
        clock.clone(),
    )
    .expect("open embedded client");

    let mut events = client.subscribe_events().await.expect("subscribe events");

    let login_status = client
        .login_password(LoginPasswordRequest {
            server_url: mock.uri(),
            custom_ca_pem: None,
            email: TEST_EMAIL.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
            two_factor: None,
            new_device_otp: None,
        })
        .await
        .expect("login");
    assert!(login_status.unlocked);
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .unwrap()
            .unwrap(),
        VaultUiEvent::Unlocked
    );

    client
        .set_biometric_unlock(true)
        .await
        .expect("enable biometric unlock");
    client.lock().await.expect("lock");
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .unwrap()
            .unwrap(),
        VaultUiEvent::Locked
    );

    // Expire idle timeout during reconnect `/api/sync`.
    advance_on_sync.store(true, Ordering::SeqCst);

    // 1. Password unlock must return FrbError::Locked and emit VaultUiEvent::Locked.
    let pw_err = client
        .unlock(UnlockRequest {
            account_id: TEST_ACCOUNT_ID.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
        })
        .await
        .expect_err("password unlock must fail closed when auto-locked mid-reconnect");
    assert!(
        matches!(pw_err, FrbError::Locked { .. }),
        "expected FrbError::Locked, got {pw_err:?}"
    );
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("locked event timeout")
            .expect("event present"),
        VaultUiEvent::Locked
    );
    assert!(
        !client.status().await.expect("status").unlocked,
        "vault must remain locked"
    );

    // 2. Biometric unlock must return FrbError::Locked and emit VaultUiEvent::Locked.
    let bio_err = client
        .unlock_with_biometrics(TEST_ACCOUNT_ID)
        .await
        .expect_err("biometric unlock must fail closed when auto-locked mid-reconnect");
    assert!(
        matches!(bio_err, FrbError::Locked { .. }),
        "expected FrbError::Locked, got {bio_err:?}"
    );
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("locked event timeout")
            .expect("event present"),
        VaultUiEvent::Locked
    );
    assert!(
        !client.status().await.expect("status").unlocked,
        "vault must remain locked"
    );
}

#[tokio::test]
async fn test_embedded_core_unlock_with_biometrics_fast_returns_before_slow_sync() {
    let mock = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let master_key = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .expect("derive master key");
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_user_key = wrap_user_key_v2(&master_key, &user_key, None)
        .expect("wrap user key v2")
        .0;

    let sync_body = json!({
        "profile": {
            "id": TEST_ACCOUNT_ID,
            "email": TEST_EMAIL,
            "key": enc_user_key
        },
        "ciphers": [],
        "folders": [],
        "collections": [],
        "organizations": []
    });

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "emb-fast-bio-access",
            "refresh_token": "emb-fast-bio-refresh",
            "expires_in": 3600,
            "Key": enc_user_key,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&mock)
        .await;

    let delay_sync = Arc::new(std::sync::atomic::AtomicBool::new(false));
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with({
            let delay_sync = Arc::clone(&delay_sync);
            move |_req: &Request| {
                let tmpl = ResponseTemplate::new(200).set_body_json(sync_body.clone());
                if delay_sync.load(Ordering::SeqCst) {
                    tmpl.set_delay(Duration::from_secs(3))
                } else {
                    tmpl
                }
            }
        })
        .mount(&mock)
        .await;

    let dir = TempDir::new("fw-emb-bio-fast");
    let client = EmbeddedCoreClient::open(
        EmbeddedCoreConfig {
            db_path: dir.db_path(),
            server_url: Some(mock.uri()),
            custom_ca_pem: None,
            idle_timeout_secs: 300,
            idle_check_interval: Duration::from_secs(60),
            device_id: "test-mobile-bio-fast".to_string(),
            device_name: "Test Mobile Bio Fast".to_string(),
        },
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
    )
    .expect("open embedded client");

    let mut events = client.subscribe_events().await.expect("subscribe events");
    client
        .login_password(LoginPasswordRequest {
            server_url: mock.uri(),
            custom_ca_pem: None,
            email: TEST_EMAIL.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
            two_factor: None,
            new_device_otp: None,
        })
        .await
        .expect("login");
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .unwrap()
            .unwrap(),
        VaultUiEvent::Unlocked
    );

    client
        .set_biometric_unlock(true)
        .await
        .expect("enable biometric unlock");
    client.lock().await.expect("lock");
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .unwrap()
            .unwrap(),
        VaultUiEvent::Locked
    );

    delay_sync.store(true, Ordering::SeqCst);
    let started = std::time::Instant::now();
    let status = client
        .unlock_with_biometrics_fast(TEST_ACCOUNT_ID)
        .await
        .expect("fast biometric unlock");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "unlock_with_biometrics_fast must not wait on 3s /api/sync (took {elapsed:?})"
    );
    assert!(status.unlocked);
    assert!(!status.online);
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .unwrap()
            .unwrap(),
        VaultUiEvent::Unlocked
    );
}
