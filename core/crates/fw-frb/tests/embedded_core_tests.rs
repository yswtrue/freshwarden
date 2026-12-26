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
