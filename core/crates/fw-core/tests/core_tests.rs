use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use data_encoding::BASE32_NOPAD;
use fw_api::{BitwardenApiClient, ServerEndpoints};
use fw_core::{
    uris_match, BankAccountData, CardData, CipherType, CoreError, CustomField, DriversLicenseData,
    ExportFormat, Fido2Credential, IdentityData, LoginData, LoginUri, MockClock, NewVaultItem,
    PasskeyAssertionRequest, PasskeyCreateRequest, PassphraseGenOptions, PassportData,
    PasswordGenOptions, ReadOnlyVaultSession, SecureNoteData, SshKeyData, TotpCode, UriMatchType,
    UsernameGenOptions, VaultCore, VaultItem, VaultItemData, WORDLIST,
};
use fw_crypto::{
    decrypt_password_protected_export, generate_signing_keypair, generate_xaes256_gcm_key,
    wrap_org_key_v2, wrap_user_key_v2, ContainerKey, CryptoEngine, CryptoError,
    DefaultCryptoEngine, EncryptContext, EncryptedBlob, EncryptionProfile, KdfConfig, OrgKey,
    SignatureStatus, UserKey,
};
use fw_storage::{
    AccountId, InMemorySecretStore, SecretStore, StoredAccountProfile, SyncSnapshot, VaultStore,
};
use ring::digest;
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use serde_json::{json, Value};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};
use zeroize::ZeroizeOnDrop;

// Official Bitwarden SDK test vector PEM (matches fw-crypto/tests/v1_vectors.rs).
const TEST_RSA_PRIVATE_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCXRVrCX+2hfOQS
8HzYUS2oc/jGVTZpv+/Ryuoh9d8ihYX9dd0cYh2tl6KWdFc88lPUH11Oxqy20Rk2
e5r/RF6T9yM0Me3NPnaKt+hlhLtfoc0h86LnhD56A9FDUfuI0dVnPcrwNv0YJIo9
4LwxtbqBULNvXl6wJ7WAbODrCQy5ZgMVg+iH+gGpwiqsZqHt+KuoHWcN53MSPDfa
F4/YMB99U3TziJMOOJask1TEEnakMPln11PczNDazT17DXIxYrbPfutPdh6sLs6A
QOajdZijfEvepgnOe7cQ7aeatiOJFrjTApKPGxOVRzEMX4XS4xbyhH0QxQeB6l16
l8C0uxIBAgMBAAECggEASaWfeVDA3cVzOPFSpvJm20OTE+R6uGOU+7vh36TX/POq
92qBuwbd0h0oMD32FxsXywd2IxtBDUSiFM9699qufTVuM0Q3tZw6lHDTOVG08+tP
dr8qSbMtw7PGFxN79fHLBxejjO4IrM9lapjWpxEF+11x7r+wM+0xRZQ8sNFYG46a
PfIaty4BGbL0I2DQ2y8I57iBCAy69eht59NLMm27fRWGJIWCuBIjlpfzET1j2HLX
UIh5bTBNzqaN039WH49HczGE3mQKVEJZc/efk3HaVd0a1Sjzyn0QY+N1jtZN3jTR
buDWA1AknkX1LX/0tUhuS3/7C3ejHxjw4Dk1ZLo5/QKBgQDIWvqFn0+IKRSu6Ua2
hDsufIHHUNLelbfLUMmFthxabcUn4zlvIscJO00Tq/ezopSRRvbGiqnxjv/mYxuc
vOUBeZtlus0Q9RTACBtw9TGoNTmQbEunJ2FOSlqbQxkBBAjgGEppRPt30iGj/VjA
hCATq2MYOa/X4dVR51BqQAFIEwKBgQDBSIfTFKC/hDk6FKZlgwvupWYJyU9Rkyfs
tPErZFmzoKhPkQ3YORo2oeAYmVUbS9I2iIYpYpYQJHX8jMuCbCz4ONxTCuSIXYQY
UcUq4PglCKp31xBAE6TN8SvhfME9/MvuDssnQinAHuF0GDAhF646T3LLS1not6Vs
zv7brwSoGwKBgQC88v/8cGfi80ssQZeMnVvq1UTXIeQcQnoY5lGHJl3K8mbS3TnX
E6c9j417Fdz+rj8KWzBzwWXQB5pSPflWcdZO886Xu/mVGmy9RWgLuVFhXwCwsVEP
jNX5ramRb0/vY0yzenUCninBsIxFSbIfrPtLUYCc4hpxr+sr2Mg/y6jpvQKBgBez
MRRs3xkcuXepuI2R+BCXL1/b02IJTUf1F+1eLLGd7YV0H+J3fgNc7gGWK51hOrF9
JBZHBGeOUPlaukmPwiPdtQZpu4QNE3l37VlIpKTF30E6mb+BqR+nht3rUjarnMXg
AoEZ18y6/KIjpSMpqC92Nnk/EBM9EYe6Cf4eA9ApAoGAeqEUg46UTlJySkBKURGp
Is3v1kkf5I0X8DnOhwb+HPxNaiEdmO7ckm8+tPVgppLcG0+tMdLjigFQiDUQk2y3
WjyxP5ZvXu7U96jaJRI8PFMoE06WeVYcdIzrID2HvqH+w0UQJFrLJ/0Mn4stFAEz
XKZBokBGnjFnTnKcs7nv/O8=
-----END PRIVATE KEY-----";

const TEST_RSA_OAEP_SHA1_TYPE4: &str = "4.DMD1D5r6BsDDd7C/FE1eZbMCKrmryvAsCKj6+bO54gJNUxisOI7SDcpPLRXf+JdhqY15pT+wimQ5cD9C+6OQ6s71LFQHewXPU29l9Pa1JxGeiKqp37KLYf+1IS6UB2K3ANN35C52ZUHh2TlzIS5RuntxnpCw7APbcfpcnmIdLPJBtuj/xbFd6eBwnI3GSe5qdS6/Ixdd0dgsZcpz3gHJBKmIlSo0YN60SweDq3kTJwox9xSqdCueIDg5U4khc7RhjYx8b33HXaNJj3DwgIH8iLj+lqpDekogr630OhHG3XRpvl4QzYO45bmHb8wAh67Dj70nsZcVg6bAEFHdSFohww==";

const TEST_EMAIL: &str = "alice@example.com";
const TEST_PASSWORD: &str = "correct horse battery staple";
const TEST_KDF_ITERATIONS: u32 = 10_000;

fn pem_to_der(pem: &str) -> Vec<u8> {
    let b64: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    STANDARD.decode(b64).expect("valid PEM base64")
}

struct V2TestFixtures {
    engine: DefaultCryptoEngine,
    user_key: UserKey,
    enc_user_key: String,
    enc_private_key: String,
    v1_org_key: OrgKey,
    kdf_json: String,
}

impl V2TestFixtures {
    fn new() -> Self {
        let engine = DefaultCryptoEngine;
        let kdf = KdfConfig::Pbkdf2Sha256 {
            iterations: TEST_KDF_ITERATIONS,
        };
        let master_key = engine
            .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
            .expect("derive master key");
        let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
        let enc_user_key = wrap_user_key_v2(&master_key, &user_key, None)
            .expect("wrap v2 user key")
            .0;

        let priv_der = pem_to_der(TEST_RSA_PRIVATE_KEY_PEM);
        let enc_priv_ctx = EncryptContext {
            container_profile: EncryptionProfile::V2,
            container_key: ContainerKey::User(&user_key),
            existing_item_profile: None,
            cipher_key: None,
            signing_key: None,
            allow_explicit_org_v1_downgrade: false,
        };
        let enc_private_key = engine
            .encrypt_for_container(&priv_der, &enc_priv_ctx)
            .expect("encrypt private key")
            .0;
        let v1_org_key = engine
            .unwrap_org_key_rsa(
                &priv_der,
                &EncryptedBlob(TEST_RSA_OAEP_SHA1_TYPE4.to_string()),
            )
            .expect("unwrap v1 org key fixture");

        let kdf_json = json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })
        .to_string();

        Self {
            engine,
            user_key,
            enc_user_key,
            enc_private_key,
            v1_org_key,
            kdf_json,
        }
    }

    fn enc_v2(&self, plaintext: &str) -> String {
        self.enc_v2_signed(plaintext, None)
    }

    fn enc_v2_signed(
        &self,
        plaintext: &str,
        signing_key: Option<&fw_crypto::SigningKeyHandle>,
    ) -> String {
        let ctx = EncryptContext {
            container_profile: EncryptionProfile::V2,
            container_key: ContainerKey::User(&self.user_key),
            existing_item_profile: None,
            cipher_key: None,
            signing_key,
            allow_explicit_org_v1_downgrade: false,
        };
        self.engine
            .encrypt_for_container(plaintext.as_bytes(), &ctx)
            .expect("encrypt v2 string")
            .0
    }

    fn enc_v1_org(&self, plaintext: &str) -> String {
        let ctx = EncryptContext {
            container_profile: EncryptionProfile::V1,
            container_key: ContainerKey::Org(&self.v1_org_key),
            existing_item_profile: None,
            cipher_key: None,
            signing_key: None,
            allow_explicit_org_v1_downgrade: false,
        };
        self.engine
            .encrypt_for_container(plaintext.as_bytes(), &ctx)
            .expect("encrypt v1 org string")
            .0
    }
}

struct CapturePutResponder {
    captured: Arc<Mutex<Vec<Value>>>,
}

impl Respond for CapturePutResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&request.body).expect("PUT body must be JSON");
        self.captured.lock().unwrap().push(body.clone());
        ResponseTemplate::new(200).set_body_json(body)
    }
}

async fn mount_auth_and_sync(server: &MockServer, fixtures: &V2TestFixtures, sync_body: Value) {
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(server)
        .await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-test-access",
            "refresh_token": "tok-test-refresh",
            "expires_in": 3600,
            "Key": fixtures.enc_user_key,
            "PrivateKey": fixtures.enc_private_key,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sync_body))
        .mount(server)
        .await;
}

fn make_core(
    endpoints: ServerEndpoints,
    store: VaultStore,
    secrets: Arc<dyn SecretStore>,
    clock: Arc<MockClock>,
    idle_timeout_secs: u64,
) -> VaultCore {
    let api = BitwardenApiClient::new(endpoints, "dev-1".to_string(), "FreshWarden".to_string())
        .expect("build api client");
    VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        store,
        secrets,
        api,
        clock,
        idle_timeout_secs,
    )
}

#[tokio::test]
async fn test_offline_unlock_readonly_and_writes_return_network_required() {
    let fixtures = V2TestFixtures::new();
    let account_id = AccountId("acct-offline-1".to_string());
    let mut store = VaultStore::open(Path::new(":memory:")).expect("open in-memory store");

    let cipher_id = "cipher-offline-1";
    let raw_cipher = json!({
        "id": cipher_id,
        "type": 1,
        "name": fixtures.enc_v2("Example Offline"),
        "revisionDate": "2026-12-24T00:00:00.000Z",
        "favorite": false,
        "collectionIds": [],
        "login": {
            "username": fixtures.enc_v2("alice"),
            "password": fixtures.enc_v2("s3cr3t"),
            "totp": fixtures.enc_v2("JBSWY3DPEHPK3PXP"),
            "uris": [
                { "uri": fixtures.enc_v2("https://example.com/login"), "match": 0 }
            ]
        }
    });

    let snapshot = SyncSnapshot {
        profile: StoredAccountProfile {
            account_id: account_id.clone(),
            server_url: "http://127.0.0.1:9".to_string(),
            identity_url: "http://127.0.0.1:9/identity".to_string(),
            email: TEST_EMAIL.to_string(),
            kdf_json: fixtures.kdf_json.clone(),
            encrypted_profile_key: fixtures.enc_user_key.clone(),
            encrypted_private_key: Some(fixtures.enc_private_key.clone()),
            user_decryption_options_json: None,
            account_revision: Some("2026-12-24T00:00:00.000Z".to_string()),
            encryption_profile_hint: "v2".to_string(),
            last_sync_utc: Some(1_700_000_000),
        },
        ciphers: vec![(cipher_id.to_string(), raw_cipher.to_string())],
        folders: vec![],
        collections: vec![],
        organizations: vec![],
    };
    store.replace_sync_snapshot(&snapshot).expect("seed store");

    let endpoints = ServerEndpoints::self_hosted("http://127.0.0.1:9", None).expect("endpoints");
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let secrets = Arc::new(InMemorySecretStore::new());
    let mut core = make_core(endpoints, store, secrets, clock, 300);

    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .expect("offline unlock must succeed");
    assert!(core.is_unlocked());

    let listed = core.list_items().expect("offline list_items");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "Example Offline");

    let searched = core.search_items("offline").expect("offline search_items");
    assert_eq!(searched.len(), 1);

    let item = core.get_item(cipher_id).expect("offline get_item");
    match &item.data {
        VaultItemData::Login(login) => {
            assert_eq!(login.username.as_deref(), Some("alice"));
            assert_eq!(login.password.as_deref(), Some("s3cr3t"));
            let code = core
                .compute_totp(login.totp.as_deref().unwrap(), 1_700_000_000)
                .expect("offline TOTP");
            assert_eq!(code.code.len(), 6);
        }
        other => panic!("expected login item, got {other:?}"),
    }

    let create_err = core
        .create_item(NewVaultItem {
            name: "New Offline Note".to_string(),
            notes: None,
            folder_id: None,
            organization_id: None,
            collection_ids: vec![],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemData::SecureNote(SecureNoteData { note_type: 0 }),
        })
        .await
        .expect_err("offline create_item must fail");
    assert_eq!(create_err, CoreError::NetworkRequired);

    let update_err = core
        .update_item(cipher_id, item)
        .await
        .expect_err("offline update_item must fail");
    assert_eq!(update_err, CoreError::NetworkRequired);

    let trash_err = core
        .trash_item(cipher_id)
        .await
        .expect_err("offline trash_item must fail");
    assert_eq!(trash_err, CoreError::NetworkRequired);
}

#[test]
fn test_dual_clock_locks_immediately_after_wall_clock_sleep_jump() {
    let fixtures = V2TestFixtures::new();
    let account_id = AccountId("acct-clock-1".to_string());
    let store = VaultStore::open(Path::new(":memory:")).expect("open store");
    store
        .upsert_account_profile(&StoredAccountProfile {
            account_id: account_id.clone(),
            server_url: "http://127.0.0.1:9".to_string(),
            identity_url: "http://127.0.0.1:9/identity".to_string(),
            email: TEST_EMAIL.to_string(),
            kdf_json: fixtures.kdf_json.clone(),
            encrypted_profile_key: fixtures.enc_user_key.clone(),
            encrypted_private_key: None,
            user_decryption_options_json: None,
            account_revision: None,
            encryption_profile_hint: "v2".to_string(),
            last_sync_utc: None,
        })
        .expect("insert profile");

    let clock = Arc::new(MockClock::new(1_700_000_000));
    let endpoints = ServerEndpoints::self_hosted("http://127.0.0.1:9", None).expect("endpoints");
    let secrets = Arc::new(InMemorySecretStore::new());
    let mut core = make_core(endpoints, store, secrets, Arc::clone(&clock), 300);

    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .expect("unlock");
    assert!(core.is_unlocked());
    assert!(!core.check_idle_timeout());

    // Simulate OS suspend/resume: monotonic clock stands still while wall clock jumps forward.
    clock.advance_wall(301);
    assert!(core.check_idle_timeout());
    assert!(!core.is_unlocked());
    assert_eq!(core.list_items().unwrap_err(), CoreError::Locked);

    // Also confirm monotonic advancement alone triggers lock when wall clock stands still.
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .expect("re-unlock");
    clock.advance_monotonic(Duration::from_secs(300));
    assert!(core.check_idle_timeout());
    assert!(!core.is_unlocked());
}

#[test]
fn test_idle_timeout_zero_disables_auto_lock_and_runtime_update_touches_clock() {
    let fixtures = V2TestFixtures::new();
    let store = VaultStore::open(Path::new(":memory:")).expect("open store");
    let account_id = AccountId("acct-no-autolock".to_string());
    store
        .upsert_account_profile(&StoredAccountProfile {
            account_id: account_id.clone(),
            server_url: "http://127.0.0.1:9".to_string(),
            identity_url: "http://127.0.0.1:9/identity".to_string(),
            email: TEST_EMAIL.to_string(),
            kdf_json: fixtures.kdf_json.clone(),
            encrypted_profile_key: fixtures.enc_user_key.clone(),
            encrypted_private_key: None,
            user_decryption_options_json: None,
            account_revision: None,
            encryption_profile_hint: "v2".to_string(),
            last_sync_utc: None,
        })
        .expect("insert profile");

    let clock = Arc::new(MockClock::new(1_700_000_000));
    let endpoints = ServerEndpoints::self_hosted("http://127.0.0.1:9", None).expect("endpoints");
    let secrets = Arc::new(InMemorySecretStore::new());
    let mut core = make_core(endpoints, store, secrets, Arc::clone(&clock), 0);

    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .expect("unlock");
    assert_eq!(core.idle_timeout_secs(), 0);
    clock.advance_wall(86_400 * 30);
    clock.advance_monotonic(Duration::from_secs(86_400 * 30));
    assert!(!core.check_idle_timeout());
    assert!(core.is_unlocked());

    // Manual lock still locks immediately even when auto-lock is disabled.
    core.lock();
    assert!(!core.is_unlocked());

    // Re-unlock with a finite timeout, disable it, advance clocks, then re-enable:
    // timestamps must refresh on update so it does not lock retroactively.
    core.set_idle_timeout_secs(60);
    assert_eq!(core.idle_timeout_secs(), 60);
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .expect("re-unlock");
    core.set_idle_timeout_secs(0);
    clock.advance_both(Duration::from_secs(3_600));
    assert!(!core.check_idle_timeout());
    assert!(core.is_unlocked());

    core.set_idle_timeout_secs(60);
    assert!(!core.check_idle_timeout());
    assert!(core.is_unlocked());

    clock.advance_both(Duration::from_secs(59));
    assert!(!core.check_idle_timeout());
    assert!(core.is_unlocked());

    clock.advance_both(Duration::from_secs(1));
    assert!(core.check_idle_timeout());
    assert!(!core.is_unlocked());
}

#[tokio::test]
async fn test_cipher_edit_preserves_unknown_json_fields() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let cipher_id = "cipher-lossless-1";

    let sync_body = json!({
        "profile": {
            "id": "acct-lossless-1",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [
            {
                "id": cipher_id,
                "type": 1,
                "name": fixtures.enc_v2("Bank"),
                "revisionDate": "2026-12-20T12:00:00.000Z",
                "favorite": false,
                "collectionIds": [],
                "futureServerFlag": true,
                "futureNested": { "alpha": 1, "beta": "keep-me" },
                "login": {
                    "username": fixtures.enc_v2("alice"),
                    "password": fixtures.enc_v2("old-pass"),
                    "uris": [],
                    "futureLoginField": "preserve-login-extra"
                }
            }
        ],
        "folders": [],
        "collections": [],
        "organizations": []
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let captured = Arc::new(Mutex::new(Vec::new()));
    Mock::given(method("PUT"))
        .and(path(format!("/api/ciphers/{cipher_id}")))
        .respond_with(CapturePutResponder {
            captured: Arc::clone(&captured),
        })
        .mount(&server)
        .await;

    let endpoints = ServerEndpoints::self_hosted(&server.uri(), None).expect("endpoints");
    let store = VaultStore::open(Path::new(":memory:")).expect("open store");
    let secrets = Arc::new(InMemorySecretStore::new());
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let mut core = make_core(endpoints, store, secrets, clock, 300);

    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .expect("login");

    let mut item = core.get_item(cipher_id).expect("get item");
    assert_eq!(item.profile, EncryptionProfile::V2);
    if let VaultItemData::Login(ref mut login) = item.data {
        login.password = Some("new-strong-pass".to_string());
    }

    let updated = core
        .update_item(cipher_id, item)
        .await
        .expect("update item");
    assert_eq!(updated.profile, EncryptionProfile::V2);

    let sent = captured.lock().unwrap();
    assert_eq!(sent.len(), 1);
    let body = &sent[0];
    assert_eq!(body["futureServerFlag"], json!(true));
    assert_eq!(
        body["futureNested"],
        json!({ "alpha": 1, "beta": "keep-me" })
    );
    assert_eq!(
        body["login"]["futureLoginField"],
        json!("preserve-login-extra")
    );
    assert_eq!(body["revisionDate"], json!("2026-12-20T12:00:00.000Z"));

    let new_pw_enc = body["login"]["password"]
        .as_str()
        .expect("encrypted password");
    assert!(
        new_pw_enc.starts_with("7."),
        "must preserve v2 encryption without downgrade, got {new_pw_enc}"
    );
    assert!(
        !new_pw_enc.contains('|'),
        "must strip local detached signature framing from wire cipher field"
    );
}

#[tokio::test]
async fn test_v2_to_v1_org_move_requires_explicit_confirm() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let cipher_id = "cipher-move-1";
    let org_id = "org-v1-1";
    let col_id = "col-rw-1";

    let sync_body = json!({
        "profile": {
            "id": "acct-move-1",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [
            {
                "id": cipher_id,
                "type": 1,
                "name": fixtures.enc_v2("Personal V2 Secret"),
                "notes": fixtures.enc_v2("move me"),
                "revisionDate": "2026-12-21T00:00:00.000Z",
                "favorite": false,
                "collectionIds": [],
                "login": {
                    "username": fixtures.enc_v2("alice"),
                    "password": fixtures.enc_v2("pw-v2"),
                    "uris": []
                }
            }
        ],
        "folders": [],
        "collections": [
            {
                "id": col_id,
                "organizationId": org_id,
                "readOnly": false
            }
        ],
        "organizations": [
            {
                "id": org_id,
                "name": "Legacy V1 Org",
                "key": TEST_RSA_OAEP_SHA1_TYPE4
            }
        ]
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let captured = Arc::new(Mutex::new(Vec::new()));
    Mock::given(method("PUT"))
        .and(path(format!("/api/ciphers/{cipher_id}")))
        .respond_with(CapturePutResponder {
            captured: Arc::clone(&captured),
        })
        .mount(&server)
        .await;

    let endpoints = ServerEndpoints::self_hosted(&server.uri(), None).expect("endpoints");
    let store = VaultStore::open(Path::new(":memory:")).expect("open store");
    let secrets = Arc::new(InMemorySecretStore::new());
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let mut core = make_core(endpoints, store, secrets, clock, 300);

    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .expect("login");

    let err = core
        .move_item_to_org(cipher_id, org_id, vec![col_id.to_string()], false)
        .await
        .expect_err("unconfirmed v2 -> v1 move must fail");
    assert_eq!(
        err,
        CoreError::DowngradeConfirmationRequired {
            from: EncryptionProfile::V2,
            to: EncryptionProfile::V1
        }
    );
    assert!(captured.lock().unwrap().is_empty());

    let moved = core
        .move_item_to_org(cipher_id, org_id, vec![col_id.to_string()], true)
        .await
        .expect("confirmed v2 -> v1 move must succeed");
    assert_eq!(moved.profile, EncryptionProfile::V1);
    assert_eq!(moved.organization_id.as_deref(), Some(org_id));
    assert_eq!(moved.collection_ids, vec![col_id.to_string()]);

    let sent = captured.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["organizationId"], json!(org_id));
    assert!(
        sent[0]["name"].as_str().unwrap().starts_with("2."),
        "re-encrypted org item must use v1 format"
    );
    assert!(
        sent[0]["login"]["password"]
            .as_str()
            .unwrap()
            .starts_with("2."),
        "re-encrypted login password must use v1 format"
    );
}

#[tokio::test]
async fn test_invalid_signature_blocks_update() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let cipher_id = "cipher-sig-1";
    let (sk, vk) = generate_signing_keypair();

    let signed_name = fixtures.enc_v2_signed("Signed Cipher", Some(&sk));
    let (base, sig_b64) = signed_name.split_once('|').expect("signed v2 blob");
    let mut sig_bytes = STANDARD.decode(sig_b64).expect("valid sig base64");
    let last = sig_bytes.len() - 1;
    sig_bytes[last] ^= 0x01;
    let tampered_sig_b64 = STANDARD.encode(sig_bytes);

    let sync_body = json!({
        "profile": {
            "id": "acct-sig-1",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2",
            "userDecryptionOptions": {
                "verifyingKey": STANDARD.encode(vk.as_bytes())
            }
        },
        "ciphers": [
            {
                "id": cipher_id,
                "type": 1,
                "name": base,
                "revisionDate": "2026-12-22T00:00:00.000Z",
                "favorite": false,
                "collectionIds": [],
                "fwSignatures": {
                    "name": tampered_sig_b64
                },
                "login": {
                    "username": fixtures.enc_v2("alice"),
                    "password": fixtures.enc_v2("pw"),
                    "uris": []
                }
            }
        ],
        "folders": [],
        "collections": [],
        "organizations": []
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let endpoints = ServerEndpoints::self_hosted(&server.uri(), None).expect("endpoints");
    let store = VaultStore::open(Path::new(":memory:")).expect("open store");
    let secrets = Arc::new(InMemorySecretStore::new());
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let mut core = make_core(endpoints, store, secrets, clock, 300);

    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .expect("login");

    assert_eq!(core.get_item(cipher_id), Err(CoreError::SignatureInvalid));
    let item = core
        .get_item_for_inspection(cipher_id)
        .expect("read should expose warning");
    assert!(
        matches!(item.signature, SignatureStatus::Invalid(_)),
        "expected Invalid signature status, got {:?}",
        item.signature
    );

    let err = core
        .update_item(cipher_id, item)
        .await
        .expect_err("update on invalid signature must be blocked");
    assert_eq!(err, CoreError::SignatureInvalid);
}

#[tokio::test]
async fn test_readonly_collection_blocks_edit() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let cipher_id = "cipher-ro-1";
    let org_id = "org-ro-1";
    let col_id = "col-ro-1";

    let sync_body = json!({
        "profile": {
            "id": "acct-ro-1",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [
            {
                "id": cipher_id,
                "organizationId": org_id,
                "type": 1,
                "name": fixtures.enc_v1_org("Read-Only Org Secret"),
                "revisionDate": "2026-12-23T00:00:00.000Z",
                "favorite": false,
                "collectionIds": [col_id],
                "login": {
                    "username": fixtures.enc_v1_org("viewer"),
                    "password": fixtures.enc_v1_org("cannot-edit"),
                    "uris": []
                }
            }
        ],
        "folders": [],
        "collections": [
            {
                "id": col_id,
                "organizationId": org_id,
                "readOnly": true
            }
        ],
        "organizations": [
            {
                "id": org_id,
                "name": "RO Org",
                "key": TEST_RSA_OAEP_SHA1_TYPE4
            }
        ]
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let endpoints = ServerEndpoints::self_hosted(&server.uri(), None).expect("endpoints");
    let store = VaultStore::open(Path::new(":memory:")).expect("open store");
    let secrets = Arc::new(InMemorySecretStore::new());
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let mut core = make_core(endpoints, store, secrets, clock, 300);

    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .expect("login");

    let item: VaultItem = core.get_item(cipher_id).expect("read should succeed");
    let err = core
        .update_item(cipher_id, item)
        .await
        .expect_err("read-only collection must block edits");
    assert_eq!(err, CoreError::ReadOnlyCollection);

    let trash_err = core
        .trash_item(cipher_id)
        .await
        .expect_err("read-only collection must block trash");
    assert_eq!(trash_err, CoreError::ReadOnlyCollection);
}

#[test]
fn test_uri_matcher_rules_and_equivalent_domains() {
    let fixtures = V2TestFixtures::new();
    let account_id = AccountId("acct-uri-1".to_string());
    let mut store = VaultStore::open(Path::new(":memory:")).expect("open store");

    let make_cipher = |id: &str, name: &str, uri: &str, match_code: Option<u8>| {
        json!({
            "id": id,
            "type": 1,
            "name": fixtures.enc_v2(name),
            "favorite": false,
            "collectionIds": [],
            "login": {
                "username": fixtures.enc_v2("u"),
                "password": fixtures.enc_v2("p"),
                "uris": [
                    { "uri": fixtures.enc_v2(uri), "match": match_code }
                ]
            }
        })
    };

    let snapshot = SyncSnapshot {
        profile: StoredAccountProfile {
            account_id: account_id.clone(),
            server_url: "http://127.0.0.1:9".to_string(),
            identity_url: "http://127.0.0.1:9/identity".to_string(),
            email: TEST_EMAIL.to_string(),
            kdf_json: fixtures.kdf_json.clone(),
            encrypted_profile_key: fixtures.enc_user_key.clone(),
            encrypted_private_key: None,
            user_decryption_options_json: None,
            account_revision: None,
            encryption_profile_hint: "v2".to_string(),
            last_sync_utc: None,
        },
        ciphers: vec![
            (
                "base".to_string(),
                make_cipher(
                    "base",
                    "BaseDomain",
                    "https://auth.example.co.uk/login",
                    Some(0),
                )
                .to_string(),
            ),
            (
                "host".to_string(),
                make_cipher(
                    "host",
                    "HostRule",
                    "https://sub.example.com:8443/app",
                    Some(1),
                )
                .to_string(),
            ),
            (
                "starts".to_string(),
                make_cipher(
                    "starts",
                    "StartsWith",
                    "https://example.com/admin/",
                    Some(2),
                )
                .to_string(),
            ),
            (
                "exact".to_string(),
                make_cipher(
                    "exact",
                    "Exact",
                    "https://exact.example.com/sso?v=1",
                    Some(3),
                )
                .to_string(),
            ),
            (
                "regex".to_string(),
                make_cipher(
                    "regex",
                    "Regex",
                    r"^https://app-\d+\.internal\.test/.*$",
                    Some(4),
                )
                .to_string(),
            ),
            (
                "never".to_string(),
                make_cipher("never", "Never", "https://youtube.com", Some(5)).to_string(),
            ),
            (
                "equiv".to_string(),
                make_cipher(
                    "equiv",
                    "EquivGoogle",
                    "https://accounts.google.com",
                    Some(0),
                )
                .to_string(),
            ),
        ],
        folders: vec![],
        collections: vec![],
        organizations: vec![],
    };
    store.replace_sync_snapshot(&snapshot).expect("seed");

    let clock = Arc::new(MockClock::new(1_700_000_000));
    let endpoints = ServerEndpoints::self_hosted("http://127.0.0.1:9", None).expect("endpoints");
    let secrets = Arc::new(InMemorySecretStore::new());
    let mut core = make_core(endpoints, store, secrets, clock, 300);
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .expect("unlock");

    let names = |url: &str| -> Vec<String> {
        let mut out: Vec<String> = core
            .match_uris(url)
            .expect("match_uris")
            .into_iter()
            .map(|s| s.name)
            .collect();
        out.sort();
        out
    };

    assert_eq!(
        names("https://portal.example.co.uk/home"),
        vec!["BaseDomain"]
    );
    assert_eq!(
        names("https://sub.example.com:8443/other"),
        vec!["HostRule"]
    );
    assert!(names("https://sub.example.com:9443/other").is_empty());
    assert_eq!(names("https://example.com/admin/users"), vec!["StartsWith"]);
    assert!(names("https://example.com/public").is_empty());
    assert_eq!(names("https://exact.example.com/sso?v=1"), vec!["Exact"]);
    assert!(names("https://exact.example.com/sso?v=2").is_empty());
    assert_eq!(names("https://app-42.internal.test/login"), vec!["Regex"]);
    assert_eq!(
        names("https://www.youtube.com/watch?v=1"),
        vec!["EquivGoogle"]
    );

    assert_eq!(UriMatchType::from_code(None), UriMatchType::BaseDomain);
    // Regression checks (Finding 10): multi-tenant suffixes must never collapse or match parent.
    assert!(!uris_match(
        "https://attacker.github.io",
        "https://github.com",
        Some(UriMatchType::BaseDomain),
        &[]
    ));
    assert!(!uris_match(
        "https://attacker.github.io",
        "https://victim.github.io",
        Some(UriMatchType::BaseDomain),
        &[]
    ));
    assert!(!uris_match(
        "https://attacker.googleusercontent.com",
        "https://google.com",
        Some(UriMatchType::BaseDomain),
        &[]
    ));
    // Host match must compare port_or_known_default().
    assert!(!uris_match(
        "http://example.com",
        "https://example.com",
        Some(UriMatchType::Host),
        &[]
    ));
    assert!(!uris_match(
        "http://example.com/login",
        "https://example.com/login",
        Some(UriMatchType::Host),
        &[]
    ));
    assert!(uris_match(
        "https://example.com:443/login",
        "https://example.com/other",
        Some(UriMatchType::Host),
        &[]
    ));
    // Scheme-less non-loopback hosts without explicit port default to https (443).
    assert!(uris_match(
        "https://example.com/login",
        "example.com",
        Some(UriMatchType::Host),
        &[]
    ));
    assert!(uris_match(
        "https://example.com",
        "example.com",
        Some(UriMatchType::Exact),
        &[]
    ));
    // Bare host:port must parse cleanly instead of treating host as URL scheme.
    assert!(uris_match(
        "http://localhost:8080/login",
        "localhost:8080",
        Some(UriMatchType::Host),
        &[]
    ));
    assert!(!uris_match(
        "http://localhost:9090/api",
        "localhost:8080",
        Some(UriMatchType::Host),
        &[]
    ));
    let _ = LoginData {
        username: None,
        password: None,
        totp: None,
        uris: vec![LoginUri {
            uri: String::new(),
            match_type: Some(UriMatchType::Never),
        }],
        fido2_credentials: vec![],
    };
    let _ = CipherType::Login;
}

#[test]
fn test_totp_rfc6238_and_otpauth_parsing() {
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let endpoints = ServerEndpoints::self_hosted("http://127.0.0.1:9", None).expect("endpoints");
    let store = VaultStore::open(Path::new(":memory:")).expect("open store");
    let secrets = Arc::new(InMemorySecretStore::new());
    let core = make_core(endpoints, store, secrets, clock, 300);

    // RFC 6238 Appendix B test vectors (SHA1, SHA256, SHA512, 8 digits, period 30)
    let sha1_secret = BASE32_NOPAD.encode(b"12345678901234567890");
    let sha256_secret = BASE32_NOPAD.encode(b"12345678901234567890123456789012");
    let sha512_secret =
        BASE32_NOPAD.encode(b"1234567890123456789012345678901234567890123456789012345678901234");

    let cases = [
        ("SHA1", &sha1_secret, 59i64, "94287082"),
        ("SHA1", &sha1_secret, 1_111_111_109, "07081804"),
        ("SHA1", &sha1_secret, 1_111_111_111, "14050471"),
        ("SHA1", &sha1_secret, 1_234_567_890, "89005924"),
        ("SHA1", &sha1_secret, 2_000_000_000, "69279037"),
        ("SHA1", &sha1_secret, 20_000_000_000, "65353130"),
        ("SHA256", &sha256_secret, 59, "46119246"),
        ("SHA256", &sha256_secret, 1_111_111_109, "68084774"),
        ("SHA256", &sha256_secret, 1_234_567_890, "91819424"),
        ("SHA512", &sha512_secret, 59, "90693936"),
        ("SHA512", &sha512_secret, 1_234_567_890, "93441116"),
        ("SHA512", &sha512_secret, 20_000_000_000, "47863826"),
    ];

    for (alg, secret, ts, expected) in cases {
        let uri = format!(
            "otpauth://totp/Acme:alice@example.com?secret={secret}&issuer=Acme&algorithm={alg}&digits=8&period=30"
        );
        let parsed = core.parse_otpauth_uri(&uri).expect("parse otpauth");
        assert_eq!(parsed.issuer.as_deref(), Some("Acme"));
        assert_eq!(parsed.digits, 8);
        assert_eq!(parsed.period, 30);

        let code = core.compute_totp(&uri, ts).expect("compute totp");
        assert_eq!(code.code, expected, "alg={alg} ts={ts}");
    }

    // Google Authenticator otpauth-migration:// protobuf payload
    let raw_secret = b"12345678901234567890";
    let mut entry = Vec::new();
    entry.push(0x0a); // field 1: secret (bytes)
    entry.push(raw_secret.len() as u8);
    entry.extend_from_slice(raw_secret);
    let name = b"Migrated:bob@example.com";
    entry.push(0x12); // field 2: name (string)
    entry.push(name.len() as u8);
    entry.extend_from_slice(name);
    let issuer = b"Migrated";
    entry.push(0x1a); // field 3: issuer (string)
    entry.push(issuer.len() as u8);
    entry.extend_from_slice(issuer);
    entry.extend_from_slice(&[0x20, 0x01]); // field 4: algorithm = SHA1 (1)
    entry.extend_from_slice(&[0x28, 0x02]); // field 5: digits = EIGHT (2)
    entry.extend_from_slice(&[0x30, 0x02]); // field 6: type = TOTP (2)

    let mut payload = Vec::new();
    payload.push(0x0a); // field 1: otp_parameters (message)
    payload.push(entry.len() as u8);
    payload.extend_from_slice(&entry);

    let migration_data = STANDARD.encode(&payload);
    let migration_uri = format!(
        "otpauth-migration://offline?data={}",
        migration_data
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D")
    );
    let migrated = core
        .parse_otpauth_uri(&migration_uri)
        .expect("parse otpauth-migration");
    assert_eq!(migrated.issuer.as_deref(), Some("Migrated"));
    assert_eq!(migrated.digits, 8);
    assert_eq!(migrated.secret.as_slice(), raw_secret);
}

#[test]
fn test_generators_produce_expected_constraints() {
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let endpoints = ServerEndpoints::self_hosted("http://127.0.0.1:9", None).expect("endpoints");
    let store = VaultStore::open(Path::new(":memory:")).expect("open store");
    let secrets = Arc::new(InMemorySecretStore::new());
    let core = make_core(endpoints, store, secrets, clock, 300);

    let pw = core.generate_password(&PasswordGenOptions {
        length: 24,
        uppercase: true,
        lowercase: true,
        numbers: true,
        special: true,
        min_numbers: 3,
        min_special: 2,
        avoid_ambiguous: true,
    });
    assert_eq!(pw.chars().count(), 24);
    assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
    assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
    assert!(pw.chars().filter(|c| c.is_ascii_digit()).count() >= 3);
    assert!(pw.chars().filter(|c| !c.is_ascii_alphanumeric()).count() >= 2);
    assert!(
        !pw.chars().any(|c| matches!(c, 'I' | 'l' | '1' | 'O' | '0')),
        "avoid_ambiguous must exclude Il1O0, got {pw}"
    );

    let phrase = core.generate_passphrase(&PassphraseGenOptions {
        num_words: 5,
        separator: ".".to_string(),
        capitalize: true,
        include_number: true,
    });
    let parts: Vec<&str> = phrase.split('.').collect();
    assert_eq!(parts.len(), 5);
    assert!(parts
        .iter()
        .all(|w| w.chars().next().unwrap().is_ascii_uppercase()));
    assert!(parts.iter().any(|w| w.chars().any(|c| c.is_ascii_digit())));

    let username = core.generate_username(&UsernameGenOptions::PlusAddressedEmail {
        base_email: "alice@example.com".to_string(),
    });
    assert!(username.starts_with("alice+"));
    assert!(username.ends_with("@example.com"));

    // Finding 12: Diceware wordlist must contain >= 2048 unique lowercase ASCII words.
    assert!(
        WORDLIST.len() >= 2048,
        "WORDLIST must have at least 2048 words, got {}",
        WORDLIST.len()
    );
    let unique: HashSet<&str> = WORDLIST.iter().copied().collect();
    assert_eq!(
        unique.len(),
        WORDLIST.len(),
        "WORDLIST must contain no duplicates"
    );
    assert!(
        WORDLIST
            .iter()
            .all(|w| w.is_ascii() && w.bytes().all(|b| b.is_ascii_lowercase())),
        "WORDLIST entries must be lowercase ASCII alphabetic"
    );
}

#[test]
fn test_passkey_create_and_assertion_signature_verifies() {
    let fixtures = V2TestFixtures::new();
    let account_id = AccountId("acct-pk-1".to_string());
    let store = VaultStore::open(Path::new(":memory:")).expect("open store");
    store
        .upsert_account_profile(&StoredAccountProfile {
            account_id: account_id.clone(),
            server_url: "http://127.0.0.1:9".to_string(),
            identity_url: "http://127.0.0.1:9/identity".to_string(),
            email: TEST_EMAIL.to_string(),
            kdf_json: fixtures.kdf_json.clone(),
            encrypted_profile_key: fixtures.enc_user_key.clone(),
            encrypted_private_key: None,
            user_decryption_options_json: None,
            account_revision: None,
            encryption_profile_hint: "v2".to_string(),
            last_sync_utc: None,
        })
        .expect("insert profile");

    let clock = Arc::new(MockClock::new(1_700_000_000));
    let endpoints = ServerEndpoints::self_hosted("http://127.0.0.1:9", None).expect("endpoints");
    let secrets = Arc::new(InMemorySecretStore::new());
    let mut core = make_core(endpoints, store, secrets, clock, 300);
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .expect("unlock");

    let created = core
        .passkey_create(PasskeyCreateRequest {
            rp_id: "example.com".to_string(),
            rp_name: "Example".to_string(),
            user_id: b"user-handle-123".to_vec(),
            user_name: "alice@example.com".to_string(),
            user_display_name: "Alice".to_string(),
            challenge: b"reg-challenge-xyz".to_vec(),
            origin: "https://example.com".to_string(),
            cipher_id: None,
            uv_verified: false,
            exclude_credential_ids: vec![],
        })
        .expect("passkey_create");
    assert_eq!(created.authenticator_data[32], 0x41);
    assert!(!created.credential_id.is_empty());
    assert_eq!(created.public_key_sec1.len(), 65);
    assert_eq!(created.public_key_sec1[0], 0x04);
    assert!(!created.attestation_object.is_empty());
    // Ephemeral cipher_id: None passkeys must NOT pollute list_items() / get_item().
    assert!(core.list_items().expect("list_items").is_empty());
    assert_eq!(
        core.get_item(&format!("passkey-{}", created.credential_id)),
        Err(CoreError::NotFound)
    );

    let assertion = core
        .passkey_get_assertion(PasskeyAssertionRequest {
            rp_id: "example.com".to_string(),
            challenge: b"auth-challenge-456".to_vec(),
            origin: "https://example.com".to_string(),
            credential_id: Some(created.credential_id.clone()),
            uv_verified: true,
            allow_credential_ids: vec![],
        })
        .expect("passkey_get_assertion");
    assert_eq!(assertion.authenticator_data[32], 0x05);
    assert_eq!(assertion.credential_id, created.credential_id);
    assert_eq!(assertion.user_handle, b"user-handle-123".to_vec());

    // Verify ES256 signature over authenticator_data || SHA-256(client_data_json).
    let client_data_hash = digest::digest(&digest::SHA256, &assertion.client_data_json);
    let mut signed_msg = Vec::with_capacity(assertion.authenticator_data.len() + 32);
    signed_msg.extend_from_slice(&assertion.authenticator_data);
    signed_msg.extend_from_slice(client_data_hash.as_ref());

    let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &created.public_key_sec1);
    verifier
        .verify(&signed_msg, &assertion.signature)
        .expect("ES256 assertion signature must verify with created public key");
}

#[tokio::test]
async fn test_signed_v2_write_strips_detached_sig_into_metadata() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let (sk, vk) = generate_signing_keypair();
    let account_id = AccountId("acct-sign-write-1".to_string());
    let cipher_id = "cipher-created-1";

    let sync_body = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2",
            "userDecryptionOptions": {
                "verifyingKey": STANDARD.encode(vk.as_bytes())
            }
        },
        "ciphers": [],
        "folders": [],
        "collections": [],
        "organizations": []
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured);
    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(move |request: &Request| {
            let mut body: Value = serde_json::from_slice(&request.body).expect("POST body JSON");
            captured_clone.lock().unwrap().push(body.clone());
            body["id"] = json!(cipher_id);
            body["revisionDate"] = json!("2026-12-24T01:00:00.000Z");
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;

    let endpoints = ServerEndpoints::self_hosted(&server.uri(), None).expect("endpoints");
    let store = VaultStore::open(Path::new(":memory:")).expect("open store");
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret(&account_id, "signing_key", sk.as_bytes())
        .expect("store signing key");
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let mut core = make_core(endpoints, store, secrets, clock, 300);

    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .expect("login");

    let created = core
        .create_item(NewVaultItem {
            name: "Signed Note".to_string(),
            notes: Some("top secret body".to_string()),
            folder_id: None,
            organization_id: None,
            collection_ids: vec![],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemData::SecureNote(SecureNoteData { note_type: 0 }),
        })
        .await
        .expect("create signed item");
    assert_eq!(created.profile, EncryptionProfile::V2);
    assert_eq!(created.signature, SignatureStatus::Verified);

    let sent = captured.lock().unwrap();
    assert_eq!(sent.len(), 1);
    let body = &sent[0];
    let wire_name = body["name"].as_str().expect("wire name");
    assert!(wire_name.starts_with("7."));
    assert!(
        !wire_name.contains('|'),
        "wire field must not carry local |sig framing"
    );
    assert!(
        body["fwSignatures"]["name"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "detached signature must be placed in fwSignatures metadata"
    );
}

#[tokio::test]
async fn test_mixed_v2_v1_cipher_update_stays_v2() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let cipher_id = "cipher-mixed-v2-v1";

    struct MixedProfileCrypto(DefaultCryptoEngine);
    impl CryptoEngine for MixedProfileCrypto {
        fn derive_master_key(
            &self,
            e: &str,
            p: &str,
            k: &KdfConfig,
        ) -> Result<fw_crypto::MasterKey, CryptoError> {
            self.0.derive_master_key(e, p, k)
        }
        fn hash_master_password(
            &self,
            p: &str,
            m: &fw_crypto::MasterKey,
        ) -> Result<String, CryptoError> {
            self.0.hash_master_password(p, m)
        }
        fn unwrap_user_key(
            &self,
            m: &fw_crypto::MasterKey,
            b: &EncryptedBlob,
        ) -> Result<UserKey, CryptoError> {
            self.0.unwrap_user_key(m, b)
        }
        fn wrap_user_key(
            &self,
            m: &fw_crypto::MasterKey,
            u: &UserKey,
        ) -> Result<EncryptedBlob, CryptoError> {
            self.0.wrap_user_key(m, u)
        }
        fn unwrap_org_key_rsa(&self, pk: &[u8], b: &EncryptedBlob) -> Result<OrgKey, CryptoError> {
            self.0.unwrap_org_key_rsa(pk, b)
        }
        fn encrypt_v1(&self, pt: &[u8], k: &[u8]) -> Result<EncryptedBlob, CryptoError> {
            self.0.encrypt_v1(pt, k)
        }
        fn decrypt_v1(
            &self,
            b: &EncryptedBlob,
            k: &[u8],
        ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
            self.0.decrypt_v1(b, k)
        }
        fn encrypt_attachment_v1(&self, d: &[u8], k: &[u8]) -> Result<Vec<u8>, CryptoError> {
            self.0.encrypt_attachment_v1(d, k)
        }
        fn decrypt_attachment_v1(
            &self,
            d: &[u8],
            k: &[u8],
        ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
            self.0.decrypt_attachment_v1(d, k)
        }
        fn unwrap_user_key_v2(
            &self,
            m: &fw_crypto::MasterKey,
            b: &EncryptedBlob,
            vk: Option<&fw_crypto::VerifyingKeyHandle>,
        ) -> Result<(UserKey, SignatureStatus), CryptoError> {
            self.0.unwrap_user_key_v2(m, b, vk)
        }
        fn unwrap_org_key_v2(
            &self,
            u: &UserKey,
            pk: &[u8],
            b: &EncryptedBlob,
            vk: Option<&fw_crypto::VerifyingKeyHandle>,
        ) -> Result<(OrgKey, SignatureStatus), CryptoError> {
            self.0.unwrap_org_key_v2(u, pk, b, vk)
        }
        fn generate_cipher_key(
            &self,
            p: &EncryptionProfile,
        ) -> Result<fw_crypto::CipherKey, CryptoError> {
            self.0.generate_cipher_key(p)
        }
        fn encrypt_for_container(
            &self,
            pt: &[u8],
            ctx: &EncryptContext<'_>,
        ) -> Result<EncryptedBlob, CryptoError> {
            self.0.encrypt_for_container(pt, ctx)
        }
        fn decrypt_auto(
            &self,
            blob: &EncryptedBlob,
            ctx: &fw_crypto::DecryptContext<'_>,
        ) -> Result<fw_crypto::DecryptedPayload, CryptoError> {
            let mut dec = self.0.decrypt_auto(blob, ctx)?;
            if dec.plaintext.as_slice() == b"legacy-field" {
                dec.profile = EncryptionProfile::V1;
            }
            Ok(dec)
        }
        fn encrypt_attachment_auto(
            &self,
            d: &[u8],
            ctx: &EncryptContext<'_>,
        ) -> Result<Vec<u8>, CryptoError> {
            self.0.encrypt_attachment_auto(d, ctx)
        }
        fn decrypt_attachment_auto(
            &self,
            d: &[u8],
            p: &EncryptionProfile,
            ctx: &fw_crypto::DecryptContext<'_>,
        ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
            self.0.decrypt_attachment_auto(d, p, ctx)
        }
        fn unwrap_cipher_key(
            &self,
            b: &EncryptedBlob,
            ctx: &fw_crypto::DecryptContext<'_>,
        ) -> Result<(fw_crypto::CipherKey, SignatureStatus), CryptoError> {
            self.0.unwrap_cipher_key(b, ctx)
        }
        fn unseal_cipher_blob(
            &self,
            opaque_blob: &str,
            ctx: &fw_crypto::DecryptContext<'_>,
        ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
            self.0.unseal_cipher_blob(opaque_blob, ctx)
        }
        fn seal_cipher_blob(
            &self,
            content_json: &[u8],
            ctx: &EncryptContext<'_>,
        ) -> Result<String, CryptoError> {
            self.0.seal_cipher_blob(content_json, ctx)
        }
    }

    let sync_body = json!({
        "profile": {
            "id": "acct-mixed-1",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [
            {
                "id": cipher_id,
                "type": 1,
                "name": fixtures.enc_v2("V2 Cipher"),
                "revisionDate": "2026-12-24T00:00:00.000Z",
                "favorite": false,
                "collectionIds": [],
                "login": {
                    "username": fixtures.enc_v2("alice"),
                    "password": fixtures.enc_v2("legacy-field"),
                    "uris": []
                }
            }
        ],
        "folders": [],
        "collections": [],
        "organizations": []
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let captured = Arc::new(Mutex::new(Vec::new()));
    Mock::given(method("PUT"))
        .and(path(format!("/api/ciphers/{cipher_id}")))
        .respond_with(CapturePutResponder {
            captured: Arc::clone(&captured),
        })
        .mount(&server)
        .await;

    let endpoints = ServerEndpoints::self_hosted(&server.uri(), None).expect("endpoints");
    let api =
        BitwardenApiClient::new(endpoints, "dev-1".to_string(), "FreshWarden".to_string()).unwrap();
    let store = VaultStore::open(Path::new(":memory:")).expect("open store");
    let secrets = Arc::new(InMemorySecretStore::new());
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let mut core = VaultCore::new(
        Arc::new(MixedProfileCrypto(DefaultCryptoEngine)),
        store,
        secrets,
        api,
        clock,
        300,
    );

    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .expect("login");
    let mut item = core.get_item(cipher_id).expect("get item");
    assert_eq!(
        item.profile,
        EncryptionProfile::V2,
        "V2 must dominate V1 across mixed fields"
    );
    if let VaultItemData::Login(ref mut l) = item.data {
        l.password = Some("updated-v2-pw".to_string());
    }
    let updated = core.update_item(cipher_id, item).await.expect("update");
    assert_eq!(updated.profile, EncryptionProfile::V2);
    let sent = captured.lock().unwrap();
    assert!(sent[0]["login"]["password"]
        .as_str()
        .unwrap()
        .starts_with("7."));
}

#[test]
fn test_tampered_user_or_org_key_signature_fails_closed() {
    let fixtures = V2TestFixtures::new();
    let (sk, vk) = generate_signing_keypair();
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let master_key = fixtures
        .engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();

    // 1. Tampered wrapped user key signature
    let signed_user_key = wrap_user_key_v2(&master_key, &fixtures.user_key, Some(&sk))
        .unwrap()
        .0;
    let (u_base, u_sig) = signed_user_key.split_once('|').unwrap();
    let mut u_sig_bytes = STANDARD.decode(u_sig).unwrap();
    let last = u_sig_bytes.len() - 1;
    u_sig_bytes[last] ^= 0x01;
    let tampered_user_key = format!("{u_base}|{}", STANDARD.encode(u_sig_bytes));

    let account_id = AccountId("acct-bad-uk".to_string());
    let store = VaultStore::open(Path::new(":memory:")).unwrap();
    store
        .upsert_account_profile(&StoredAccountProfile {
            account_id: account_id.clone(),
            server_url: "http://127.0.0.1:9".to_string(),
            identity_url: "http://127.0.0.1:9/identity".to_string(),
            email: TEST_EMAIL.to_string(),
            kdf_json: fixtures.kdf_json.clone(),
            encrypted_profile_key: tampered_user_key,
            encrypted_private_key: None,
            user_decryption_options_json: Some(
                json!({ "verifyingKey": STANDARD.encode(vk.as_bytes()) }).to_string(),
            ),
            account_revision: None,
            encryption_profile_hint: "v2".to_string(),
            last_sync_utc: None,
        })
        .unwrap();
    let mut core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    assert_eq!(
        core.unlock_with_password(&account_id, TEST_PASSWORD),
        Err(CoreError::SignatureInvalid)
    );

    // 2. Tampered wrapped org key signature
    let org_key = OrgKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let signed_org_key = wrap_org_key_v2(&fixtures.user_key, &org_key, Some(&sk))
        .unwrap()
        .0;
    let (o_base, o_sig) = signed_org_key.split_once('|').unwrap();
    let mut o_sig_bytes = STANDARD.decode(o_sig).unwrap();
    let o_last = o_sig_bytes.len() - 1;
    o_sig_bytes[o_last] ^= 0x01;
    let tampered_org_key = format!("{o_base}|{}", STANDARD.encode(o_sig_bytes));

    let org_acct = AccountId("acct-bad-ok".to_string());
    let mut org_store = VaultStore::open(Path::new(":memory:")).unwrap();
    org_store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: org_acct.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: None,
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: vec![],
            folders: vec![],
            collections: vec![],
            organizations: vec![(
                "org-bad-sig".to_string(),
                json!({
                    "id": "org-bad-sig",
                    "key": tampered_org_key,
                    "verifyingKey": STANDARD.encode(vk.as_bytes())
                })
                .to_string(),
            )],
        })
        .unwrap();
    let mut org_core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        org_store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    assert_eq!(
        org_core.unlock_with_password(&org_acct, TEST_PASSWORD),
        Err(CoreError::SignatureInvalid)
    );
}

#[test]
fn test_profile_hint_mismatch_and_org_key_mismatch_fail_closed() {
    let fixtures = V2TestFixtures::new();
    let account_id = AccountId("acct-hint-mismatch".to_string());
    let store = VaultStore::open(Path::new(":memory:")).unwrap();
    // Claim "v1" hint on a V2 ("7.") encrypted user key.
    store
        .upsert_account_profile(&StoredAccountProfile {
            account_id: account_id.clone(),
            server_url: "http://127.0.0.1:9".to_string(),
            identity_url: "http://127.0.0.1:9/identity".to_string(),
            email: TEST_EMAIL.to_string(),
            kdf_json: fixtures.kdf_json.clone(),
            encrypted_profile_key: fixtures.enc_user_key.clone(),
            encrypted_private_key: None,
            user_decryption_options_json: None,
            account_revision: None,
            encryption_profile_hint: "v1".to_string(),
            last_sync_utc: None,
        })
        .unwrap();
    let mut core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    assert!(matches!(
        core.unlock_with_password(&account_id, TEST_PASSWORD),
        Err(CoreError::Crypto(
            CryptoError::UnsupportedEncryptionVersion(_)
        ))
    ));

    // Org explicit "v2" hint on a V1 ("4.") org key must fail closed with DowngradeBlocked.
    let org_acct = AccountId("acct-org-hint-mismatch".to_string());
    let mut org_store = VaultStore::open(Path::new(":memory:")).unwrap();
    org_store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: org_acct.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: Some(fixtures.enc_private_key.clone()),
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: vec![],
            folders: vec![],
            collections: vec![],
            organizations: vec![(
                "org-mismatch".to_string(),
                json!({
                    "id": "org-mismatch",
                    "encryptionProfile": "v2",
                    "key": TEST_RSA_OAEP_SHA1_TYPE4
                })
                .to_string(),
            )],
        })
        .unwrap();
    let mut org_core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        org_store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    assert_eq!(
        org_core.unlock_with_password(&org_acct, TEST_PASSWORD),
        Err(CoreError::Crypto(CryptoError::DowngradeBlocked))
    );
}

#[tokio::test]
async fn test_corrupt_collection_json_and_org_verifying_key_fail_closed() {
    let fixtures = V2TestFixtures::new();
    // 1. Corrupt collection JSON fails unlock instead of silently dropping readOnly metadata.
    let col_acct = AccountId("acct-corrupt-col".to_string());
    let mut col_store = VaultStore::open(Path::new(":memory:")).unwrap();
    col_store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: col_acct.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: None,
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: vec![],
            folders: vec![],
            collections: vec![("col-bad".to_string(), "{not-valid-json".to_string())],
            organizations: vec![],
        })
        .unwrap();
    let mut col_core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        col_store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    assert!(matches!(
        col_core.unlock_with_password(&col_acct, TEST_PASSWORD),
        Err(CoreError::InvalidInput(_))
    ));

    // 2. Corrupt org verifyingKey base64 fails closed instead of ignoring.
    let vk_acct = AccountId("acct-corrupt-vk".to_string());
    let mut vk_store = VaultStore::open(Path::new(":memory:")).unwrap();
    vk_store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: vk_acct.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: None,
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: vec![],
            folders: vec![],
            collections: vec![],
            organizations: vec![(
                "org-bad-vk".to_string(),
                json!({ "id": "org-bad-vk", "verifyingKey": "!!!not-base64!!!" }).to_string(),
            )],
        })
        .unwrap();
    let mut vk_core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        vk_store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    assert!(matches!(
        vk_core.unlock_with_password(&vk_acct, TEST_PASSWORD),
        Err(CoreError::InvalidInput(_))
    ));

    // 3. Missing collection entry on an org item fails closed with ReadOnlyCollection on edit.
    let server = MockServer::start().await;
    let cipher_id = "cipher-missing-col";
    let org_id = "org-missing-col";
    let sync_body = json!({
        "profile": {
            "id": "acct-missing-col",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [{
            "id": cipher_id,
            "organizationId": org_id,
            "type": 1,
            "name": fixtures.enc_v1_org("Missing Col Item"),
            "collectionIds": ["col-unknown-ro"],
            "favorite": false,
            "login": {
                "username": fixtures.enc_v1_org("u"),
                "password": fixtures.enc_v1_org("p"),
                "uris": []
            }
        }],
        "folders": [],
        "collections": [],
        "organizations": [{
            "id": org_id,
            "key": TEST_RSA_OAEP_SHA1_TYPE4
        }]
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;
    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();
    let item = core.get_item(cipher_id).unwrap();
    assert_eq!(
        core.update_item(cipher_id, item).await,
        Err(CoreError::ReadOnlyCollection)
    );
}

#[test]
fn test_zeroize_on_drop_types_implemented() {
    fn assert_zod<T: ZeroizeOnDrop>() {}
    assert_zod::<VaultItem>();
    assert_zod::<LoginData>();
    assert_zod::<CardData>();
    assert_zod::<IdentityData>();
    assert_zod::<SshKeyData>();
    assert_zod::<BankAccountData>();
    assert_zod::<DriversLicenseData>();
    assert_zod::<PassportData>();
    assert_zod::<Fido2Credential>();
    assert_zod::<CustomField>();
    assert_zod::<TotpCode>();
}

#[test]
fn test_passkey_rejects_mismatched_origin_and_lowercases_rp_id_hash() {
    let fixtures = V2TestFixtures::new();
    let account_id = AccountId("acct-pk-val".to_string());
    let store = VaultStore::open(Path::new(":memory:")).unwrap();
    store
        .upsert_account_profile(&StoredAccountProfile {
            account_id: account_id.clone(),
            server_url: "http://127.0.0.1:9".to_string(),
            identity_url: "http://127.0.0.1:9/identity".to_string(),
            email: TEST_EMAIL.to_string(),
            kdf_json: fixtures.kdf_json.clone(),
            encrypted_profile_key: fixtures.enc_user_key.clone(),
            encrypted_private_key: None,
            user_decryption_options_json: None,
            account_revision: None,
            encryption_profile_hint: "v2".to_string(),
            last_sync_utc: None,
        })
        .unwrap();
    let mut core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .unwrap();

    // Mismatched origin rejected on create.
    assert!(matches!(
        core.passkey_create(PasskeyCreateRequest {
            rp_id: "example.com".to_string(),
            rp_name: "Example".to_string(),
            user_id: b"u1".to_vec(),
            user_name: "alice".to_string(),
            user_display_name: "Alice".to_string(),
            challenge: b"c1".to_vec(),
            origin: "https://evil.com".to_string(),
            cipher_id: None,
            uv_verified: false,
            exclude_credential_ids: vec![],
        }),
        Err(CoreError::InvalidInput(_))
    ));

    // Mixed-case rp_id produces lowercased rpIdHash consistently and emits signCount = 0.
    let created = core
        .passkey_create(PasskeyCreateRequest {
            rp_id: "Example.COM".to_string(),
            rp_name: "Example".to_string(),
            user_id: b"u2".to_vec(),
            user_name: "alice".to_string(),
            user_display_name: "Alice".to_string(),
            challenge: b"c2".to_vec(),
            origin: "https://app.example.com".to_string(),
            cipher_id: None,
            uv_verified: true,
            exclude_credential_ids: vec![],
        })
        .unwrap();
    let expected_hash = digest::digest(&digest::SHA256, b"example.com");
    assert_eq!(&created.authenticator_data[..32], expected_hash.as_ref());
    assert_eq!(created.authenticator_data[32], 0x45);

    let assertion = core
        .passkey_get_assertion(PasskeyAssertionRequest {
            rp_id: "EXAMPLE.com".to_string(),
            challenge: b"c3".to_vec(),
            origin: "https://example.com".to_string(),
            credential_id: Some(created.credential_id),
            uv_verified: false,
            allow_credential_ids: vec![],
        })
        .unwrap();
    assert_eq!(&assertion.authenticator_data[..32], expected_hash.as_ref());
    assert_eq!(assertion.authenticator_data[32], 0x01);
    assert_eq!(&assertion.authenticator_data[33..37], &0u32.to_be_bytes());
}

#[test]
fn test_passkey_create_enforces_locked_signature_and_readonly_guards() {
    let fixtures = V2TestFixtures::new();
    let (sk, vk) = generate_signing_keypair();
    let account_id = AccountId("acct-pk-guards".to_string());
    let mut store = VaultStore::open(Path::new(":memory:")).unwrap();

    let signed_name = fixtures.enc_v2_signed("BadSigLogin", Some(&sk));
    let (base, sig_b64) = signed_name.split_once('|').unwrap();
    let mut sig_bytes = STANDARD.decode(sig_b64).unwrap();
    let last = sig_bytes.len() - 1;
    sig_bytes[last] ^= 0x01;
    let bad_sig = STANDARD.encode(sig_bytes);

    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: account_id.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: Some(fixtures.enc_private_key.clone()),
                user_decryption_options_json: Some(
                    json!({ "verifyingKey": STANDARD.encode(vk.as_bytes()) }).to_string(),
                ),
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: vec![
                (
                    "bad-sig".to_string(),
                    json!({
                        "id": "bad-sig",
                        "type": 1,
                        "name": base,
                        "favorite": false,
                        "collectionIds": [],
                        "fwSignatures": { "name": bad_sig },
                        "login": { "username": fixtures.enc_v2("a"), "uris": [] }
                    })
                    .to_string(),
                ),
                (
                    "ro-login".to_string(),
                    json!({
                        "id": "ro-login",
                        "organizationId": "org-ro",
                        "type": 1,
                        "name": fixtures.enc_v1_org("RO Login"),
                        "favorite": false,
                        "collectionIds": ["col-ro"],
                        "login": { "username": fixtures.enc_v1_org("a"), "uris": [] }
                    })
                    .to_string(),
                ),
            ],
            folders: vec![],
            collections: vec![(
                "col-ro".to_string(),
                json!({ "id": "col-ro", "organizationId": "org-ro", "readOnly": true }).to_string(),
            )],
            organizations: vec![(
                "org-ro".to_string(),
                json!({ "id": "org-ro", "key": TEST_RSA_OAEP_SHA1_TYPE4 }).to_string(),
            )],
        })
        .unwrap();

    let mut core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );

    let req_for = |cid: &str| PasskeyCreateRequest {
        rp_id: "example.com".to_string(),
        rp_name: "Example".to_string(),
        user_id: b"u".to_vec(),
        user_name: "alice".to_string(),
        user_display_name: "Alice".to_string(),
        challenge: b"c".to_vec(),
        origin: "https://example.com".to_string(),
        cipher_id: Some(cid.to_string()),
        uv_verified: false,
        exclude_credential_ids: vec![],
    };

    assert_eq!(
        core.passkey_create(req_for("bad-sig")).unwrap_err(),
        CoreError::Locked
    );
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .unwrap();
    assert_eq!(
        core.passkey_create(req_for("bad-sig")).unwrap_err(),
        CoreError::SignatureInvalid
    );
    assert_eq!(
        core.passkey_create(req_for("ro-login")).unwrap_err(),
        CoreError::ReadOnlyCollection
    );
}

#[test]
fn test_passkey_assert_rejects_tampered_signature_before_uv_and_on_assertion() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    let fixtures = V2TestFixtures::new();
    let (sk, vk) = generate_signing_keypair();
    let account_id = AccountId("acct-pk-assert-sig".to_string());
    let mut store = VaultStore::open(Path::new(":memory:")).unwrap();

    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .unwrap();
    let cred_id = URL_SAFE_NO_PAD.encode(b"tampered-item-cred-id-0123456789");
    let key_value_b64 = URL_SAFE_NO_PAD.encode(pkcs8.as_ref());

    let signed_name = fixtures.enc_v2_signed("TamperedPasskeyLogin", Some(&sk));
    let (base, sig_b64) = signed_name.split_once('|').unwrap();
    let mut sig_bytes = STANDARD.decode(sig_b64).unwrap();
    let last = sig_bytes.len() - 1;
    sig_bytes[last] ^= 0x01;
    let bad_sig = STANDARD.encode(sig_bytes);

    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: account_id.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: Some(fixtures.enc_private_key.clone()),
                user_decryption_options_json: Some(
                    json!({ "verifyingKey": STANDARD.encode(vk.as_bytes()) }).to_string(),
                ),
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: vec![(
                "bad-sig-pk".to_string(),
                json!({
                    "id": "bad-sig-pk",
                    "type": 1,
                    "name": base,
                    "favorite": false,
                    "collectionIds": [],
                    "fwSignatures": { "name": bad_sig },
                    "login": {
                        "username": fixtures.enc_v2("alice"),
                        "uris": [],
                        "fido2Credentials": [{
                            "credentialId": cred_id,
                            "keyType": "public-key",
                            "keyAlgorithm": "ECDSA",
                            "keyCurve": "P-256",
                            "keyValue": fixtures.enc_v2(&key_value_b64),
                            "rpId": "example.com",
                            "userHandle": URL_SAFE_NO_PAD.encode(b"user-handle"),
                            "counter": 0,
                            "discoverable": true,
                            "creationDate": "2026-12-24T00:00:00.000Z"
                        }]
                    }
                })
                .to_string(),
            )],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .unwrap();

    let mut core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .unwrap();

    let req = PasskeyAssertionRequest {
        rp_id: "example.com".to_string(),
        challenge: b"challenge-bytes".to_vec(),
        origin: "https://example.com".to_string(),
        credential_id: Some(cred_id),
        uv_verified: true,
        allow_credential_ids: vec![],
    };

    assert_eq!(
        core.check_passkey_assert_preconditions(&req).unwrap_err(),
        CoreError::SignatureInvalid
    );
    assert_eq!(
        core.passkey_get_assertion(req).unwrap_err(),
        CoreError::SignatureInvalid
    );
}

#[tokio::test]
async fn test_move_item_rejects_legacy_keyless_attachment_and_matches_by_id() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let cipher_id = "cipher-att-legacy";
    let org_id = "org-v1-att";
    let sync_body = json!({
        "profile": {
            "id": "acct-att-legacy",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [{
            "id": cipher_id,
            "type": 2,
            "name": fixtures.enc_v2("Note With Legacy Att"),
            "favorite": false,
            "collectionIds": [],
            "secureNote": { "type": 0 },
            "attachments": [
                { "fileName": fixtures.enc_v2("orphan-no-id") },
                { "id": "att-legacy", "fileName": fixtures.enc_v2("legacy.txt") }
            ]
        }],
        "folders": [],
        "collections": [{ "id": "col-rw", "organizationId": org_id, "readOnly": false }],
        "organizations": [{ "id": org_id, "key": TEST_RSA_OAEP_SHA1_TYPE4 }]
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();
    let err = core
        .move_item_to_org(cipher_id, org_id, vec!["col-rw".to_string()], true)
        .await
        .expect_err("legacy keyless attachment must block cipher key rotation move");
    assert!(matches!(err, CoreError::InvalidInput(_)));
}

#[tokio::test]
async fn test_update_item_drops_stale_sigs_and_clears_old_type_on_switch() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let cipher_id = "cipher-switch-1";
    let (sk, vk) = generate_signing_keypair();
    let account_id = AccountId("acct-switch-1".to_string());

    let signed_name = fixtures.enc_v2_signed("Initial Login", Some(&sk));
    let (name_ct, name_sig) = signed_name.split_once('|').unwrap();
    let sync_body = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2",
            "userDecryptionOptions": { "verifyingKey": STANDARD.encode(vk.as_bytes()) }
        },
        "ciphers": [{
            "id": cipher_id,
            "type": 1,
            "name": name_ct,
            "favorite": false,
            "collectionIds": [],
            "fwSignatures": {
                "name": name_sig,
                "login.uris.9.uri": "stale-removed-uri-sig",
                "card.number": "stale-old-type-sig"
            },
            "login": {
                "username": fixtures.enc_v2("u"),
                "password": fixtures.enc_v2("p"),
                "uris": [
                    { "note": "skipped-raw-uri-without-uri-field" },
                    { "uri": fixtures.enc_v2("https://first.example"), "match": 0, "uriExtra": "first-only" },
                    { "uri": fixtures.enc_v2("https://dup.example"), "match": 0, "uriExtra": "dup-a" },
                    { "uri": fixtures.enc_v2("https://dup.example"), "match": 0, "uriExtra": "dup-b" },
                    { "uri": fixtures.enc_v2("https://second.example"), "match": 0, "uriExtra": "second-only" }
                ]
            }
        }],
        "folders": [],
        "collections": [],
        "organizations": []
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let captured = Arc::new(Mutex::new(Vec::new()));
    Mock::given(method("PUT"))
        .and(path(format!("/api/ciphers/{cipher_id}")))
        .respond_with(CapturePutResponder {
            captured: Arc::clone(&captured),
        })
        .mount(&server)
        .await;

    let secrets = Arc::new(InMemorySecretStore::new());
    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        secrets,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    // 1. Remove first URI: duplicates keep their own extras (dup-a / dup-b), skipped raw entry
    // causes no index shift, and last URI keeps "second-only"; stale sigs are dropped.
    let mut item = core.get_item(cipher_id).unwrap();
    if let VaultItemData::Login(ref mut l) = item.data {
        l.uris.remove(0);
    }
    let _ = core.update_item(cipher_id, item).await.unwrap();
    {
        let sent = captured.lock().unwrap();
        assert_eq!(sent[0]["login"]["uris"][0]["uriExtra"], json!("dup-a"));
        assert_eq!(sent[0]["login"]["uris"][1]["uriExtra"], json!("dup-b"));
        assert_eq!(
            sent[0]["login"]["uris"][2]["uriExtra"],
            json!("second-only")
        );
        assert!(sent[0].get("fwSignatures").is_none());
    }

    // 2. Switch cipher type from Login -> SecureNote: old "login" object must be removed.
    let mut switched = core.get_item(cipher_id).unwrap();
    switched.data = VaultItemData::SecureNote(SecureNoteData { note_type: 0 });
    let _ = core.update_item(cipher_id, switched).await.unwrap();
    let sent = captured.lock().unwrap();
    assert_eq!(sent[1]["type"], json!(2));
    assert!(sent[1].get("login").is_none());
}

#[tokio::test]
async fn test_sync_reload_is_atomic_and_post_await_idle_timeout_locks() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let cipher_id = "cipher-good-1";

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-sync",
            "expires_in": 3600,
            "Key": fixtures.enc_user_key,
            "PrivateKey": fixtures.enc_private_key,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;

    let sync_calls = Arc::new(Mutex::new(0usize));
    let sync_calls_clone = Arc::clone(&sync_calls);
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let clock_for_sync = Arc::clone(&clock);
    let good_name = fixtures.enc_v2("Good Item");
    let enc_uk = fixtures.enc_user_key.clone();
    let enc_pk = fixtures.enc_private_key.clone();
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(move |_req: &Request| {
            let mut n = sync_calls_clone.lock().unwrap();
            *n += 1;
            match *n {
                1 => ResponseTemplate::new(200).set_body_json(json!({
                    "profile": { "id": "acct-atomic-1", "email": TEST_EMAIL, "key": enc_uk, "privateKey": enc_pk, "encryptionProfileHint": "v2" },
                    "ciphers": [{ "id": cipher_id, "type": 2, "name": good_name, "favorite": false, "collectionIds": [], "secureNote": { "type": 0 } }],
                    "folders": [], "collections": [], "organizations": []
                })),
                2 => ResponseTemplate::new(200).set_body_json(json!({
                    "profile": { "id": "acct-atomic-1", "email": TEST_EMAIL, "key": enc_uk, "privateKey": enc_pk, "encryptionProfileHint": "v2" },
                    "ciphers": [{ "id": "bad", "type": 2, "name": "99.unsupported-future", "favorite": false, "collectionIds": [], "secureNote": { "type": 0 } }],
                    "folders": [], "collections": [], "organizations": []
                })),
                _ => {
                    // Simulate sleep jump while the network request was in flight.
                    clock_for_sync.advance_wall(301);
                    ResponseTemplate::new(200).set_body_json(json!({
                        "profile": { "id": "acct-atomic-1", "email": TEST_EMAIL, "key": enc_uk, "privateKey": enc_pk, "encryptionProfileHint": "v2" },
                        "ciphers": [],
                        "folders": [], "collections": [], "organizations": []
                    }))
                }
            }
        })
        .mount(&server)
        .await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        clock,
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();
    assert_eq!(core.list_items().unwrap().len(), 1);

    // Failed sync reload must leave previous unlocked items intact.
    assert!(core.sync().await.is_err());
    assert_eq!(core.list_items().unwrap().len(), 1);
    assert_eq!(core.get_item(cipher_id).unwrap().name, "Good Item");

    // Wall-clock sleep jump during sync await must lock immediately and return Locked.
    assert_eq!(core.sync().await, Err(CoreError::Locked));
    assert!(!core.is_unlocked());
}

#[tokio::test]
async fn test_v2_org_item_write_not_signed_with_personal_key() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let (personal_sk, _personal_vk) = generate_signing_keypair();
    let (_org_sk, org_vk) = generate_signing_keypair();
    let v2_org_key = OrgKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let wrapped_org_key = wrap_org_key_v2(&fixtures.user_key, &v2_org_key, None)
        .unwrap()
        .0;
    let account_id = AccountId("acct-v2-org-sig".to_string());
    let org_id = "org-v2-1";
    let col_id = "col-v2-rw";

    let sync_body = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [],
        "folders": [],
        "collections": [{ "id": col_id, "organizationId": org_id, "readOnly": false }],
        "organizations": [{
            "id": org_id,
            "key": wrapped_org_key,
            "verifyingKey": STANDARD.encode(org_vk.as_bytes())
        }]
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    Mock::given(method("POST"))
        .and(path("/api/ciphers/create"))
        .respond_with(|req: &Request| {
            let req_body: Value = serde_json::from_slice(&req.body).unwrap();
            let mut cipher = req_body["cipher"].clone();
            cipher["id"] = json!("org-cipher-1");
            cipher["collectionIds"] = req_body["collectionIds"].clone();
            ResponseTemplate::new(200).set_body_json(cipher)
        })
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/org-cipher-1"))
        .respond_with(|req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret(&account_id, "signing_key", personal_sk.as_bytes())
        .unwrap();
    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        secrets,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    let created = core
        .create_item(NewVaultItem {
            name: "Shared V2 Note".to_string(),
            notes: Some("org note".to_string()),
            folder_id: None,
            organization_id: Some(org_id.to_string()),
            collection_ids: vec![col_id.to_string()],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemData::SecureNote(SecureNoteData { note_type: 0 }),
        })
        .await
        .expect("create v2 org item must succeed");
    assert_eq!(created.profile, EncryptionProfile::V2);
    assert_eq!(created.signature, SignatureStatus::Missing);

    let mut updated_patch = created.clone();
    updated_patch.notes = Some("edited org note".to_string());
    let updated = core
        .update_item(&created.id, updated_patch)
        .await
        .expect("updating v2 org item must not self-lock");
    assert_eq!(updated.notes.as_deref(), Some("edited org note"));
    assert_eq!(updated.signature, SignatureStatus::Missing);
}

#[test]
fn test_tampered_encrypted_private_key_signature_fails_closed() {
    let fixtures = V2TestFixtures::new();
    let (sk, vk) = generate_signing_keypair();
    let priv_der = pem_to_der(TEST_RSA_PRIVATE_KEY_PEM);
    let signed_priv = fixtures
        .engine
        .encrypt_for_container(
            &priv_der,
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&fixtures.user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: Some(&sk),
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .expect("encrypt signed private key")
        .0;
    let (priv_base, priv_sig) = signed_priv.split_once('|').unwrap();
    let mut sig_bytes = STANDARD.decode(priv_sig).unwrap();
    let last = sig_bytes.len() - 1;
    sig_bytes[last] ^= 0x01;
    let tampered_private_key = format!("{priv_base}|{}", STANDARD.encode(sig_bytes));

    let account_id = AccountId("acct-bad-privkey".to_string());
    let store = VaultStore::open(Path::new(":memory:")).unwrap();
    store
        .upsert_account_profile(&StoredAccountProfile {
            account_id: account_id.clone(),
            server_url: "http://127.0.0.1:9".to_string(),
            identity_url: "http://127.0.0.1:9/identity".to_string(),
            email: TEST_EMAIL.to_string(),
            kdf_json: fixtures.kdf_json.clone(),
            encrypted_profile_key: fixtures.enc_user_key.clone(),
            encrypted_private_key: Some(tampered_private_key),
            user_decryption_options_json: Some(
                json!({ "verifyingKey": STANDARD.encode(vk.as_bytes()) }).to_string(),
            ),
            account_revision: None,
            encryption_profile_hint: "v2".to_string(),
            last_sync_utc: None,
        })
        .unwrap();

    let mut core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    assert_eq!(
        core.unlock_with_password(&account_id, TEST_PASSWORD),
        Err(CoreError::SignatureInvalid)
    );
}

#[tokio::test]
async fn test_move_item_rejects_idless_legacy_keyless_attachment_before_rotation() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let cipher_id = "cipher-att-idless";
    let org_id = "org-v1-att-idless";
    let sync_body = json!({
        "profile": {
            "id": "acct-att-idless",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [{
            "id": cipher_id,
            "type": 2,
            "name": fixtures.enc_v2("Note With Idless Legacy Att"),
            "favorite": false,
            "collectionIds": [],
            "secureNote": { "type": 0 },
            "attachments": [
                { "fileName": fixtures.enc_v2("orphan-no-id") }
            ]
        }],
        "folders": [],
        "collections": [{ "id": "col-rw", "organizationId": org_id, "readOnly": false }],
        "organizations": [{ "id": org_id, "key": TEST_RSA_OAEP_SHA1_TYPE4 }]
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let put_calls = Arc::new(Mutex::new(0usize));
    let put_calls_clone = Arc::clone(&put_calls);
    Mock::given(method("PUT"))
        .respond_with(move |_req: &Request| {
            *put_calls_clone.lock().unwrap() += 1;
            ResponseTemplate::new(200).set_body_json(json!({}))
        })
        .mount(&server)
        .await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    let err = core
        .move_item_to_org(cipher_id, org_id, vec!["col-rw".to_string()], true)
        .await
        .expect_err("id-less legacy keyless attachment must be rejected before key rotation");
    assert!(matches!(err, CoreError::InvalidInput(_)));
    assert_eq!(
        *put_calls.lock().unwrap(),
        0,
        "must fail closed before issuing any PUT request"
    );
    assert!(core.get_item(cipher_id).unwrap().organization_id.is_none());
}

#[tokio::test]
async fn test_sync_failure_leaves_on_disk_sqlite_snapshot_intact() {
    struct TempDbGuard(std::path::PathBuf);
    impl Drop for TempDbGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            let _ = std::fs::remove_file(format!("{}-wal", self.0.display()));
            let _ = std::fs::remove_file(format!("{}-shm", self.0.display()));
        }
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let db_path = std::env::temp_dir().join(format!(
        "fw-core-sync-rollback-{}-{nanos}.sqlite",
        std::process::id()
    ));
    let _guard = TempDbGuard(db_path.clone());

    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let account_id = AccountId("acct-sync-rollback".to_string());
    let cipher_id = "cipher-healthy-1";

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-sync-rollback",
            "expires_in": 3600,
            "Key": fixtures.enc_user_key,
            "PrivateKey": fixtures.enc_private_key,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;

    let sync_calls = Arc::new(Mutex::new(0usize));
    let sync_calls_clone = Arc::clone(&sync_calls);
    let good_name = fixtures.enc_v2("Healthy Persisted Item");
    let enc_uk = fixtures.enc_user_key.clone();
    let enc_pk = fixtures.enc_private_key.clone();
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(move |_req: &Request| {
            let mut n = sync_calls_clone.lock().unwrap();
            *n += 1;
            if *n == 1 {
                ResponseTemplate::new(200).set_body_json(json!({
                    "profile": {
                        "id": "acct-sync-rollback",
                        "email": TEST_EMAIL,
                        "key": enc_uk,
                        "privateKey": enc_pk,
                        "encryptionProfileHint": "v2"
                    },
                    "ciphers": [{
                        "id": cipher_id,
                        "type": 2,
                        "name": good_name,
                        "favorite": false,
                        "collectionIds": [],
                        "secureNote": { "type": 0 }
                    }],
                    "folders": [],
                    "collections": [],
                    "organizations": []
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "profile": {
                        "id": "acct-sync-rollback",
                        "email": TEST_EMAIL,
                        "key": enc_uk,
                        "privateKey": enc_pk,
                        "encryptionProfileHint": "v2"
                    },
                    "ciphers": [{
                        "id": "cipher-corrupt",
                        "type": 2,
                        "name": "99.unsupported-future",
                        "favorite": false,
                        "collectionIds": [],
                        "secureNote": { "type": 0 }
                    }],
                    "folders": [],
                    "collections": [],
                    "organizations": []
                }))
            }
        })
        .mount(&server)
        .await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(&db_path).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();
    assert_eq!(core.list_items().unwrap().len(), 1);

    // Failed sync must reject before overwriting the healthy SQLite mirror or in-memory session.
    assert!(core.sync().await.is_err());
    assert_eq!(core.list_items().unwrap().len(), 1);
    assert_eq!(
        core.get_item(cipher_id).unwrap().name,
        "Healthy Persisted Item"
    );
    drop(core);

    // Reopening from disk offline must still unlock the prior healthy snapshot.
    let mut offline_core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        VaultStore::open(&db_path).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    offline_core
        .unlock_with_password(&account_id, TEST_PASSWORD)
        .expect("prior healthy on-disk SQLite snapshot must remain intact after failed sync");
    assert_eq!(offline_core.list_items().unwrap().len(), 1);
    assert_eq!(
        offline_core.get_item(cipher_id).unwrap().name,
        "Healthy Persisted Item"
    );
}

#[tokio::test]
async fn test_configure_server_empty_preserves_self_hosted_endpoint() {
    let server = MockServer::start().await;
    let fixtures = V2TestFixtures::new();
    let sync_body = json!({
        "profile": {
            "id": "acct-preserve-url",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [],
        "folders": [],
        "collections": [],
        "organizations": []
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );

    // Empty server_url must preserve the active self-hosted server and not lock or redirect.
    let locked = core
        .configure_server("", None)
        .expect("empty server_url should preserve active self-hosted endpoint");
    assert!(!locked);

    // Invalid custom CA PEM on empty server_url fails closed without altering the endpoint.
    assert!(core.configure_server("", Some("not-a-valid-pem")).is_err());

    // Login must still hit the self-hosted mock server (never vault.bitwarden.com).
    let account_id = core
        .login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .expect("login should still hit self-hosted mock server");
    assert_eq!(account_id.0, "acct-preserve-url");
    assert!(core.is_unlocked());

    // Calling configure_server("", None) while unlocked preserves both endpoint and session.
    assert!(!core.configure_server("   ", None).unwrap());
    assert!(core.is_unlocked());

    // Switching to a different server while unlocked returns Ok(true) and locks the session.
    let locked_on_switch = core
        .configure_server("http://127.0.0.1:9", None)
        .expect("switch server url");
    assert!(locked_on_switch);
    assert!(!core.is_unlocked());

    // Custom CA PEM must still be rejected for official cloud endpoints.
    assert!(core
        .configure_server("https://vault.bitwarden.com", Some("dummy"))
        .is_err());
    core.configure_server("https://vault.bitwarden.com", None)
        .expect("switch to official US");
    assert!(core.configure_server("", Some("dummy")).is_err());
}

struct OuterV1EnvelopeCrypto {
    inner: DefaultCryptoEngine,
    unwrapped_user_key: Vec<u8>,
}

impl CryptoEngine for OuterV1EnvelopeCrypto {
    fn derive_master_key(
        &self,
        email: &str,
        password: &str,
        kdf: &KdfConfig,
    ) -> Result<fw_crypto::MasterKey, CryptoError> {
        self.inner.derive_master_key(email, password, kdf)
    }

    fn hash_master_password(
        &self,
        password: &str,
        master_key: &fw_crypto::MasterKey,
    ) -> Result<String, CryptoError> {
        self.inner.hash_master_password(password, master_key)
    }

    fn unwrap_user_key(
        &self,
        _master_key: &fw_crypto::MasterKey,
        _encrypted_key: &EncryptedBlob,
    ) -> Result<UserKey, CryptoError> {
        Ok(UserKey::new(self.unwrapped_user_key.clone()))
    }

    fn wrap_user_key(
        &self,
        master_key: &fw_crypto::MasterKey,
        user_key: &UserKey,
    ) -> Result<EncryptedBlob, CryptoError> {
        self.inner.wrap_user_key(master_key, user_key)
    }

    fn unwrap_org_key_rsa(
        &self,
        private_key_der: &[u8],
        encrypted_org_key: &EncryptedBlob,
    ) -> Result<OrgKey, CryptoError> {
        self.inner
            .unwrap_org_key_rsa(private_key_der, encrypted_org_key)
    }

    fn encrypt_v1(&self, plaintext: &[u8], key: &[u8]) -> Result<EncryptedBlob, CryptoError> {
        self.inner.encrypt_v1(plaintext, key)
    }

    fn decrypt_v1(
        &self,
        blob: &EncryptedBlob,
        key: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
        self.inner.decrypt_v1(blob, key)
    }

    fn encrypt_attachment_v1(&self, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.inner.encrypt_attachment_v1(data, key)
    }

    fn decrypt_attachment_v1(
        &self,
        data: &[u8],
        key: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
        self.inner.decrypt_attachment_v1(data, key)
    }

    fn unwrap_user_key_v2(
        &self,
        master_key: &fw_crypto::MasterKey,
        encrypted_key: &EncryptedBlob,
        verifying_key: Option<&fw_crypto::VerifyingKeyHandle>,
    ) -> Result<(UserKey, fw_crypto::SignatureStatus), CryptoError> {
        self.inner
            .unwrap_user_key_v2(master_key, encrypted_key, verifying_key)
    }

    fn unwrap_org_key_v2(
        &self,
        user_key: &UserKey,
        private_key_bytes: &[u8],
        encrypted_org_key: &EncryptedBlob,
        verifying_key: Option<&fw_crypto::VerifyingKeyHandle>,
    ) -> Result<(OrgKey, fw_crypto::SignatureStatus), CryptoError> {
        self.inner.unwrap_org_key_v2(
            user_key,
            private_key_bytes,
            encrypted_org_key,
            verifying_key,
        )
    }

    fn encrypt_for_container(
        &self,
        plaintext: &[u8],
        ctx: &EncryptContext<'_>,
    ) -> Result<EncryptedBlob, CryptoError> {
        self.inner.encrypt_for_container(plaintext, ctx)
    }

    fn decrypt_auto(
        &self,
        blob: &EncryptedBlob,
        ctx: &fw_crypto::DecryptContext<'_>,
    ) -> Result<fw_crypto::DecryptedPayload, CryptoError> {
        self.inner.decrypt_auto(blob, ctx)
    }

    fn generate_cipher_key(
        &self,
        profile: &EncryptionProfile,
    ) -> Result<fw_crypto::CipherKey, CryptoError> {
        self.inner.generate_cipher_key(profile)
    }

    fn encrypt_attachment_auto(
        &self,
        data: &[u8],
        ctx: &EncryptContext<'_>,
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner.encrypt_attachment_auto(data, ctx)
    }

    fn decrypt_attachment_auto(
        &self,
        data: &[u8],
        profile: &EncryptionProfile,
        ctx: &fw_crypto::DecryptContext<'_>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
        self.inner.decrypt_attachment_auto(data, profile, ctx)
    }

    fn unwrap_cipher_key(
        &self,
        blob: &EncryptedBlob,
        ctx: &fw_crypto::DecryptContext<'_>,
    ) -> Result<(fw_crypto::CipherKey, fw_crypto::SignatureStatus), CryptoError> {
        self.inner.unwrap_cipher_key(blob, ctx)
    }

    fn unseal_cipher_blob(
        &self,
        opaque_blob: &str,
        ctx: &fw_crypto::DecryptContext<'_>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
        self.inner.unseal_cipher_blob(opaque_blob, ctx)
    }

    fn seal_cipher_blob(
        &self,
        content_json: &[u8],
        ctx: &EncryptContext<'_>,
    ) -> Result<String, CryptoError> {
        self.inner.seal_cipher_blob(content_json, ctx)
    }
}

#[tokio::test]
async fn test_v2_user_key_inside_v1_outer_envelope_and_downgrade_guard() {
    let fixtures = V2TestFixtures::new();
    let v2_outer_v1_acct = AccountId("acct-v2-in-2-dot".to_string());
    let mut store = VaultStore::open(Path::new(":memory:")).unwrap();
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: v2_outer_v1_acct.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: "2.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|BBBB|CCCC".to_string(),
                encrypted_private_key: Some(fixtures.enc_private_key.clone()),
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: vec![],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .unwrap();

    let api = BitwardenApiClient::new(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        "dev-1".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
    let mut core = VaultCore::new(
        Arc::new(OuterV1EnvelopeCrypto {
            inner: DefaultCryptoEngine,
            unwrapped_user_key: fixtures.user_key.as_bytes().to_vec(),
        }),
        store,
        Arc::new(InMemorySecretStore::new()),
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.unlock_with_password(&v2_outer_v1_acct, TEST_PASSWORD)
        .expect("2.-wrapped COSE v2 user key must unlock cleanly");
    assert!(core.is_unlocked());

    // A "2." outer envelope claiming hint="v2" whose decrypted key is actually V1 must fail closed.
    let mut dg_store = VaultStore::open(Path::new(":memory:")).unwrap();
    let dg_acct = AccountId("acct-v1-in-2-dot-downgrade".to_string());
    dg_store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: dg_acct.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: "2.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|BBBB|CCCC".to_string(),
                encrypted_private_key: None,
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: vec![],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .unwrap();
    let dg_api = BitwardenApiClient::new(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        "dev-1".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
    let mut dg_core = VaultCore::new(
        Arc::new(OuterV1EnvelopeCrypto {
            inner: DefaultCryptoEngine,
            unwrapped_user_key: vec![0x42u8; 64],
        }),
        dg_store,
        Arc::new(InMemorySecretStore::new()),
        dg_api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    assert_eq!(
        dg_core.unlock_with_password(&dg_acct, TEST_PASSWORD),
        Err(CoreError::Crypto(CryptoError::DowngradeBlocked))
    );
}

#[tokio::test]
async fn test_export_change_password_and_delete_account() {
    let server = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let mk = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let wrapped_outer_v1 = engine.wrap_user_key(&mk, &user_key).unwrap();
    let account_id = AccountId("acct-lifecycle".to_string());

    let enc_folder_name = engine
        .encrypt_for_container(
            b"Work",
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap();
    let enc_name = engine
        .encrypt_for_container(
            b"GitHub",
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap();
    let enc_user = engine
        .encrypt_for_container(
            b"alice",
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap();
    let enc_pass = engine
        .encrypt_for_container(
            b"s3cr3t,with\"quote",
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap();

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-lifecycle",
            "refresh_token": "ref-lifecycle",
            "expires_in": 3600,
            "Key": wrapped_outer_v1.0
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": account_id.0,
                "email": TEST_EMAIL,
                "key": wrapped_outer_v1.0
            },
            "folders": [
                { "id": "f-work", "name": enc_folder_name.0 }
            ],
            "ciphers": [
                {
                    "id": "c-gh",
                    "folderId": "f-work",
                    "type": 1,
                    "name": enc_name.0,
                    "favorite": true,
                    "login": {
                        "username": enc_user.0,
                        "password": enc_pass.0
                    }
                }
            ],
            "collections": [],
            "organizations": []
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/accounts/password"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/accounts/delete"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let temp_db =
        std::env::temp_dir().join(format!("fw-core-lifecycle-{}.db", uuid::Uuid::new_v4()));
    let secrets = Arc::new(InMemorySecretStore::new());
    let api = BitwardenApiClient::new(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        "dev-lc".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
    let store = VaultStore::open(&temp_db).unwrap();
    let mut core = VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        store,
        Arc::clone(&secrets) as Arc<dyn SecretStore>,
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );

    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .expect("login succeeds");

    // 1. Export Vault (wrong password rejected, JSON/CSV/EncryptedJson roundtrip).
    assert_eq!(
        core.export_vault("wrong-pass", ExportFormat::Json, None),
        Err(CoreError::Crypto(CryptoError::DecryptionFailed))
    );
    let json_export = core
        .export_vault(TEST_PASSWORD, ExportFormat::Json, None)
        .expect("json export");
    let json_val: Value = serde_json::from_str(json_export.as_str()).unwrap();
    assert_eq!(json_val["encrypted"], json!(false));
    assert_eq!(json_val["folders"][0]["name"], json!("Work"));
    assert_eq!(json_val["items"][0]["name"], json!("GitHub"));
    assert_eq!(
        json_val["items"][0]["login"]["password"],
        json!("s3cr3t,with\"quote")
    );

    let csv_export = core
        .export_vault(TEST_PASSWORD, ExportFormat::Csv, None)
        .expect("csv export");
    assert!(csv_export
        .as_str()
        .starts_with("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"));
    assert!(csv_export.as_str().contains("\"s3cr3t,with\"\"quote\""));

    assert!(matches!(
        core.export_vault(TEST_PASSWORD, ExportFormat::EncryptedJson, None),
        Err(CoreError::InvalidInput(_))
    ));
    let enc_export = core
        .export_vault(
            TEST_PASSWORD,
            ExportFormat::EncryptedJson,
            Some("backup-pw"),
        )
        .expect("encrypted export");
    let decrypted_export =
        decrypt_password_protected_export(enc_export.as_str(), "backup-pw").expect("decrypt");
    let dec_val: Value = serde_json::from_slice(decrypted_export.as_slice()).unwrap();
    assert_eq!(dec_val["items"][0]["name"], json!("GitHub"));

    // 2. Offline mutation guards.
    let mut offline_core = VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        VaultStore::open(&temp_db).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        BitwardenApiClient::new(
            ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
            "dev-off".to_string(),
            "FreshWarden".to_string(),
        )
        .unwrap(),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    offline_core
        .unlock_with_password(&account_id, TEST_PASSWORD)
        .unwrap();
    assert_eq!(
        offline_core
            .change_master_password(TEST_PASSWORD, "new-pw", None)
            .await,
        Err(CoreError::NetworkRequired)
    );
    assert_eq!(
        offline_core.delete_account(TEST_PASSWORD).await,
        Err(CoreError::NetworkRequired)
    );

    // 3. ChangeMasterPassword online.
    let new_password = "rotated-master-password-42";
    assert_eq!(
        core.change_master_password("wrong-current", new_password, None)
            .await,
        Err(CoreError::Crypto(CryptoError::DecryptionFailed))
    );
    core.change_master_password(TEST_PASSWORD, new_password, Some("hint-42"))
        .await
        .expect("change_master_password succeeds");
    assert!(!core.is_unlocked());
    assert!(secrets
        .get_secret(&account_id, "access_token")
        .unwrap()
        .is_none());

    // Old password fails offline unlock; new password succeeds and decrypts existing item.
    assert!(core
        .unlock_with_password(&account_id, TEST_PASSWORD)
        .is_err());
    core.unlock_with_password(&account_id, new_password)
        .expect("unlock with rotated password");
    assert_eq!(core.get_item("c-gh").unwrap().name, "GitHub");

    // 4. DeleteAccount online (re-login to establish online session with rotated key).
    let new_mk = engine
        .derive_master_key(TEST_EMAIL, new_password, &kdf)
        .unwrap();
    let new_wrapped = engine.wrap_user_key(&new_mk, &user_key).unwrap();
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-lifecycle-2",
            "expires_in": 3600,
            "Key": new_wrapped.0
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": account_id.0,
                "email": TEST_EMAIL,
                "key": new_wrapped.0
            },
            "folders": [
                { "id": "f-work", "name": enc_folder_name.0 }
            ],
            "ciphers": [
                {
                    "id": "c-gh",
                    "folderId": "f-work",
                    "type": 1,
                    "name": enc_name.0,
                    "favorite": true,
                    "login": {
                        "username": enc_user.0,
                        "password": enc_pass.0
                    }
                }
            ],
            "collections": [],
            "organizations": []
        })))
        .mount(&server)
        .await;
    // Update store profile key back to server's rotated key via fresh login.
    core.lock();
    core.login_password(TEST_EMAIL, new_password, None, None)
        .await
        .unwrap();
    assert_eq!(
        core.delete_account("wrong-pw").await,
        Err(CoreError::Crypto(CryptoError::DecryptionFailed))
    );
    core.delete_account(new_password)
        .await
        .expect("delete_account succeeds");
    assert!(!core.is_unlocked());
    assert!(secrets
        .get_secret(&account_id, "access_token")
        .unwrap()
        .is_none());
    assert!(VaultStore::open(&temp_db)
        .unwrap()
        .get_account_profile(&account_id)
        .unwrap()
        .is_none());
    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_update_item_strips_stale_data_snapshot_fields() {
    let server = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let mk = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let wrapped = engine.wrap_user_key(&mk, &user_key).unwrap();
    let account_id = AccountId("acct-strip-data".to_string());
    let enc_name = engine
        .encrypt_for_container(
            b"Original Name",
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap();

    let captured_put_body: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let captured_clone = Arc::clone(&captured_put_body);

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-strip",
            "expires_in": 3600,
            "Key": wrapped.0
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": account_id.0,
                "email": TEST_EMAIL,
                "key": wrapped.0
            },
            "folders": [],
            "ciphers": [
                {
                    "id": "c-bw",
                    "type": 1,
                    "name": enc_name.0,
                    "data": "{\"Name\":\"stale-lower\"}",
                    "Data": "{\"Name\":\"stale-upper\"}",
                    "creationDate": "2026-12-24T00:00:00Z",
                    "login": { "uris": [] }
                }
            ],
            "collections": [],
            "organizations": []
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/c-bw"))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            *captured_clone.lock().unwrap() = Some(body.clone());
            ResponseTemplate::new(200).set_body_json(body)
        })
        .expect(1)
        .mount(&server)
        .await;

    let temp_db = std::env::temp_dir().join(format!("fw-core-strip-{}.db", uuid::Uuid::new_v4()));
    let api = BitwardenApiClient::new(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        "dev-strip".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
    let mut core = VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        VaultStore::open(&temp_db).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    let mut item = core.get_item("c-bw").unwrap();
    item.name = "Updated Name".to_string();
    let updated = core.update_item("c-bw", item).await.unwrap();
    assert_eq!(updated.name, "Updated Name");

    let sent = captured_put_body
        .lock()
        .unwrap()
        .clone()
        .expect("PUT body captured");
    assert!(sent.get("data").is_none(), "stale `data` must be stripped");
    assert!(sent.get("Data").is_none(), "stale `Data` must be stripped");
    assert_eq!(sent["creationDate"], json!("2026-12-24T00:00:00Z"));
    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_unlock_reconnects_online_and_logout_purges_local_account() {
    let server = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let mk = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let wrapped = engine.wrap_user_key(&mk, &user_key).unwrap();
    let account_id = AccountId("acct-reconnect".to_string());

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-rec-1",
            "refresh_token": "ref-rec-1",
            "expires_in": 3600,
            "Key": wrapped.0
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": account_id.0,
                "email": TEST_EMAIL,
                "key": wrapped.0
            },
            "folders": [],
            "ciphers": [],
            "collections": [],
            "organizations": []
        })))
        .mount(&server)
        .await;

    let temp_db = std::env::temp_dir().join(format!("fw-core-rec-{}.db", uuid::Uuid::new_v4()));
    let secrets = Arc::new(InMemorySecretStore::new());
    let api = BitwardenApiClient::new(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        "dev-rec".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
    let mut core = VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        VaultStore::open(&temp_db).unwrap(),
        Arc::clone(&secrets) as Arc<dyn SecretStore>,
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();
    core.lock();

    // Simulate agent restart (fresh VaultCore pointing at official_us by default, same db & keyring).
    let restarted_api = BitwardenApiClient::new(
        ServerEndpoints::official_us(),
        "dev-rec-2".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
    let mut restarted = VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        VaultStore::open(&temp_db).unwrap(),
        Arc::clone(&secrets) as Arc<dyn SecretStore>,
        restarted_api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    let summary = restarted
        .active_account_profile_summary()
        .expect("profile summary available while locked");
    assert_eq!(summary.0, account_id.0);
    assert_eq!(summary.1, TEST_EMAIL);
    assert_eq!(summary.2, server.uri());

    restarted
        .unlock_with_password_and_reconnect(&account_id, TEST_PASSWORD)
        .await
        .expect("unlock with reconnect");
    assert!(restarted.is_unlocked());
    assert!(
        restarted.is_online(),
        "restarted agent must restore online session from stored profile + keyring token"
    );

    // Explicit logout must remove local SQLite account so next launch shows LoginScreen.
    restarted.logout();
    assert!(!restarted.is_unlocked());
    assert!(restarted.active_account_id().is_none());
    assert!(restarted.active_account_profile_summary().is_none());
    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_blob_encrypted_ciphers_decrypt_all_types_and_readonly_unlock() {
    let server = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let mk = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let user_key = UserKey::new(vec![0x33u8; 64]);
    let wrapped_user_key = engine.wrap_user_key(&mk, &user_key).unwrap();
    let account_id = AccountId("acct-blob-all-types".to_string());

    let make_blob_cipher = |id: &str, cipher_type: u8, content: Value| -> Value {
        let ck = engine.generate_cipher_key(&EncryptionProfile::V1).unwrap();
        let enc_key = engine
            .encrypt_v1(ck.as_bytes(), user_key.as_bytes())
            .unwrap();
        let enc_ctx = EncryptContext {
            container_profile: EncryptionProfile::V1,
            container_key: ContainerKey::User(&user_key),
            existing_item_profile: None,
            cipher_key: Some(&ck),
            signing_key: None,
            allow_explicit_org_v1_downgrade: false,
        };
        let sealed = engine
            .seal_cipher_blob(&serde_json::to_vec(&content).unwrap(), &enc_ctx)
            .unwrap();
        json!({
            "object": "cipherDetails",
            "id": id,
            "type": cipher_type,
            "key": enc_key.0,
            "name": Value::Null,
            "notes": Value::Null,
            "fields": Value::Null,
            "login": Value::Null,
            "card": Value::Null,
            "identity": Value::Null,
            "secureNote": Value::Null,
            "sshKey": Value::Null,
            "passwordHistory": Value::Null,
            "data": sealed,
            "favorite": false,
            "reprompt": 0,
            "collectionIds": [],
            "revisionDate": "2026-12-25T00:00:00.000Z"
        })
    };

    let login_cipher = make_blob_cipher(
        "b-login",
        1,
        json!({
            "name": "Example Login",
            "notes": "blob login notes",
            "fields": [{ "type": 1, "name": "PIN", "value": "9876", "linkedId": 100 }],
            "passwordHistory": [{ "password": "old-password", "lastUsedDate": "2025-01-01T00:00:00Z" }],
            "typeData": {
                "type": "login",
                "username": "alice@example.com",
                "password": "blob-password-123!",
                "totp": "JBSWY3DPEHPK3PXP",
                "uris": [{ "uri": "https://app.example.com/login", "match": 0 }],
                "fido2Credentials": [{
                    "credentialId": "cred-blob-1",
                    "keyType": "public-key",
                    "keyAlgorithm": "ECDSA",
                    "keyCurve": "P-256",
                    "keyValue": "pk-val",
                    "rpId": "example.com",
                    "rpName": "Example",
                    "userHandle": "uh-1",
                    "userName": "alice",
                    "userDisplayName": "Alice",
                    "counter": 7,
                    "discoverable": true,
                    "creationDate": "2026-01-01T00:00:00Z"
                }]
            }
        }),
    );
    let note_cipher = make_blob_cipher(
        "b-note",
        2,
        json!({
            "name": "Example Note",
            "notes": "secret note text",
            "typeData": { "type": "secureNote", "secureNoteType": 0 }
        }),
    );
    let card_cipher = make_blob_cipher(
        "b-card",
        3,
        json!({
            "name": "Example Card",
            "notes": "card notes",
            "typeData": {
                "type": "card",
                "cardholderName": "Alice Example",
                "brand": "Visa",
                "number": "4111111111111111",
                "expMonth": "12",
                "expYear": "2030",
                "code": "123"
            }
        }),
    );
    let identity_cipher = make_blob_cipher(
        "b-identity",
        4,
        json!({
            "name": "Example Identity",
            "notes": Value::Null,
            "typeData": {
                "type": "identity",
                "firstName": "Alice",
                "lastName": "Example",
                "email": "alice@example.com"
            }
        }),
    );
    let ssh_cipher = make_blob_cipher(
        "b-ssh",
        5,
        json!({
            "name": "Example SSH",
            "notes": Value::Null,
            "typeData": {
                "type": "sshKey",
                "privateKey": "priv-key",
                "publicKey": "pub-key",
                "fingerprint": "SHA256:blobfp"
            }
        }),
    );
    let bank_cipher = make_blob_cipher(
        "b-bank",
        6,
        json!({
            "name": "Example Bank",
            "notes": "checking",
            "typeData": {
                "type": "bankAccount",
                "bankName": "Acme Bank",
                "nameOnAccount": "Alice Example",
                "accountType": "Checking",
                "accountNumber": "1234567890",
                "routingNumber": "021000021",
                "branchNumber": "001",
                "pin": "4321",
                "swiftCode": "ACMEUS33",
                "iban": "US1234567890",
                "bankContactPhone": "555-0100"
            }
        }),
    );
    let dl_cipher = make_blob_cipher(
        "b-dl",
        7,
        json!({
            "name": "Example License",
            "notes": Value::Null,
            "typeData": {
                "type": "driversLicense",
                "firstName": "Alice",
                "middleName": "M",
                "lastName": "Example",
                "dateOfBirth": "1990-01-01",
                "licenseNumber": "DL-123456",
                "issuingCountry": "US",
                "issuingState": "NY",
                "issueDate": "2020-01-01",
                "expirationDate": "2030-01-01",
                "issuingAuthority": "NY DMV",
                "licenseClass": "D"
            }
        }),
    );
    let passport_cipher = make_blob_cipher(
        "b-passport",
        8,
        json!({
            "name": "Example Passport",
            "notes": Value::Null,
            "typeData": {
                "type": "passport",
                "surname": "Example",
                "givenName": "Alice",
                "dateOfBirth": "1990-01-01",
                "sex": "F",
                "birthPlace": "NYC",
                "nationality": "US",
                "issuingCountry": "US",
                "passportNumber": "P998877",
                "passportType": "P",
                "nationalIdentificationNumber": "ID-5566",
                "issuingAuthority": "State Dept",
                "issueDate": "2021-01-01",
                "expirationDate": "2031-01-01"
            }
        }),
    );

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0, "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-blob",
            "token_type": "Bearer",
            "expires_in": 3600,
            "Key": wrapped_user_key.0
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": account_id.0,
                "email": TEST_EMAIL,
                "key": wrapped_user_key.0
            },
            "folders": [],
            "collections": [],
            "organizations": [],
            "ciphers": [
                login_cipher,
                note_cipher,
                card_cipher,
                identity_cipher,
                ssh_cipher,
                bank_cipher,
                dl_cipher,
                passport_cipher
            ]
        })))
        .mount(&server)
        .await;

    let temp_db =
        std::env::temp_dir().join(format!("fw-core-blob-all-{}.db", uuid::Uuid::new_v4()));
    let api = BitwardenApiClient::new(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        "dev-blob-all".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
    let mut core = VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        VaultStore::open(&temp_db).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    assert_eq!(core.list_items().unwrap().len(), 8);
    assert!(core
        .search_items("alice@example.com")
        .unwrap()
        .iter()
        .any(|s| s.id == "b-login"));
    assert!(core
        .match_uris("https://app.example.com/settings")
        .unwrap()
        .iter()
        .any(|s| s.id == "b-login"));

    let login = core.get_item("b-login").unwrap();
    assert_eq!(login.name, "Example Login");
    assert_eq!(login.notes.as_deref(), Some("blob login notes"));
    assert_eq!(login.fields.len(), 1);
    assert_eq!(login.fields[0].name.as_deref(), Some("PIN"));
    assert_eq!(login.fields[0].value.as_deref(), Some("9876"));
    assert_eq!(login.fields[0].linked_id, Some(100));
    match &login.data {
        VaultItemData::Login(l) => {
            assert_eq!(l.username.as_deref(), Some("alice@example.com"));
            assert_eq!(l.password.as_deref(), Some("blob-password-123!"));
            assert_eq!(l.totp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
            assert_eq!(l.uris.len(), 1);
            assert_eq!(l.uris[0].uri, "https://app.example.com/login");
            assert_eq!(l.fido2_credentials.len(), 1);
            assert_eq!(l.fido2_credentials[0].credential_id, "cred-blob-1");
            assert_eq!(l.fido2_credentials[0].counter, 7);
        }
        other => panic!("expected Login, got {other:?}"),
    }

    let note = core.get_item("b-note").unwrap();
    assert_eq!(note.name, "Example Note");
    assert_eq!(note.notes.as_deref(), Some("secret note text"));
    assert!(matches!(note.data, VaultItemData::SecureNote(ref s) if s.note_type == 0));

    let card = core.get_item("b-card").unwrap();
    assert_eq!(card.name, "Example Card");
    match &card.data {
        VaultItemData::Card(c) => {
            assert_eq!(c.cardholder_name.as_deref(), Some("Alice Example"));
            assert_eq!(c.brand.as_deref(), Some("Visa"));
            assert_eq!(c.number.as_deref(), Some("4111111111111111"));
            assert_eq!(c.exp_month.as_deref(), Some("12"));
            assert_eq!(c.exp_year.as_deref(), Some("2030"));
            assert_eq!(c.code.as_deref(), Some("123"));
        }
        other => panic!("expected Card, got {other:?}"),
    }

    let id = core.get_item("b-identity").unwrap();
    assert_eq!(id.name, "Example Identity");
    match &id.data {
        VaultItemData::Identity(i) => {
            assert_eq!(i.first_name.as_deref(), Some("Alice"));
            assert_eq!(i.last_name.as_deref(), Some("Example"));
            assert_eq!(i.email.as_deref(), Some("alice@example.com"));
        }
        other => panic!("expected Identity, got {other:?}"),
    }

    let ssh = core.get_item("b-ssh").unwrap();
    assert_eq!(ssh.name, "Example SSH");
    match &ssh.data {
        VaultItemData::SshKey(s) => {
            assert_eq!(s.private_key.as_deref(), Some("priv-key"));
            assert_eq!(s.public_key.as_deref(), Some("pub-key"));
            assert_eq!(s.key_fingerprint.as_deref(), Some("SHA256:blobfp"));
        }
        other => panic!("expected SshKey, got {other:?}"),
    }

    let bank = core.get_item("b-bank").unwrap();
    assert_eq!(bank.name, "Example Bank");
    match &bank.data {
        VaultItemData::BankAccount(b) => {
            assert_eq!(b.bank_name.as_deref(), Some("Acme Bank"));
            assert_eq!(b.account_number.as_deref(), Some("1234567890"));
            assert_eq!(b.pin.as_deref(), Some("4321"));
            assert_eq!(b.iban.as_deref(), Some("US1234567890"));
        }
        other => panic!("expected BankAccount, got {other:?}"),
    }

    let dl = core.get_item("b-dl").unwrap();
    assert_eq!(dl.name, "Example License");
    match &dl.data {
        VaultItemData::DriversLicense(d) => {
            assert_eq!(d.first_name.as_deref(), Some("Alice"));
            assert_eq!(d.license_number.as_deref(), Some("DL-123456"));
            assert_eq!(d.license_class.as_deref(), Some("D"));
        }
        other => panic!("expected DriversLicense, got {other:?}"),
    }

    let passport = core.get_item("b-passport").unwrap();
    assert_eq!(passport.name, "Example Passport");
    match &passport.data {
        VaultItemData::Passport(p) => {
            assert_eq!(p.surname.as_deref(), Some("Example"));
            assert_eq!(p.given_name.as_deref(), Some("Alice"));
            assert_eq!(p.passport_number.as_deref(), Some("P998877"));
            assert_eq!(p.national_identification_number.as_deref(), Some("ID-5566"));
        }
        other => panic!("expected Passport, got {other:?}"),
    }

    // ReadOnlyVaultSession must decrypt blob ciphers identically.
    let ro_store = VaultStore::open(&temp_db).unwrap();
    let ro = ReadOnlyVaultSession::unlock_with_user_key(
        &DefaultCryptoEngine,
        &ro_store,
        &account_id,
        UserKey::new(user_key.as_bytes().to_vec()),
    )
    .expect("readonly unlock with blob ciphers");
    assert_eq!(ro.item_count(), 8);
    let ro_login = ro.get_credential("b-login").unwrap();
    assert_eq!(ro_login.name, "Example Login");
    match &ro_login.data {
        VaultItemData::Login(l) => assert_eq!(l.password.as_deref(), Some("blob-password-123!")),
        other => panic!("expected Login, got {other:?}"),
    }

    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_blob_encrypted_cipher_update_preserves_blob_format_and_unknown_fields() {
    let server = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let mk = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let user_key = UserKey::new(vec![0x44u8; 64]);
    let wrapped_user_key = engine.wrap_user_key(&mk, &user_key).unwrap();
    let ck = engine.generate_cipher_key(&EncryptionProfile::V1).unwrap();
    let enc_ck = engine
        .encrypt_v1(ck.as_bytes(), user_key.as_bytes())
        .unwrap();
    let enc_ctx = EncryptContext {
        container_profile: EncryptionProfile::V1,
        container_key: ContainerKey::User(&user_key),
        existing_item_profile: None,
        cipher_key: Some(&ck),
        signing_key: None,
        allow_explicit_org_v1_downgrade: false,
    };
    let initial_content = json!({
        "name": "Original Blob Login",
        "notes": "orig notes",
        "passwordHistory": [{ "password": "ancient-password", "lastUsedDate": "2024-01-01T00:00:00Z" }],
        "typeData": {
            "type": "login",
            "username": "bob@example.com",
            "password": "old-password!",
            "passwordRevisionDate": "2025-06-01T00:00:00Z",
            "autofillOnPageLoad": true,
            "httpAuthenticationEnabled": true,
            "uris": [{ "uri": "https://example.org", "match": 0 }]
        }
    });
    let sealed_initial = engine
        .seal_cipher_blob(&serde_json::to_vec(&initial_content).unwrap(), &enc_ctx)
        .unwrap();

    let captured_put: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let captured_clone = Arc::clone(&captured_put);

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0, "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-blob-upd",
            "token_type": "Bearer",
            "expires_in": 3600,
            "Key": wrapped_user_key.0
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": "acct-blob-upd",
                "email": TEST_EMAIL,
                "key": wrapped_user_key.0
            },
            "folders": [],
            "collections": [],
            "organizations": [],
            "ciphers": [{
                "id": "b-upd-1",
                "type": 1,
                "key": enc_ck.0,
                "name": Value::Null,
                "notes": Value::Null,
                "login": Value::Null,
                "data": sealed_initial,
                "favorite": false,
                "reprompt": 0,
                "collectionIds": [],
                "revisionDate": "2026-12-25T00:00:00.000Z"
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/b-upd-1"))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            *captured_clone.lock().unwrap() = Some(body.clone());
            ResponseTemplate::new(200).set_body_json(body)
        })
        .expect(1)
        .mount(&server)
        .await;

    let temp_db =
        std::env::temp_dir().join(format!("fw-core-blob-upd-{}.db", uuid::Uuid::new_v4()));
    let api = BitwardenApiClient::new(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        "dev-blob-upd".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
    let mut core = VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        VaultStore::open(&temp_db).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    let mut item = core.get_item("b-upd-1").unwrap();
    item.name = "Updated Blob Login".to_string();
    if let VaultItemData::Login(ref mut l) = item.data {
        l.password = Some("new-password-456!".to_string());
    }
    let updated = core.update_item("b-upd-1", item).await.unwrap();
    assert_eq!(updated.name, "Updated Blob Login");
    match &updated.data {
        VaultItemData::Login(l) => assert_eq!(l.password.as_deref(), Some("new-password-456!")),
        other => panic!("expected Login, got {other:?}"),
    }

    let sent = captured_put.lock().unwrap().clone().expect("PUT captured");
    assert!(sent.get("name").is_none() || sent["name"].is_null());
    assert!(sent.get("login").is_none() || sent["login"].is_null());
    let sent_data = sent["data"].as_str().expect("sent data blob string");
    assert!(fw_crypto::is_cipher_blob(sent_data));

    let dec_ctx = fw_crypto::DecryptContext {
        container_key: ContainerKey::User(&user_key),
        cipher_key: Some(&ck),
        verifying_key: None,
        require_signature_if_present: false,
    };
    let unsealed = engine.unseal_cipher_blob(sent_data, &dec_ctx).unwrap();
    let parsed: Value = serde_json::from_slice(&unsealed).unwrap();
    assert_eq!(parsed["name"], json!("Updated Blob Login"));
    assert_eq!(parsed["typeData"]["password"], json!("new-password-456!"));
    assert_eq!(
        parsed["passwordHistory"],
        json!([{ "password": "ancient-password", "lastUsedDate": "2024-01-01T00:00:00Z" }])
    );
    assert_eq!(
        parsed["typeData"]["passwordRevisionDate"],
        json!("2025-06-01T00:00:00Z")
    );
    assert_eq!(parsed["typeData"]["autofillOnPageLoad"], json!(true));
    assert_eq!(parsed["typeData"]["httpAuthenticationEnabled"], json!(true));

    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_blob_encrypted_cipher_move_to_org_reseals_under_org_key() {
    let server = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let fixtures = V2TestFixtures::new();
    let (sk, vk) = generate_signing_keypair();
    let org_key = OrgKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_org_key = wrap_org_key_v2(&fixtures.user_key, &org_key, Some(&sk)).unwrap();
    let personal_ck = engine.generate_cipher_key(&EncryptionProfile::V2).unwrap();
    let enc_personal_ck = engine
        .encrypt_for_container(
            personal_ck.as_bytes(),
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&fixtures.user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap();
    let initial_content = json!({
        "name": "Personal Blob To Move",
        "notes": "move me",
        "passwordHistory": [{ "password": "hist-1", "lastUsedDate": "2024-02-02T00:00:00Z" }],
        "typeData": {
            "type": "login",
            "username": "move@example.com",
            "password": "move-secret!"
        }
    });
    let sealed_initial = engine
        .seal_cipher_blob(
            &serde_json::to_vec(&initial_content).unwrap(),
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&fixtures.user_key),
                existing_item_profile: None,
                cipher_key: Some(&personal_ck),
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap();

    let captured_put: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let captured_clone = Arc::clone(&captured_put);

    let sync_body = json!({
        "profile": {
            "id": "acct-blob-move",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2",
            "userDecryptionOptions": {
                "verifyingKey": STANDARD.encode(vk.as_bytes())
            }
        },
        "organizations": [{
            "id": "org-blob-v2",
            "name": "Blob Org",
            "enabled": true,
            "encryptionProfile": "v2",
            "key": enc_org_key.0
        }],
        "collections": [{
            "id": "col-blob-rw",
            "organizationId": "org-blob-v2",
            "readOnly": false
        }],
        "folders": [],
        "ciphers": [{
            "id": "b-move-1",
            "type": 1,
            "key": enc_personal_ck.0,
            "name": Value::Null,
            "notes": Value::Null,
            "login": Value::Null,
            "data": sealed_initial,
            "favorite": false,
            "reprompt": 0,
            "collectionIds": [],
            "revisionDate": "2026-12-25T00:00:00.000Z"
        }]
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/b-move-1"))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            *captured_clone.lock().unwrap() = Some(body.clone());
            ResponseTemplate::new(200).set_body_json(body)
        })
        .expect(1)
        .mount(&server)
        .await;

    let temp_db =
        std::env::temp_dir().join(format!("fw-core-blob-move-{}.db", uuid::Uuid::new_v4()));
    let api = BitwardenApiClient::new(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        "dev-blob-move".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
    let mut core = VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        VaultStore::open(&temp_db).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    let moved = core
        .move_item_to_org(
            "b-move-1",
            "org-blob-v2",
            vec!["col-blob-rw".to_string()],
            false,
        )
        .await
        .unwrap();
    assert_eq!(moved.organization_id.as_deref(), Some("org-blob-v2"));
    assert_eq!(moved.name, "Personal Blob To Move");

    let sent = captured_put.lock().unwrap().clone().expect("PUT captured");
    assert!(sent.get("name").is_none() || sent["name"].is_null());
    assert!(sent.get("login").is_none() || sent["login"].is_null());
    let sent_key = sent["key"].as_str().expect("re-wrapped key");
    let sent_data = sent["data"].as_str().expect("re-sealed data");
    assert!(fw_crypto::is_cipher_blob(sent_data));

    let (org_ck, _) = engine
        .unwrap_cipher_key(
            &EncryptedBlob(sent_key.to_string()),
            &fw_crypto::DecryptContext {
                container_key: ContainerKey::Org(&org_key),
                cipher_key: None,
                verifying_key: None,
                require_signature_if_present: false,
            },
        )
        .expect("unwrap re-wrapped key under org key");
    assert_ne!(org_ck.as_bytes(), personal_ck.as_bytes());
    let unsealed = engine
        .unseal_cipher_blob(
            sent_data,
            &fw_crypto::DecryptContext {
                container_key: ContainerKey::Org(&org_key),
                cipher_key: Some(&org_ck),
                verifying_key: None,
                require_signature_if_present: false,
            },
        )
        .expect("unseal under org cipher key");
    let parsed: Value = serde_json::from_slice(&unsealed).unwrap();
    assert_eq!(parsed["name"], json!("Personal Blob To Move"));
    assert_eq!(parsed["typeData"]["password"], json!("move-secret!"));
    assert_eq!(
        parsed["passwordHistory"],
        json!([{ "password": "hist-1", "lastUsedDate": "2024-02-02T00:00:00Z" }])
    );

    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_blob_encrypted_cipher_unsupported_format_version_fails_closed() {
    let server = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let mk = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let user_key = UserKey::new(vec![0x55u8; 64]);
    let wrapped_user_key = engine.wrap_user_key(&mk, &user_key).unwrap();

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0, "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-blob-v99",
            "token_type": "Bearer",
            "expires_in": 3600,
            "Key": wrapped_user_key.0
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": "acct-blob-v99",
                "email": TEST_EMAIL,
                "key": wrapped_user_key.0
            },
            "folders": [],
            "collections": [],
            "organizations": [],
            "ciphers": [{
                "id": "b-v99",
                "type": 1,
                "name": Value::Null,
                "data": r#"{"format_version":99,"wrapped_cek":"2.a|b|c","envelope":"AAAA"}"#,
                "favorite": false,
                "reprompt": 0,
                "collectionIds": []
            }]
        })))
        .mount(&server)
        .await;

    let temp_db =
        std::env::temp_dir().join(format!("fw-core-blob-v99-{}.db", uuid::Uuid::new_v4()));
    let api = BitwardenApiClient::new(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        "dev-blob-v99".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
    let mut core = VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        VaultStore::open(&temp_db).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    let err = core
        .login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .expect_err("unsupported blob format_version must fail closed");
    assert!(
        matches!(
            err,
            CoreError::Crypto(CryptoError::UnsupportedEncryptionVersion(_))
        ),
        "expected UnsupportedEncryptionVersion, got {err:?}"
    );
    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_legacy_bank_account_drivers_license_passport_crud_and_export() {
    let server = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let mk = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let user_key = UserKey::new(vec![0x61u8; 64]);
    let wrapped_user_key = engine.wrap_user_key(&mk, &user_key).unwrap();

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0, "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-types-678",
            "token_type": "Bearer",
            "expires_in": 3600,
            "Key": wrapped_user_key.0
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": "acct-types-678",
                "email": TEST_EMAIL,
                "key": wrapped_user_key.0
            },
            "folders": [],
            "collections": [],
            "organizations": [],
            "ciphers": []
        })))
        .mount(&server)
        .await;
    let counter = Arc::new(Mutex::new(0u32));
    let counter_clone = Arc::clone(&counter);
    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(move |req: &Request| {
            let mut body: Value = serde_json::from_slice(&req.body).unwrap();
            let mut c = counter_clone.lock().unwrap();
            *c += 1;
            body["id"] = json!(format!("id-{c}"));
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;

    let temp_db =
        std::env::temp_dir().join(format!("fw-core-types678-{}.db", uuid::Uuid::new_v4()));
    let api = BitwardenApiClient::new(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        "dev-types678".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
    let mut core = VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        VaultStore::open(&temp_db).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    let bank = {
        let mut d = BankAccountData::default();
        d.bank_name = Some("First Bank".to_string());
        d.account_number = Some("999000111".to_string());
        d.iban = Some("DE89370400440532013000".to_string());
        core.create_item(NewVaultItem {
            name: "Main Checking".to_string(),
            notes: None,
            folder_id: None,
            organization_id: None,
            collection_ids: vec![],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemData::BankAccount(Box::new(d)),
        })
        .await
        .unwrap()
    };
    let dl = {
        let mut d = DriversLicenseData::default();
        d.first_name = Some("Bob".to_string());
        d.last_name = Some("Smith".to_string());
        d.license_number = Some("CA-777".to_string());
        d.issuing_state = Some("CA".to_string());
        core.create_item(NewVaultItem {
            name: "State License".to_string(),
            notes: None,
            folder_id: None,
            organization_id: None,
            collection_ids: vec![],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemData::DriversLicense(Box::new(d)),
        })
        .await
        .unwrap()
    };
    let passport = {
        let mut d = PassportData::default();
        d.given_name = Some("Bob".to_string());
        d.surname = Some("Smith".to_string());
        d.passport_number = Some("X12345".to_string());
        d.nationality = Some("US".to_string());
        core.create_item(NewVaultItem {
            name: "Travel Passport".to_string(),
            notes: None,
            folder_id: None,
            organization_id: None,
            collection_ids: vec![],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemData::Passport(Box::new(d)),
        })
        .await
        .unwrap()
    };

    assert_eq!(bank.data.cipher_type(), CipherType::BankAccount);
    assert_eq!(dl.data.cipher_type(), CipherType::DriversLicense);
    assert_eq!(passport.data.cipher_type(), CipherType::Passport);
    assert_eq!(core.search_items("First Bank").unwrap().len(), 1);
    assert_eq!(core.search_items("CA").unwrap().len(), 1);

    let json_export = core
        .export_vault(TEST_PASSWORD, ExportFormat::Json, None)
        .unwrap();
    assert!(json_export.contains("bankAccount"));
    assert!(json_export.contains("driversLicense"));
    assert!(json_export.contains("passport"));
    let csv_export = core
        .export_vault(TEST_PASSWORD, ExportFormat::Csv, None)
        .unwrap();
    assert!(csv_export.contains("bank_account"));
    assert!(csv_export.contains("drivers_license"));
    assert!(csv_export.contains("passport"));

    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_sync_reads_organizations_from_profile_organizations() {
    let server = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let fixtures = V2TestFixtures::new();
    let (sk, vk) = generate_signing_keypair();
    let org_key = OrgKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_org_key = wrap_org_key_v2(&fixtures.user_key, &org_key, Some(&sk)).unwrap();
    let ck = engine.generate_cipher_key(&EncryptionProfile::V2).unwrap();
    let enc_ck = engine
        .encrypt_for_container(
            ck.as_bytes(),
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::Org(&org_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap();
    let sealed = engine
        .seal_cipher_blob(
            &serde_json::to_vec(&json!({
                "name": "VW Org Login",
                "notes": Value::Null,
                "typeData": {
                    "type": "login",
                    "username": "orguser@example.com",
                    "password": "org-secret-value!"
                }
            }))
            .unwrap(),
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::Org(&org_key),
                existing_item_profile: None,
                cipher_key: Some(&ck),
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap();

    // Vaultwarden omits top-level `organizations` and nests them under `profile.organizations`.
    let sync_body = json!({
        "profile": {
            "id": "acct-vw-profile-orgs",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2",
            "userDecryptionOptions": {
                "verifyingKey": STANDARD.encode(vk.as_bytes())
            },
            "organizations": [{
                "id": "org-from-profile",
                "name": "VW Profile Org",
                "enabled": true,
                "encryptionProfile": "v2",
                "key": enc_org_key.0
            }]
        },
        "folders": [],
        "collections": [],
        "ciphers": [{
            "id": "c-vw-org-1",
            "organizationId": "org-from-profile",
            "type": 1,
            "key": enc_ck.0,
            "name": Value::Null,
            "login": Value::Null,
            "data": sealed,
            "collectionIds": []
        }]
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let temp_db = std::env::temp_dir().join(format!("fw-core-vw-orgs-{}.db", uuid::Uuid::new_v4()));
    let api = BitwardenApiClient::new(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        "dev-vw-orgs".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
    let mut core = VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        VaultStore::open(&temp_db).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    assert_eq!(core.list_organizations().unwrap().len(), 1);
    let item = core.get_item("c-vw-org-1").unwrap();
    assert_eq!(item.name, "VW Org Login");
    match &item.data {
        VaultItemData::Login(l) => assert_eq!(l.password.as_deref(), Some("org-secret-value!")),
        other => panic!("expected Login, got {other:?}"),
    }
    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_blob_encrypted_cipher_with_attachments_and_move_to_org() {
    let server = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let fixtures = V2TestFixtures::new();
    let (sk, vk) = generate_signing_keypair();
    let org_key = OrgKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_org_key = wrap_org_key_v2(&fixtures.user_key, &org_key, Some(&sk)).unwrap();
    let personal_ck = engine.generate_cipher_key(&EncryptionProfile::V2).unwrap();
    let enc_personal_ck = engine
        .encrypt_for_container(
            personal_ck.as_bytes(),
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&fixtures.user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap();
    let item_ctx = EncryptContext {
        container_profile: EncryptionProfile::V2,
        container_key: ContainerKey::User(&fixtures.user_key),
        existing_item_profile: None,
        cipher_key: Some(&personal_ck),
        signing_key: None,
        allow_explicit_org_v1_downgrade: false,
    };
    let att_key = engine.generate_cipher_key(&EncryptionProfile::V2).unwrap();
    let enc_att_key = engine
        .encrypt_for_container(att_key.as_bytes(), &item_ctx)
        .unwrap();
    let enc_att_name = engine
        .encrypt_for_container(b"secret.txt", &item_ctx)
        .unwrap();
    let sealed = engine
        .seal_cipher_blob(
            &serde_json::to_vec(&json!({
                "name": "Blob With Attachment",
                "notes": Value::Null,
                "typeData": { "type": "login", "username": "u", "password": "p" }
            }))
            .unwrap(),
            &item_ctx,
        )
        .unwrap();

    let captured_put: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let captured_clone = Arc::clone(&captured_put);

    let sync_body = json!({
        "profile": {
            "id": "acct-blob-att",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2",
            "userDecryptionOptions": {
                "verifyingKey": STANDARD.encode(vk.as_bytes())
            }
        },
        "organizations": [{
            "id": "org-att-v2",
            "name": "Att Org",
            "enabled": true,
            "encryptionProfile": "v2",
            "key": enc_org_key.0
        }],
        "collections": [{
            "id": "col-att-rw",
            "organizationId": "org-att-v2",
            "readOnly": false
        }],
        "folders": [],
        "ciphers": [{
            "id": "b-att-1",
            "type": 1,
            "key": enc_personal_ck.0,
            "name": Value::Null,
            "login": Value::Null,
            "data": sealed,
            "attachments": [{
                "id": "att-1",
                "fileName": enc_att_name.0,
                "size": 12,
                "key": enc_att_key.0
            }],
            "collectionIds": []
        }]
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/b-att-1"))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            *captured_clone.lock().unwrap() = Some(body.clone());
            ResponseTemplate::new(200).set_body_json(body)
        })
        .expect(1)
        .mount(&server)
        .await;

    let temp_db =
        std::env::temp_dir().join(format!("fw-core-blob-att-{}.db", uuid::Uuid::new_v4()));
    let api = BitwardenApiClient::new(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        "dev-blob-att".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
    let mut core = VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        VaultStore::open(&temp_db).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    let fetched = core.get_item("b-att-1").unwrap();
    assert_eq!(fetched.attachments.len(), 1);
    assert_eq!(fetched.attachments[0].file_name, "secret.txt");

    let moved = core
        .move_item_to_org(
            "b-att-1",
            "org-att-v2",
            vec!["col-att-rw".to_string()],
            false,
        )
        .await
        .unwrap();
    assert_eq!(moved.name, "Blob With Attachment");
    assert_eq!(moved.attachments.len(), 1);
    assert_eq!(moved.attachments[0].file_name, "secret.txt");
    assert!(captured_put
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|v| v.get("data"))
        .and_then(Value::as_str)
        .is_some_and(fw_crypto::is_cipher_blob));

    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_blob_encrypted_cipher_keyless_and_type_switch_update() {
    let server = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let mk = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let user_key = UserKey::new(vec![0x72u8; 64]);
    let wrapped_user_key = engine.wrap_user_key(&mk, &user_key).unwrap();
    let sealed = engine
        .seal_cipher_blob(
            &serde_json::to_vec(&json!({
                "name": "Keyless Login",
                "notes": "switch me",
                "typeData": { "type": "login", "username": "u", "password": "pw" }
            }))
            .unwrap(),
            &EncryptContext {
                container_profile: EncryptionProfile::V1,
                container_key: ContainerKey::User(&user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap();

    let captured_put: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let captured_clone = Arc::clone(&captured_put);

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0, "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-blob-keyless",
            "token_type": "Bearer",
            "expires_in": 3600,
            "Key": wrapped_user_key.0
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": "acct-blob-keyless",
                "email": TEST_EMAIL,
                "key": wrapped_user_key.0
            },
            "folders": [],
            "collections": [],
            "organizations": [],
            "ciphers": [{
                "id": "b-keyless-1",
                "type": 1,
                "key": Value::Null,
                "name": Value::Null,
                "login": Value::Null,
                "data": sealed,
                "collectionIds": []
            }]
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/b-keyless-1"))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            *captured_clone.lock().unwrap() = Some(body.clone());
            ResponseTemplate::new(200).set_body_json(body)
        })
        .expect(1)
        .mount(&server)
        .await;

    let temp_db =
        std::env::temp_dir().join(format!("fw-core-blob-keyless-{}.db", uuid::Uuid::new_v4()));
    let api = BitwardenApiClient::new(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        "dev-blob-keyless".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
    let mut core = VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        VaultStore::open(&temp_db).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    let mut item = core.get_item("b-keyless-1").unwrap();
    assert_eq!(item.name, "Keyless Login");
    item.name = "Switched To Bank".to_string();
    let mut switched_bank = BankAccountData::default();
    switched_bank.bank_name = Some("New Bank".to_string());
    switched_bank.account_number = Some("555666".to_string());
    item.data = VaultItemData::BankAccount(Box::new(switched_bank));
    let updated = core.update_item("b-keyless-1", item).await.unwrap();
    assert_eq!(updated.data.cipher_type(), CipherType::BankAccount);

    let sent = captured_put.lock().unwrap().clone().expect("PUT captured");
    let sent_data = sent["data"].as_str().expect("blob data");
    let unsealed = engine
        .unseal_cipher_blob(
            sent_data,
            &fw_crypto::DecryptContext {
                container_key: ContainerKey::User(&user_key),
                cipher_key: None,
                verifying_key: None,
                require_signature_if_present: false,
            },
        )
        .unwrap();
    let parsed: Value = serde_json::from_slice(&unsealed).unwrap();
    assert_eq!(parsed["typeData"]["type"], json!("bankAccount"));
    assert_eq!(parsed["typeData"]["bankName"], json!("New Bank"));
    assert!(parsed["typeData"].get("password").is_none());

    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_partial_data_pam_cipher_fails_closed() {
    let server = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let mk = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let user_key = UserKey::new(vec![0x63u8; 64]);
    let wrapped_user_key = engine.wrap_user_key(&mk, &user_key).unwrap();

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0, "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-partial-data",
            "token_type": "Bearer",
            "expires_in": 3600,
            "Key": wrapped_user_key.0
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": "acct-partial-data",
                "email": TEST_EMAIL,
                "key": wrapped_user_key.0
            },
            "folders": [],
            "collections": [],
            "organizations": [],
            "ciphers": [{
                "id": "pam-1",
                "type": 1,
                "name": Value::Null,
                "data": Value::Null,
                "partialData": "2.AAAA|BBBB|CCCC",
                "favorite": false,
                "reprompt": 0,
                "collectionIds": []
            }]
        })))
        .mount(&server)
        .await;

    let temp_db =
        std::env::temp_dir().join(format!("fw-core-partial-data-{}.db", uuid::Uuid::new_v4()));
    let api = BitwardenApiClient::new(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        "dev-partial-data".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
    let mut core = VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        VaultStore::open(&temp_db).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    let err = core
        .login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .expect_err("partialData PAM cipher must fail closed");
    assert!(
        matches!(
            err,
            CoreError::Crypto(CryptoError::UnsupportedEncryptionVersion(ref tag))
                if tag == "partial-data"
        ),
        "expected UnsupportedEncryptionVersion(partial-data), got {err:?}"
    );

    // ReadOnlyVaultSession must also fail closed on a stored partialData cipher.
    let mut ro_store = VaultStore::open(&temp_db).unwrap();
    let account_id = AccountId("acct-partial-data".to_string());
    ro_store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: account_id.clone(),
                server_url: server.uri(),
                identity_url: server.uri(),
                email: TEST_EMAIL.to_string(),
                kdf_json: json!({ "kdf": 0, "kdfIterations": TEST_KDF_ITERATIONS }).to_string(),
                encrypted_profile_key: wrapped_user_key.0.clone(),
                encrypted_private_key: None,
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v1".to_string(),
                last_sync_utc: None,
            },
            ciphers: vec![(
                "pam-1".to_string(),
                json!({
                    "id": "pam-1",
                    "type": 1,
                    "name": Value::Null,
                    "data": Value::Null,
                    "partialData": "2.AAAA|BBBB|CCCC",
                    "collectionIds": []
                })
                .to_string(),
            )],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .unwrap();
    let ro_err = match ReadOnlyVaultSession::unlock_with_user_key(
        &DefaultCryptoEngine,
        &ro_store,
        &account_id,
        user_key,
    ) {
        Ok(_) => panic!("ReadOnlyVaultSession must fail closed on partialData cipher"),
        Err(err) => err,
    };
    assert!(
        matches!(
            ro_err,
            CoreError::Crypto(CryptoError::UnsupportedEncryptionVersion(ref tag))
                if tag == "partial-data"
        ),
        "expected UnsupportedEncryptionVersion(partial-data), got {ro_err:?}"
    );

    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_legacy_all_eight_cipher_types_roundtrip() {
    let server = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let mk = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let user_key = UserKey::new(vec![0x64u8; 64]);
    let wrapped_user_key = engine.wrap_user_key(&mk, &user_key).unwrap();
    let account_id = AccountId("acct-all8-legacy".to_string());

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0, "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-all8-legacy",
            "token_type": "Bearer",
            "expires_in": 3600,
            "Key": wrapped_user_key.0
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": account_id.0,
                "email": TEST_EMAIL,
                "key": wrapped_user_key.0
            },
            "folders": [],
            "collections": [],
            "organizations": [],
            "ciphers": []
        })))
        .mount(&server)
        .await;

    let next_seq = Arc::new(Mutex::new(0usize));
    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(move |req: &Request| {
            let mut body: Value = serde_json::from_slice(&req.body).unwrap();
            let mut seq = next_seq.lock().unwrap();
            *seq += 1;
            body["id"] = json!(format!("legacy-type-{seq}"));
            ResponseTemplate::new(200).set_body_json(body)
        })
        .expect(8)
        .mount(&server)
        .await;

    let temp_db =
        std::env::temp_dir().join(format!("fw-core-all8-legacy-{}.db", uuid::Uuid::new_v4()));
    let api = BitwardenApiClient::new(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        "dev-all8-legacy".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
    let mut core = VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        VaultStore::open(&temp_db).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    let mut items_to_create: Vec<(CipherType, NewVaultItem)> = Vec::new();
    items_to_create.push((
        CipherType::Login,
        NewVaultItem {
            name: "Legacy Login".to_string(),
            notes: Some("login note".to_string()),
            folder_id: None,
            organization_id: None,
            collection_ids: vec![],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemData::Login(LoginData {
                username: Some("alice".to_string()),
                password: Some("s3cr3t!".to_string()),
                totp: None,
                uris: vec![LoginUri {
                    uri: "https://example.com".to_string(),
                    match_type: Some(UriMatchType::BaseDomain),
                }],
                fido2_credentials: vec![],
            }),
        },
    ));
    items_to_create.push((
        CipherType::SecureNote,
        NewVaultItem {
            name: "Legacy Note".to_string(),
            notes: Some("note body".to_string()),
            folder_id: None,
            organization_id: None,
            collection_ids: vec![],
            favorite: false,
            reprompt: 0,
            fields: vec![CustomField {
                field_type: 0,
                name: Some("token".to_string()),
                value: Some("tok-123".to_string()),
                linked_id: None,
            }],
            data: VaultItemData::SecureNote(SecureNoteData { note_type: 0 }),
        },
    ));
    let mut card = CardData::default();
    card.cardholder_name = Some("Alice Example".to_string());
    card.number = Some("4111111111111111".to_string());
    card.brand = Some("Visa".to_string());
    items_to_create.push((
        CipherType::Card,
        NewVaultItem {
            name: "Legacy Card".to_string(),
            notes: None,
            folder_id: None,
            organization_id: None,
            collection_ids: vec![],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemData::Card(card),
        },
    ));
    let mut identity = IdentityData::default();
    identity.first_name = Some("Alice".to_string());
    identity.last_name = Some("Example".to_string());
    items_to_create.push((
        CipherType::Identity,
        NewVaultItem {
            name: "Legacy Identity".to_string(),
            notes: None,
            folder_id: None,
            organization_id: None,
            collection_ids: vec![],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemData::Identity(Box::new(identity)),
        },
    ));
    items_to_create.push((
        CipherType::SshKey,
        NewVaultItem {
            name: "Legacy SSH".to_string(),
            notes: None,
            folder_id: None,
            organization_id: None,
            collection_ids: vec![],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemData::SshKey(SshKeyData {
                private_key: Some("-----BEGIN OPENSSH PRIVATE KEY-----".to_string()),
                public_key: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI".to_string()),
                key_fingerprint: Some("SHA256:test".to_string()),
            }),
        },
    ));
    let mut bank = BankAccountData::default();
    bank.bank_name = Some("Legacy Bank".to_string());
    bank.account_number = Some("11223344".to_string());
    items_to_create.push((
        CipherType::BankAccount,
        NewVaultItem {
            name: "Legacy Bank".to_string(),
            notes: None,
            folder_id: None,
            organization_id: None,
            collection_ids: vec![],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemData::BankAccount(Box::new(bank)),
        },
    ));
    let mut dl = DriversLicenseData::default();
    dl.first_name = Some("Alice".to_string());
    dl.license_number = Some("DL-888".to_string());
    items_to_create.push((
        CipherType::DriversLicense,
        NewVaultItem {
            name: "Legacy DL".to_string(),
            notes: None,
            folder_id: None,
            organization_id: None,
            collection_ids: vec![],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemData::DriversLicense(Box::new(dl)),
        },
    ));
    let mut passport = PassportData::default();
    passport.given_name = Some("Alice".to_string());
    passport.passport_number = Some("P-777".to_string());
    items_to_create.push((
        CipherType::Passport,
        NewVaultItem {
            name: "Legacy Passport".to_string(),
            notes: None,
            folder_id: None,
            organization_id: None,
            collection_ids: vec![],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemData::Passport(Box::new(passport)),
        },
    ));

    let mut created_ids = Vec::new();
    for (expected_type, new_item) in items_to_create {
        let created = core.create_item(new_item).await.unwrap();
        assert_eq!(created.data.cipher_type(), expected_type);
        let fetched = core.get_item(&created.id).unwrap();
        assert_eq!(fetched.data.cipher_type(), expected_type);
        assert!(!fetched.name.is_empty());
        created_ids.push((created.id.clone(), expected_type));
    }

    let json_export = core
        .export_vault(TEST_PASSWORD, ExportFormat::Json, None)
        .unwrap();
    for marker in [
        "login",
        "secureNote",
        "card",
        "identity",
        "sshKey",
        "bankAccount",
        "driversLicense",
        "passport",
    ] {
        assert!(json_export.contains(marker), "JSON export missing {marker}");
    }
    let csv_export = core
        .export_vault(TEST_PASSWORD, ExportFormat::Csv, None)
        .unwrap();
    for marker in [
        "login",
        "note",
        "card",
        "identity",
        "ssh_key",
        "bank_account",
        "drivers_license",
        "passport",
    ] {
        assert!(csv_export.contains(marker), "CSV export missing {marker}");
    }

    let ro_store = VaultStore::open(&temp_db).unwrap();
    let ro = ReadOnlyVaultSession::unlock_with_user_key(
        &DefaultCryptoEngine,
        &ro_store,
        &account_id,
        user_key,
    )
    .expect("readonly unlock with all 8 legacy cipher types");
    assert_eq!(ro.item_count(), 8);
    for (id, expected_type) in created_ids {
        let item = ro.get_credential(&id).unwrap();
        assert_eq!(item.data.cipher_type(), expected_type);
        assert!(!item.name.is_empty());
    }

    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_legacy_type0_cipher_field_and_deprecated_org_keys_fail_closed() {
    let server = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let mk = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let user_key = UserKey::new(vec![0x65u8; 64]);
    let wrapped_user_key = engine.wrap_user_key(&mk, &user_key).unwrap();
    let enc_priv_key = engine
        .encrypt_v1(&pem_to_der(TEST_RSA_PRIVATE_KEY_PEM), user_key.as_bytes())
        .unwrap();

    // Case 1: Legacy cipher with unauthenticated Type 0 field fails closed with tag "0".
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0, "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-type0-cipher",
            "token_type": "Bearer",
            "expires_in": 3600,
            "Key": wrapped_user_key.0
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": "acct-type0-cipher",
                "email": TEST_EMAIL,
                "key": wrapped_user_key.0,
                "privateKey": enc_priv_key.0
            },
            "folders": [],
            "collections": [],
            "organizations": [],
            "ciphers": [{
                "id": "c-type0",
                "type": 1,
                "name": "0.AAAA|BBBB",
                "collectionIds": []
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let temp_db = std::env::temp_dir().join(format!(
        "fw-core-type0-deprecated-{}.db",
        uuid::Uuid::new_v4()
    ));
    let api = BitwardenApiClient::new(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        "dev-type0-deprecated".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
    let mut core = VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        VaultStore::open(&temp_db).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    let err = core
        .login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .expect_err("Type 0 cipher field must fail closed");
    assert!(
        matches!(
            err,
            CoreError::Crypto(CryptoError::UnsupportedEncryptionVersion(ref tag))
                if tag == "0"
        ),
        "expected UnsupportedEncryptionVersion(0), got {err:?}"
    );

    // Case 2: Deprecated RSA+HMAC org keys (Type 5 / Type 6) are classified Unknown
    // and never unwrapped into usable org keys.
    for (org_id, key_str, expected_tag) in [
        ("org-t5", "5.AAAA|BBBB", "5."),
        ("org-t6", "6.AAAA|BBBB", "6."),
    ] {
        let mut ro_store = VaultStore::open(&temp_db).unwrap();
        let account_id = AccountId(format!("acct-{org_id}"));
        ro_store
            .replace_sync_snapshot(&SyncSnapshot {
                profile: StoredAccountProfile {
                    account_id: account_id.clone(),
                    server_url: server.uri(),
                    identity_url: server.uri(),
                    email: TEST_EMAIL.to_string(),
                    kdf_json: json!({ "kdf": 0, "kdfIterations": TEST_KDF_ITERATIONS }).to_string(),
                    encrypted_profile_key: wrapped_user_key.0.clone(),
                    encrypted_private_key: Some(enc_priv_key.0.clone()),
                    user_decryption_options_json: None,
                    account_revision: None,
                    encryption_profile_hint: "v1".to_string(),
                    last_sync_utc: None,
                },
                ciphers: vec![(
                    format!("c-{org_id}"),
                    json!({
                        "id": format!("c-{org_id}"),
                        "organizationId": org_id,
                        "type": 1,
                        "name": "2.AAAA|BBBB|CCCC",
                        "collectionIds": []
                    })
                    .to_string(),
                )],
                folders: vec![],
                collections: vec![],
                organizations: vec![(
                    org_id.to_string(),
                    json!({
                        "id": org_id,
                        "name": "Deprecated Org",
                        "key": key_str,
                        "enabled": true
                    })
                    .to_string(),
                )],
            })
            .unwrap();
        let ro_err = match ReadOnlyVaultSession::unlock_with_user_key(
            &DefaultCryptoEngine,
            &ro_store,
            &account_id,
            UserKey::new(user_key.as_bytes().to_vec()),
        ) {
            Ok(_) => panic!("deprecated org key {expected_tag} must not decrypt org ciphers"),
            Err(err) => err,
        };
        assert!(
            matches!(ro_err, CoreError::NotFound),
            "expected NotFound for un-unwrapped {expected_tag} org key, got {ro_err:?}"
        );
    }

    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_record_item_use_persists_offline_and_ranks_match_uris() {
    let server = MockServer::start().await;
    let crypto = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let master_key = crypto
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let user_key = UserKey::new(vec![0x42u8; 64]);
    let wrapped_user_key = crypto.wrap_user_key(&master_key, &user_key).unwrap();
    let enc_name_a = crypto
        .encrypt_v1(b"Alpha Login", user_key.as_bytes())
        .unwrap();
    let enc_name_b = crypto
        .encrypt_v1(b"Beta Login", user_key.as_bytes())
        .unwrap();
    let enc_uri = crypto
        .encrypt_v1(b"https://example.com/login", user_key.as_bytes())
        .unwrap();
    let enc_user = crypto.encrypt_v1(b"alice", user_key.as_bytes()).unwrap();
    let enc_pass = crypto.encrypt_v1(b"pw", user_key.as_bytes()).unwrap();

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-usage",
            "refresh_token": "ref-usage",
            "expires_in": 3600,
            "token_type": "Bearer",
            "Key": wrapped_user_key.0,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;

    let cipher_a = json!({
        "id": "cipher-a",
        "type": 1,
        "name": enc_name_a.0,
        "revisionDate": "2026-12-01T00:00:00Z",
        "login": {
            "username": enc_user.0,
            "password": enc_pass.0,
            "uris": [{ "uri": enc_uri.0 }]
        }
    });
    let cipher_b = json!({
        "id": "cipher-b",
        "type": 1,
        "name": enc_name_b.0,
        "revisionDate": "2026-12-10T00:00:00Z",
        "login": {
            "username": enc_user.0,
            "password": enc_pass.0,
            "uris": [{ "uri": enc_uri.0 }]
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": "acct-usage",
                "email": TEST_EMAIL,
                "key": wrapped_user_key.0
            },
            "folders": [],
            "collections": [],
            "organizations": [],
            "ciphers": [cipher_a, cipher_b]
        })))
        .mount(&server)
        .await;

    let temp_db = std::env::temp_dir().join(format!("fw-core-usage-{}.db", uuid::Uuid::new_v4()));
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let api = BitwardenApiClient::new(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        "dev-usage".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
    let mut core = VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        VaultStore::open(&temp_db).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        api,
        clock.clone(),
        300,
    );

    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    // Unknown ID fails with NotFound.
    assert_eq!(
        core.record_item_use("missing-id", None),
        Err(CoreError::NotFound)
    );

    // Before usage recording, match_uris falls back to (favorite, name, id).
    let initial = core.match_uris("https://example.com/signin").unwrap();
    assert_eq!(
        initial.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
        vec!["cipher-a", "cipher-b"]
    );
    assert_eq!(
        initial[0].revision_date.as_deref(),
        Some("2026-12-01T00:00:00Z")
    );
    assert_eq!(initial[0].last_used_utc, None);

    // Record usage for cipher-b and verify match_uris puts it first.
    let ts_b = core.record_item_use("cipher-b", None).unwrap();
    assert_eq!(ts_b, 1_700_000_000_000);
    let after_b = core.match_uris("https://example.com/signin").unwrap();
    assert_eq!(after_b[0].id, "cipher-b");
    assert_eq!(after_b[0].last_used_utc, Some(ts_b));

    // Sync preserves usage for surviving ciphers.
    core.sync().await.unwrap();
    let after_sync = core.match_uris("https://example.com/signin").unwrap();
    assert_eq!(after_sync[0].id, "cipher-b");
    assert_eq!(after_sync[0].last_used_utc, Some(ts_b));

    // Offline unlock retains usage and allows offline record_item_use.
    core.lock();
    let account_id = AccountId("acct-usage".to_string());
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .unwrap();
    assert!(!core.is_online());
    clock.advance_wall(60);
    let ts_a = core.record_item_use("cipher-a", None).unwrap();
    assert_eq!(ts_a, 1_700_000_060_000);
    let after_offline = core.match_uris("https://example.com/signin").unwrap();
    assert_eq!(after_offline[0].id, "cipher-a");
    assert_eq!(after_offline[1].id, "cipher-b");

    // ReadOnlyVaultSession shares the same recently-used ranking.
    let ro_store = VaultStore::open_read_only(&temp_db).unwrap();
    let ro_session = ReadOnlyVaultSession::unlock_with_user_key(
        &DefaultCryptoEngine,
        &ro_store,
        &account_id,
        user_key,
    )
    .unwrap();
    let ro_matches = ro_session.match_uris("https://example.com/signin");
    assert_eq!(ro_matches[0].id, "cipher-a");
    assert_eq!(ro_matches[0].last_used_utc, Some(ts_a));
    assert_eq!(ro_matches[1].id, "cipher-b");
    assert_eq!(ro_matches[1].last_used_utc, Some(ts_b));

    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_legacy_fido2_credentials_full_encstring_roundtrip_and_plaintext_compat() {
    let server = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let mk = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let user_key = UserKey::new(vec![0x71u8; 64]);
    let wrapped_user_key = engine.wrap_user_key(&mk, &user_key).unwrap();
    let account_id = AccountId("acct-fido2-enc-compat".to_string());

    let enc_v1 = |plain: &str| {
        engine
            .encrypt_v1(plain.as_bytes(), user_key.as_bytes())
            .unwrap()
            .0
    };

    let sync_body = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": wrapped_user_key.0,
            "encryptionProfileHint": "v1"
        },
        "ciphers": [
            {
                "id": "legacy-plain-fido2",
                "type": 1,
                "name": enc_v1("Plain Fido2"),
                "favorite": false,
                "collectionIds": [],
                "login": {
                    "username": enc_v1("plain-alice"),
                    "uris": [{ "uri": enc_v1("https://123.com") }],
                    "fido2Credentials": [{
                        "credentialId": "legacy-cred-1",
                        "keyType": "public-key",
                        "keyAlgorithm": "ECDSA",
                        "keyCurve": "P-256",
                        "keyValue": enc_v1("legacy-key-b64"),
                        "rpId": "123.com",
                        "rpName": "123 Site",
                        "userHandle": "dXNlci1oYW5kbGU",
                        "userName": enc_v1("plain-alice"),
                        "userDisplayName": enc_v1("Plain Alice"),
                        "counter": 7,
                        "discoverable": false,
                        "creationDate": "2026-12-01T00:00:00.000Z",
                        "unknownVendorField": "preserve-me"
                    }]
                }
            },
            {
                "id": "official-enc-fido2",
                "type": 1,
                "name": enc_v1("Official Enc Fido2"),
                "favorite": false,
                "collectionIds": [],
                "login": {
                    "username": enc_v1("enc-bob"),
                    "uris": [{ "uri": enc_v1("https://example.org") }],
                    "fido2Credentials": [{
                        "credentialId": enc_v1("official-cred-2"),
                        "keyType": enc_v1("public-key"),
                        "keyAlgorithm": enc_v1("ECDSA"),
                        "keyCurve": enc_v1("P-256"),
                        "keyValue": enc_v1("official-key-b64"),
                        "rpId": enc_v1("example.org"),
                        "rpName": enc_v1("Example Org"),
                        "userHandle": enc_v1("Ym9iLWhhbmRsZQ"),
                        "userName": enc_v1("enc-bob"),
                        "userDisplayName": enc_v1("Enc Bob"),
                        "counter": enc_v1("42"),
                        "discoverable": enc_v1("true"),
                        "creationDate": "2026-12-02T00:00:00.000Z"
                    }]
                }
            }
        ],
        "folders": [],
        "collections": [],
        "organizations": []
    });

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0, "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-fido2-compat",
            "token_type": "Bearer",
            "expires_in": 3600,
            "Key": wrapped_user_key.0
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sync_body))
        .mount(&server)
        .await;

    let captured_put = Arc::new(Mutex::new(Vec::new()));
    let captured_put_clone = Arc::clone(&captured_put);
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/legacy-plain-fido2"))
        .respond_with(move |req: &Request| {
            let mut body: Value = serde_json::from_slice(&req.body).unwrap();
            captured_put_clone.lock().unwrap().push(body.clone());
            body["revisionDate"] = json!("2026-12-27T00:00:00.000Z");
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;

    let endpoints = ServerEndpoints::self_hosted(&server.uri(), None).unwrap();
    let store = VaultStore::open(Path::new(":memory:")).unwrap();
    let mut core = make_core(
        endpoints,
        store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    // Verify both legacy plaintext (including numeric-prefix domain `123.com`) and official EncString decode properly.
    let plain_item = core.get_item("legacy-plain-fido2").unwrap();
    if let VaultItemData::Login(login) = &plain_item.data {
        let c = &login.fido2_credentials[0];
        assert_eq!(c.credential_id, "legacy-cred-1");
        assert_eq!(c.rp_id, "123.com");
        assert_eq!(c.rp_name.as_deref(), Some("123 Site"));
        assert_eq!(c.counter, 7);
        assert!(!c.discoverable);
    } else {
        panic!("expected Login item");
    }

    let official_item = core.get_item("official-enc-fido2").unwrap();
    if let VaultItemData::Login(login) = &official_item.data {
        let c = &login.fido2_credentials[0];
        assert_eq!(c.credential_id, "official-cred-2");
        assert_eq!(c.rp_id, "example.org");
        assert_eq!(c.rp_name.as_deref(), Some("Example Org"));
        assert_eq!(c.counter, 42);
        assert!(c.discoverable);
    } else {
        panic!("expected Login item");
    }

    // Re-save the legacy item and assert every fido2Credentials field except creationDate is encrypted 2. EncString on wire.
    let updated = core
        .update_item("legacy-plain-fido2", plain_item)
        .await
        .unwrap();
    let wire_bodies = captured_put.lock().unwrap();
    assert_eq!(wire_bodies.len(), 1);
    let wire_cred = wire_bodies[0]["login"]["fido2Credentials"][0]
        .as_object()
        .unwrap();
    for field in [
        "credentialId",
        "keyType",
        "keyAlgorithm",
        "keyCurve",
        "keyValue",
        "rpId",
        "rpName",
        "userHandle",
        "userName",
        "userDisplayName",
        "counter",
        "discoverable",
    ] {
        let val = wire_cred[field]
            .as_str()
            .unwrap_or_else(|| panic!("{field} must be EncString"));
        assert!(
            val.starts_with("2."),
            "expected {field} to be V1 EncString (2.*), got {val}"
        );
    }
    assert_eq!(
        wire_cred["creationDate"].as_str(),
        Some("2026-12-01T00:00:00.000Z")
    );
    assert_eq!(
        wire_cred["unknownVendorField"].as_str(),
        Some("preserve-me")
    );
    if let VaultItemData::Login(login) = &updated.data {
        assert_eq!(login.fido2_credentials[0].rp_id, "123.com");
        assert_eq!(login.fido2_credentials[0].counter, 7);
        assert!(!login.fido2_credentials[0].discoverable);
    } else {
        panic!("expected Login item");
    }
}

#[test]
fn test_passkey_list_allow_credentials_and_signature_guard() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    let fixtures = V2TestFixtures::new();
    let (sk, vk) = generate_signing_keypair();
    let account_id = AccountId("acct-pk-list".to_string());
    let mut store = VaultStore::open(Path::new(":memory:")).unwrap();

    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .unwrap();
    let kv = URL_SAFE_NO_PAD.encode(pkcs8.as_ref());
    let cred1 = "cred-alice-0001".to_string();
    let cred2 = "cred-bob-0002".to_string();
    let cred_bad = "cred-bad-0003".to_string();

    let signed_name = fixtures.enc_v2_signed("BadSigItem", Some(&sk));
    let (base, sig_b64) = signed_name.split_once('|').unwrap();
    let mut sig_bytes = STANDARD.decode(sig_b64).unwrap();
    let last = sig_bytes.len() - 1;
    sig_bytes[last] ^= 0x01;
    let bad_sig = STANDARD.encode(sig_bytes);

    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: account_id.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: Some(fixtures.enc_private_key.clone()),
                user_decryption_options_json: Some(
                    json!({ "verifyingKey": STANDARD.encode(vk.as_bytes()) }).to_string(),
                ),
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: vec![
                (
                    "pk-alice".to_string(),
                    json!({
                        "id": "pk-alice",
                        "type": 1,
                        "name": fixtures.enc_v2("Alice Login"),
                        "favorite": false,
                        "collectionIds": [],
                        "login": {
                            "username": fixtures.enc_v2("alice"),
                            "uris": [{ "uri": fixtures.enc_v2("https://example.com") }],
                            "fido2Credentials": [{
                                "credentialId": cred1,
                                "keyType": "public-key",
                                "keyAlgorithm": "ECDSA",
                                "keyCurve": "P-256",
                                "keyValue": fixtures.enc_v2(&kv),
                                "rpId": "example.com",
                                "userHandle": "YWxpY2U",
                                "userName": fixtures.enc_v2("alice"),
                                "counter": 0,
                                "discoverable": true,
                                "creationDate": "2026-12-01T00:00:00.000Z"
                            }]
                        }
                    })
                    .to_string(),
                ),
                (
                    "pk-bob".to_string(),
                    json!({
                        "id": "pk-bob",
                        "type": 1,
                        "name": fixtures.enc_v2("Bob Login"),
                        "favorite": false,
                        "collectionIds": [],
                        "login": {
                            "username": fixtures.enc_v2("bob"),
                            "uris": [{ "uri": fixtures.enc_v2("https://example.com") }],
                            "fido2Credentials": [{
                                "credentialId": cred2,
                                "keyType": "public-key",
                                "keyAlgorithm": "ECDSA",
                                "keyCurve": "P-256",
                                "keyValue": fixtures.enc_v2(&kv),
                                "rpId": "example.com",
                                "userHandle": "Ym9i",
                                "userName": fixtures.enc_v2("bob"),
                                "counter": 0,
                                "discoverable": true,
                                "creationDate": "2026-12-10T00:00:00.000Z"
                            }]
                        }
                    })
                    .to_string(),
                ),
                (
                    "pk-bad".to_string(),
                    json!({
                        "id": "pk-bad",
                        "type": 1,
                        "name": base,
                        "favorite": false,
                        "collectionIds": [],
                        "fwSignatures": { "name": bad_sig },
                        "login": {
                            "username": fixtures.enc_v2("mallory"),
                            "uris": [{ "uri": fixtures.enc_v2("https://bad.example.net") }],
                            "fido2Credentials": [{
                                "credentialId": cred_bad,
                                "keyType": "public-key",
                                "keyAlgorithm": "ECDSA",
                                "keyCurve": "P-256",
                                "keyValue": fixtures.enc_v2(&kv),
                                "rpId": "bad.example.net",
                                "userHandle": "bWFsbG9yeQ",
                                "counter": 0,
                                "discoverable": true,
                                "creationDate": "2026-12-11T00:00:00.000Z"
                            }]
                        }
                    })
                    .to_string(),
                ),
            ],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .unwrap();

    let mut core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .unwrap();

    let all = core
        .list_matching_passkeys("example.com", "https://example.com", &[])
        .unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].credential_id, cred2);
    assert_eq!(all[1].credential_id, cred1);

    let filtered = core
        .list_matching_passkeys(
            "example.com",
            "https://example.com",
            &["nonexistent".to_string(), cred1.clone()],
        )
        .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].credential_id, cred1);

    // Assertion honors full allow_credential_ids list when credential_id is None.
    let assertion = core
        .passkey_get_assertion(PasskeyAssertionRequest {
            rp_id: "example.com".to_string(),
            challenge: b"allow-list-challenge".to_vec(),
            origin: "https://example.com".to_string(),
            credential_id: None,
            uv_verified: false,
            allow_credential_ids: vec!["other-cred".to_string(), cred1.clone()],
        })
        .unwrap();
    assert_eq!(assertion.credential_id, cred1);

    // Matching a tampered item fails closed with SignatureInvalid.
    assert_eq!(
        core.list_matching_passkeys("bad.example.net", "https://bad.example.net", &[])
            .unwrap_err(),
        CoreError::SignatureInvalid
    );
}

#[tokio::test]
async fn test_passkey_create_context_and_atomic_persist_new_and_attach() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let account_id = AccountId("acct-pk-persist".to_string());
    let ro_org_id = "org-ro-pk";
    let ro_col_id = "col-ro-pk";
    let existing_id = "existing-login-pk";
    let ro_id = "ro-login-pk";

    let sync_body = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2",
            "organizations": [{
                "id": ro_org_id,
                "name": "ReadOnly Org",
                "key": TEST_RSA_OAEP_SHA1_TYPE4
            }]
        },
        "ciphers": [
            {
                "id": existing_id,
                "type": 1,
                "name": fixtures.enc_v2("Example Existing"),
                "favorite": false,
                "collectionIds": [],
                "login": {
                    "username": fixtures.enc_v2("alice"),
                    "uris": [{ "uri": fixtures.enc_v2("https://example.com") }]
                }
            },
            {
                "id": ro_id,
                "type": 1,
                "name": fixtures.enc_v1_org("Example ReadOnly"),
                "organizationId": ro_org_id,
                "favorite": false,
                "collectionIds": [ro_col_id],
                "login": {
                    "username": fixtures.enc_v1_org("org-alice"),
                    "uris": [{ "uri": fixtures.enc_v1_org("https://example.com") }]
                }
            }
        ],
        "folders": [],
        "collections": [{
            "id": ro_col_id,
            "organizationId": ro_org_id,
            "name": fixtures.enc_v1_org("RO Collection"),
            "readOnly": true
        }],
        "organizations": [{
            "id": ro_org_id,
            "name": "ReadOnly Org",
            "key": TEST_RSA_OAEP_SHA1_TYPE4
        }]
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(move |req: &Request| {
            let mut body: Value = serde_json::from_slice(&req.body).unwrap();
            body["id"] = json!("new-pk-cipher-1");
            body["revisionDate"] = json!("2026-12-27T01:00:00.000Z");
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;

    let fail_put = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fail_put_clone = Arc::clone(&fail_put);
    Mock::given(method("PUT"))
        .and(path(format!("/api/ciphers/{existing_id}")))
        .respond_with(move |req: &Request| {
            if fail_put_clone.load(std::sync::atomic::Ordering::SeqCst) {
                return ResponseTemplate::new(500);
            }
            let mut body: Value = serde_json::from_slice(&req.body).unwrap();
            body["revisionDate"] = json!("2026-12-27T02:00:00.000Z");
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;

    let endpoints = ServerEndpoints::self_hosted(&server.uri(), None).unwrap();
    let store = VaultStore::open(Path::new(":memory:")).unwrap();
    let mut core = make_core(
        endpoints,
        store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    // Verify passkey_create_context marks existing writable and org item read_only.
    let ctx = core
        .passkey_create_context("example.com", "https://example.com", &[])
        .unwrap();
    assert!(ctx.online);
    assert!(!ctx.excluded_match);
    let existing_cand = ctx.candidates.iter().find(|c| c.id == existing_id).unwrap();
    assert!(existing_cand.writable);
    let ro_cand = ctx.candidates.iter().find(|c| c.id == ro_id).unwrap();
    assert!(!ro_cand.writable);
    assert_eq!(ro_cand.reason.as_deref(), Some("read_only"));

    // Create new Login item with persisted passkey.
    let req_new = PasskeyCreateRequest {
        rp_id: "example.com".to_string(),
        rp_name: "Example".to_string(),
        user_id: b"user-new".to_vec(),
        user_name: "new@example.com".to_string(),
        user_display_name: "New User".to_string(),
        challenge: b"chal-new".to_vec(),
        origin: "https://example.com".to_string(),
        cipher_id: None,
        uv_verified: true,
        exclude_credential_ids: vec![],
    };
    let (created_pk, created_item) = core
        .passkey_create_and_persist_new(req_new, Some("My Example Passkey".to_string()))
        .await
        .unwrap();
    assert_eq!(created_item.name, "My Example Passkey");
    if let VaultItemData::Login(login) = &created_item.data {
        assert_eq!(login.fido2_credentials.len(), 1);
        assert_eq!(
            login.fido2_credentials[0].credential_id,
            created_pk.credential.credential_id
        );
        assert!(
            uuid::Uuid::parse_str(&login.fido2_credentials[0].credential_id).is_ok(),
            "persisted passkey credentialId must be a 16-byte Bitwarden hyphenated UUID"
        );
    } else {
        panic!("expected Login item");
    }

    // exclude_credential_ids detects newly persisted passkey.
    let ctx_excl = core
        .passkey_create_context(
            "example.com",
            "https://example.com",
            std::slice::from_ref(&created_pk.credential_id),
        )
        .unwrap();
    assert!(ctx_excl.excluded_match);
    let excl_req = PasskeyCreateRequest {
        rp_id: "example.com".to_string(),
        rp_name: "Example".to_string(),
        user_id: b"user-dup".to_vec(),
        user_name: "dup".to_string(),
        user_display_name: "Dup".to_string(),
        challenge: b"chal-dup".to_vec(),
        origin: "https://example.com".to_string(),
        cipher_id: None,
        uv_verified: false,
        exclude_credential_ids: vec![created_pk.credential_id.clone()],
    };
    assert_eq!(
        core.check_passkey_create_preconditions(&excl_req)
            .unwrap_err(),
        CoreError::CredentialExcluded
    );

    // Failed attach must NOT mutate in-memory item.
    fail_put.store(true, std::sync::atomic::Ordering::SeqCst);
    let attach_req = PasskeyCreateRequest {
        rp_id: "example.com".to_string(),
        rp_name: "Example".to_string(),
        user_id: b"user-att".to_vec(),
        user_name: "alice".to_string(),
        user_display_name: "Alice".to_string(),
        challenge: b"chal-att".to_vec(),
        origin: "https://example.com".to_string(),
        cipher_id: Some(existing_id.to_string()),
        uv_verified: false,
        exclude_credential_ids: vec![],
    };
    assert!(core
        .passkey_create_and_attach(attach_req.clone(), existing_id)
        .await
        .is_err());
    if let VaultItemData::Login(login) = &core.get_item(existing_id).unwrap().data {
        assert!(
            login.fido2_credentials.is_empty(),
            "failed attach must not leave mutated credential in memory"
        );
    }

    // Successful attach persists cleanly.
    fail_put.store(false, std::sync::atomic::Ordering::SeqCst);
    let (attached_pk, attached_item) = core
        .passkey_create_and_attach(attach_req, existing_id)
        .await
        .unwrap();
    if let VaultItemData::Login(login) = &attached_item.data {
        assert_eq!(login.fido2_credentials.len(), 1);
        assert_eq!(
            login.fido2_credentials[0].credential_id,
            attached_pk.credential.credential_id
        );
        assert!(
            uuid::Uuid::parse_str(&login.fido2_credentials[0].credential_id).is_ok(),
            "attached passkey credentialId must be a 16-byte Bitwarden hyphenated UUID"
        );
    }

    // Offline mode rejects persistent create preconditions with NetworkRequired.
    core.lock();
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .unwrap();
    assert!(!core.is_online());
    let offline_ctx = core
        .passkey_create_context("example.com", "https://example.com", &[])
        .unwrap();
    assert!(!offline_ctx.online);
    assert_eq!(
        core.check_passkey_create_persist_preconditions(
            &PasskeyCreateRequest {
                rp_id: "example.com".to_string(),
                rp_name: "Example".to_string(),
                user_id: b"u".to_vec(),
                user_name: "a".to_string(),
                user_display_name: "A".to_string(),
                challenge: b"c".to_vec(),
                origin: "https://example.com".to_string(),
                cipher_id: None,
                uv_verified: false,
                exclude_credential_ids: vec![],
            },
            None,
        )
        .unwrap_err(),
        CoreError::NetworkRequired
    );
}

#[test]
fn test_verify_master_password_for_passkey_uv() {
    let fixtures = V2TestFixtures::new();
    let account_id = AccountId("acct-verify-mp".to_string());
    let mut store = VaultStore::open(Path::new(":memory:")).unwrap();
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: account_id.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: Some(fixtures.enc_private_key.clone()),
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: vec![],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .unwrap();

    let mut core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    assert_eq!(
        core.verify_master_password(TEST_PASSWORD).unwrap_err(),
        CoreError::Locked
    );
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .unwrap();
    assert_eq!(core.verify_master_password(TEST_PASSWORD), Ok(()));
    assert!(matches!(
        core.verify_master_password("wrong-password"),
        Err(CoreError::Crypto(_))
    ));
}

#[tokio::test]
async fn test_idle_auto_lock_guards_record_use_set_timeout_sync_and_reconnect() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let account_id = AccountId("acct-idle-guards".to_string());
    let sync_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sync_calls_clone = Arc::clone(&sync_calls);

    let clock = Arc::new(MockClock::new(1_700_000_000));
    let clock_in_mock = Arc::clone(&clock);
    let advance_during_sync = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let advance_flag = Arc::clone(&advance_during_sync);

    let sync_body = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [{
            "id": "c-idle-1",
            "type": 2,
            "name": fixtures.enc_v2("Idle Note"),
            "favorite": false,
            "collectionIds": [],
            "secureNote": { "type": 0 }
        }],
        "folders": [],
        "collections": [],
        "organizations": []
    });
    let sync_body_clone = sync_body.clone();

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-idle",
            "refresh_token": "ref-idle",
            "expires_in": 3600,
            "Key": fixtures.enc_user_key,
            "PrivateKey": fixtures.enc_private_key,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(move |_req: &Request| {
            sync_calls_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if advance_flag.load(std::sync::atomic::Ordering::SeqCst) {
                clock_in_mock.advance_both(Duration::from_secs(600));
            }
            ResponseTemplate::new(200).set_body_json(sync_body_clone.clone())
        })
        .mount(&server)
        .await;

    let secrets = Arc::new(InMemorySecretStore::new());
    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::clone(&secrets) as Arc<dyn SecretStore>,
        Arc::clone(&clock),
        60,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();
    let calls_after_login = sync_calls.load(std::sync::atomic::Ordering::SeqCst);

    // 1. record_item_use after idle expiry must lock and return Locked.
    clock.advance_both(Duration::from_secs(61));
    assert_eq!(
        core.record_item_use("c-idle-1", None),
        Err(CoreError::Locked)
    );
    assert!(!core.is_unlocked());

    // 2. set_idle_timeout_secs(0) after idle expiry must lock instead of reviving the session.
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .unwrap();
    assert!(core.is_unlocked());
    clock.advance_both(Duration::from_secs(61));
    core.set_idle_timeout_secs(0);
    assert!(
        !core.is_unlocked(),
        "set_idle_timeout_secs must check_idle_timeout before updating timeout"
    );
    core.set_idle_timeout_secs(60);

    // 3. sync() after idle expiry must lock without issuing HTTP requests.
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .unwrap();
    clock.advance_both(Duration::from_secs(61));
    assert_eq!(core.sync().await, Err(CoreError::Locked));
    assert!(!core.is_unlocked());
    assert_eq!(
        sync_calls.load(std::sync::atomic::Ordering::SeqCst),
        calls_after_login
    );

    // 4. try_reconnect_online() before await when already expired locks and returns false.
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .unwrap();
    clock.advance_both(Duration::from_secs(61));
    assert!(!core.try_reconnect_online().await);
    assert!(!core.is_unlocked());
    assert_eq!(
        sync_calls.load(std::sync::atomic::Ordering::SeqCst),
        calls_after_login
    );

    // 5. try_reconnect_online() expiring DURING the async network await locks and returns false.
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .unwrap();
    advance_during_sync.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(!core.try_reconnect_online().await);
    assert!(
        !core.is_unlocked(),
        "try_reconnect_online must lock when idle timeout expires during async await"
    );
}

#[tokio::test]
async fn test_org_collection_guard_rejects_empty_and_cross_org_collections() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let org_a = "org-a";
    let org_b = "org-b";
    let org_b_key = OrgKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_org_b_key = wrap_org_key_v2(&fixtures.user_key, &org_b_key, None).unwrap();

    let sync_body = json!({
        "profile": {
            "id": "acct-col-guard",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [{
            "id": "personal-1",
            "type": 2,
            "name": fixtures.enc_v2("Personal Note"),
            "favorite": false,
            "collectionIds": [],
            "secureNote": { "type": 0 }
        }],
        "folders": [],
        "collections": [
            {
                "id": "col-a-rw",
                "organizationId": org_a,
                "name": fixtures.enc_v1_org("Org A RW"),
                "readOnly": false
            },
            {
                "id": "col-b-rw",
                "organizationId": org_b,
                "name": fixtures.engine.encrypt_for_container(
                    b"Org B RW",
                    &EncryptContext {
                        container_profile: EncryptionProfile::V2,
                        container_key: ContainerKey::Org(&org_b_key),
                        existing_item_profile: None,
                        cipher_key: None,
                        signing_key: None,
                        allow_explicit_org_v1_downgrade: false,
                    }
                ).unwrap().0,
                "readOnly": false
            }
        ],
        "organizations": [
            { "id": org_a, "name": "Org A", "key": TEST_RSA_OAEP_SHA1_TYPE4 },
            { "id": org_b, "name": "Org B", "key": enc_org_b_key.0 }
        ]
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let write_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let write_calls_clone = Arc::clone(&write_calls);
    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(move |_req: &Request| {
            write_calls_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(json!({}))
        })
        .mount(&server)
        .await;
    let org_create_calls = Arc::clone(&write_calls);
    Mock::given(method("POST"))
        .and(path("/api/ciphers/create"))
        .respond_with(move |_req: &Request| {
            org_create_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(json!({}))
        })
        .mount(&server)
        .await;
    let put_calls = Arc::clone(&write_calls);
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/personal-1"))
        .respond_with(move |_req: &Request| {
            put_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(json!({}))
        })
        .mount(&server)
        .await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    // Empty collection_ids for an org item must be rejected fail-closed before HTTP.
    let err_empty_create = core
        .create_item(NewVaultItem {
            name: "No Collection".to_string(),
            notes: None,
            folder_id: None,
            organization_id: Some(org_b.to_string()),
            collection_ids: vec![],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemData::SecureNote(SecureNoteData { note_type: 0 }),
        })
        .await
        .unwrap_err();
    assert_eq!(err_empty_create, CoreError::ReadOnlyCollection);

    let err_empty_move = core
        .move_item_to_org("personal-1", org_b, vec![], false)
        .await
        .unwrap_err();
    assert_eq!(err_empty_move, CoreError::ReadOnlyCollection);

    // Writable collection belonging to Org A must be rejected when targeting Org B.
    let err_cross_org_create = core
        .create_item(NewVaultItem {
            name: "Cross Org".to_string(),
            notes: None,
            folder_id: None,
            organization_id: Some(org_b.to_string()),
            collection_ids: vec!["col-a-rw".to_string()],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemData::SecureNote(SecureNoteData { note_type: 0 }),
        })
        .await
        .unwrap_err();
    assert_eq!(err_cross_org_create, CoreError::ReadOnlyCollection);

    let err_cross_org_move = core
        .move_item_to_org("personal-1", org_b, vec!["col-a-rw".to_string()], false)
        .await
        .unwrap_err();
    assert_eq!(err_cross_org_move, CoreError::ReadOnlyCollection);

    assert_eq!(
        write_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "fail-closed collection guard must block before any HTTP request"
    );
}

#[test]
fn test_passkey_bitwarden_interop_uuid_b64_padding_spki_and_excluded() {
    use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    let fixtures = V2TestFixtures::new();
    let account_id = AccountId("acct-pk-interop".to_string());
    let mut store = VaultStore::open(Path::new(":memory:")).unwrap();

    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .unwrap();
    // Padded base64url userHandle + standard/url-safe keyValue (as Bitwarden clients may emit).
    let kv_padded = URL_SAFE.encode(pkcs8.as_ref());
    let uh_padded = URL_SAFE.encode(b"alice-handle-1");
    assert!(uh_padded.ends_with('='));

    let uuid_bytes: [u8; 16] = [
        0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4, 0xa7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00,
        0x00,
    ];
    let uuid_str = "550e8400-e29b-41d4-a716-446655440000";
    let uuid_b64url = URL_SAFE_NO_PAD.encode(uuid_bytes);
    let uuid_b64url_padded = URL_SAFE.encode(uuid_bytes);

    let long_raw = vec![0xABu8; 32];
    let long_b64url = URL_SAFE_NO_PAD.encode(&long_raw);
    let long_bw_prefixed = format!("b64.{long_b64url}");

    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: account_id.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: Some(fixtures.enc_private_key.clone()),
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: vec![
                (
                    "pk-uuid".to_string(),
                    json!({
                        "id": "pk-uuid",
                        "type": 1,
                        "name": fixtures.enc_v2("UUID Passkey"),
                        "login": {
                            "fido2Credentials": [{
                                "credentialId": uuid_str,
                                "keyType": "public-key",
                                "keyAlgorithm": "ECDSA",
                                "keyCurve": "P-256",
                                "keyValue": fixtures.enc_v2(&kv_padded),
                                "rpId": "uuid.example.com",
                                "userHandle": uh_padded,
                                "counter": 0,
                                "discoverable": true,
                                "creationDate": "2026-12-01T00:00:00.000Z"
                            }]
                        }
                    })
                    .to_string(),
                ),
                (
                    "pk-b64".to_string(),
                    json!({
                        "id": "pk-b64",
                        "type": 1,
                        "name": fixtures.enc_v2("B64 Passkey"),
                        "login": {
                            "fido2Credentials": [{
                                "credentialId": long_bw_prefixed,
                                "keyType": "public-key",
                                "keyAlgorithm": "ECDSA",
                                "keyCurve": "P-256",
                                "keyValue": fixtures.enc_v2(&kv_padded),
                                "rpId": "b64.example.com",
                                "userHandle": uh_padded,
                                "counter": 0,
                                "discoverable": true,
                                "creationDate": "2026-12-02T00:00:00.000Z"
                            }]
                        }
                    })
                    .to_string(),
                ),
            ],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .unwrap();

    let mut core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .unwrap();

    // 1. UUID-stored credential matches padded/unpadded base64url in allow_credential_ids & credential_id,
    //    and returns unpadded base64url raw bytes in PasskeyAssertionResponse.credential_id.
    let listed_uuid = core
        .list_matching_passkeys(
            "uuid.example.com",
            "https://uuid.example.com",
            std::slice::from_ref(&uuid_b64url_padded),
        )
        .unwrap();
    assert_eq!(listed_uuid.len(), 1);
    assert_eq!(listed_uuid[0].credential_id, uuid_b64url);

    let assertion_uuid = core
        .passkey_get_assertion(PasskeyAssertionRequest {
            rp_id: "uuid.example.com".to_string(),
            challenge: b"chal-uuid".to_vec(),
            origin: "https://uuid.example.com".to_string(),
            credential_id: Some(uuid_b64url.clone()),
            uv_verified: true,
            allow_credential_ids: vec![],
        })
        .expect("assert uuid passkey with padded keyValue/userHandle");
    assert_eq!(assertion_uuid.credential_id, uuid_b64url);
    assert_eq!(assertion_uuid.user_handle, b"alice-handle-1".to_vec());

    // 2. b64.<b64url>-stored credential matches raw base64url in allow_credential_ids.
    let assertion_b64 = core
        .passkey_get_assertion(PasskeyAssertionRequest {
            rp_id: "b64.example.com".to_string(),
            challenge: b"chal-b64".to_vec(),
            origin: "https://b64.example.com".to_string(),
            credential_id: None,
            uv_verified: false,
            allow_credential_ids: vec![long_b64url.clone()],
        })
        .expect("assert b64-prefixed passkey");
    assert_eq!(assertion_b64.credential_id, long_b64url);

    // 3. passkey_create enforces validate_rp_and_origin AND has_excluded_passkey directly!
    let excluded_err = core
        .passkey_create(PasskeyCreateRequest {
            rp_id: "uuid.example.com".to_string(),
            rp_name: "UUID".to_string(),
            user_id: b"u1".to_vec(),
            user_name: "u1".to_string(),
            user_display_name: "U1".to_string(),
            challenge: b"c1".to_vec(),
            origin: "https://uuid.example.com".to_string(),
            cipher_id: None,
            uv_verified: false,
            exclude_credential_ids: vec![uuid_b64url.clone()],
        })
        .unwrap_err();
    assert_eq!(excluded_err, CoreError::CredentialExcluded);

    let bad_origin_err = core
        .passkey_create(PasskeyCreateRequest {
            rp_id: "uuid.example.com".to_string(),
            rp_name: "UUID".to_string(),
            user_id: b"u1".to_vec(),
            user_name: "u1".to_string(),
            user_display_name: "U1".to_string(),
            challenge: b"c1".to_vec(),
            origin: "https://evil.test".to_string(),
            cipher_id: None,
            uv_verified: false,
            exclude_credential_ids: vec![],
        })
        .unwrap_err();
    assert!(matches!(bad_origin_err, CoreError::InvalidInput(_)));

    // 4. Fresh create_passkey emits 16-byte hyphenated UUID in credential.credential_id,
    //    base64url(16 bytes) in response.credential_id, and 91-byte P-256 SPKI DER in public_key_spki.
    let created = core
        .passkey_create(PasskeyCreateRequest {
            rp_id: "fresh.example.com".to_string(),
            rp_name: "Fresh".to_string(),
            user_id: b"u-fresh".to_vec(),
            user_name: "fresh".to_string(),
            user_display_name: "Fresh".to_string(),
            challenge: b"chal-fresh".to_vec(),
            origin: "https://fresh.example.com".to_string(),
            cipher_id: None,
            uv_verified: true,
            exclude_credential_ids: vec![],
        })
        .unwrap();
    let parsed_uuid = uuid::Uuid::parse_str(&created.credential.credential_id)
        .expect("stored credential_id must be a valid 16-byte hyphenated UUID");
    assert_eq!(
        created.credential_id,
        URL_SAFE_NO_PAD.encode(parsed_uuid.as_bytes())
    );
    let spki_b64 = created
        .public_key_spki
        .as_deref()
        .expect("public_key_spki must be populated");
    let spki_der = URL_SAFE_NO_PAD.decode(spki_b64).expect("valid b64url SPKI");
    assert_eq!(spki_der.len(), 91);
    assert_eq!(&spki_der[26..], created.public_key_sec1.as_slice());
}

#[tokio::test]
async fn test_cross_profile_move_item_to_org_preserves_attachment_decryption() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let org_v1 = "org-v1-att";
    let col_v1 = "col-v1-att";
    let cipher_id = "cipher-v2-with-v2-att";
    let att_id = "att-v2-1";
    let att_plaintext = b"cross-profile v2 attachment bytes";

    let ck = fixtures
        .engine
        .generate_cipher_key(&EncryptionProfile::V2)
        .unwrap();
    let enc_ck = fixtures
        .engine
        .encrypt_for_container(
            ck.as_bytes(),
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&fixtures.user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap()
        .0;
    let att_key = fixtures
        .engine
        .generate_cipher_key(&EncryptionProfile::V2)
        .unwrap();
    let att_ciphertext = fixtures
        .engine
        .encrypt_attachment_auto(
            att_plaintext,
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&fixtures.user_key),
                existing_item_profile: Some(EncryptionProfile::V2),
                cipher_key: Some(&att_key),
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap();
    let field_ctx = EncryptContext {
        container_profile: EncryptionProfile::V2,
        container_key: ContainerKey::User(&fixtures.user_key),
        existing_item_profile: None,
        cipher_key: Some(&ck),
        signing_key: None,
        allow_explicit_org_v1_downgrade: false,
    };
    let enc_name = fixtures
        .engine
        .encrypt_for_container(b"V2 Doc", &field_ctx)
        .unwrap()
        .0;
    let enc_att_name = fixtures
        .engine
        .encrypt_for_container(b"doc.bin", &field_ctx)
        .unwrap()
        .0;
    let enc_att_key = fixtures
        .engine
        .encrypt_for_container(att_key.as_bytes(), &field_ctx)
        .unwrap()
        .0;

    let sync_body = json!({
        "profile": {
            "id": "acct-cross-att",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [{
            "id": cipher_id,
            "type": 2,
            "key": enc_ck,
            "name": enc_name,
            "favorite": false,
            "collectionIds": [],
            "secureNote": { "type": 0 },
            "attachments": [{
                "id": att_id,
                "fileName": enc_att_name,
                "key": enc_att_key,
                "size": att_ciphertext.len()
            }]
        }],
        "folders": [],
        "collections": [{
            "id": col_v1,
            "organizationId": org_v1,
            "name": fixtures.enc_v1_org("V1 Org RW"),
            "readOnly": false
        }],
        "organizations": [{
            "id": org_v1,
            "name": "V1 Org",
            "key": TEST_RSA_OAEP_SHA1_TYPE4
        }]
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    Mock::given(method("PUT"))
        .and(path(format!("/api/ciphers/{cipher_id}")))
        .respond_with(|req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;
    let download_url = format!("{}/attachments-blob/{att_id}", server.uri());
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/ciphers/{cipher_id}/attachment/{att_id}"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "url": download_url
        })))
        .mount(&server)
        .await;
    let att_ct_clone = att_ciphertext.clone();
    Mock::given(method("GET"))
        .and(path(format!("/attachments-blob/{att_id}")))
        .respond_with(move |_req: &Request| {
            ResponseTemplate::new(200).set_body_bytes(att_ct_clone.clone())
        })
        .mount(&server)
        .await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    // Move V2 item with V2 attachment into a V1 org (att.key is re-wrapped as `2.` V1 EncString,
    // while the inner attachment key and encrypted attachment bytes remain V2 COSE `0x07`).
    let moved = core
        .move_item_to_org(cipher_id, org_v1, vec![col_v1.to_string()], true)
        .await
        .expect("move V2 item with V2 attachment to V1 org");
    assert_eq!(moved.attachments.len(), 1);
    assert!(moved.attachments[0]
        .key
        .as_deref()
        .unwrap()
        .starts_with("2."));
    assert_eq!(
        moved.attachments[0].profile,
        EncryptionProfile::V2,
        "AttachmentMeta.profile must classify decrypted attachment key, not outer EncString prefix"
    );

    let downloaded = core
        .download_attachment(cipher_id, att_id)
        .await
        .expect("download_attachment must decrypt V2 blob after V2->V1 org move");
    assert_eq!(downloaded.as_slice(), att_plaintext);
}

#[tokio::test]
async fn test_malformed_token_kdf_fallback_and_login_api_key_prelogin() {
    let server = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let argon2_kdf = KdfConfig::Argon2id {
        iterations: 2,
        memory_mb: 16,
        parallelism: 1,
    };
    let mk = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &argon2_kdf)
        .unwrap();
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let wrapped = wrap_user_key_v2(&mk, &user_key, None).unwrap();
    let account_id = AccountId("acct-kdf-api-key".to_string());

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 1,
            "kdfIterations": 2,
            "kdfMemory": 16,
            "kdfParallelism": 1
        })))
        .mount(&server)
        .await;
    // Token response returns malformed/incomplete KDF metadata (KdfIterations = 0 on password,
    // omitted on api_key).
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-kdf",
            "refresh_token": "ref-kdf",
            "expires_in": 3600,
            "Key": wrapped.0,
            "Kdf": 0,
            "KdfIterations": 0,
            "UserDecryptionOptions": { "hasMasterPassword": true }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": account_id.0,
                "email": TEST_EMAIL,
                "key": wrapped.0,
                "encryptionProfileHint": "v2"
            },
            "ciphers": [],
            "folders": [],
            "collections": [],
            "organizations": []
        })))
        .mount(&server)
        .await;

    // 1. login_password must reject malformed tokens.kdf_json and fall back to prelogin Argon2id.
    let mut pw_core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    pw_core
        .login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .expect("login_password succeeds");
    pw_core.lock();
    pw_core
        .unlock_with_password(&account_id, TEST_PASSWORD)
        .expect("offline unlock must succeed with prelogin Argon2id KDF");

    // 2. login_api_key must call prelogin(&email) when token KDF params are absent/invalid,
    //    so Argon2id offline unlock succeeds instead of falling back to hardcoded PBKDF2.
    let mut api_core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    let logged_id = api_core
        .login_api_key("user.client", "client-secret")
        .await
        .expect("login_api_key succeeds with prelogin fallback");
    assert_eq!(logged_id, account_id);
    api_core
        .unlock_with_password(&account_id, TEST_PASSWORD)
        .expect("unlock after login_api_key must use Argon2id params from prelogin");
}

#[tokio::test]
async fn test_refresh_on_401_sync_and_crud_persists_rotated_tokens_and_checks_idle() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let account_id = AccountId("acct-refresh-401".to_string());

    let sync_body = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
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
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(|req: &Request| {
            let body = String::from_utf8_lossy(&req.body);
            if body.contains("grant_type=refresh_token") && body.contains("refresh_token=rt-1") {
                ResponseTemplate::new(200).set_body_json(json!({
                    "access_token": "at-2",
                    "refresh_token": "rt-2",
                    "expires_in": 3600
                }))
            } else if body.contains("grant_type=refresh_token")
                && body.contains("refresh_token=rt-2")
            {
                ResponseTemplate::new(200).set_body_json(json!({
                    "access_token": "at-3",
                    "refresh_token": "rt-3",
                    "expires_in": 3600
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "access_token": "at-1",
                    "refresh_token": "rt-1",
                    "expires_in": 3600,
                    "Kdf": 0,
                    "KdfIterations": TEST_KDF_ITERATIONS
                }))
            }
        })
        .mount(&server)
        .await;

    let sync_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sync_count_clone = Arc::clone(&sync_count);
    let sync_body_clone = sync_body.clone();
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(move |req: &Request| {
            let n = sync_count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let auth = req
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if n == 0 || auth == "Bearer at-2" {
                ResponseTemplate::new(200).set_body_json(sync_body_clone.clone())
            } else {
                ResponseTemplate::new(401)
            }
        })
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(|req: &Request| {
            let auth = req
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth == "Bearer at-3" {
                let mut body: Value = serde_json::from_slice(&req.body).unwrap();
                body["id"] = json!("created-after-401");
                ResponseTemplate::new(200).set_body_json(body)
            } else {
                ResponseTemplate::new(401)
            }
        })
        .mount(&server)
        .await;

    let secrets = Arc::new(InMemorySecretStore::new());
    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::clone(&secrets) as Arc<dyn SecretStore>,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    // 1. sync() gets 401 on at-1, refreshes rt-1 -> (at-2, rt-2), persists to SecretStore, retries.
    core.sync()
        .await
        .expect("sync should succeed after 401 refresh");
    assert_eq!(
        secrets
            .get_secret(&account_id, "access_token")
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(b"at-2".as_slice())
    );
    assert_eq!(
        secrets
            .get_secret(&account_id, "refresh_token")
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(b"rt-2".as_slice())
    );

    // 2. create_item() gets 401 on at-2, refreshes rt-2 -> (at-3, rt-3), persists to SecretStore, retries.
    let created = core
        .create_item(NewVaultItem {
            name: "Refreshed Item".to_string(),
            notes: None,
            folder_id: None,
            organization_id: None,
            collection_ids: vec![],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemData::SecureNote(SecureNoteData { note_type: 0 }),
        })
        .await
        .expect("create_item should succeed after 401 refresh");
    assert_eq!(created.id, "created-after-401");
    assert_eq!(
        secrets
            .get_secret(&account_id, "access_token")
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(b"at-3".as_slice())
    );
    assert_eq!(
        secrets
            .get_secret(&account_id, "refresh_token")
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(b"rt-3".as_slice())
    );
}

#[tokio::test]
async fn test_move_item_to_org_reencrypts_password_history_and_fails_closed() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let org_id = "org-pwhist";
    let col_id = "col-pwhist";
    let org_key = OrgKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_org_key = wrap_org_key_v2(&fixtures.user_key, &org_key, None).unwrap();

    let old_ck = fixtures
        .engine
        .generate_cipher_key(&EncryptionProfile::V2)
        .unwrap();
    let enc_old_ck = fixtures
        .engine
        .encrypt_for_container(
            old_ck.as_bytes(),
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&fixtures.user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap()
        .0;
    let old_field_ctx = EncryptContext {
        container_profile: EncryptionProfile::V2,
        container_key: ContainerKey::User(&fixtures.user_key),
        existing_item_profile: None,
        cipher_key: Some(&old_ck),
        signing_key: None,
        allow_explicit_org_v1_downgrade: false,
    };
    let enc_name = fixtures
        .engine
        .encrypt_for_container(b"Login With History", &old_field_ctx)
        .unwrap()
        .0;
    let enc_hist_pw = fixtures
        .engine
        .encrypt_for_container(b"old-secret-pw-99", &old_field_ctx)
        .unwrap()
        .0;

    let sync_body = json!({
        "profile": {
            "id": "acct-pwhist",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [
            {
                "id": "c-pwhist-good",
                "type": 1,
                "key": enc_old_ck,
                "name": enc_name,
                "favorite": false,
                "collectionIds": [],
                "login": {},
                "passwordHistory": [{
                    "password": enc_hist_pw,
                    "lastUsedDate": "2026-10-01T00:00:00.000Z"
                }]
            },
            {
                "id": "c-pwhist-corrupt",
                "type": 1,
                "key": enc_old_ck,
                "name": enc_name,
                "favorite": false,
                "collectionIds": [],
                "login": {},
                "passwordHistory": [{
                    "password": "7.not-valid-cose-ciphertext",
                    "lastUsedDate": "2026-10-01T00:00:00.000Z"
                }]
            }
        ],
        "folders": [],
        "collections": [{
            "id": col_id,
            "organizationId": org_id,
            "name": fixtures.engine.encrypt_for_container(
                b"History Org Col",
                &EncryptContext {
                    container_profile: EncryptionProfile::V2,
                    container_key: ContainerKey::Org(&org_key),
                    existing_item_profile: None,
                    cipher_key: None,
                    signing_key: None,
                    allow_explicit_org_v1_downgrade: false,
                }
            ).unwrap().0,
            "readOnly": false
        }],
        "organizations": [{
            "id": org_id,
            "name": "History Org",
            "key": enc_org_key.0
        }]
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let captured_put = Arc::new(Mutex::new(None::<Value>));
    let captured_put_clone = Arc::clone(&captured_put);
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/c-pwhist-good"))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            *captured_put_clone.lock().unwrap() = Some(body.clone());
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    // 1. Corrupt passwordHistory entry must fail closed before issuing PUT.
    assert!(core
        .move_item_to_org("c-pwhist-corrupt", org_id, vec![col_id.to_string()], false)
        .await
        .is_err());

    // 2. Valid passwordHistory password must be re-encrypted under the new rotated org cipher key.
    core.move_item_to_org("c-pwhist-good", org_id, vec![col_id.to_string()], false)
        .await
        .expect("move with valid passwordHistory succeeds");

    let put_body = captured_put.lock().unwrap().clone().expect("PUT captured");
    let new_enc_ck = put_body["key"].as_str().unwrap();
    let (new_ck, _) = fixtures
        .engine
        .unwrap_cipher_key(
            &EncryptedBlob(new_enc_ck.to_string()),
            &fw_crypto::DecryptContext {
                container_key: ContainerKey::Org(&org_key),
                cipher_key: None,
                verifying_key: None,
                require_signature_if_present: false,
            },
        )
        .expect("unwrap new org cipher key");
    let reenc_pw = put_body["passwordHistory"][0]["password"].as_str().unwrap();
    assert_ne!(reenc_pw, enc_hist_pw);
    let dec_pw = fixtures
        .engine
        .decrypt_auto(
            &EncryptedBlob(reenc_pw.to_string()),
            &fw_crypto::DecryptContext {
                container_key: ContainerKey::Org(&org_key),
                cipher_key: Some(&new_ck),
                verifying_key: None,
                require_signature_if_present: false,
            },
        )
        .expect("re-encrypted passwordHistory password must decrypt under new org cipher key");
    assert_eq!(dec_pw.plaintext.as_slice(), b"old-secret-pw-99");
}

#[test]
fn test_export_vault_excludes_org_and_hide_passwords_items() {
    let fixtures = V2TestFixtures::new();
    let account_id = AccountId("acct-export-filter".to_string());
    let org_id = "org-exp";
    let mut store = VaultStore::open(Path::new(":memory:")).unwrap();

    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: account_id.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: Some(fixtures.enc_private_key.clone()),
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            organizations: vec![(
                org_id.to_string(),
                json!({ "id": org_id, "name": "Acme", "key": TEST_RSA_OAEP_SHA1_TYPE4 })
                    .to_string(),
            )],
            collections: vec![
                (
                    "col-normal".to_string(),
                    json!({
                        "id": "col-normal",
                        "organizationId": org_id,
                        "name": fixtures.enc_v1_org("Normal"),
                        "readOnly": false,
                        "hidePasswords": false
                    })
                    .to_string(),
                ),
                (
                    "col-hidden".to_string(),
                    json!({
                        "id": "col-hidden",
                        "organizationId": org_id,
                        "name": fixtures.enc_v1_org("Hidden"),
                        "readOnly": false,
                        "hidePasswords": true
                    })
                    .to_string(),
                ),
            ],
            folders: vec![],
            ciphers: vec![
                (
                    "personal-active".to_string(),
                    json!({
                        "id": "personal-active",
                        "type": 1,
                        "name": fixtures.enc_v2("My Personal Item"),
                        "login": { "password": fixtures.enc_v2("personal-secret") }
                    })
                    .to_string(),
                ),
                (
                    "personal-trashed".to_string(),
                    json!({
                        "id": "personal-trashed",
                        "type": 1,
                        "deletedDate": "2026-12-01T00:00:00.000Z",
                        "name": fixtures.enc_v2("Trashed Item"),
                        "login": { "password": fixtures.enc_v2("trashed-secret") }
                    })
                    .to_string(),
                ),
                (
                    "org-normal-item".to_string(),
                    json!({
                        "id": "org-normal-item",
                        "type": 1,
                        "organizationId": org_id,
                        "collectionIds": ["col-normal"],
                        "name": fixtures.enc_v1_org("Org Normal Item"),
                        "login": { "password": fixtures.enc_v1_org("org-normal-secret") }
                    })
                    .to_string(),
                ),
                (
                    "org-hidden-item".to_string(),
                    json!({
                        "id": "org-hidden-item",
                        "type": 1,
                        "organizationId": org_id,
                        "collectionIds": ["col-hidden"],
                        "name": fixtures.enc_v1_org("Org Hidden Item"),
                        "login": { "password": fixtures.enc_v1_org("org-hidden-secret") }
                    })
                    .to_string(),
                ),
                (
                    "personal-in-hidden-col".to_string(),
                    json!({
                        "id": "personal-in-hidden-col",
                        "type": 1,
                        "collectionIds": ["col-hidden"],
                        "name": fixtures.enc_v2("Personal Hidden Col"),
                        "login": { "password": fixtures.enc_v2("hidden-col-secret") }
                    })
                    .to_string(),
                ),
            ],
        })
        .unwrap();

    let mut core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .unwrap();

    let json_out = core
        .export_vault(TEST_PASSWORD, ExportFormat::Json, None)
        .unwrap();
    let parsed: Value = serde_json::from_str(json_out.as_str()).unwrap();
    let items = parsed["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], json!("personal-active"));
    assert!(!json_out.contains("org-normal-secret"));
    assert!(!json_out.contains("org-hidden-secret"));
    assert!(!json_out.contains("hidden-col-secret"));
    assert!(!json_out.contains("trashed-secret"));
}

#[tokio::test]
async fn test_live_sync_rejects_v2_to_v1_downgrade_and_refreshes_private_and_verifying_keys() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let (sk, vk) = generate_signing_keypair();
    let account_id = AccountId("acct-live-sync".to_string());

    // Initial login sync has NO privateKey and NO verifyingKey yet.
    let initial_sync = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [{
            "id": "c-initial",
            "type": 2,
            "name": fixtures.enc_v2("Initial Note"),
            "secureNote": { "type": 0 }
        }],
        "folders": [],
        "collections": [],
        "organizations": []
    });

    // Second sync attempts a V2 -> V1 profile-hint downgrade!
    let downgrade_sync = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "encryptionProfileHint": "v1"
        },
        "ciphers": [],
        "folders": [],
        "collections": [],
        "organizations": []
    });

    // Third sync delivers newly provisioned encrypted privateKey + verifyingKey + signed note + RSA org!
    let signed_name = fixtures.enc_v2_signed("Verified After Sync", Some(&sk));
    let (signed_ct, signed_sig) = signed_name.split_once('|').unwrap();
    let refreshed_sync = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2",
            "userDecryptionOptions": { "verifyingKey": STANDARD.encode(vk.as_bytes()) }
        },
        "ciphers": [
            {
                "id": "c-signed",
                "type": 2,
                "name": signed_ct,
                "fwSignatures": { "name": signed_sig },
                "secureNote": { "type": 0 }
            },
            {
                "id": "c-org-rsa",
                "type": 2,
                "organizationId": "org-rsa-new",
                "collectionIds": ["col-rsa-new"],
                "name": fixtures.enc_v1_org("New Org Note"),
                "secureNote": { "type": 0 }
            }
        ],
        "folders": [],
        "collections": [{
            "id": "col-rsa-new",
            "organizationId": "org-rsa-new",
            "name": fixtures.enc_v1_org("New Org Col"),
            "readOnly": false
        }],
        "organizations": [{
            "id": "org-rsa-new",
            "name": "New RSA Org",
            "key": TEST_RSA_OAEP_SHA1_TYPE4
        }]
    });

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-live",
            "refresh_token": "ref-live",
            "expires_in": 3600,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;

    let step = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let step_clone = Arc::clone(&step);
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(move |_req: &Request| {
            let s = step_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let body = match s {
                0 => initial_sync.clone(),
                1 => downgrade_sync.clone(),
                _ => refreshed_sync.clone(),
            };
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;

    let temp_db =
        std::env::temp_dir().join(format!("fw-core-live-sync-{}.db", uuid::Uuid::new_v4()));
    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(&temp_db).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();
    assert_eq!(core.get_item("c-initial").unwrap().name, "Initial Note");

    // 1. Live sync attempting V2->V1 downgrade must fail closed without touching SQLite or session.
    assert_eq!(
        core.sync().await,
        Err(CoreError::Crypto(CryptoError::DowngradeBlocked))
    );
    assert_eq!(core.get_item("c-initial").unwrap().name, "Initial Note");
    let check_store = VaultStore::open(&temp_db).unwrap();
    assert_eq!(
        check_store
            .get_account_profile(&account_id)
            .unwrap()
            .unwrap()
            .encryption_profile_hint,
        "v2"
    );
    drop(check_store);

    // 2. Live sync delivering new privateKey + verifyingKey decrypts both signed personal cipher
    //    (Verified) and new RSA org cipher immediately!
    core.sync()
        .await
        .expect("live sync with refreshed private_key and verifying_key must succeed");
    let signed_item = core.get_item("c-signed").unwrap();
    assert_eq!(signed_item.name, "Verified After Sync");
    assert_eq!(signed_item.signature, SignatureStatus::Verified);
    let org_item = core.get_item("c-org-rsa").unwrap();
    assert_eq!(org_item.name, "New Org Note");

    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_cipher_write_validation_does_not_poison_sqlite_on_corrupt_response() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let account_id = AccountId("acct-write-val".to_string());

    let sync_body = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [{
            "id": "c-existing",
            "type": 2,
            "name": fixtures.enc_v2("Good Note"),
            "favorite": false,
            "collectionIds": [],
            "secureNote": { "type": 0 }
        }],
        "folders": [],
        "collections": [],
        "organizations": []
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    // Server returns corrupt ciphertext on POST /api/ciphers and PUT /api/ciphers/c-existing.
    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "c-corrupt",
            "type": 2,
            "name": "7.corrupt-unparseable-cose",
            "secureNote": { "type": 0 }
        })))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/c-existing"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "c-existing",
            "type": 2,
            "name": "7.corrupt-unparseable-cose",
            "secureNote": { "type": 0 }
        })))
        .mount(&server)
        .await;

    let temp_db =
        std::env::temp_dir().join(format!("fw-core-write-val-{}.db", uuid::Uuid::new_v4()));
    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(&temp_db).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    assert!(core
        .create_item(NewVaultItem {
            name: "Should Reject".to_string(),
            notes: None,
            folder_id: None,
            organization_id: None,
            collection_ids: vec![],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemData::SecureNote(SecureNoteData { note_type: 0 }),
        })
        .await
        .is_err());

    let mut patch = core.get_item("c-existing").unwrap();
    patch.name = "Updated Name".to_string();
    assert!(core.update_item("c-existing", patch).await.is_err());

    // Offline unlock from SQLite must still succeed with ONLY the original intact cipher.
    let mut offline = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(&temp_db).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    offline
        .unlock_with_password(&account_id, TEST_PASSWORD)
        .expect("SQLite must not be poisoned by corrupt write responses");
    assert_eq!(offline.list_items().unwrap().len(), 1);
    assert_eq!(offline.get_item("c-existing").unwrap().name, "Good Note");
    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_delete_folder_clears_raw_cipher_folder_id_in_sqlite() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let account_id = AccountId("acct-del-folder".to_string());
    let folder_id = "folder-to-del";

    let sync_body = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [{
            "id": "c-in-folder",
            "type": 2,
            "folderId": folder_id,
            "name": fixtures.enc_v2("Folder Note"),
            "favorite": false,
            "collectionIds": [],
            "secureNote": { "type": 0 }
        }],
        "folders": [{
            "id": folder_id,
            "name": fixtures.enc_v2("Temp Folder")
        }],
        "collections": [],
        "organizations": []
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    Mock::given(method("DELETE"))
        .and(path(format!("/api/folders/{folder_id}")))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let temp_db =
        std::env::temp_dir().join(format!("fw-core-del-folder-{}.db", uuid::Uuid::new_v4()));
    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(&temp_db).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();
    assert_eq!(
        core.get_item("c-in-folder").unwrap().folder_id.as_deref(),
        Some(folder_id)
    );

    core.delete_folder(folder_id).await.unwrap();
    assert!(core.get_item("c-in-folder").unwrap().folder_id.is_none());

    // Lock and re-unlock offline from SQLite: raw cipher's folderId must also be cleared.
    core.lock();
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .unwrap();
    assert!(
        core.get_item("c-in-folder").unwrap().folder_id.is_none(),
        "delete_folder must clear raw.folder_id and upsert affected ciphers to SQLite"
    );
    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_p0_5_download_attachment_0x07_cose_with_aes256_cbc_hmac_key() {
    const OFFICIAL_AES256_CBC_HMAC_COSE_ENCRYPT0: &[u8] = &[
        131, 88, 28, 163, 1, 58, 0, 1, 17, 122, 3, 24, 42, 4, 80, 172, 78, 207, 251, 46, 8, 122,
        89, 24, 13, 29, 209, 153, 80, 184, 233, 161, 5, 80, 55, 75, 115, 189, 172, 49, 197, 173,
        86, 194, 208, 7, 37, 220, 26, 141, 88, 64, 126, 139, 170, 11, 45, 71, 157, 51, 11, 88, 143,
        209, 55, 20, 233, 101, 18, 59, 6, 218, 67, 253, 125, 84, 62, 121, 185, 250, 218, 33, 162,
        128, 77, 180, 157, 50, 13, 17, 9, 106, 214, 220, 241, 165, 121, 26, 202, 211, 185, 2, 17,
        180, 133, 229, 38, 180, 249, 13, 113, 124, 67, 36, 112, 254,
    ];

    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let account_id = AccountId("acct-cose-v1-att".to_string());
    let cipher_id = "cipher-cose-v1-att";
    let att_id = "att-cose-v1";

    // Attachment key is a legacy 64-byte Aes256CbcHmac key wrapped under the user's v2 key.
    let v1_att_key_bytes: Vec<u8> = (0u8..64).collect();
    let wrapped_att_key = DefaultCryptoEngine
        .encrypt_for_container(
            &v1_att_key_bytes,
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&fixtures.user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap()
        .0;

    let mut cose_att_bytes = Vec::with_capacity(1 + OFFICIAL_AES256_CBC_HMAC_COSE_ENCRYPT0.len());
    cose_att_bytes.push(0x07);
    cose_att_bytes.extend_from_slice(OFFICIAL_AES256_CBC_HMAC_COSE_ENCRYPT0);

    let sync_body = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [{
            "id": cipher_id,
            "type": 2,
            "name": fixtures.enc_v2("COSE V1-Key Attachment Note"),
            "favorite": false,
            "collectionIds": [],
            "secureNote": { "type": 0 },
            "attachments": [{
                "id": att_id,
                "fileName": fixtures.enc_v2("vector.bin"),
                "key": wrapped_att_key,
                "size": cose_att_bytes.len()
            }]
        }],
        "folders": [],
        "collections": [],
        "organizations": []
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    Mock::given(method("GET"))
        .and(path(format!(
            "/api/ciphers/{cipher_id}/attachment/{att_id}"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "url": format!("{}/download/{att_id}", server.uri())
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/download/{att_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(cose_att_bytes))
        .mount(&server)
        .await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    let plaintext = core
        .download_attachment(cipher_id, att_id)
        .await
        .expect("0x07 COSE attachment with Aes256CbcHmac key must download and decrypt");
    assert_eq!(plaintext.as_slice(), b"Message test vector");
}

#[tokio::test]
async fn test_p0_6_change_master_password_and_delete_account_persist_rotated_refresh_token() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let account_id = AccountId("acct-p0-6-refresh".to_string());

    let sync_body = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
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
        .mount(&server)
        .await;

    // Login returns initial access + refresh token; refresh grant returns rotated single-use refresh token.
    let enc_uk = fixtures.enc_user_key.clone();
    let enc_pk = fixtures.enc_private_key.clone();
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(move |req: &Request| {
            let body_str = String::from_utf8_lossy(&req.body);
            if body_str.contains("grant_type=refresh_token") {
                if body_str.contains("refresh_token=ref-initial") {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "access_token": "tok-rotated-1",
                        "refresh_token": "ref-rotated-1",
                        "expires_in": 3600
                    }))
                } else if body_str.contains("refresh_token=ref-rotated-1") {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "access_token": "tok-rotated-2",
                        "refresh_token": "ref-rotated-2",
                        "expires_in": 3600
                    }))
                } else {
                    ResponseTemplate::new(401)
                }
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "access_token": "tok-initial",
                    "refresh_token": "ref-initial",
                    "expires_in": 3600,
                    "Key": enc_uk,
                    "PrivateKey": enc_pk,
                    "Kdf": 0,
                    "KdfIterations": TEST_KDF_ITERATIONS
                }))
            }
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sync_body))
        .mount(&server)
        .await;

    // change_master_password returns 401 on initial token, then 500 on retried rotated token
    // so we can verify rotated refresh token WAS persisted in SecretStore even when retry fails.
    Mock::given(method("POST"))
        .and(path("/api/accounts/password"))
        .respond_with(|req: &Request| {
            let auth = req
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth == "Bearer tok-initial" {
                ResponseTemplate::new(401)
            } else {
                ResponseTemplate::new(500)
            }
        })
        .mount(&server)
        .await;

    // delete_account returns 401 on tok-rotated-1, then 200 on tok-rotated-2.
    Mock::given(method("POST"))
        .and(path("/api/accounts/delete"))
        .respond_with(|req: &Request| {
            let auth = req
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth == "Bearer tok-rotated-2" {
                ResponseTemplate::new(200)
            } else {
                ResponseTemplate::new(401)
            }
        })
        .mount(&server)
        .await;

    let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::clone(&secrets),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    // 1. change_master_password hits 401 -> refreshes -> persists ref-rotated-1 -> retry hits 500.
    assert!(core
        .change_master_password(TEST_PASSWORD, "New-Master-Pass-123!", None)
        .await
        .is_err());
    assert_eq!(
        secrets
            .get_secret(&account_id, "refresh_token")
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(b"ref-rotated-1".as_slice()),
        "rotated single-use refresh token must be persisted by change_master_password"
    );
    assert_eq!(
        secrets
            .get_secret(&account_id, "access_token")
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(b"tok-rotated-1".as_slice())
    );

    // 2. delete_account hits 401 on tok-rotated-1 -> uses ref-rotated-1 -> retries with tok-rotated-2 -> succeeds.
    core.delete_account(TEST_PASSWORD)
        .await
        .expect("delete_account must succeed after refreshing rotated token");
    assert!(!core.is_unlocked());
    assert!(secrets
        .get_secret(&account_id, "refresh_token")
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn test_p0_fido2_credentials_edit_preserves_unknown_fields_by_decrypted_credential_id() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let account_id = AccountId("acct-fido2-match".to_string());
    let cipher_id = "cipher-fido2-match";

    let cred_a_id = "11111111-1111-4111-8111-111111111111";
    let cred_b_id = "22222222-2222-4222-8222-222222222222";

    let sync_body = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [{
            "id": cipher_id,
            "type": 1,
            "name": fixtures.enc_v2("Passkey Login"),
            "favorite": false,
            "collectionIds": [],
            "login": {
                "username": fixtures.enc_v2("alice"),
                "uris": [],
                "fido2Credentials": [
                    {
                        "credentialId": fixtures.enc_v2(cred_a_id),
                        "keyType": fixtures.enc_v2("public-key"),
                        "keyAlgorithm": fixtures.enc_v2("ECDSA"),
                        "keyCurve": fixtures.enc_v2("P-256"),
                        "keyValue": fixtures.enc_v2("key-a"),
                        "rpId": fixtures.enc_v2("example.com"),
                        "userHandle": fixtures.enc_v2("user-a"),
                        "counter": fixtures.enc_v2("1"),
                        "discoverable": fixtures.enc_v2("true"),
                        "creationDate": "2026-12-01T00:00:00.000Z",
                        "unknownField": "belongs-to-A"
                    },
                    {
                        "credentialId": fixtures.enc_v2(cred_b_id),
                        "keyType": fixtures.enc_v2("public-key"),
                        "keyAlgorithm": fixtures.enc_v2("ECDSA"),
                        "keyCurve": fixtures.enc_v2("P-256"),
                        "keyValue": fixtures.enc_v2("key-b"),
                        "rpId": fixtures.enc_v2("example.com"),
                        "userHandle": fixtures.enc_v2("user-b"),
                        "counter": fixtures.enc_v2("2"),
                        "discoverable": fixtures.enc_v2("true"),
                        "creationDate": "2026-12-02T00:00:00.000Z",
                        "unknownField": "belongs-to-B"
                    }
                ]
            }
        }],
        "folders": [],
        "collections": [],
        "organizations": []
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let captured_put = Arc::new(std::sync::Mutex::new(None::<Value>));
    let captured_clone = Arc::clone(&captured_put);
    Mock::given(method("PUT"))
        .and(path(format!("/api/ciphers/{cipher_id}")))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            *captured_clone.lock().unwrap() = Some(body.clone());
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    // Remove credential A, keeping only credential B.
    let mut item = core.get_item(cipher_id).unwrap();
    if let VaultItemData::Login(ref mut login) = item.data {
        assert_eq!(login.fido2_credentials.len(), 2);
        login.fido2_credentials.remove(0);
        assert_eq!(login.fido2_credentials[0].credential_id, cred_b_id);
    } else {
        panic!("expected login item");
    }

    let updated = core.update_item(cipher_id, item).await.unwrap();
    if let VaultItemData::Login(login) = &updated.data {
        assert_eq!(login.fido2_credentials.len(), 1);
        assert_eq!(login.fido2_credentials[0].credential_id, cred_b_id);
    }

    let put_body = captured_put.lock().unwrap().clone().expect("PUT captured");
    let creds = put_body["login"]["fido2Credentials"].as_array().unwrap();
    assert_eq!(creds.len(), 1);
    assert_eq!(
        creds[0]["unknownField"],
        json!("belongs-to-B"),
        "removing credential 0 must match credential 1 by decrypted credential_id and preserve its unknown fields"
    );
}

struct CountingKdfCryptoEngine {
    inner: DefaultCryptoEngine,
    kdf_calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl CryptoEngine for CountingKdfCryptoEngine {
    fn derive_master_key(
        &self,
        email: &str,
        password: &str,
        kdf: &fw_crypto::KdfConfig,
    ) -> Result<fw_crypto::MasterKey, CryptoError> {
        self.kdf_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.derive_master_key(email, password, kdf)
    }

    fn hash_master_password(
        &self,
        password: &str,
        master_key: &fw_crypto::MasterKey,
    ) -> Result<String, CryptoError> {
        self.inner.hash_master_password(password, master_key)
    }

    fn unwrap_user_key(
        &self,
        master_key: &fw_crypto::MasterKey,
        encrypted_key: &EncryptedBlob,
    ) -> Result<UserKey, CryptoError> {
        self.inner.unwrap_user_key(master_key, encrypted_key)
    }

    fn wrap_user_key(
        &self,
        master_key: &fw_crypto::MasterKey,
        user_key: &UserKey,
    ) -> Result<EncryptedBlob, CryptoError> {
        self.inner.wrap_user_key(master_key, user_key)
    }

    fn unwrap_org_key_rsa(
        &self,
        private_key_der: &[u8],
        encrypted_org_key: &EncryptedBlob,
    ) -> Result<OrgKey, CryptoError> {
        self.inner
            .unwrap_org_key_rsa(private_key_der, encrypted_org_key)
    }

    fn encrypt_v1(&self, plaintext: &[u8], key: &[u8]) -> Result<EncryptedBlob, CryptoError> {
        self.inner.encrypt_v1(plaintext, key)
    }

    fn decrypt_v1(
        &self,
        blob: &EncryptedBlob,
        key: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
        self.inner.decrypt_v1(blob, key)
    }

    fn encrypt_attachment_v1(&self, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.inner.encrypt_attachment_v1(data, key)
    }

    fn decrypt_attachment_v1(
        &self,
        data: &[u8],
        key: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
        self.inner.decrypt_attachment_v1(data, key)
    }

    fn unwrap_user_key_v2(
        &self,
        master_key: &fw_crypto::MasterKey,
        encrypted_key: &EncryptedBlob,
        verifying_key: Option<&fw_crypto::VerifyingKeyHandle>,
    ) -> Result<(UserKey, fw_crypto::SignatureStatus), CryptoError> {
        self.inner
            .unwrap_user_key_v2(master_key, encrypted_key, verifying_key)
    }

    fn unwrap_org_key_v2(
        &self,
        user_key: &UserKey,
        private_key_bytes: &[u8],
        encrypted_org_key: &EncryptedBlob,
        verifying_key: Option<&fw_crypto::VerifyingKeyHandle>,
    ) -> Result<(OrgKey, fw_crypto::SignatureStatus), CryptoError> {
        self.inner.unwrap_org_key_v2(
            user_key,
            private_key_bytes,
            encrypted_org_key,
            verifying_key,
        )
    }

    fn generate_cipher_key(
        &self,
        profile: &EncryptionProfile,
    ) -> Result<fw_crypto::CipherKey, CryptoError> {
        self.inner.generate_cipher_key(profile)
    }

    fn encrypt_for_container(
        &self,
        plaintext: &[u8],
        ctx: &EncryptContext<'_>,
    ) -> Result<EncryptedBlob, CryptoError> {
        self.inner.encrypt_for_container(plaintext, ctx)
    }

    fn decrypt_auto(
        &self,
        blob: &EncryptedBlob,
        ctx: &fw_crypto::DecryptContext<'_>,
    ) -> Result<fw_crypto::DecryptedPayload, CryptoError> {
        self.inner.decrypt_auto(blob, ctx)
    }

    fn unwrap_cipher_key(
        &self,
        blob: &EncryptedBlob,
        ctx: &fw_crypto::DecryptContext<'_>,
    ) -> Result<(fw_crypto::CipherKey, fw_crypto::SignatureStatus), CryptoError> {
        self.inner.unwrap_cipher_key(blob, ctx)
    }

    fn unseal_cipher_blob(
        &self,
        opaque_blob: &str,
        ctx: &fw_crypto::DecryptContext<'_>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
        self.inner.unseal_cipher_blob(opaque_blob, ctx)
    }

    fn seal_cipher_blob(
        &self,
        content_json: &[u8],
        ctx: &EncryptContext<'_>,
    ) -> Result<String, CryptoError> {
        self.inner.seal_cipher_blob(content_json, ctx)
    }

    fn encrypt_attachment_auto(
        &self,
        data: &[u8],
        ctx: &EncryptContext<'_>,
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner.encrypt_attachment_auto(data, ctx)
    }

    fn decrypt_attachment_auto(
        &self,
        data: &[u8],
        profile: &EncryptionProfile,
        ctx: &fw_crypto::DecryptContext<'_>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
        self.inner.decrypt_attachment_auto(data, profile, ctx)
    }
}

#[tokio::test]
async fn test_unlock_with_password_and_reconnect_reuses_derived_master_key() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let account_id = AccountId("acct-single-kdf".to_string());

    let sync_body = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [],
        "folders": [],
        "collections": [],
        "organizations": []
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let mut store = VaultStore::open(Path::new(":memory:")).unwrap();
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: account_id.clone(),
                server_url: format!("{}/api", server.uri()),
                identity_url: format!("{}/identity", server.uri()),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: Some(fixtures.enc_private_key.clone()),
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: Some(1_700_000_000),
            },
            ciphers: vec![],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .unwrap();

    let kdf_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let crypto = Arc::new(CountingKdfCryptoEngine {
        inner: DefaultCryptoEngine,
        kdf_calls: Arc::clone(&kdf_calls),
    });
    let endpoints = ServerEndpoints::self_hosted(&server.uri(), None).unwrap();
    let api =
        BitwardenApiClient::new(endpoints, "dev-id".to_string(), "dev-name".to_string()).unwrap();
    // Empty SecretStore forces try_reconnect_online() to fail and fall through to silent re-auth.
    let mut core = VaultCore::new(
        crypto,
        store,
        Arc::new(InMemorySecretStore::new()),
        api,
        Arc::new(MockClock::new(1_700_000_123)),
        300,
    );

    core.unlock_with_password_and_reconnect(&account_id, TEST_PASSWORD)
        .await
        .unwrap();
    assert!(core.is_unlocked());
    assert!(core.is_online());
    assert_eq!(
        kdf_calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "unlock_with_password_and_reconnect must derive MasterKey only once"
    );
}

#[test]
fn test_active_account_metadata_and_activity_state() {
    let fixtures = V2TestFixtures::new();
    let account_id = AccountId("acct-meta-activity".to_string());
    let mut store = VaultStore::open(Path::new(":memory:")).unwrap();
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: account_id.clone(),
                server_url: "https://vault.example.test/api".to_string(),
                identity_url: "https://vault.example.test/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: Some(fixtures.enc_private_key.clone()),
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: Some(1_766_570_123),
            },
            ciphers: vec![],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .unwrap();

    let clock = Arc::new(MockClock::new(1_766_570_500));
    let mut core = make_core(
        ServerEndpoints::self_hosted("https://vault.example.test", None).unwrap(),
        store,
        Arc::new(InMemorySecretStore::new()),
        Arc::clone(&clock),
        600,
    );

    // Locked state: metadata is available from open SQLite handle; activity timestamps are None.
    let meta = core
        .active_account_metadata()
        .expect("metadata available when locked");
    assert_eq!(meta.account_id, account_id.0);
    assert_eq!(meta.email, TEST_EMAIL);
    assert_eq!(meta.server_url, "https://vault.example.test");
    assert_eq!(meta.encryption_profile_hint, "v2");
    assert_eq!(meta.last_sync_utc, Some(1_766_570_123));

    let locked_state = core.activity_state();
    assert!(!locked_state.unlocked);
    assert_eq!(locked_state.idle_timeout_secs, 600);
    assert!(locked_state.last_monotonic.is_none());
    assert!(locked_state.last_wall.is_none());

    // Unlock updates both timestamps.
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .unwrap();
    let unlocked_state = core.activity_state();
    assert!(unlocked_state.unlocked);
    assert_eq!(unlocked_state.idle_timeout_secs, 600);
    assert!(unlocked_state.last_monotonic.is_some());
    assert_eq!(unlocked_state.last_wall, Some(1_766_570_500));

    // Updating idle timeout updates both timeout and timestamps.
    clock.advance_both(Duration::from_secs(42));
    core.set_idle_timeout_secs(900);
    let updated_state = core.activity_state();
    assert!(updated_state.unlocked);
    assert_eq!(updated_state.idle_timeout_secs, 900);
    assert_eq!(updated_state.last_wall, Some(1_766_570_542));

    // Lock clears activity timestamps.
    core.lock();
    let relocked_state = core.activity_state();
    assert!(!relocked_state.unlocked);
    assert!(relocked_state.last_monotonic.is_none());
    assert!(relocked_state.last_wall.is_none());
}

#[tokio::test]
async fn test_f8_v2_cose_key_attachment_decrypt_download_org_transfer_and_invalid_sig() {
    // Official Bitwarden SDK `KeyStore::wrap_symmetric_key` ContentFormat::CoseKey vector:
    // `ATT_KEY_B64` (XAES-256-GCM COSE key) wrapped under `CIPHER_KEY_B64` (XAES-256-GCM COSE key).
    const CIPHER_KEY_B64: &str =
        "pQEEAlDRvVhYEPhJ1F1IP72xHu1gAzoAARF5BIQDBAUGIFggCG3mfb02ce+06Cn1sH9rcsRgV372QzYVa2RlE3pSJ5wB";
    const ATT_KEY_B64: &str =
        "pQEEAlCU5Gt0WcaywxueUk3X2AJEAzoAARF5BIQDBAUGIFggrkFwsdUZMMytqrSwM2Cb6rf400oGBesGHw0kuThS6NYB";
    const WRAPPED_COSE_ATT_KEY: &str =
        "7.g1gcowE6AAEReQMYZQRQ0b1YWBD4SdRdSD+9sR7tYKEFWBgaTm1r9CK+9KoHhz8l2CFWzNe2WB8VsHtYVMlZgUWcacFOQEKuz2pNjg95h74IJ9Mc2bTg/F6lvVj1WUexzKhokP1B565zb4fWcOJYznlJzKYKMcwlGTVUO96HtG2z/3+WohBB3rp41pnwKZ3GfQ==";

    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let account_id = AccountId("acct-f8-cose-att".to_string());
    let cipher_id = "cipher-f8-cose-att";
    let att_id = "att-f8-cose";
    let org_id = "org-f8-v2";
    let col_id = "col-f8-v2";

    let cipher_key = fw_crypto::CipherKey::new(STANDARD.decode(CIPHER_KEY_B64).unwrap());
    let expected_att_key_bytes = STANDARD.decode(ATT_KEY_B64).unwrap();
    let wrapped_cipher_key = DefaultCryptoEngine
        .encrypt_for_container(
            cipher_key.as_bytes(),
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&fixtures.user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap()
        .0;

    let wrapped_cose_att_key = WRAPPED_COSE_ATT_KEY.to_string();

    // Confirm decrypt_auto alone yields raw unpadded ContentFormat::CoseKey bytes that fail
    // key classification (proving unwrap_cipher_key with ctx.cipher_key is required).
    let att_unwrap_ctx = fw_crypto::DecryptContext {
        container_key: ContainerKey::User(&fixtures.user_key),
        cipher_key: Some(&cipher_key),
        verifying_key: None,
        require_signature_if_present: false,
    };
    let raw_dec = DefaultCryptoEngine
        .decrypt_auto(
            &EncryptedBlob(wrapped_cose_att_key.clone()),
            &att_unwrap_ctx,
        )
        .unwrap();
    assert!(
        matches!(
            fw_crypto::classify_symmetric_key(&raw_dec.plaintext),
            EncryptionProfile::Unknown(_)
        ),
        "ContentFormat::CoseKey raw decrypt_auto bytes must not classify as V2"
    );
    let (att_key, _) = DefaultCryptoEngine
        .unwrap_cipher_key(
            &EncryptedBlob(wrapped_cose_att_key.clone()),
            &att_unwrap_ctx,
        )
        .expect("unwrap_cipher_key must handle ContentFormat::CoseKey under cipher_key");
    assert_eq!(att_key.as_bytes(), expected_att_key_bytes.as_slice());
    assert_eq!(
        fw_crypto::classify_symmetric_key(att_key.as_bytes()),
        EncryptionProfile::V2
    );

    let att_plaintext = b"official Bitwarden v2 ContentFormat::CoseKey attachment bytes";
    let encrypted_att_bytes = DefaultCryptoEngine
        .encrypt_attachment_auto(
            att_plaintext,
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&fixtures.user_key),
                existing_item_profile: Some(EncryptionProfile::V2),
                cipher_key: Some(&att_key),
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap();

    let field_ctx = EncryptContext {
        container_profile: EncryptionProfile::V2,
        container_key: ContainerKey::User(&fixtures.user_key),
        existing_item_profile: Some(EncryptionProfile::V2),
        cipher_key: Some(&cipher_key),
        signing_key: None,
        allow_explicit_org_v1_downgrade: false,
    };
    let enc_name = DefaultCryptoEngine
        .encrypt_for_container(b"COSE Attachment Note", &field_ctx)
        .unwrap()
        .0;
    let enc_att_name = DefaultCryptoEngine
        .encrypt_for_container(b"secret.pdf", &field_ctx)
        .unwrap()
        .0;

    let v2_org_key = OrgKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let wrapped_org_key = wrap_org_key_v2(&fixtures.user_key, &v2_org_key, None)
        .unwrap()
        .0;
    let enc_col_name = DefaultCryptoEngine
        .encrypt_for_container(
            b"Shared V2",
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::Org(&v2_org_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap()
        .0;

    let sync_body = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [{
            "id": cipher_id,
            "type": 2,
            "key": wrapped_cipher_key,
            "name": enc_name,
            "favorite": false,
            "collectionIds": [],
            "secureNote": { "type": 0 },
            "attachments": [{
                "id": att_id,
                "fileName": enc_att_name,
                "key": wrapped_cose_att_key,
                "size": encrypted_att_bytes.len()
            }]
        }],
        "folders": [],
        "collections": [{
            "id": col_id,
            "organizationId": org_id,
            "name": enc_col_name,
            "readOnly": false
        }],
        "organizations": [{
            "id": org_id,
            "name": "Acme V2",
            "enabled": true,
            "key": wrapped_org_key
        }]
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    Mock::given(method("GET"))
        .and(path(format!(
            "/api/ciphers/{cipher_id}/attachment/{att_id}"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "url": format!("{}/download/{att_id}", server.uri())
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/download/{att_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(encrypted_att_bytes))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/ciphers/{cipher_id}")))
        .respond_with(|req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    // 1. Decrypt: attachment metadata decrypted and classified as V2.
    let item = core.get_item(cipher_id).unwrap();
    assert_eq!(item.attachments.len(), 1);
    assert_eq!(item.attachments[0].file_name, "secret.pdf");
    assert_eq!(item.attachments[0].profile, EncryptionProfile::V2);

    // 2. Download: ContentFormat::CoseKey attachment unwraps and decrypts cleanly.
    let downloaded = core.download_attachment(cipher_id, att_id).await.unwrap();
    assert_eq!(downloaded.as_slice(), att_plaintext);

    // 3. Org transfer: rotates cipher key and re-wraps the COSE attachment key cleanly.
    let moved = core
        .move_item_to_org(cipher_id, org_id, vec![col_id.to_string()], false)
        .await
        .expect("move_item_to_org must unwrap ContentFormat::CoseKey attachment key");
    assert_eq!(moved.organization_id.as_deref(), Some(org_id));
    assert_eq!(moved.attachments.len(), 1);
    assert_eq!(moved.attachments[0].profile, EncryptionProfile::V2);
    assert_ne!(
        moved.attachments[0].key.as_deref(),
        Some(wrapped_cose_att_key.as_str()),
        "attachment key must be re-encrypted under rotated org cipher key"
    );

    // Re-downloading after org transfer still decrypts the same attachment payload.
    let downloaded_after_move = core.download_attachment(cipher_id, att_id).await.unwrap();
    assert_eq!(downloaded_after_move.as_slice(), att_plaintext);

    // 4. Invalid detached signature on ContentFormat::CoseKey attachment key fails closed.
    let (_sk, vk) = generate_signing_keypair();
    let bad_sig_server = MockServer::start().await;
    let bad_sync_body = json!({
        "profile": {
            "id": "acct-f8-bad-sig",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "userDecryptionOptions": { "verifyingKey": STANDARD.encode(vk.as_bytes()) },
            "encryptionProfileHint": "v2"
        },
        "ciphers": [{
            "id": cipher_id,
            "type": 2,
            "key": wrapped_cipher_key,
            "name": enc_name,
            "favorite": false,
            "collectionIds": [],
            "secureNote": { "type": 0 },
            "attachments": [{
                "id": att_id,
                "fileName": enc_att_name,
                "key": wrapped_cose_att_key,
                "size": 100
            }],
            "fwSignatures": {
                "attachments.0.key": STANDARD.encode(b"corrupt-cose-signature-bytes")
            }
        }],
        "folders": [],
        "collections": [{
            "id": col_id,
            "organizationId": org_id,
            "name": enc_col_name,
            "readOnly": false
        }],
        "organizations": [{
            "id": org_id,
            "name": "Acme V2",
            "enabled": true,
            "key": wrapped_org_key
        }]
    });
    mount_auth_and_sync(&bad_sig_server, &fixtures, bad_sync_body).await;
    let mut bad_core = make_core(
        ServerEndpoints::self_hosted(&bad_sig_server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    bad_core
        .login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();
    assert_eq!(
        bad_core.get_item(cipher_id),
        Err(CoreError::SignatureInvalid)
    );
    let bad_item = bad_core.get_item_for_inspection(cipher_id).unwrap();
    assert!(matches!(bad_item.signature, SignatureStatus::Invalid(_)));
    assert_eq!(
        bad_core.download_attachment(cipher_id, att_id).await,
        Err(CoreError::SignatureInvalid)
    );
    assert_eq!(
        bad_core
            .move_item_to_org(cipher_id, org_id, vec![col_id.to_string()], false)
            .await,
        Err(CoreError::SignatureInvalid)
    );
    assert_eq!(
        bad_core.trash_item(cipher_id).await,
        Err(CoreError::SignatureInvalid)
    );
    assert_eq!(
        bad_core.restore_item(cipher_id).await.unwrap_err(),
        CoreError::SignatureInvalid
    );
    assert_eq!(
        bad_core.delete_item(cipher_id).await,
        Err(CoreError::SignatureInvalid)
    );
    assert!(bad_core
        .match_uris("https://example.com")
        .unwrap()
        .is_empty());
}

struct OverrideRsaOrgKeyCryptoEngine {
    inner: DefaultCryptoEngine,
    rsa_org_key: OrgKey,
}

impl CryptoEngine for OverrideRsaOrgKeyCryptoEngine {
    fn derive_master_key(
        &self,
        email: &str,
        password: &str,
        kdf: &KdfConfig,
    ) -> Result<fw_crypto::MasterKey, CryptoError> {
        self.inner.derive_master_key(email, password, kdf)
    }

    fn hash_master_password(
        &self,
        password: &str,
        master_key: &fw_crypto::MasterKey,
    ) -> Result<String, CryptoError> {
        self.inner.hash_master_password(password, master_key)
    }

    fn unwrap_user_key(
        &self,
        master_key: &fw_crypto::MasterKey,
        encrypted_key: &EncryptedBlob,
    ) -> Result<UserKey, CryptoError> {
        self.inner.unwrap_user_key(master_key, encrypted_key)
    }

    fn wrap_user_key(
        &self,
        master_key: &fw_crypto::MasterKey,
        user_key: &UserKey,
    ) -> Result<EncryptedBlob, CryptoError> {
        self.inner.wrap_user_key(master_key, user_key)
    }

    fn unwrap_org_key_rsa(
        &self,
        _private_key_der: &[u8],
        _encrypted_org_key: &EncryptedBlob,
    ) -> Result<OrgKey, CryptoError> {
        Ok(OrgKey::new(self.rsa_org_key.as_bytes().to_vec()))
    }

    fn encrypt_v1(&self, plaintext: &[u8], key: &[u8]) -> Result<EncryptedBlob, CryptoError> {
        self.inner.encrypt_v1(plaintext, key)
    }

    fn decrypt_v1(
        &self,
        blob: &EncryptedBlob,
        key: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
        self.inner.decrypt_v1(blob, key)
    }

    fn encrypt_attachment_v1(&self, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.inner.encrypt_attachment_v1(data, key)
    }

    fn decrypt_attachment_v1(
        &self,
        data: &[u8],
        key: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
        self.inner.decrypt_attachment_v1(data, key)
    }

    fn unwrap_user_key_v2(
        &self,
        master_key: &fw_crypto::MasterKey,
        encrypted_key: &EncryptedBlob,
        verifying_key: Option<&fw_crypto::VerifyingKeyHandle>,
    ) -> Result<(UserKey, SignatureStatus), CryptoError> {
        self.inner
            .unwrap_user_key_v2(master_key, encrypted_key, verifying_key)
    }

    fn unwrap_org_key_v2(
        &self,
        user_key: &UserKey,
        private_key_bytes: &[u8],
        encrypted_org_key: &EncryptedBlob,
        verifying_key: Option<&fw_crypto::VerifyingKeyHandle>,
    ) -> Result<(OrgKey, SignatureStatus), CryptoError> {
        self.inner.unwrap_org_key_v2(
            user_key,
            private_key_bytes,
            encrypted_org_key,
            verifying_key,
        )
    }

    fn generate_cipher_key(
        &self,
        profile: &EncryptionProfile,
    ) -> Result<fw_crypto::CipherKey, CryptoError> {
        self.inner.generate_cipher_key(profile)
    }

    fn encrypt_for_container(
        &self,
        plaintext: &[u8],
        ctx: &EncryptContext<'_>,
    ) -> Result<EncryptedBlob, CryptoError> {
        self.inner.encrypt_for_container(plaintext, ctx)
    }

    fn decrypt_auto(
        &self,
        blob: &EncryptedBlob,
        ctx: &fw_crypto::DecryptContext<'_>,
    ) -> Result<fw_crypto::DecryptedPayload, CryptoError> {
        self.inner.decrypt_auto(blob, ctx)
    }

    fn unwrap_cipher_key(
        &self,
        blob: &EncryptedBlob,
        ctx: &fw_crypto::DecryptContext<'_>,
    ) -> Result<(fw_crypto::CipherKey, SignatureStatus), CryptoError> {
        self.inner.unwrap_cipher_key(blob, ctx)
    }

    fn unseal_cipher_blob(
        &self,
        opaque_blob: &str,
        ctx: &fw_crypto::DecryptContext<'_>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
        self.inner.unseal_cipher_blob(opaque_blob, ctx)
    }

    fn seal_cipher_blob(
        &self,
        content_json: &[u8],
        ctx: &EncryptContext<'_>,
    ) -> Result<String, CryptoError> {
        self.inner.seal_cipher_blob(content_json, ctx)
    }

    fn encrypt_attachment_auto(
        &self,
        data: &[u8],
        ctx: &EncryptContext<'_>,
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner.encrypt_attachment_auto(data, ctx)
    }

    fn decrypt_attachment_auto(
        &self,
        data: &[u8],
        profile: &EncryptionProfile,
        ctx: &fw_crypto::DecryptContext<'_>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
        self.inner.decrypt_attachment_auto(data, profile, ctx)
    }
}

#[tokio::test]
async fn test_f9_org_profile_classification_rsa_wrapped_v2_and_v2_envelope_v1_downgrade_blocked() {
    // Official Bitwarden SDK `UnsignedSharedKey::encapsulate` RSA-OAEP-SHA1 (`4.`) wrapping
    // a real V2 XAES-256-GCM COSE org key to `TEST_RSA_PRIVATE_KEY_PEM`.
    const RSA_WRAPPED_V2_ORG_KEY_B64: &str =
        "pQEEAlCU5Gt0WcaywxueUk3X2AJEAzoAARF5BIQDBAUGIFggrkFwsdUZMMytqrSwM2Cb6rf400oGBesGHw0kuThS6NYB";
    const TEST_RSA_OAEP_SHA1_V2_COSE_ORG_KEY: &str =
        "4.BWetAGMNzSMVSceXk5yZUcVLbN92Lp1thwvYIpqOykN4ANv+Q09HorLI/VAgDARVKL0F6lAqkV05Wpy9DcDKv2MnWkBsVtvMACG1zaEH/PIuIu4fmmFTvgE+ftznuFjz44ar/VB53zEBHskv/+CzqcD/qDvZpFoh0HXWOs8x826WyFSLaTsLLSm1nKBtzjDV7onXRMgS341QdHdZkof7h8ymRbhDgCf8tlpsrmFB7ZD2qKqDi7IhHmeeUU7e6MTo/FFVEa21KpEaOmfN7naSSW0wlzx5L4XxFUBJICEcQr5fZvhm+EBoUPvwp3jDkXfsTn8ykJ9jkIFlR+yJ86QiMA==";

    let fixtures = V2TestFixtures::new();

    // 1. Real RSA-wrapped (`4.`) V2 COSE org key (both without hint and with explicit "v2" hint)
    // unwrapped via DefaultCryptoEngine::unwrap_org_key_rsa must classify as V2 in both
    // `OrganizationSummary.profile` and `org_profiles`.
    let v2_org_key = OrgKey::new(STANDARD.decode(RSA_WRAPPED_V2_ORG_KEY_B64).unwrap());
    let enc_col_name = DefaultCryptoEngine
        .encrypt_for_container(
            b"RSA-Wrapped V2 Col",
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::Org(&v2_org_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap()
        .0;

    for explicit_hint in [None, Some("v2")] {
        let server = MockServer::start().await;
        let account_id = AccountId("acct-f9-rsa-v2".to_string());
        let mut org_json = json!({
            "id": "org-rsa-v2",
            "name": "RSA V2 Org",
            "enabled": true,
            "key": TEST_RSA_OAEP_SHA1_V2_COSE_ORG_KEY
        });
        if let Some(hint) = explicit_hint {
            org_json["encryptionProfile"] = json!(hint);
        }
        let sync_body = json!({
            "profile": {
                "id": account_id.0,
                "email": TEST_EMAIL,
                "key": fixtures.enc_user_key,
                "privateKey": fixtures.enc_private_key,
                "encryptionProfileHint": "v2"
            },
            "ciphers": [{
                "id": "c-personal",
                "type": 2,
                "name": fixtures.enc_v2("Personal V2 Note"),
                "favorite": false,
                "collectionIds": [],
                "secureNote": { "type": 0 }
            }],
            "folders": [],
            "collections": [{
                "id": "col-rsa-v2",
                "organizationId": "org-rsa-v2",
                "name": enc_col_name,
                "readOnly": false
            }],
            "organizations": [org_json]
        });
        mount_auth_and_sync(&server, &fixtures, sync_body).await;
        Mock::given(method("PUT"))
            .and(path("/api/ciphers/c-personal"))
            .respond_with(|req: &Request| {
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                ResponseTemplate::new(200).set_body_json(body)
            })
            .mount(&server)
            .await;

        let mut core = make_core(
            ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
            VaultStore::open(Path::new(":memory:")).unwrap(),
            Arc::new(InMemorySecretStore::new()),
            Arc::new(MockClock::new(1_700_000_000)),
            300,
        );
        core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
            .await
            .expect("RSA-wrapped V2 COSE org key must unlock cleanly with DefaultCryptoEngine");

        let orgs = core.list_organizations().unwrap();
        assert_eq!(orgs.len(), 1);
        assert_eq!(orgs[0].profile, EncryptionProfile::V2);

        // Moving a V2 item into this org with confirm_v1_downgrade=false proves org_profiles is V2.
        let moved = core
            .move_item_to_org("c-personal", "org-rsa-v2", vec!["col-rsa-v2".into()], false)
            .await
            .expect("org_profiles must store V2 so V2->org transfer requires no downgrade");
        assert_eq!(moved.profile, EncryptionProfile::V2);
    }

    // 2. V2 outer envelope (`7.`) wrapping a 64-byte V1 org key must fail closed with DowngradeBlocked.
    let v2_env_wrapping_v1 = wrap_org_key_v2(&fixtures.user_key, &fixtures.v1_org_key, None)
        .unwrap()
        .0;
    let downgrade_acct = AccountId("acct-f9-downgrade".to_string());
    let mut downgrade_store = VaultStore::open(Path::new(":memory:")).unwrap();
    downgrade_store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: downgrade_acct.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: Some(fixtures.enc_private_key.clone()),
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: vec![],
            folders: vec![],
            collections: vec![],
            organizations: vec![(
                "org-downgrade".to_string(),
                json!({
                    "id": "org-downgrade",
                    "name": "Downgrade Org",
                    "enabled": true,
                    "key": v2_env_wrapping_v1
                })
                .to_string(),
            )],
        })
        .unwrap();
    let mut downgrade_core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        downgrade_store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    assert_eq!(
        downgrade_core.unlock_with_password(&downgrade_acct, TEST_PASSWORD),
        Err(CoreError::Crypto(CryptoError::DowngradeBlocked))
    );

    // 3. Unclassified/invalid org key bytes must fail closed with InvalidKey.
    let invalid_acct = AccountId("acct-f9-invalid-key".to_string());
    let mut invalid_store = VaultStore::open(Path::new(":memory:")).unwrap();
    invalid_store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: invalid_acct.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: Some(fixtures.enc_private_key.clone()),
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: vec![],
            folders: vec![],
            collections: vec![],
            organizations: vec![(
                "org-invalid-key".to_string(),
                json!({
                    "id": "org-invalid-key",
                    "name": "Bad Key Org",
                    "enabled": true,
                    "key": TEST_RSA_OAEP_SHA1_TYPE4
                })
                .to_string(),
            )],
        })
        .unwrap();
    let invalid_crypto = Arc::new(OverrideRsaOrgKeyCryptoEngine {
        inner: DefaultCryptoEngine,
        rsa_org_key: OrgKey::new(vec![0xaa; 16]),
    });
    let endpoints = ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap();
    let api = BitwardenApiClient::new(endpoints, "dev-id".into(), "dev-name".into()).unwrap();
    let mut invalid_core = VaultCore::new(
        invalid_crypto,
        invalid_store,
        Arc::new(InMemorySecretStore::new()),
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    assert_eq!(
        invalid_core.unlock_with_password(&invalid_acct, TEST_PASSWORD),
        Err(CoreError::Crypto(CryptoError::InvalidKey))
    );
}

#[tokio::test]
async fn test_update_item_rejects_org_change_and_personal_collections() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let org1_key = OrgKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let org2_key = OrgKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_org1_key = wrap_org_key_v2(&fixtures.user_key, &org1_key, None)
        .unwrap()
        .0;
    let enc_org2_key = wrap_org_key_v2(&fixtures.user_key, &org2_key, None)
        .unwrap()
        .0;
    let enc_org1_item_name = DefaultCryptoEngine
        .encrypt_for_container(
            b"Org1 Item",
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::Org(&org1_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap()
        .0;
    let enc_col1 = DefaultCryptoEngine
        .encrypt_for_container(
            b"Col 1",
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::Org(&org1_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap()
        .0;
    let enc_col2 = DefaultCryptoEngine
        .encrypt_for_container(
            b"Col 2",
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::Org(&org2_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap()
        .0;

    let sync_body = json!({
        "profile": {
            "id": "acct-org-guard",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [
            {
                "id": "c-personal",
                "type": 2,
                "name": fixtures.enc_v2("Personal Note"),
                "favorite": false,
                "collectionIds": [],
                "secureNote": { "type": 0 }
            },
            {
                "id": "c-org1",
                "type": 2,
                "organizationId": "org-1",
                "name": enc_org1_item_name,
                "favorite": false,
                "collectionIds": ["col-1"],
                "secureNote": { "type": 0 }
            }
        ],
        "folders": [],
        "collections": [
            { "id": "col-1", "organizationId": "org-1", "name": enc_col1, "readOnly": false },
            { "id": "col-2", "organizationId": "org-2", "name": enc_col2, "readOnly": false }
        ],
        "organizations": [
            { "id": "org-1", "name": "Org 1", "enabled": true, "key": enc_org1_key },
            { "id": "org-2", "name": "Org 2", "enabled": true, "key": enc_org2_key }
        ]
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/c-org1"))
        .respond_with(|req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    // 1. Personal item cannot set patch.organization_id = Some(...) via update_item.
    let mut bad_personal_org = core.get_item("c-personal").unwrap();
    bad_personal_org.organization_id = Some("org-1".to_string());
    bad_personal_org.collection_ids = vec!["col-1".to_string()];
    assert!(matches!(
        core.update_item("c-personal", bad_personal_org).await,
        Err(CoreError::InvalidInput(_))
    ));

    // 2. Personal item cannot attach non-empty collection_ids via update_item.
    let mut bad_personal_col = core.get_item("c-personal").unwrap();
    bad_personal_col.collection_ids = vec!["col-1".to_string()];
    assert!(matches!(
        core.update_item("c-personal", bad_personal_col).await,
        Err(CoreError::InvalidInput(_))
    ));

    // 3. Org item cannot change organization_id from org-1 to org-2 via update_item.
    let mut bad_org_change = core.get_item("c-org1").unwrap();
    bad_org_change.organization_id = Some("org-2".to_string());
    bad_org_change.collection_ids = vec!["col-2".to_string()];
    assert!(matches!(
        core.update_item("c-org1", bad_org_change).await,
        Err(CoreError::InvalidInput(_))
    ));

    // 4. Org item with patch.organization_id = None validates collection_ids against existing org-1.
    let mut cross_org_col = core.get_item("c-org1").unwrap();
    cross_org_col.organization_id = None;
    cross_org_col.collection_ids = vec!["col-2".to_string()];
    assert_eq!(
        core.update_item("c-org1", cross_org_col).await,
        Err(CoreError::ReadOnlyCollection)
    );

    // 5. Org item with patch.organization_id = None and valid org-1 collection succeeds.
    let mut valid_org_patch = core.get_item("c-org1").unwrap();
    valid_org_patch.organization_id = None;
    valid_org_patch.name = "Org1 Updated".to_string();
    let updated = core.update_item("c-org1", valid_org_patch).await.unwrap();
    assert_eq!(updated.organization_id.as_deref(), Some("org-1"));
    assert_eq!(updated.name, "Org1 Updated");
}

#[tokio::test]
async fn test_download_attachment_corrupt_bytes_does_not_poison_sqlite_cache() {
    struct SequentialAttachmentResponder {
        calls: Arc<std::sync::atomic::AtomicUsize>,
        corrupt: Vec<u8>,
        valid: Vec<u8>,
    }

    impl Respond for SequentialAttachmentResponder {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            match self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                0 => ResponseTemplate::new(200).set_body_bytes(self.corrupt.clone()),
                1 => ResponseTemplate::new(200).set_body_bytes(self.valid.clone()),
                _ => ResponseTemplate::new(500),
            }
        }
    }

    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let cipher_id = "cipher-att-poison";
    let att_id = "att-poison";

    let att_key = DefaultCryptoEngine
        .generate_cipher_key(&EncryptionProfile::V2)
        .unwrap();
    let wrapped_att_key = DefaultCryptoEngine
        .encrypt_for_container(
            att_key.as_bytes(),
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&fixtures.user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap()
        .0;
    let att_plaintext = b"verified attachment content after retry";
    let valid_enc_bytes = DefaultCryptoEngine
        .encrypt_attachment_auto(
            att_plaintext,
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&fixtures.user_key),
                existing_item_profile: Some(EncryptionProfile::V2),
                cipher_key: Some(&att_key),
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap();
    let corrupt_bytes = b"\x07corrupt-truncated-cose-attachment".to_vec();

    let sync_body = json!({
        "profile": {
            "id": "acct-att-poison",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [{
            "id": cipher_id,
            "type": 2,
            "name": fixtures.enc_v2("Attachment Retry Note"),
            "favorite": false,
            "collectionIds": [],
            "secureNote": { "type": 0 },
            "attachments": [{
                "id": att_id,
                "fileName": fixtures.enc_v2("doc.txt"),
                "key": wrapped_att_key,
                "size": valid_enc_bytes.len()
            }]
        }],
        "folders": [],
        "collections": [],
        "organizations": []
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    Mock::given(method("GET"))
        .and(path(format!(
            "/api/ciphers/{cipher_id}/attachment/{att_id}"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "url": format!("{}/download/{att_id}", server.uri())
        })))
        .mount(&server)
        .await;
    let download_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path(format!("/download/{att_id}")))
        .respond_with(SequentialAttachmentResponder {
            calls: Arc::clone(&download_calls),
            corrupt: corrupt_bytes,
            valid: valid_enc_bytes,
        })
        .mount(&server)
        .await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    // 1st attempt receives corrupt bytes -> must fail and NOT poison SQLite cache.
    assert!(matches!(
        core.download_attachment(cipher_id, att_id).await,
        Err(CoreError::Crypto(_))
    ));
    assert_eq!(download_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    // 2nd attempt retries network download, decrypts validly, and populates SQLite cache.
    let second = core
        .download_attachment(cipher_id, att_id)
        .await
        .expect("retry after corrupt download must succeed because cache was not poisoned");
    assert_eq!(second.as_slice(), att_plaintext);
    assert_eq!(download_calls.load(std::sync::atomic::Ordering::SeqCst), 2);

    // 3rd attempt reads from SQLite cache (server would return 500 if contacted).
    let third = core
        .download_attachment(cipher_id, att_id)
        .await
        .expect("valid attachment must now be served from SQLite cache");
    assert_eq!(third.as_slice(), att_plaintext);
    assert_eq!(download_calls.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[test]
fn test_passkey_assertion_idle_timeout_origin_first_touch_and_allow_list_enforcement() {
    let fixtures = V2TestFixtures::new();
    let account_id = AccountId("acct-passkey-guards".to_string());
    let mut store = VaultStore::open(Path::new(":memory:")).unwrap();
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: account_id.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: Some(fixtures.enc_private_key.clone()),
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: vec![],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .unwrap();

    let clock = Arc::new(MockClock::new(1_700_000_000));
    let mut core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        store,
        Arc::new(InMemorySecretStore::new()),
        Arc::clone(&clock),
        300,
    );
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .unwrap();

    // 1. Invalid origin/RP binding must fail BEFORE passkey lookup (no existence oracle).
    let bad_origin_err = core
        .passkey_get_assertion_with_usage(PasskeyAssertionRequest {
            rp_id: "example.com".to_string(),
            challenge: vec![1, 2, 3, 4],
            origin: "https://evil.test".to_string(),
            credential_id: None,
            uv_verified: true,
            allow_credential_ids: vec![],
        })
        .expect_err("origin/rp mismatch must fail before lookup");
    assert!(
        matches!(bad_origin_err, CoreError::InvalidInput(_)),
        "expected InvalidInput before NotFound, got {bad_origin_err:?}"
    );

    // Create two ephemeral passkeys for example.com.
    let created_a = core
        .passkey_create(PasskeyCreateRequest {
            rp_id: "example.com".to_string(),
            rp_name: "Example".to_string(),
            user_id: b"user-a".to_vec(),
            user_name: "alice".to_string(),
            user_display_name: "Alice".to_string(),
            challenge: vec![10, 20, 30],
            origin: "https://example.com".to_string(),
            cipher_id: None,
            uv_verified: true,
            exclude_credential_ids: vec![],
        })
        .unwrap();
    let created_b = core
        .passkey_create(PasskeyCreateRequest {
            rp_id: "example.com".to_string(),
            rp_name: "Example".to_string(),
            user_id: b"user-b".to_vec(),
            user_name: "bob".to_string(),
            user_display_name: "Bob".to_string(),
            challenge: vec![40, 50, 60],
            origin: "https://example.com".to_string(),
            cipher_id: None,
            uv_verified: true,
            exclude_credential_ids: vec![],
        })
        .unwrap();

    // 2. Non-empty allow_credential_ids must be enforced even when credential_id is Some(...).
    let disallowed_err = core
        .passkey_get_assertion_with_usage(PasskeyAssertionRequest {
            rp_id: "example.com".to_string(),
            challenge: vec![7, 8, 9],
            origin: "https://example.com".to_string(),
            credential_id: Some(created_a.credential_id.clone()),
            uv_verified: true,
            allow_credential_ids: vec![created_b.credential_id.clone()],
        })
        .expect_err("credential_id outside allow_credential_ids must be rejected");
    assert_eq!(disallowed_err, CoreError::NotFound);

    // 3. Normalized rp_id (whitespace + mixed case) matches, and success touches lock_policy.
    clock.advance_both(Duration::from_secs(120));
    let (assertion, _) = core
        .passkey_get_assertion_with_usage(PasskeyAssertionRequest {
            rp_id: "  Example.COM  ".to_string(),
            challenge: vec![7, 8, 9],
            origin: "https://example.com".to_string(),
            credential_id: Some(created_a.credential_id.clone()),
            uv_verified: true,
            allow_credential_ids: vec![created_a.credential_id.clone()],
        })
        .expect("normalized rp_id with allowed credential_id must succeed");
    assert_eq!(assertion.credential_id, created_a.credential_id);
    assert_eq!(
        core.activity_state().last_wall,
        Some(1_700_000_120),
        "passkey_get_assertion_with_usage must touch lock_policy on success"
    );

    // 4. Advancing past idle timeout must lock the session via check_idle_timeout().
    clock.advance_both(Duration::from_secs(301));
    let locked_err = core
        .passkey_get_assertion_with_usage(PasskeyAssertionRequest {
            rp_id: "example.com".to_string(),
            challenge: vec![7, 8, 9],
            origin: "https://example.com".to_string(),
            credential_id: Some(created_a.credential_id),
            uv_verified: true,
            allow_credential_ids: vec![],
        })
        .expect_err("expired session must fail with Locked");
    assert_eq!(locked_err, CoreError::Locked);
    assert!(
        !core.is_unlocked(),
        "check_idle_timeout must actively drop and lock the expired session"
    );
}

#[tokio::test]
async fn test_legacy_cipher_update_clears_custom_field_linked_id() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let cipher_id = "cipher-clear-linked-id";

    let sync_body = json!({
        "profile": {
            "id": "acct-linked-id",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [{
            "id": cipher_id,
            "type": 2,
            "name": fixtures.enc_v2("Linked Field Note"),
            "favorite": false,
            "collectionIds": [],
            "secureNote": { "type": 0 },
            "fields": [{
                "type": 3,
                "name": fixtures.enc_v2("Linked Username"),
                "value": null,
                "linkedId": 100
            }]
        }],
        "folders": [],
        "collections": [],
        "organizations": []
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let captured = Arc::new(Mutex::new(None::<Value>));
    let captured_clone = Arc::clone(&captured);
    Mock::given(method("PUT"))
        .and(path(format!("/api/ciphers/{cipher_id}")))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            *captured_clone.lock().unwrap() = Some(body.clone());
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    let mut item = core.get_item(cipher_id).unwrap();
    assert_eq!(item.fields.len(), 1);
    assert_eq!(item.fields[0].linked_id, Some(100));

    item.fields[0].linked_id = None;
    let updated = core.update_item(cipher_id, item).await.unwrap();
    assert_eq!(updated.fields[0].linked_id, None);

    let sent = captured.lock().unwrap().clone().expect("PUT body captured");
    assert_eq!(
        sent["fields"][0]["linkedId"],
        Value::Null,
        "clearing linked_id must overwrite stale linkedId with null"
    );
}

#[tokio::test]
async fn test_sealed_blob_update_preserves_uri_extra_fields_when_null_uri_entry_precedes() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let cipher_id = "cipher-blob-null-uri";

    let blob_content = json!({
        "name": "Sealed Login",
        "notes": null,
        "typeData": {
            "type": "login",
            "username": "alice",
            "password": "secret",
            "uris": [
                { "uri": null, "extraGhost": "must-not-bleed" },
                { "uri": "https://example.com", "match": 0, "extraKeep": "real-meta" }
            ]
        }
    });
    let sealed_data = DefaultCryptoEngine
        .seal_cipher_blob(
            serde_json::to_vec(&blob_content).unwrap().as_slice(),
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&fixtures.user_key),
                existing_item_profile: Some(EncryptionProfile::V2),
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap();

    let sync_body = json!({
        "profile": {
            "id": "acct-blob-null-uri",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [{
            "id": cipher_id,
            "type": 1,
            "favorite": false,
            "collectionIds": [],
            "data": sealed_data
        }],
        "folders": [],
        "collections": [],
        "organizations": []
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let captured = Arc::new(Mutex::new(None::<Value>));
    let captured_clone = Arc::clone(&captured);
    Mock::given(method("PUT"))
        .and(path(format!("/api/ciphers/{cipher_id}")))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            *captured_clone.lock().unwrap() = Some(body.clone());
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    let mut item = core.get_item(cipher_id).unwrap();
    item.name = "Sealed Login Updated".to_string();
    core.update_item(cipher_id, item).await.unwrap();

    let sent = captured.lock().unwrap().clone().expect("PUT body captured");
    let new_sealed = sent["data"].as_str().expect("sealed data string");
    let unsealed = DefaultCryptoEngine
        .unseal_cipher_blob(
            new_sealed,
            &fw_crypto::DecryptContext {
                container_key: ContainerKey::User(&fixtures.user_key),
                cipher_key: None,
                verifying_key: None,
                require_signature_if_present: false,
            },
        )
        .unwrap();
    let parsed: Value = serde_json::from_slice(&unsealed).unwrap();
    let uris = parsed["typeData"]["uris"].as_array().unwrap();
    assert_eq!(uris.len(), 1);
    assert_eq!(uris[0]["uri"], json!("https://example.com"));
    assert_eq!(uris[0]["extraKeep"], json!("real-meta"));
    assert!(
        uris[0].get("extraGhost").is_none(),
        "null-uri entry metadata must not bleed onto subsequent valid URI"
    );
}

#[tokio::test]
async fn test_change_master_password_and_delete_account_commit_locally_when_idle_timeout_elapses_during_http(
) {
    let fixtures = V2TestFixtures::new();
    let account_id = AccountId("acct-idle-post-commit".to_string());
    let server = MockServer::start().await;
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let secrets = Arc::new(InMemorySecretStore::new());
    let temp_db =
        std::env::temp_dir().join(format!("fw-idle-post-commit-{}.sqlite", std::process::id()));
    let _ = std::fs::remove_file(&temp_db);

    let sync_body = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [{
            "id": "c-idle-1",
            "type": 2,
            "name": fixtures.enc_v2("My Note"),
            "favorite": false,
            "collectionIds": [],
            "secureNote": { "type": 0 }
        }],
        "folders": [],
        "collections": [],
        "organizations": []
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let clock_for_pw = Arc::clone(&clock);
    Mock::given(method("POST"))
        .and(path("/api/accounts/password"))
        .respond_with(move |_req: &Request| {
            // Simulate idle timeout expiring while the HTTP call is in flight.
            clock_for_pw.advance_both(Duration::from_secs(60));
            ResponseTemplate::new(200)
        })
        .expect(1)
        .mount(&server)
        .await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(&temp_db).unwrap(),
        secrets.clone(),
        clock.clone(),
        10,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();
    secrets
        .set_secret(&account_id, "biometric_enabled", b"1")
        .unwrap();

    // Advance near the idle limit; local password verification must touch lock_policy and
    // post-HTTP local rekey/wipe/lock must still run after the server returns HTTP 200.
    clock.advance_both(Duration::from_secs(9));
    let new_password = "rotated-password-after-idle";
    core.change_master_password(TEST_PASSWORD, new_password, Some("hint"))
        .await
        .expect("change_master_password must commit local rekey even if idle expired during HTTP");

    assert!(!core.is_unlocked());
    assert!(secrets
        .get_secret(&account_id, "access_token")
        .unwrap()
        .is_none());
    assert!(secrets
        .get_secret(&account_id, "biometric_enabled")
        .unwrap()
        .is_none());
    assert!(
        core.unlock_with_password(&account_id, TEST_PASSWORD)
            .is_err(),
        "old password must no longer unlock local SQLite mirror"
    );
    core.unlock_with_password(&account_id, new_password)
        .expect("new password must unlock rekeyed local SQLite mirror");
    assert_eq!(core.get_item("c-idle-1").unwrap().name, "My Note");
    core.lock();

    // Now test delete_account when idle timeout expires during POST /api/accounts/delete.
    let del_server = MockServer::start().await;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let new_mk = fixtures
        .engine
        .derive_master_key(TEST_EMAIL, new_password, &kdf)
        .unwrap();
    let new_wrapped_uk = wrap_user_key_v2(&new_mk, &fixtures.user_key, None)
        .unwrap()
        .0;
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&del_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-del-idle",
            "refresh_token": "rt-del-idle",
            "expires_in": 3600,
            "Key": new_wrapped_uk,
            "PrivateKey": fixtures.enc_private_key,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&del_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": account_id.0,
                "email": TEST_EMAIL,
                "key": new_wrapped_uk,
                "privateKey": fixtures.enc_private_key,
                "encryptionProfileHint": "v2"
            },
            "ciphers": [],
            "folders": [],
            "collections": [],
            "organizations": []
        })))
        .mount(&del_server)
        .await;
    let clock_for_del = Arc::clone(&clock);
    Mock::given(method("POST"))
        .and(path("/api/accounts/delete"))
        .respond_with(move |_req: &Request| {
            clock_for_del.advance_both(Duration::from_secs(60));
            ResponseTemplate::new(204)
        })
        .expect(1)
        .mount(&del_server)
        .await;

    core.configure_server(&del_server.uri(), None).unwrap();
    core.login_password(TEST_EMAIL, new_password, None, None)
        .await
        .unwrap();
    clock.advance_both(Duration::from_secs(9));
    core.delete_account(new_password)
        .await
        .expect("delete_account must purge local SQLite/secrets even if idle expired during HTTP");

    assert!(!core.is_unlocked());
    assert!(secrets
        .get_secret(&account_id, "access_token")
        .unwrap()
        .is_none());
    assert!(secrets
        .get_secret(&account_id, "refresh_token")
        .unwrap()
        .is_none());
    let reopened = VaultStore::open(&temp_db).unwrap();
    assert!(reopened.get_account_profile(&account_id).unwrap().is_none());
    assert!(reopened.list_account_ids().unwrap().is_empty());
    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_login_password_stages_before_persisting_and_blocks_existing_v2_to_v1_downgrade_on_login(
) {
    let fixtures = V2TestFixtures::new();
    let (sk, vk) = generate_signing_keypair();
    let account_id = AccountId("acct-login-stage-downgrade".to_string());
    let temp_db = std::env::temp_dir().join(format!(
        "fw-login-stage-downgrade-{}.sqlite",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&temp_db);
    let secrets = Arc::new(InMemorySecretStore::new());

    // 1. Establish a healthy V2 local mirror and stored tokens.
    let healthy_server = MockServer::start().await;
    let healthy_sync = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2",
            "userDecryptionOptions": { "verifyingKey": STANDARD.encode(vk.as_bytes()) }
        },
        "ciphers": [{
            "id": "c-healthy",
            "type": 2,
            "name": fixtures.enc_v2("Healthy Offline Note"),
            "favorite": false,
            "collectionIds": [],
            "secureNote": { "type": 0 }
        }],
        "folders": [],
        "collections": [],
        "organizations": []
    });
    mount_auth_and_sync(&healthy_server, &fixtures, healthy_sync).await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&healthy_server.uri(), None).unwrap(),
        VaultStore::open(&temp_db).unwrap(),
        secrets.clone(),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .expect("initial healthy V2 login");
    core.lock();

    // 2. Re-login against a server returning an invalid user-key signature: must fail BEFORE
    // overwriting SQLite or SecretStore tokens.
    let bad_sig_server = MockServer::start().await;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let mk = fixtures
        .engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let signed_uk = wrap_user_key_v2(&mk, &fixtures.user_key, Some(&sk))
        .unwrap()
        .0;
    let (uk_ct, uk_sig_b64) = signed_uk.split_once('|').unwrap();
    let mut uk_sig = STANDARD.decode(uk_sig_b64).unwrap();
    let last = uk_sig.len() - 1;
    uk_sig[last] ^= 0x01;
    let tampered_uk = format!("{uk_ct}|{}", STANDARD.encode(uk_sig));

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&bad_sig_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-poisoned",
            "refresh_token": "rt-poisoned",
            "expires_in": 3600,
            "Key": tampered_uk,
            "PrivateKey": fixtures.enc_private_key,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&bad_sig_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": account_id.0,
                "email": TEST_EMAIL,
                "key": tampered_uk,
                "privateKey": fixtures.enc_private_key,
                "encryptionProfileHint": "v2",
                "userDecryptionOptions": { "verifyingKey": STANDARD.encode(vk.as_bytes()) }
            },
            "ciphers": [],
            "folders": [],
            "collections": [],
            "organizations": []
        })))
        .mount(&bad_sig_server)
        .await;

    core.configure_server(&bad_sig_server.uri(), None).unwrap();
    assert_eq!(
        core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
            .await
            .unwrap_err(),
        CoreError::SignatureInvalid
    );
    assert_eq!(
        secrets
            .get_secret(&account_id, "access_token")
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(b"tok-test-access".as_slice()),
        "failed login_password must not overwrite SecretStore tokens"
    );
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .expect("prior healthy offline mirror must remain intact after failed login");
    assert_eq!(
        core.get_item("c-healthy").unwrap().name,
        "Healthy Offline Note"
    );
    core.lock();

    // 3. Re-login (both login_password and login_api_key) against a server attempting V2 -> V1
    // downgrade for the same account_id must fail closed with DowngradeBlocked before writing.
    let downgrade_server = MockServer::start().await;
    let v1_user_key = UserKey::new(vec![0x42; 64]);
    let v1_wrapped_uk = fixtures.engine.wrap_user_key(&mk, &v1_user_key).unwrap().0;

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&downgrade_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-downgraded",
            "refresh_token": "rt-downgraded",
            "expires_in": 3600,
            "Key": v1_wrapped_uk,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&downgrade_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": account_id.0,
                "email": TEST_EMAIL,
                "key": v1_wrapped_uk
            },
            "ciphers": [],
            "folders": [],
            "collections": [],
            "organizations": []
        })))
        .mount(&downgrade_server)
        .await;

    core.configure_server(&downgrade_server.uri(), None)
        .unwrap();
    assert_eq!(
        core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
            .await
            .unwrap_err(),
        CoreError::Crypto(CryptoError::DowngradeBlocked)
    );
    assert_eq!(
        core.login_api_key("user.client", "client-secret")
            .await
            .unwrap_err(),
        CoreError::Crypto(CryptoError::DowngradeBlocked)
    );
    assert_eq!(
        secrets
            .get_secret(&account_id, "access_token")
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(b"tok-test-access".as_slice()),
        "blocked downgrade login must not overwrite SecretStore tokens"
    );
    let stored_profile = VaultStore::open(&temp_db)
        .unwrap()
        .get_account_profile(&account_id)
        .unwrap()
        .expect("stored profile still present");
    assert_eq!(stored_profile.encryption_profile_hint, "v2");
    assert_eq!(stored_profile.encrypted_profile_key, fixtures.enc_user_key);
    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_live_sync_rejects_account_id_mismatch_and_org_v2_to_v1_downgrade() {
    const TEST_RSA_OAEP_SHA1_V2_COSE_ORG_KEY: &str =
        "4.BWetAGMNzSMVSceXk5yZUcVLbN92Lp1thwvYIpqOykN4ANv+Q09HorLI/VAgDARVKL0F6lAqkV05Wpy9DcDKv2MnWkBsVtvMACG1zaEH/PIuIu4fmmFTvgE+ftznuFjz44ar/VB53zEBHskv/+CzqcD/qDvZpFoh0HXWOs8x826WyFSLaTsLLSm1nKBtzjDV7onXRMgS341QdHdZkof7h8ymRbhDgCf8tlpsrmFB7ZD2qKqDi7IhHmeeUU7e6MTo/FFVEa21KpEaOmfN7naSSW0wlzx5L4XxFUBJICEcQr5fZvhm+EBoUPvwp3jDkXfsTn8ykJ9jkIFlR+yJ86QiMA==";

    let fixtures = V2TestFixtures::new();
    let acct_a = AccountId("acct-sync-a".to_string());
    let acct_b = AccountId("acct-sync-b".to_string());
    let temp_db =
        std::env::temp_dir().join(format!("fw-live-sync-guards-{}.sqlite", std::process::id()));
    let _ = std::fs::remove_file(&temp_db);

    // Seed a second account B in SQLite to confirm mismatched live sync never overwrites it.
    let mut store = VaultStore::open(&temp_db).unwrap();
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: acct_b.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: "bob@example.com".to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: None,
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: vec![("c-bob".to_string(), "{\"id\":\"c-bob\"}".to_string())],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .unwrap();

    let server = MockServer::start().await;
    let sync_responses = Arc::new(Mutex::new(std::collections::VecDeque::from([
        // 1. Initial login sync: account A with RSA-wrapped V2 COSE OrgKey.
        json!({
            "profile": {
                "id": acct_a.0,
                "email": TEST_EMAIL,
                "key": fixtures.enc_user_key,
                "privateKey": fixtures.enc_private_key,
                "encryptionProfileHint": "v2"
            },
            "ciphers": [],
            "folders": [],
            "collections": [],
            "organizations": [{
                "id": "org-v2",
                "name": "V2 Org",
                "enabled": true,
                "key": TEST_RSA_OAEP_SHA1_V2_COSE_ORG_KEY
            }]
        }),
        // 2. Live sync with mismatched account_id (pointing to account B).
        json!({
            "profile": {
                "id": acct_b.0,
                "email": TEST_EMAIL,
                "key": fixtures.enc_user_key,
                "privateKey": fixtures.enc_private_key,
                "encryptionProfileHint": "v2"
            },
            "ciphers": [],
            "folders": [],
            "collections": [],
            "organizations": []
        }),
        // 3. Live sync omitting profile.id (would derive fallback account_id != acct_a).
        json!({
            "profile": {
                "email": TEST_EMAIL,
                "key": fixtures.enc_user_key,
                "privateKey": fixtures.enc_private_key,
                "encryptionProfileHint": "v2"
            },
            "ciphers": [],
            "folders": [],
            "collections": [],
            "organizations": []
        }),
        // 4. Live sync attempting V2 -> V1 org downgrade (4.-wrapped 64-byte V1 OrgKey, no hint).
        json!({
            "profile": {
                "id": acct_a.0,
                "email": TEST_EMAIL,
                "key": fixtures.enc_user_key,
                "privateKey": fixtures.enc_private_key,
                "encryptionProfileHint": "v2"
            },
            "ciphers": [],
            "folders": [],
            "collections": [],
            "organizations": [{
                "id": "org-v2",
                "name": "V2 Org",
                "enabled": true,
                "key": TEST_RSA_OAEP_SHA1_TYPE4
            }]
        }),
    ])));

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-sync-guard",
            "refresh_token": "rt-sync-guard",
            "expires_in": 3600,
            "Key": fixtures.enc_user_key,
            "PrivateKey": fixtures.enc_private_key,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    let queue_clone = Arc::clone(&sync_responses);
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(move |_req: &Request| {
            let body = queue_clone
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected extra /api/sync");
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .expect("initial login");
    let orgs = core.list_organizations().unwrap();
    assert_eq!(orgs.len(), 1);
    assert_eq!(orgs[0].profile, EncryptionProfile::V2);

    // Sync #2: mismatched account_id must fail closed and leave account B untouched.
    assert!(matches!(core.sync().await, Err(CoreError::InvalidInput(_))));
    let reopened = VaultStore::open(&temp_db).unwrap();
    assert_eq!(
        reopened
            .get_account_profile(&acct_b)
            .unwrap()
            .unwrap()
            .email,
        "bob@example.com"
    );
    assert_eq!(reopened.list_raw_ciphers(&acct_b).unwrap().len(), 1);

    // Sync #3: omitted profile.id must also fail closed.
    assert!(matches!(core.sync().await, Err(CoreError::InvalidInput(_))));

    // Sync #4: V2 -> V1 org downgrade must fail closed with DowngradeBlocked.
    assert_eq!(
        core.sync().await.unwrap_err(),
        CoreError::Crypto(CryptoError::DowngradeBlocked)
    );
    let orgs_after = core.list_organizations().unwrap();
    assert_eq!(orgs_after.len(), 1);
    assert_eq!(orgs_after[0].profile, EncryptionProfile::V2);
    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_create_item_rejects_personal_item_with_collection_ids() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let sync_body = json!({
        "profile": {
            "id": "acct-personal-col-guard",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [],
        "folders": [],
        "collections": [],
        "organizations": []
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    let err = core
        .create_item(NewVaultItem {
            name: "Bad Personal Item".to_string(),
            notes: None,
            folder_id: None,
            organization_id: None,
            collection_ids: vec!["col-1".to_string()],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemData::SecureNote(SecureNoteData { note_type: 0 }),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::InvalidInput(_)));
}

#[tokio::test]
async fn test_decrypt_cipher_derives_profile_from_unwrapped_cipher_key_for_cross_wrapped_ciphers() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;

    // Case A: 7.-wrapped 64-byte V1 cipher_key with legacy 2. V1 fields.
    let v1_ck = fixtures
        .engine
        .generate_cipher_key(&EncryptionProfile::V1)
        .unwrap();
    let wrapped_v1_ck_in_v2 = fixtures
        .engine
        .encrypt_for_container(
            v1_ck.as_bytes(),
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&fixtures.user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap()
        .0;
    assert!(wrapped_v1_ck_in_v2.starts_with("7."));
    let v1_name = fixtures
        .engine
        .encrypt_for_container(
            b"Cross-Wrapped V1 Key Note",
            &EncryptContext {
                container_profile: EncryptionProfile::V1,
                container_key: ContainerKey::User(&fixtures.user_key),
                existing_item_profile: None,
                cipher_key: Some(&v1_ck),
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap()
        .0;

    // Case B: SealedCipherBlob (data: "7....") with 2.-wrapped V2 COSE cipher_key under V1 org.
    let v2_ck = fixtures
        .engine
        .generate_cipher_key(&EncryptionProfile::V2)
        .unwrap();
    let wrapped_v2_ck_in_v1 = fixtures
        .engine
        .encrypt_for_container(
            v2_ck.as_bytes(),
            &EncryptContext {
                container_profile: EncryptionProfile::V1,
                container_key: ContainerKey::Org(&fixtures.v1_org_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap()
        .0;
    assert!(wrapped_v2_ck_in_v1.starts_with("2."));
    let sealed_blob_v2_ck = fixtures
        .engine
        .seal_cipher_blob(
            serde_json::to_vec(&json!({
                "name": "Cross-Wrapped V2 Blob",
                "notes": null,
                "typeData": { "type": "secureNote", "noteType": 0 }
            }))
            .unwrap()
            .as_slice(),
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::Org(&fixtures.v1_org_key),
                existing_item_profile: Some(EncryptionProfile::V2),
                cipher_key: Some(&v2_ck),
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap();

    let cipher_b_raw = json!({
        "id": "c-v2-in-v1",
        "organizationId": "org-v1",
        "type": 2,
        "key": wrapped_v2_ck_in_v1,
        "data": sealed_blob_v2_ck,
        "favorite": false,
        "collectionIds": ["col-w"]
    });
    let sync_body = json!({
        "profile": {
            "id": "acct-cross-wrap-ck",
            "email": TEST_EMAIL,
            "key": fixtures.enc_user_key,
            "privateKey": fixtures.enc_private_key,
            "encryptionProfileHint": "v2"
        },
        "ciphers": [
            {
                "id": "c-v1-in-v2",
                "type": 2,
                "key": wrapped_v1_ck_in_v2,
                "name": v1_name,
                "favorite": false,
                "collectionIds": [],
                "secureNote": { "type": 0 }
            },
            cipher_b_raw.clone()
        ],
        "folders": [],
        "collections": [{
            "id": "col-w",
            "organizationId": "org-v1",
            "name": fixtures.enc_v1_org("Writable"),
            "readOnly": false
        }],
        "organizations": [{
            "id": "org-v1",
            "name": "Org V1",
            "enabled": true,
            "key": TEST_RSA_OAEP_SHA1_TYPE4
        }]
    });
    mount_auth_and_sync(&server, &fixtures, sync_body).await;

    let updated_a_raw = Arc::new(Mutex::new(None::<Value>));
    let updated_a_raw_clone = Arc::clone(&updated_a_raw);
    Mock::given(method("PUT"))
        .and(path("/api/ciphers/c-v1-in-v2"))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            *updated_a_raw_clone.lock().unwrap() = Some(body.clone());
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;
    let updated_b_raw = Arc::new(Mutex::new(Some(cipher_b_raw)));
    // Also mount attachment/v2 + upload mocks for both cross-wrapped ciphers.
    for (cid, raw_holder) in [
        ("c-v1-in-v2", Arc::clone(&updated_a_raw)),
        ("c-v2-in-v1", Arc::clone(&updated_b_raw)),
    ] {
        let upload_url = format!("{}/api/ciphers/{cid}/attachment/att-1", server.uri());
        let att_key_holder = Arc::new(Mutex::new((String::new(), String::new())));
        let att_key_write = Arc::clone(&att_key_holder);
        Mock::given(method("POST"))
            .and(path(format!("/api/ciphers/{cid}/attachment/v2")))
            .respond_with(move |req: &Request| {
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                let mut lock = att_key_write.lock().unwrap();
                lock.0 = body["fileName"].as_str().unwrap().to_string();
                lock.1 = body["key"].as_str().unwrap().to_string();
                let mut cipher = raw_holder.lock().unwrap().clone().unwrap();
                cipher["attachments"] = json!([{
                    "id": "att-1",
                    "fileName": lock.0,
                    "key": lock.1,
                    "size": 5
                }]);
                ResponseTemplate::new(200).set_body_json(json!({
                    "attachmentId": "att-1",
                    "url": upload_url,
                    "fileUploadType": 0,
                    "cipherResponse": cipher
                }))
            })
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/api/ciphers/{cid}/attachment/att-1")))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
    }

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(Path::new(":memory:")).unwrap(),
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .unwrap();

    // Case A must classify as V1 and allow both update_item and upload_attachment without InvalidKey.
    let mut item_a = core.get_item("c-v1-in-v2").unwrap();
    assert_eq!(item_a.profile, EncryptionProfile::V1);
    item_a.name = "Updated V1 Key Note".to_string();
    let updated_a = core
        .update_item("c-v1-in-v2", item_a)
        .await
        .expect("update_item succeeds with V1 profile for 7.-wrapped V1 cipher_key");
    assert_eq!(updated_a.profile, EncryptionProfile::V1);
    assert_eq!(updated_a.name, "Updated V1 Key Note");
    let with_att_a = core
        .upload_attachment("c-v1-in-v2", "v1.txt", b"hello")
        .await
        .expect("upload_attachment succeeds with V1 profile for 7.-wrapped V1 cipher_key");
    assert_eq!(with_att_a.attachments.len(), 1);
    assert_eq!(with_att_a.attachments[0].file_name, "v1.txt");

    // Case B must classify as V2 (restoring the V2->V1 downgrade guard on update_item against the
    // V1 org container AND allowing upload_attachment to encrypt with V2 COSE cipher_key).
    let mut item_b = core.get_item("c-v2-in-v1").unwrap();
    assert_eq!(item_b.profile, EncryptionProfile::V2);
    item_b.name = "Updated V2 Blob".to_string();
    assert_eq!(
        core.update_item("c-v2-in-v1", item_b).await.unwrap_err(),
        CoreError::DowngradeConfirmationRequired {
            from: EncryptionProfile::V2,
            to: EncryptionProfile::V1,
        }
    );
    let with_att_b = core
        .upload_attachment("c-v2-in-v1", "v2.txt", b"hello")
        .await
        .expect("upload_attachment succeeds with V2 profile for 2.-wrapped V2 COSE cipher_key");
    assert_eq!(with_att_b.profile, EncryptionProfile::V2);
    assert_eq!(with_att_b.attachments.len(), 1);
    assert_eq!(with_att_b.attachments[0].file_name, "v2.txt");

    // Case C: raw.key wrapping a malformed 32-byte key must fail closed with InvalidKey.
    let bogus_wrapped = fixtures
        .engine
        .encrypt_for_container(
            &[0xAAu8; 32],
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&fixtures.user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap()
        .0;
    let bad_account = AccountId("acct-bogus-ck".to_string());
    let mut bad_store = VaultStore::open(Path::new(":memory:")).unwrap();
    bad_store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: bad_account.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: None,
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: vec![(
                "c-bogus-ck".to_string(),
                json!({
                    "id": "c-bogus-ck",
                    "type": 2,
                    "key": bogus_wrapped,
                    "name": fixtures.enc_v2("Bogus"),
                    "favorite": false,
                    "collectionIds": [],
                    "secureNote": { "type": 0 }
                })
                .to_string(),
            )],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .unwrap();
    let mut bad_core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        bad_store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    assert_eq!(
        bad_core
            .unlock_with_password(&bad_account, TEST_PASSWORD)
            .unwrap_err(),
        CoreError::Crypto(CryptoError::InvalidKey)
    );
}

#[test]
fn test_find_matching_passkey_fails_closed_on_any_invalid_signature_and_orders_deterministically() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    let fixtures = V2TestFixtures::new();
    let (sk, vk) = generate_signing_keypair();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .unwrap();
    let key_value_b64 = URL_SAFE_NO_PAD.encode(pkcs8.as_ref());

    // Part A: 20 valid Login items + 1 tampered item all matching `example.com`.
    // Regardless of HashMap iteration order, discoverable AND allow_credential_ids lookups
    // must ALWAYS fail closed with SignatureInvalid.
    let mut ciphers = Vec::new();
    let mut all_cred_ids = Vec::new();
    for i in 0..20u8 {
        let cid = URL_SAFE_NO_PAD.encode(format!("valid-cred-id-{i:02}-padding-bytes"));
        all_cred_ids.push(cid.clone());
        ciphers.push((
            format!("valid-item-{i:02}"),
            json!({
                "id": format!("valid-item-{i:02}"),
                "type": 1,
                "name": fixtures.enc_v2(&format!("Valid Login {i:02}")),
                "favorite": false,
                "collectionIds": [],
                "login": {
                    "username": fixtures.enc_v2("alice"),
                    "uris": [],
                    "fido2Credentials": [{
                        "credentialId": cid,
                        "keyType": "public-key",
                        "keyAlgorithm": "ECDSA",
                        "keyCurve": "P-256",
                        "keyValue": fixtures.enc_v2(&key_value_b64),
                        "rpId": "example.com",
                        "userHandle": URL_SAFE_NO_PAD.encode(b"u"),
                        "counter": 0,
                        "discoverable": true,
                        "creationDate": format!("2026-12-{:02}T00:00:00.000Z", 1 + i)
                    }]
                }
            })
            .to_string(),
        ));
    }

    let signed_name = fixtures.enc_v2_signed("Tampered Login", Some(&sk));
    let (base, sig_b64) = signed_name.split_once('|').unwrap();
    let mut sig_bytes = STANDARD.decode(sig_b64).unwrap();
    let last = sig_bytes.len() - 1;
    sig_bytes[last] ^= 0x01;
    let bad_sig = STANDARD.encode(sig_bytes);
    let bad_cid = URL_SAFE_NO_PAD.encode(b"tampered-cred-id-padding-bytes-99");
    all_cred_ids.push(bad_cid.clone());

    ciphers.push((
        "tampered-item".to_string(),
        json!({
            "id": "tampered-item",
            "type": 1,
            "name": base,
            "favorite": false,
            "collectionIds": [],
            "fwSignatures": { "name": bad_sig },
            "login": {
                "username": fixtures.enc_v2("mallory"),
                "uris": [],
                "fido2Credentials": [{
                    "credentialId": bad_cid,
                    "keyType": "public-key",
                    "keyAlgorithm": "ECDSA",
                    "keyCurve": "P-256",
                    "keyValue": fixtures.enc_v2(&key_value_b64),
                    "rpId": "example.com",
                    "userHandle": URL_SAFE_NO_PAD.encode(b"m"),
                    "counter": 0,
                    "discoverable": true,
                    "creationDate": "2020-01-01T00:00:00.000Z"
                }]
            }
        })
        .to_string(),
    ));

    let account_id = AccountId("acct-pk-det-sig".to_string());
    let mut store = VaultStore::open(Path::new(":memory:")).unwrap();
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: account_id.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: Some(fixtures.enc_private_key.clone()),
                user_decryption_options_json: Some(
                    json!({ "verifyingKey": STANDARD.encode(vk.as_bytes()) }).to_string(),
                ),
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: ciphers.clone(),
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .unwrap();

    let mut core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .unwrap();

    let discoverable_req = PasskeyAssertionRequest {
        rp_id: "example.com".to_string(),
        challenge: b"challenge".to_vec(),
        origin: "https://example.com".to_string(),
        credential_id: None,
        uv_verified: true,
        allow_credential_ids: vec![],
    };
    assert_eq!(
        core.check_passkey_assert_preconditions(&discoverable_req)
            .unwrap_err(),
        CoreError::SignatureInvalid
    );
    assert_eq!(
        core.passkey_get_assertion(discoverable_req).unwrap_err(),
        CoreError::SignatureInvalid
    );

    let allow_list_req = PasskeyAssertionRequest {
        rp_id: "example.com".to_string(),
        challenge: b"challenge".to_vec(),
        origin: "https://example.com".to_string(),
        credential_id: None,
        uv_verified: true,
        allow_credential_ids: all_cred_ids.clone(),
    };
    assert_eq!(
        core.check_passkey_assert_preconditions(&allow_list_req)
            .unwrap_err(),
        CoreError::SignatureInvalid
    );
    assert_eq!(
        core.passkey_get_assertion(allow_list_req).unwrap_err(),
        CoreError::SignatureInvalid
    );

    // Part B: With only valid items, assertion selection must deterministically match
    // list_matching_passkeys()[0] (newest creationDate, then item_name, then credential_id).
    ciphers.pop(); // remove tampered item
    all_cred_ids.pop();
    let valid_acct = AccountId("acct-pk-det-order".to_string());
    let mut valid_store = VaultStore::open(Path::new(":memory:")).unwrap();
    valid_store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: valid_acct.clone(),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: Some(fixtures.enc_private_key.clone()),
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers,
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .unwrap();
    let mut valid_core = make_core(
        ServerEndpoints::self_hosted("http://127.0.0.1:9", None).unwrap(),
        valid_store,
        Arc::new(InMemorySecretStore::new()),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );
    valid_core
        .unlock_with_password(&valid_acct, TEST_PASSWORD)
        .unwrap();

    let listed = valid_core
        .list_matching_passkeys("example.com", "https://example.com", &[])
        .unwrap();
    assert_eq!(listed.len(), 20);
    let expected_top = listed[0].credential_id.clone();

    let disc_resp = valid_core
        .passkey_get_assertion(PasskeyAssertionRequest {
            rp_id: "example.com".to_string(),
            challenge: b"challenge".to_vec(),
            origin: "https://example.com".to_string(),
            credential_id: None,
            uv_verified: true,
            allow_credential_ids: vec![],
        })
        .unwrap();
    assert_eq!(disc_resp.credential_id, expected_top);

    let allow_resp = valid_core
        .passkey_get_assertion(PasskeyAssertionRequest {
            rp_id: "example.com".to_string(),
            challenge: b"challenge".to_vec(),
            origin: "https://example.com".to_string(),
            credential_id: None,
            uv_verified: true,
            allow_credential_ids: all_cred_ids,
        })
        .unwrap();
    assert_eq!(allow_resp.credential_id, expected_top);
}

#[tokio::test]
async fn test_type2_wrapped_v2_cose_key_omitted_hint_persists_v2_and_blocks_downgrade() {
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let old_mk = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let v2_cose_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let type2_wrapped_v2 = engine.wrap_user_key(&old_mk, &v2_cose_key).unwrap().0;
    assert!(
        type2_wrapped_v2.starts_with("2."),
        "official Bitwarden Cloud wraps V2 COSE UserKey inside a 2. outer envelope"
    );

    let enc_note_name = engine
        .encrypt_for_container(
            b"Cloud V2 Note",
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&v2_cose_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap()
        .0;

    let account_id = AccountId("acct-type2-v2-cose".to_string());
    let temp_db =
        std::env::temp_dir().join(format!("fw-type2-v2-cose-{}.sqlite", uuid::Uuid::new_v4()));

    // (a) Initial login_password with 2.-wrapped V2 COSE key and OMITTED encryptionProfileHint
    // must persist "v2" in SQLite and report "v2" via active_account_metadata().
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-cloud-v2",
            "refresh_token": "rt-cloud-v2",
            "expires_in": 3600,
            "Key": type2_wrapped_v2,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": account_id.0,
                "email": TEST_EMAIL,
                "key": type2_wrapped_v2
            },
            "ciphers": [{
                "id": "c-v2-note",
                "type": 2,
                "name": enc_note_name,
                "favorite": false,
                "collectionIds": []
            }],
            "folders": [],
            "collections": [],
            "organizations": []
        })))
        .mount(&server)
        .await;

    let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(&temp_db).unwrap(),
        Arc::clone(&secrets),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );

    let logged_in_id = core
        .login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .expect("initial login_password with 2.-wrapped V2 COSE key must succeed");
    assert_eq!(logged_in_id, account_id);
    assert_eq!(core.get_item("c-v2-note").unwrap().name, "Cloud V2 Note");
    assert_eq!(
        core.active_account_metadata()
            .expect("active metadata")
            .encryption_profile_hint,
        "v2"
    );
    let stored = VaultStore::open(&temp_db)
        .unwrap()
        .get_account_profile(&account_id)
        .unwrap()
        .expect("stored profile");
    assert_eq!(stored.encryption_profile_hint, "v2");

    // (b) Subsequent sync() and login_api_key() with omitted encryptionProfileHint must succeed
    // without false-positive DowngradeBlocked and keep "v2" persisted.
    core.sync()
        .await
        .expect("subsequent sync with omitted hint must not false-positive DowngradeBlocked");
    assert_eq!(
        core.active_account_metadata()
            .expect("metadata after sync")
            .encryption_profile_hint,
        "v2"
    );

    core.login_api_key("user.client", "client-secret")
        .await
        .expect("subsequent login_api_key with omitted hint must keep v2");
    assert_eq!(
        core.active_account_metadata()
            .expect("metadata after login_api_key")
            .encryption_profile_hint,
        "v2"
    );
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .expect("unlock after login_api_key must still succeed as V2");
    assert_eq!(core.get_item("c-v2-note").unwrap().name, "Cloud V2 Note");

    // (c) Explicit server "v1" hint must still fail closed with DowngradeBlocked across
    // sync(), login_password(), and login_api_key().
    let explicit_v1_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&explicit_v1_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-explicit-v1",
            "refresh_token": "rt-explicit-v1",
            "expires_in": 3600,
            "Key": type2_wrapped_v2,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&explicit_v1_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": account_id.0,
                "email": TEST_EMAIL,
                "key": type2_wrapped_v2,
                "encryptionProfileHint": "v1"
            },
            "ciphers": [],
            "folders": [],
            "collections": [],
            "organizations": []
        })))
        .mount(&explicit_v1_server)
        .await;

    // Make session online against explicit_v1_server by syncing via login_password first? No:
    // keep session unlocked on server, then point to explicit_v1_server for sync/login checks.
    core.configure_server(&explicit_v1_server.uri(), None)
        .unwrap();
    // Re-login with explicit "v1" hint must fail closed.
    assert_eq!(
        core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
            .await
            .unwrap_err(),
        CoreError::Crypto(CryptoError::DowngradeBlocked)
    );
    assert_eq!(
        core.login_api_key("user.client", "client-secret")
            .await
            .unwrap_err(),
        CoreError::Crypto(CryptoError::DowngradeBlocked)
    );
    // Also verify live sync() against an explicit "v1" hint fails closed.
    let sync_v1_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&sync_v1_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-sync-v1",
            "refresh_token": "rt-sync-v1",
            "expires_in": 3600,
            "Key": type2_wrapped_v2,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&sync_v1_server)
        .await;
    let sync_step = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sync_step_clone = Arc::clone(&sync_step);
    let key_for_sync = type2_wrapped_v2.clone();
    let acct_for_sync = account_id.0.clone();
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(move |_req: &Request| {
            let n = sync_step_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let profile = if n == 0 {
                json!({
                    "id": acct_for_sync,
                    "email": TEST_EMAIL,
                    "key": key_for_sync
                })
            } else {
                json!({
                    "id": acct_for_sync,
                    "email": TEST_EMAIL,
                    "key": key_for_sync,
                    "encryptionProfileHint": "v1"
                })
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "profile": profile,
                "ciphers": [],
                "folders": [],
                "collections": [],
                "organizations": []
            }))
        })
        .mount(&sync_v1_server)
        .await;

    core.configure_server(&sync_v1_server.uri(), None).unwrap();
    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .expect("re-login with omitted hint must succeed");
    assert_eq!(
        core.sync().await.unwrap_err(),
        CoreError::Crypto(CryptoError::DowngradeBlocked)
    );
    assert_eq!(
        core.active_account_metadata()
            .expect("metadata unchanged after blocked sync")
            .encryption_profile_hint,
        "v2"
    );
    core.lock();

    // (d) Remote master-password change + 2.-wrapped 64-byte V1 UserKey (omitted hint):
    // old stored encrypted_profile_key cannot unwrap with new_mk, so persisted "v2" hint MUST
    // still block the V2 -> V1 downgrade before persisting!
    let new_password = "brand new rotated password 2026!";
    let new_mk = engine
        .derive_master_key(TEST_EMAIL, new_password, &kdf)
        .unwrap();
    let v1_user_key = UserKey::new(vec![0x5a; 64]);
    let type2_wrapped_v1 = engine.wrap_user_key(&new_mk, &v1_user_key).unwrap().0;
    assert!(type2_wrapped_v1.starts_with("2."));

    let downgrade_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&downgrade_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-rotated-downgrade",
            "refresh_token": "rt-rotated-downgrade",
            "expires_in": 3600,
            "Key": type2_wrapped_v1,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&downgrade_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": account_id.0,
                "email": TEST_EMAIL,
                "key": type2_wrapped_v1
            },
            "ciphers": [],
            "folders": [],
            "collections": [],
            "organizations": []
        })))
        .mount(&downgrade_server)
        .await;

    core.configure_server(&downgrade_server.uri(), None)
        .unwrap();
    assert_eq!(
        core.login_password(TEST_EMAIL, new_password, None, None)
            .await
            .unwrap_err(),
        CoreError::Crypto(CryptoError::DowngradeBlocked)
    );
    let stored_after = VaultStore::open(&temp_db)
        .unwrap()
        .get_account_profile(&account_id)
        .unwrap()
        .expect("stored profile intact");
    assert_eq!(stored_after.encryption_profile_hint, "v2");
    assert_eq!(stored_after.encrypted_profile_key, type2_wrapped_v2);
    assert_eq!(
        secrets
            .get_secret(&account_id, "access_token")
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(b"tok-sync-v1".as_slice()),
        "blocked downgrade must not overwrite stored tokens"
    );

    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_unlock_with_password_and_reconnect_stops_if_idle_locked_during_reconnect() {
    let fixtures = V2TestFixtures::new();
    let server = MockServer::start().await;
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let clock_for_sync = Arc::clone(&clock);

    // During try_reconnect_online(), GET /api/sync takes longer than idle_timeout_secs (60s)
    // and returns 401; try_reconnect_online() calls check_idle_timeout() -> lock().
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(move |_req: &Request| {
            clock_for_sync.advance_both(Duration::from_secs(120));
            ResponseTemplate::new(401)
        })
        .expect(1)
        .mount(&server)
        .await;

    // Silent password re-auth MUST NOT be fired once try_reconnect_online() idle-locked the session.
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-should-not-mint",
            "expires_in": 3600
        })))
        .expect(0)
        .mount(&server)
        .await;

    let account_id = AccountId("acct-idle-lock-reconnect".to_string());
    let mut store = VaultStore::open(Path::new(":memory:")).unwrap();
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: account_id.clone(),
                server_url: format!("{}/api", server.uri()),
                identity_url: format!("{}/identity", server.uri()),
                email: TEST_EMAIL.to_string(),
                kdf_json: fixtures.kdf_json.clone(),
                encrypted_profile_key: fixtures.enc_user_key.clone(),
                encrypted_private_key: Some(fixtures.enc_private_key.clone()),
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: vec![],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .unwrap();

    let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret(&account_id, "access_token", b"expired-access-token")
        .unwrap();

    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        store,
        Arc::clone(&secrets),
        Arc::clone(&clock),
        60,
    );

    core.unlock_with_password_and_reconnect(&account_id, TEST_PASSWORD)
        .await
        .expect("unlock_with_password_and_reconnect returns Ok(()) when idle-locked");
    assert!(
        !core.is_unlocked(),
        "session must remain locked after idle timeout during try_reconnect_online"
    );
}

#[tokio::test]
async fn test_login_api_key_rejects_unrecognized_profile_hint_without_overwriting_v2() {
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let mk = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let v2_cose_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let type2_wrapped_v2 = engine.wrap_user_key(&mk, &v2_cose_key).unwrap().0;
    let v1_user_key = UserKey::new(vec![0x42; 64]);
    let type2_wrapped_v1 = engine.wrap_user_key(&mk, &v1_user_key).unwrap().0;
    assert!(type2_wrapped_v2.starts_with("2."));
    assert!(type2_wrapped_v1.starts_with("2."));

    let enc_note_name = engine
        .encrypt_for_container(
            b"Protected V2 Note",
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&v2_cose_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap()
        .0;

    let account_id = AccountId("acct-unrecognized-hint".to_string());
    let temp_db = std::env::temp_dir().join(format!(
        "fw-unrecognized-hint-{}.sqlite",
        uuid::Uuid::new_v4()
    ));

    let good_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&good_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-good-v2",
            "refresh_token": "rt-good-v2",
            "expires_in": 3600,
            "Key": type2_wrapped_v2,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&good_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": account_id.0,
                "email": TEST_EMAIL,
                "key": type2_wrapped_v2
            },
            "ciphers": [{
                "id": "c-v2-protected",
                "type": 2,
                "name": enc_note_name,
                "favorite": false,
                "collectionIds": []
            }],
            "folders": [],
            "collections": [],
            "organizations": []
        })))
        .mount(&good_server)
        .await;

    let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let mut core = make_core(
        ServerEndpoints::self_hosted(&good_server.uri(), None).unwrap(),
        VaultStore::open(&temp_db).unwrap(),
        Arc::clone(&secrets),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );

    core.login_password(TEST_EMAIL, TEST_PASSWORD, None, None)
        .await
        .expect("initial V2 login succeeds");
    assert_eq!(
        core.active_account_metadata()
            .expect("metadata")
            .encryption_profile_hint,
        "v2"
    );
    core.lock();

    // Compromised server returns an unrecognized non-empty hint ("legacy") with a downgraded
    // 2.-wrapped 64-byte V1 UserKey. login_api_key MUST fail closed and leave SQLite/tokens intact.
    let bad_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-malicious-legacy",
            "refresh_token": "rt-malicious-legacy",
            "expires_in": 3600,
            "Key": type2_wrapped_v1,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&bad_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": account_id.0,
                "email": TEST_EMAIL,
                "key": type2_wrapped_v1,
                "encryptionProfileHint": " legacy "
            },
            "ciphers": [],
            "folders": [],
            "collections": [],
            "organizations": []
        })))
        .mount(&bad_server)
        .await;

    core.configure_server(&bad_server.uri(), None).unwrap();
    let err = core
        .login_api_key("user.client", "client-secret")
        .await
        .unwrap_err();
    assert_eq!(
        err,
        CoreError::Crypto(CryptoError::UnsupportedEncryptionVersion(
            "legacy".to_string()
        ))
    );

    let stored = VaultStore::open(&temp_db)
        .unwrap()
        .get_account_profile(&account_id)
        .unwrap()
        .expect("stored profile intact");
    assert_eq!(stored.encryption_profile_hint, "v2");
    assert_eq!(stored.encrypted_profile_key, type2_wrapped_v2);
    assert_eq!(
        secrets
            .get_secret(&account_id, "access_token")
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(b"tok-good-v2".as_slice())
    );

    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .expect("stored V2 account must still unlock cleanly");
    assert_eq!(
        core.get_item("c-v2-protected").unwrap().name,
        "Protected V2 Note"
    );

    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_unlock_promotes_and_persists_v2_profile_hint_after_api_key_login() {
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let old_mk = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let v2_cose_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let type2_wrapped_v2 = engine.wrap_user_key(&old_mk, &v2_cose_key).unwrap().0;
    assert!(type2_wrapped_v2.starts_with("2."));

    let enc_note_name = engine
        .encrypt_for_container(
            b"API Key Cloud V2 Note",
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&v2_cose_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .unwrap()
        .0;

    let account_id = AccountId("acct-api-key-promote-v2".to_string());
    let temp_db = std::env::temp_dir().join(format!(
        "fw-api-key-promote-v2-{}.sqlite",
        uuid::Uuid::new_v4()
    ));

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-api-v2",
            "refresh_token": "rt-api-v2",
            "expires_in": 3600,
            "Key": type2_wrapped_v2,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": account_id.0,
                "email": TEST_EMAIL,
                "key": type2_wrapped_v2
            },
            "ciphers": [{
                "id": "c-api-v2-note",
                "type": 2,
                "name": enc_note_name,
                "favorite": false,
                "collectionIds": []
            }],
            "folders": [],
            "collections": [],
            "organizations": []
        })))
        .mount(&server)
        .await;

    let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let mut core = make_core(
        ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
        VaultStore::open(&temp_db).unwrap(),
        Arc::clone(&secrets),
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    );

    // 1. Initial login_api_key with 2.-wrapped V2 COSE key and omitted hint stores "" while locked.
    let logged_in_id = core
        .login_api_key("user.client", "client-secret")
        .await
        .expect("login_api_key succeeds");
    assert_eq!(logged_in_id, account_id);
    assert_eq!(
        core.active_account_metadata()
            .expect("metadata after login_api_key")
            .encryption_profile_hint,
        ""
    );

    // 2. unlock_with_password unwraps the V2 COSE key, promotes hint to "v2", and persists it.
    core.unlock_with_password(&account_id, TEST_PASSWORD)
        .expect("unlock_with_password succeeds");
    assert_eq!(
        core.get_item("c-api-v2-note").unwrap().name,
        "API Key Cloud V2 Note"
    );
    assert_eq!(
        core.active_account_metadata()
            .expect("metadata after unlock_with_password")
            .encryption_profile_hint,
        "v2"
    );
    let stored_after_pw = VaultStore::open(&temp_db)
        .unwrap()
        .get_account_profile(&account_id)
        .unwrap()
        .expect("stored profile after unlock_with_password");
    assert_eq!(stored_after_pw.encryption_profile_hint, "v2");

    // 3. Also verify unlock_with_biometrics promotes and persists "v2" from an empty/legacy hint.
    let bio_status = core
        .set_biometric_unlock(true)
        .expect("enable biometric unlock");
    assert!(bio_status.enabled_by_user);
    core.lock();

    let mut legacy_profile = stored_after_pw.clone();
    legacy_profile.encryption_profile_hint = String::new();
    VaultStore::open(&temp_db)
        .unwrap()
        .upsert_account_profile(&legacy_profile)
        .unwrap();
    assert_eq!(
        core.active_account_metadata()
            .expect("metadata before biometric unlock")
            .encryption_profile_hint,
        ""
    );

    core.unlock_with_biometrics(&account_id)
        .expect("unlock_with_biometrics succeeds");
    assert_eq!(
        core.active_account_metadata()
            .expect("metadata after unlock_with_biometrics")
            .encryption_profile_hint,
        "v2"
    );
    let stored_after_bio = VaultStore::open(&temp_db)
        .unwrap()
        .get_account_profile(&account_id)
        .unwrap()
        .expect("stored profile after unlock_with_biometrics");
    assert_eq!(stored_after_bio.encryption_profile_hint, "v2");
    core.lock();

    // 4. Subsequent remote password rotation + downgraded 2.-wrapped V1 key with omitted hint
    // must fail closed with DowngradeBlocked thanks to the persisted "v2" hint.
    let new_password = "rotated-password-after-api-key-login!";
    let new_mk = engine
        .derive_master_key(TEST_EMAIL, new_password, &kdf)
        .unwrap();
    let v1_user_key = UserKey::new(vec![0x77; 64]);
    let type2_wrapped_v1 = engine.wrap_user_key(&new_mk, &v1_user_key).unwrap().0;
    assert!(type2_wrapped_v1.starts_with("2."));

    let downgrade_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&downgrade_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-downgrade-v1",
            "refresh_token": "rt-downgrade-v1",
            "expires_in": 3600,
            "Key": type2_wrapped_v1,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&downgrade_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": account_id.0,
                "email": TEST_EMAIL,
                "key": type2_wrapped_v1
            },
            "ciphers": [],
            "folders": [],
            "collections": [],
            "organizations": []
        })))
        .mount(&downgrade_server)
        .await;

    core.configure_server(&downgrade_server.uri(), None)
        .unwrap();
    assert_eq!(
        core.login_password(TEST_EMAIL, new_password, None, None)
            .await
            .unwrap_err(),
        CoreError::Crypto(CryptoError::DowngradeBlocked)
    );
    let stored_final = VaultStore::open(&temp_db)
        .unwrap()
        .get_account_profile(&account_id)
        .unwrap()
        .expect("stored profile intact after blocked downgrade");
    assert_eq!(stored_final.encryption_profile_hint, "v2");
    assert_eq!(stored_final.encrypted_profile_key, type2_wrapped_v2);

    let _ = std::fs::remove_file(&temp_db);
}

#[tokio::test]
async fn test_unlock_with_password_and_reconnect_locks_if_idle_expired_during_failed_silent_reauth()
{
    let fixtures = V2TestFixtures::new();

    // Case 1: silent re-auth POST /identity/connect/token exceeds idle_timeout_secs and fails.
    {
        let server = MockServer::start().await;
        let clock = Arc::new(MockClock::new(1_700_000_000));
        let clock_for_login = Arc::clone(&clock);

        Mock::given(method("POST"))
            .and(path("/identity/connect/token"))
            .respond_with(move |_req: &Request| {
                clock_for_login.advance_both(Duration::from_secs(120));
                ResponseTemplate::new(500)
            })
            .expect(1)
            .mount(&server)
            .await;

        let account_id = AccountId("acct-idle-lock-reauth-login-err".to_string());
        let mut store = VaultStore::open(Path::new(":memory:")).unwrap();
        store
            .replace_sync_snapshot(&SyncSnapshot {
                profile: StoredAccountProfile {
                    account_id: account_id.clone(),
                    server_url: format!("{}/api", server.uri()),
                    identity_url: format!("{}/identity", server.uri()),
                    email: TEST_EMAIL.to_string(),
                    kdf_json: fixtures.kdf_json.clone(),
                    encrypted_profile_key: fixtures.enc_user_key.clone(),
                    encrypted_private_key: Some(fixtures.enc_private_key.clone()),
                    user_decryption_options_json: None,
                    account_revision: None,
                    encryption_profile_hint: "v2".to_string(),
                    last_sync_utc: None,
                },
                ciphers: vec![],
                folders: vec![],
                collections: vec![],
                organizations: vec![],
            })
            .unwrap();

        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let mut core = make_core(
            ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
            store,
            secrets,
            clock,
            60,
        );

        core.unlock_with_password_and_reconnect(&account_id, TEST_PASSWORD)
            .await
            .expect("unlock_with_password_and_reconnect returns Ok(()) on failed silent re-auth");
        assert!(
            !core.is_unlocked(),
            "session must be locked after idle timeout expires during failed silent login_password"
        );
    }

    // Case 2: silent re-auth login succeeds, then GET /api/sync exceeds idle_timeout_secs and fails.
    {
        let server = MockServer::start().await;
        let clock = Arc::new(MockClock::new(1_700_000_000));
        let clock_for_sync = Arc::clone(&clock);

        Mock::given(method("POST"))
            .and(path("/identity/connect/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "tok-reauth-sync-err",
                "refresh_token": "rt-reauth-sync-err",
                "expires_in": 3600,
                "Key": fixtures.enc_user_key,
                "Kdf": 0,
                "KdfIterations": TEST_KDF_ITERATIONS
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/api/sync"))
            .respond_with(move |_req: &Request| {
                clock_for_sync.advance_both(Duration::from_secs(120));
                ResponseTemplate::new(503)
            })
            .expect(1)
            .mount(&server)
            .await;

        let account_id = AccountId("acct-idle-lock-reauth-sync-err".to_string());
        let mut store = VaultStore::open(Path::new(":memory:")).unwrap();
        store
            .replace_sync_snapshot(&SyncSnapshot {
                profile: StoredAccountProfile {
                    account_id: account_id.clone(),
                    server_url: format!("{}/api", server.uri()),
                    identity_url: format!("{}/identity", server.uri()),
                    email: TEST_EMAIL.to_string(),
                    kdf_json: fixtures.kdf_json.clone(),
                    encrypted_profile_key: fixtures.enc_user_key.clone(),
                    encrypted_private_key: Some(fixtures.enc_private_key.clone()),
                    user_decryption_options_json: None,
                    account_revision: None,
                    encryption_profile_hint: "v2".to_string(),
                    last_sync_utc: None,
                },
                ciphers: vec![],
                folders: vec![],
                collections: vec![],
                organizations: vec![],
            })
            .unwrap();

        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let mut core = make_core(
            ServerEndpoints::self_hosted(&server.uri(), None).unwrap(),
            store,
            secrets,
            clock,
            60,
        );

        core.unlock_with_password_and_reconnect(&account_id, TEST_PASSWORD)
            .await
            .expect("unlock_with_password_and_reconnect returns Ok(()) on failed post-reauth sync");
        assert!(
            !core.is_unlocked(),
            "session must be locked after idle timeout expires during failed post-reauth sync"
        );
    }
}
