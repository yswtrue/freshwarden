use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use data_encoding::BASE32_NOPAD;
use fw_api::{BitwardenApiClient, ServerEndpoints};
use fw_core::{
    CipherType, CoreError, LoginData, LoginUri, MockClock, NewVaultItem, PassphraseGenOptions,
    PasskeyAssertionRequest, PasskeyCreateRequest, PasswordGenOptions, SecureNoteData,
    UriMatchType, UsernameGenOptions, VaultCore, VaultItem, VaultItemData,
};
use fw_crypto::{
    ContainerKey, CryptoEngine, DefaultCryptoEngine, EncryptContext, EncryptedBlob,
    EncryptionProfile, KdfConfig, OrgKey, SignatureStatus, UserKey, generate_signing_keypair,
    generate_xaes256_gcm_key, wrap_user_key_v2,
};
use fw_storage::{
    AccountId, InMemorySecretStore, SecretStore, StoredAccountProfile, SyncSnapshot, VaultStore,
};
use ring::digest;
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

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
            .unwrap_org_key_rsa(&priv_der, &EncryptedBlob(TEST_RSA_OAEP_SHA1_TYPE4.to_string()))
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

    let updated = core.update_item(cipher_id, item).await.expect("update item");
    assert_eq!(updated.profile, EncryptionProfile::V2);

    let sent = captured.lock().unwrap();
    assert_eq!(sent.len(), 1);
    let body = &sent[0];
    assert_eq!(body["futureServerFlag"], json!(true));
    assert_eq!(body["futureNested"], json!({ "alpha": 1, "beta": "keep-me" }));
    assert_eq!(body["login"]["futureLoginField"], json!("preserve-login-extra"));
    assert_eq!(body["revisionDate"], json!("2026-12-20T12:00:00.000Z"));

    let new_pw_enc = body["login"]["password"].as_str().expect("encrypted password");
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
        sent[0]["login"]["password"].as_str().unwrap().starts_with("2."),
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

    let item = core.get_item(cipher_id).expect("read should expose warning");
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
                make_cipher("base", "BaseDomain", "https://auth.example.co.uk/login", Some(0))
                    .to_string(),
            ),
            (
                "host".to_string(),
                make_cipher("host", "HostRule", "https://sub.example.com:8443/app", Some(1))
                    .to_string(),
            ),
            (
                "starts".to_string(),
                make_cipher("starts", "StartsWith", "https://example.com/admin/", Some(2))
                    .to_string(),
            ),
            (
                "exact".to_string(),
                make_cipher("exact", "Exact", "https://exact.example.com/sso?v=1", Some(3))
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
                make_cipher("equiv", "EquivGoogle", "https://accounts.google.com", Some(0))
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

    assert_eq!(names("https://portal.example.co.uk/home"), vec!["BaseDomain"]);
    assert_eq!(names("https://sub.example.com:8443/other"), vec!["HostRule"]);
    assert!(names("https://sub.example.com:9443/other").is_empty());
    assert_eq!(names("https://example.com/admin/users"), vec!["StartsWith"]);
    assert!(names("https://example.com/public").is_empty());
    assert_eq!(names("https://exact.example.com/sso?v=1"), vec!["Exact"]);
    assert!(names("https://exact.example.com/sso?v=2").is_empty());
    assert_eq!(names("https://app-42.internal.test/login"), vec!["Regex"]);
    assert_eq!(names("https://www.youtube.com/watch?v=1"), vec!["EquivGoogle"]);

    assert_eq!(UriMatchType::from_code(None), UriMatchType::BaseDomain);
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
        migration_data.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D")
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
    assert!(
        pw.chars()
            .filter(|c| !c.is_ascii_alphanumeric())
            .count()
            >= 2
    );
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
    assert!(parts.iter().all(|w| w.chars().next().unwrap().is_ascii_uppercase()));
    assert!(parts.iter().any(|w| w.chars().any(|c| c.is_ascii_digit())));

    let username = core.generate_username(&UsernameGenOptions::PlusAddressedEmail {
        base_email: "alice@example.com".to_string(),
    });
    assert!(username.starts_with("alice+"));
    assert!(username.ends_with("@example.com"));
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
        })
        .expect("passkey_create");
    assert!(!created.credential_id.is_empty());
    assert_eq!(created.public_key_sec1.len(), 65);
    assert_eq!(created.public_key_sec1[0], 0x04);
    assert!(!created.attestation_object.is_empty());

    let assertion = core
        .passkey_get_assertion(PasskeyAssertionRequest {
            rp_id: "example.com".to_string(),
            challenge: b"auth-challenge-456".to_vec(),
            origin: "https://example.com".to_string(),
            credential_id: Some(created.credential_id.clone()),
        })
        .expect("passkey_get_assertion");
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
    assert!(!wire_name.contains('|'), "wire field must not carry local |sig framing");
    assert!(
        body["fwSignatures"]["name"].as_str().is_some_and(|s| !s.is_empty()),
        "detached signature must be placed in fwSignatures metadata"
    );
}

