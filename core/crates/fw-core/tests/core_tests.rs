use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use data_encoding::BASE32_NOPAD;
use fw_api::{BitwardenApiClient, ServerEndpoints};
use fw_core::{
    uris_match, CardData, CipherType, CoreError, CustomField, ExportFormat, Fido2Credential,
    IdentityData, LoginData, LoginUri, MockClock, NewVaultItem, PasskeyAssertionRequest,
    PasskeyCreateRequest, PassphraseGenOptions, PasswordGenOptions, SecureNoteData, SshKeyData,
    TotpCode, UriMatchType, UsernameGenOptions, VaultCore, VaultItem, VaultItemData, WORDLIST,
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

    let item = core
        .get_item(cipher_id)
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
        .and(path("/api/ciphers"))
        .respond_with(|req: &Request| {
            let mut body: Value = serde_json::from_slice(&req.body).unwrap();
            body["id"] = json!("org-cipher-1");
            ResponseTemplate::new(200).set_body_json(body)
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
