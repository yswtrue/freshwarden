use std::ffi::{CStr, CString};
use std::fs;
use std::os::raw::c_char;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use fw_crypto::{
    generate_signing_keypair, generate_xaes256_gcm_key, wrap_org_key_v2, wrap_user_key_v2,
    ContainerKey, CryptoEngine, DefaultCryptoEngine, EncryptContext, EncryptionProfile, MasterKey,
    OrgKey, SigningKeyHandle, UserKey,
};
use fw_ffi::{
    fw_ffi_get_credential, fw_ffi_list_passkeys, fw_ffi_lock_and_free, fw_ffi_match_domain,
    fw_ffi_open_readonly, fw_ffi_passkey_assert, fw_ffi_passkey_assert_client_data_hash,
    fw_ffi_session_status, fw_ffi_string_free, fw_ffi_unlock_with_wrapped_key, FwFfiHandle,
    FwFfiResult,
};
use fw_storage::{AccountId, StoredAccountProfile, SyncSnapshot, VaultStore};
use ring::digest;
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1,
    ECDSA_P256_SHA256_ASN1_SIGNING,
};
use serde_json::{json, Value};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fw-ffi-test-{prefix}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn take_and_free_json(ptr: *mut c_char) -> Value {
    assert!(!ptr.is_null(), "expected non-null JSON output pointer");
    let raw = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("FFI JSON output must be valid UTF-8")
        .to_owned();
    unsafe { fw_ffi_string_free(ptr) };
    serde_json::from_str(&raw).expect("FFI output must be valid JSON")
}

fn deterministic_user_key() -> Vec<u8> {
    (0u8..64)
        .map(|i| i.wrapping_mul(3).wrapping_add(17))
        .collect()
}

fn make_es256_pkcs8_b64() -> (String, Vec<u8>) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .expect("generate ES256 keypair");
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
        .expect("parse ES256 keypair");
    (
        URL_SAFE_NO_PAD.encode(pkcs8.as_ref()),
        kp.public_key().as_ref().to_vec(),
    )
}

fn enc_v1(crypto: &DefaultCryptoEngine, key: &[u8], plaintext: &str) -> String {
    crypto
        .encrypt_v1(plaintext.as_bytes(), key)
        .expect("encrypt_v1")
        .0
}

fn enc_v2(
    crypto: &DefaultCryptoEngine,
    container_key: ContainerKey<'_>,
    signing_key: &SigningKeyHandle,
    plaintext: &str,
) -> String {
    crypto
        .encrypt_for_container(
            plaintext.as_bytes(),
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key,
                existing_item_profile: Some(EncryptionProfile::V2),
                cipher_key: None,
                signing_key: Some(signing_key),
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .expect("encrypt_for_container v2")
        .0
}

fn seed_wal_vault(
    db_path: &std::path::Path,
    account_id: &str,
    user_key: &[u8],
) -> (VaultStore, String, Vec<u8>) {
    let crypto = DefaultCryptoEngine;
    let mut store = VaultStore::open(db_path).expect("open writable WAL VaultStore");
    assert_eq!(
        store
            .journal_mode()
            .expect("journal_mode")
            .to_ascii_lowercase(),
        "wal"
    );

    let (passkey_pkcs8_b64, passkey_pub_sec1) = make_es256_pkcs8_b64();
    let cred_id = URL_SAFE_NO_PAD.encode(b"freshwarden-ffi-test-cred-00001!");

    let example_cipher = json!({
        "id": "cipher-example-1",
        "type": 1,
        "name": enc_v1(&crypto, user_key, "Example App"),
        "favorite": true,
        "reprompt": 0,
        "revisionDate": "2026-12-24T10:00:00.000Z",
        "attachments": [
            {
                "id": "att-1",
                "fileName": enc_v1(&crypto, user_key, "recovery.txt"),
                "size": 128,
                "key": enc_v1(&crypto, user_key, "attachment-secret-key-material--0123456789abcdef0123456789abcdef")
            }
        ],
        "login": {
            "username": enc_v1(&crypto, user_key, "alice@example.com"),
            "password": enc_v1(&crypto, user_key, "s3cr3t-pass!"),
            "totp": enc_v1(&crypto, user_key, "JBSWY3DPEHPK3PXP"),
            "uris": [
                {
                    "uri": enc_v1(&crypto, user_key, "https://example.com/signin"),
                    "match": 0
                }
            ],
            "fido2Credentials": [
                {
                    "credentialId": cred_id,
                    "keyType": "public-key",
                    "keyAlgorithm": "ECDSA",
                    "keyCurve": "P-256",
                    "keyValue": enc_v1(&crypto, user_key, &passkey_pkcs8_b64),
                    "rpId": "example.com",
                    "rpName": "Example",
                    "userHandle": URL_SAFE_NO_PAD.encode(b"user-handle-42"),
                    "userName": enc_v1(&crypto, user_key, "alice@example.com"),
                    "userDisplayName": enc_v1(&crypto, user_key, "Alice"),
                    "counter": 0,
                    "discoverable": true,
                    "creationDate": "2026-12-24T09:00:00.000Z"
                }
            ]
        }
    });

    let ssh_cipher = json!({
        "id": "cipher-ssh-4",
        "type": 5,
        "name": enc_v1(&crypto, user_key, "Deploy SSH Key"),
        "sshKey": {
            "privateKey": enc_v1(&crypto, user_key, "-----BEGIN OPENSSH PRIVATE KEY-----SECRET"),
            "publicKey": enc_v1(&crypto, user_key, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITEST"),
            "keyFingerprint": enc_v1(&crypto, user_key, "SHA256:testfingerprint")
        }
    });

    let other_cipher = json!({
        "id": "cipher-other-2",
        "type": 1,
        "name": enc_v1(&crypto, user_key, "Other Site"),
        "favorite": false,
        "reprompt": 0,
        "login": {
            "username": enc_v1(&crypto, user_key, "bob@other.test"),
            "password": enc_v1(&crypto, user_key, "other-pw"),
            "uris": [
                {
                    "uri": enc_v1(&crypto, user_key, "https://other.test"),
                    "match": 0
                }
            ]
        }
    });

    let deleted_cipher = json!({
        "id": "cipher-deleted-3",
        "type": 1,
        "name": enc_v1(&crypto, user_key, "Deleted Example"),
        "deletedDate": "2026-12-24T10:05:00.000Z",
        "login": {
            "username": enc_v1(&crypto, user_key, "old@example.com"),
            "password": enc_v1(&crypto, user_key, "old-pw"),
            "uris": [
                {
                    "uri": enc_v1(&crypto, user_key, "https://example.com"),
                    "match": 0
                }
            ]
        }
    });

    let profile = StoredAccountProfile {
        account_id: AccountId(account_id.to_string()),
        server_url: "https://vault.example.test".to_string(),
        identity_url: "https://identity.example.test".to_string(),
        email: "alice@example.com".to_string(),
        // Intentionally use an extreme Argon2id configuration to verify FFI unlock never runs KDF.
        kdf_json: r#"{"kdf":1,"iterations":9999,"memory":65536,"parallelism":64}"#.to_string(),
        encrypted_profile_key: enc_v1(&crypto, user_key, "profile-key-envelope"),
        encrypted_private_key: Some(enc_v1(&crypto, user_key, "dummy-private-key")),
        user_decryption_options_json: Some(r#"{"hasMasterPassword":true}"#.to_string()),
        account_revision: Some("rev-1".to_string()),
        encryption_profile_hint: "v1".to_string(),
        last_sync_utc: Some(1_766_570_000),
    };

    let snapshot = SyncSnapshot {
        profile,
        ciphers: vec![
            ("cipher-example-1".to_string(), example_cipher.to_string()),
            ("cipher-other-2".to_string(), other_cipher.to_string()),
            ("cipher-deleted-3".to_string(), deleted_cipher.to_string()),
            ("cipher-ssh-4".to_string(), ssh_cipher.to_string()),
        ],
        folders: Vec::new(),
        collections: Vec::new(),
        organizations: Vec::new(),
    };
    store
        .replace_sync_snapshot(&snapshot)
        .expect("seed snapshot");
    (store, cred_id, passkey_pub_sec1)
}

#[test]
fn test_ffi_readonly_wal_concurrent_read_and_null_safety() {
    let tmp = TempDir::new("wal-null-safety");
    let db_path = tmp.path.join("vault.db");
    let account_id = "acct-ffi-1";
    let user_key = deterministic_user_key();

    // Keep the writable WAL connection open concurrently throughout the test.
    let (_writer_store, cred_id, passkey_pub_sec1) =
        seed_wal_vault(&db_path, account_id, &user_key);

    // Verify direct VaultStore::open_read_only enforces PRAGMA query_only and rejects writes.
    let ro_store = VaultStore::open_read_only(&db_path).expect("open_read_only");
    assert!(ro_store.is_query_only().expect("is_query_only"));
    let write_err = ro_store.upsert_raw_cipher(
        &AccountId(account_id.to_string()),
        "injected",
        r#"{"id":"injected"}"#,
    );
    assert!(write_err.is_err(), "read-only store must reject writes");
    drop(ro_store);

    // Null pointer & safe no-op checks before opening a valid handle.
    let db_c = CString::new(db_path.to_str().expect("utf8 db path")).unwrap();
    let acct_c = CString::new(account_id).unwrap();
    let url_c = CString::new("https://app.example.com/login").unwrap();
    let cipher_c = CString::new("cipher-example-1").unwrap();
    let ssh_c = CString::new("cipher-ssh-4").unwrap();
    let mut handle: *mut FwFfiHandle = ptr::null_mut();
    let mut out_json: *mut c_char = ptr::null_mut();

    unsafe {
        fw_ffi_string_free(ptr::null_mut());
        fw_ffi_lock_and_free(ptr::null_mut());

        assert_eq!(
            fw_ffi_open_readonly(ptr::null(), &mut handle),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_open_readonly(db_c.as_ptr(), ptr::null_mut()),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_unlock_with_wrapped_key(
                ptr::null_mut(),
                acct_c.as_ptr(),
                user_key.as_ptr(),
                user_key.len()
            ),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_session_status(ptr::null_mut(), &mut out_json),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_match_domain(ptr::null_mut(), url_c.as_ptr(), &mut out_json),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_get_credential(ptr::null_mut(), cipher_c.as_ptr(), &mut out_json),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_passkey_assert(ptr::null_mut(), cipher_c.as_ptr(), &mut out_json),
            FwFfiResult::InvalidArg
        );

        // Open valid read-only handle alongside the open writer.
        assert_eq!(
            fw_ffi_open_readonly(db_c.as_ptr(), &mut handle),
            FwFfiResult::Ok
        );
        assert!(!handle.is_null());

        // Remaining null-arg checks with a live handle.
        assert_eq!(
            fw_ffi_session_status(handle, ptr::null_mut()),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_match_domain(handle, ptr::null(), &mut out_json),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_match_domain(handle, url_c.as_ptr(), ptr::null_mut()),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_get_credential(handle, ptr::null(), &mut out_json),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_get_credential(handle, cipher_c.as_ptr(), ptr::null_mut()),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_passkey_assert(handle, ptr::null(), &mut out_json),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_passkey_assert(handle, cipher_c.as_ptr(), ptr::null_mut()),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_unlock_with_wrapped_key(handle, ptr::null(), user_key.as_ptr(), user_key.len()),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_unlock_with_wrapped_key(handle, acct_c.as_ptr(), ptr::null(), 64),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_unlock_with_wrapped_key(handle, acct_c.as_ptr(), user_key.as_ptr(), 0),
            FwFfiResult::InvalidArg
        );
        // Oversized key length (> MAX_USER_KEY_LEN) rejected safely.
        assert_eq!(
            fw_ffi_unlock_with_wrapped_key(handle, acct_c.as_ptr(), user_key.as_ptr(), 4097),
            FwFfiResult::InvalidArg
        );

        // Unknown account returns FW_FFI_NOT_FOUND.
        let unknown_acct_c = CString::new("missing-account").unwrap();
        assert_eq!(
            fw_ffi_unlock_with_wrapped_key(
                handle,
                unknown_acct_c.as_ptr(),
                user_key.as_ptr(),
                user_key.len()
            ),
            FwFfiResult::NotFound
        );

        // Locked state checks.
        assert_eq!(
            fw_ffi_session_status(handle, &mut out_json),
            FwFfiResult::Ok
        );
        let locked_status = take_and_free_json(out_json);
        assert_eq!(locked_status["unlocked"], false);
        assert_eq!(locked_status["read_only"], true);

        out_json = ptr::null_mut();
        assert_eq!(
            fw_ffi_match_domain(handle, url_c.as_ptr(), &mut out_json),
            FwFfiResult::Locked
        );
        assert!(out_json.is_null());
        assert_eq!(
            fw_ffi_get_credential(handle, cipher_c.as_ptr(), &mut out_json),
            FwFfiResult::Locked
        );
        assert!(out_json.is_null());
        let dummy_req = CString::new("{}").unwrap();
        assert_eq!(
            fw_ffi_passkey_assert(handle, dummy_req.as_ptr(), &mut out_json),
            FwFfiResult::Locked
        );
        assert!(out_json.is_null());

        // Unlock with wrong key must fail closed.
        let wrong_key = [0xAAu8; 64];
        assert_ne!(
            fw_ffi_unlock_with_wrapped_key(
                handle,
                acct_c.as_ptr(),
                wrong_key.as_ptr(),
                wrong_key.len()
            ),
            FwFfiResult::Ok
        );
        assert_eq!(
            fw_ffi_match_domain(handle, url_c.as_ptr(), &mut out_json),
            FwFfiResult::Locked
        );

        // Snapshot DB file bytes metadata before unlock/read/passkey assertion.
        let db_bytes_before = fs::read(&db_path).expect("read db bytes before");
        let wal_path = tmp.path.join("vault.db-wal");
        let wal_bytes_before = fs::read(&wal_path).ok();

        // Unlock with the wrapped UserKey (zero Argon2id, zero writes).
        assert_eq!(
            fw_ffi_unlock_with_wrapped_key(
                handle,
                acct_c.as_ptr(),
                user_key.as_ptr(),
                user_key.len()
            ),
            FwFfiResult::Ok
        );

        assert_eq!(
            fw_ffi_session_status(handle, &mut out_json),
            FwFfiResult::Ok
        );
        let status = take_and_free_json(out_json);
        assert_eq!(status["unlocked"], true);
        assert_eq!(status["read_only"], true);
        assert_eq!(status["account_id"], account_id);
        assert_eq!(status["item_count"], 3);
        assert_eq!(status["profile"], "v1");

        // Concurrent domain matching excludes unrelated and soft-deleted items.
        out_json = ptr::null_mut();
        assert_eq!(
            fw_ffi_match_domain(handle, url_c.as_ptr(), &mut out_json),
            FwFfiResult::Ok
        );
        let matched = take_and_free_json(out_json);
        let matched_arr = matched.as_array().expect("match_domain array");
        assert_eq!(matched_arr.len(), 1);
        assert_eq!(matched_arr[0]["id"], "cipher-example-1");
        assert_eq!(matched_arr[0]["name"], "Example App");
        assert_eq!(matched_arr[0]["has_passkey"], true);

        // Credential retrieval decrypts login fields while omitting private passkey key_value
        // and attachment decryption keys.
        out_json = ptr::null_mut();
        assert_eq!(
            fw_ffi_get_credential(handle, cipher_c.as_ptr(), &mut out_json),
            FwFfiResult::Ok
        );
        let cred = take_and_free_json(out_json);
        assert_eq!(cred["data"]["username"], "alice@example.com");
        assert_eq!(cred["data"]["password"], "s3cr3t-pass!");
        assert_eq!(cred["data"]["totp"], "JBSWY3DPEHPK3PXP");
        let fido_obj = cred["data"]["fido2_credentials"][0]
            .as_object()
            .expect("fido2 credential object");
        assert_eq!(
            fido_obj.get("credential_id").and_then(Value::as_str),
            Some(cred_id.as_str())
        );
        assert!(
            !fido_obj.contains_key("key_value"),
            "fw_ffi_get_credential must never expose private passkey key_value"
        );
        let att_obj = cred["attachments"][0]
            .as_object()
            .expect("attachment object");
        assert!(
            !att_obj.contains_key("key"),
            "fw_ffi_get_credential must never expose attachment decryption keys"
        );

        // SSH credential omits private_key while preserving public metadata.
        out_json = ptr::null_mut();
        assert_eq!(
            fw_ffi_get_credential(handle, ssh_c.as_ptr(), &mut out_json),
            FwFfiResult::Ok
        );
        let ssh_cred = take_and_free_json(out_json);
        let ssh_data = ssh_cred["data"].as_object().expect("ssh data object");
        assert_eq!(
            ssh_data.get("key_fingerprint").and_then(Value::as_str),
            Some("SHA256:testfingerprint")
        );
        assert!(
            !ssh_data.contains_key("private_key"),
            "fw_ffi_get_credential must never expose SSH private_key"
        );

        let missing_c = CString::new("does-not-exist").unwrap();
        let deleted_c = CString::new("cipher-deleted-3").unwrap();
        out_json = ptr::null_mut();
        assert_eq!(
            fw_ffi_get_credential(handle, missing_c.as_ptr(), &mut out_json),
            FwFfiResult::NotFound
        );
        assert!(out_json.is_null());
        assert_eq!(
            fw_ffi_get_credential(handle, deleted_c.as_ptr(), &mut out_json),
            FwFfiResult::NotFound
        );
        assert!(out_json.is_null());

        // Malformed JSON and unknown-field req_json rejected.
        let malformed_req = CString::new("{not-json").unwrap();
        assert_eq!(
            fw_ffi_passkey_assert(handle, malformed_req.as_ptr(), &mut out_json),
            FwFfiResult::InvalidArg
        );
        let challenge = URL_SAFE_NO_PAD.encode(b"challenge-bytes-12345");
        let unknown_field_req = CString::new(
            json!({
                "rp_id": "example.com",
                "origin": "https://app.example.com",
                "challenge": challenge,
                "unexpected": 123
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            fw_ffi_passkey_assert(handle, unknown_field_req.as_ptr(), &mut out_json),
            FwFfiResult::InvalidArg
        );

        // Passkey assertion enforces uv_verified accurately and never forges UV=1.
        let req_required_unverified = CString::new(
            json!({
                "rp_id": "example.com",
                "origin": "https://app.example.com",
                "challenge": challenge,
                "credential_id": cred_id,
                "user_verification": "required",
                "uv_verified": false
            })
            .to_string(),
        )
        .unwrap();
        out_json = ptr::null_mut();
        assert_eq!(
            fw_ffi_passkey_assert(handle, req_required_unverified.as_ptr(), &mut out_json),
            FwFfiResult::InvalidArg
        );
        assert!(out_json.is_null());

        let req_preferred_unverified = CString::new(
            json!({
                "rp_id": "example.com",
                "origin": "https://app.example.com",
                "challenge": challenge,
                "credential_id": cred_id,
                "user_verification": "preferred",
                "uv_verified": false
            })
            .to_string(),
        )
        .unwrap();
        out_json = ptr::null_mut();
        assert_eq!(
            fw_ffi_passkey_assert(handle, req_preferred_unverified.as_ptr(), &mut out_json),
            FwFfiResult::Ok
        );
        let assert_no_uv = take_and_free_json(out_json);
        let auth_no_uv = URL_SAFE_NO_PAD
            .decode(assert_no_uv["authenticator_data"].as_str().unwrap())
            .unwrap();
        assert_eq!(auth_no_uv[32], 0x01, "UP=1, UV=0 when uv_verified is false");

        let req_verified = CString::new(
            json!({
                "rp_id": "example.com",
                "origin": "https://app.example.com",
                "challenge": challenge,
                "credential_id": cred_id,
                "user_verification": "required",
                "uv_verified": true
            })
            .to_string(),
        )
        .unwrap();
        out_json = ptr::null_mut();
        assert_eq!(
            fw_ffi_passkey_assert(handle, req_verified.as_ptr(), &mut out_json),
            FwFfiResult::Ok
        );
        let assert_uv = take_and_free_json(out_json);
        assert_eq!(assert_uv["credential_id"], cred_id);
        let auth_data = URL_SAFE_NO_PAD
            .decode(assert_uv["authenticator_data"].as_str().unwrap())
            .unwrap();
        let client_data = URL_SAFE_NO_PAD
            .decode(assert_uv["client_data_json"].as_str().unwrap())
            .unwrap();
        let signature = URL_SAFE_NO_PAD
            .decode(assert_uv["signature"].as_str().unwrap())
            .unwrap();
        let returned_pub = URL_SAFE_NO_PAD
            .decode(assert_uv["public_key_sec1"].as_str().unwrap())
            .unwrap();
        assert_eq!(auth_data[32], 0x05, "UP=1, UV=1 when uv_verified is true");
        assert_eq!(returned_pub, passkey_pub_sec1);

        let client_hash = digest::digest(&digest::SHA256, &client_data);
        let mut signed = Vec::with_capacity(auth_data.len() + 32);
        signed.extend_from_slice(&auth_data);
        signed.extend_from_slice(client_hash.as_ref());
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &returned_pub)
            .verify(&signed, &signature)
            .expect("ES256 passkey assertion signature must verify");

        // Mismatched origin rejected.
        let bad_origin_req = CString::new(
            json!({
                "rp_id": "example.com",
                "origin": "https://evil.test",
                "challenge": challenge,
                "uv_verified": true
            })
            .to_string(),
        )
        .unwrap();
        out_json = ptr::null_mut();
        assert_eq!(
            fw_ffi_passkey_assert(handle, bad_origin_req.as_ptr(), &mut out_json),
            FwFfiResult::InvalidArg
        );

        // Failed unlock clears previously unlocked session, even on early InvalidArg failures.
        assert_eq!(
            fw_ffi_unlock_with_wrapped_key(handle, ptr::null(), user_key.as_ptr(), user_key.len()),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_match_domain(handle, url_c.as_ptr(), &mut out_json),
            FwFfiResult::Locked
        );

        // Re-unlock, then verify failed unlock with unknown account also clears session.
        assert_eq!(
            fw_ffi_unlock_with_wrapped_key(
                handle,
                acct_c.as_ptr(),
                user_key.as_ptr(),
                user_key.len()
            ),
            FwFfiResult::Ok
        );
        assert_eq!(
            fw_ffi_unlock_with_wrapped_key(
                handle,
                unknown_acct_c.as_ptr(),
                user_key.as_ptr(),
                user_key.len()
            ),
            FwFfiResult::NotFound
        );
        assert_eq!(
            fw_ffi_match_domain(handle, url_c.as_ptr(), &mut out_json),
            FwFfiResult::Locked
        );

        // Verify SQLite files were not mutated by any read-only FFI operation.
        let db_bytes_after = fs::read(&db_path).expect("read db bytes after");
        let wal_bytes_after = fs::read(&wal_path).ok();
        assert_eq!(db_bytes_before, db_bytes_after);
        assert_eq!(wal_bytes_before, wal_bytes_after);

        fw_ffi_lock_and_free(handle);
    }
}

#[test]
fn test_ffi_v2_orgs_collections_folders_and_tampered_signature() {
    let tmp = TempDir::new("v2-tampered");
    let db_path = tmp.path.join("vault-v2.db");
    let crypto = DefaultCryptoEngine;
    let (sk, vk) = generate_signing_keypair();
    let master_key = MasterKey::new(vec![0x77u8; 32]);
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let org_key = OrgKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());

    let wrapped_user_key = wrap_user_key_v2(&master_key, &user_key, Some(&sk)).unwrap();
    let wrapped_org_key = wrap_org_key_v2(&user_key, &org_key, Some(&sk)).unwrap();
    let (passkey_pkcs8_b64, _pub_sec1) = make_es256_pkcs8_b64();
    let tampered_cred_id = URL_SAFE_NO_PAD.encode(b"tampered-v2-passkey-cred-000001!");

    let good_cipher = json!({
        "id": "cipher-v2-good",
        "type": 1,
        "organizationId": "org-v2",
        "folderId": "folder-v2",
        "collectionIds": ["col-v2"],
        "name": enc_v2(&crypto, ContainerKey::Org(&org_key), &sk, "V2 Good"),
        "login": {
            "username": enc_v2(&crypto, ContainerKey::Org(&org_key), &sk, "good@v2.example"),
            "password": enc_v2(&crypto, ContainerKey::Org(&org_key), &sk, "good-v2-pw"),
            "uris": [{
                "uri": enc_v2(&crypto, ContainerKey::Org(&org_key), &sk, "https://v2.example"),
                "match": 0
            }]
        }
    });

    let tampered_name_blob = enc_v2(&crypto, ContainerKey::Org(&org_key), &sk, "V2 Tampered");
    let (tampered_ct, real_sig) = tampered_name_blob.split_once('|').expect("signed v2 blob");
    let mut bad_sig_bytes = STANDARD.decode(real_sig).expect("decode sig");
    bad_sig_bytes[0] ^= 0xFF;
    let bad_sig = STANDARD.encode(bad_sig_bytes);

    let tampered_cipher = json!({
        "id": "cipher-v2-tampered",
        "type": 1,
        "organizationId": "org-v2",
        "name": tampered_ct,
        "fwSignatures": {
            "name": bad_sig
        },
        "login": {
            "username": enc_v2(&crypto, ContainerKey::Org(&org_key), &sk, "evil@v2.example"),
            "password": enc_v2(&crypto, ContainerKey::Org(&org_key), &sk, "evil-v2-pw"),
            "uris": [{
                "uri": enc_v2(&crypto, ContainerKey::Org(&org_key), &sk, "https://v2.example"),
                "match": 0
            }],
            "fido2Credentials": [{
                "credentialId": tampered_cred_id,
                "keyType": "public-key",
                "keyAlgorithm": "ECDSA",
                "keyCurve": "P-256",
                "keyValue": enc_v2(&crypto, ContainerKey::Org(&org_key), &sk, &passkey_pkcs8_b64),
                "rpId": "v2.example",
                "rpName": "V2 Example",
                "userHandle": URL_SAFE_NO_PAD.encode(b"tampered-user"),
                "userName": enc_v2(&crypto, ContainerKey::Org(&org_key), &sk, "evil@v2.example"),
                "counter": 0,
                "discoverable": true,
                "creationDate": "2026-12-24T09:00:00.000Z"
            }]
        }
    });

    let mut store = VaultStore::open(&db_path).expect("open store");
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: AccountId("acct-v2-ffi".to_string()),
                server_url: "https://vault.example.test".to_string(),
                identity_url: "https://identity.example.test".to_string(),
                email: "alice@v2.example".to_string(),
                kdf_json: r#"{"kdf":1,"iterations":9999,"memory":65536,"parallelism":64}"#
                    .to_string(),
                encrypted_profile_key: wrapped_user_key.0,
                encrypted_private_key: Some(enc_v2(
                    &crypto,
                    ContainerKey::User(&user_key),
                    &sk,
                    "v2-priv-key",
                )),
                user_decryption_options_json: Some(
                    json!({ "verifyingKey": STANDARD.encode(vk.as_bytes()) }).to_string(),
                ),
                account_revision: Some("rev-v2".to_string()),
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: Some(1_766_570_000),
            },
            organizations: vec![(
                "org-v2".to_string(),
                json!({
                    "id": "org-v2",
                    "name": "Acme V2",
                    "enabled": true,
                    "encryptionProfile": "v2",
                    "key": wrapped_org_key.0,
                    "verifyingKey": STANDARD.encode(vk.as_bytes()),
                })
                .to_string(),
            )],
            collections: vec![(
                "col-v2".to_string(),
                json!({
                    "id": "col-v2",
                    "organizationId": "org-v2",
                    "name": enc_v2(&crypto, ContainerKey::Org(&org_key), &sk, "Core"),
                    "readOnly": false,
                })
                .to_string(),
            )],
            folders: vec![(
                "folder-v2".to_string(),
                json!({
                    "id": "folder-v2",
                    "name": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "V2 Folder"),
                })
                .to_string(),
            )],
            ciphers: vec![
                ("cipher-v2-good".to_string(), good_cipher.to_string()),
                (
                    "cipher-v2-tampered".to_string(),
                    tampered_cipher.to_string(),
                ),
            ],
        })
        .expect("seed v2 snapshot");

    let db_c = CString::new(db_path.to_str().unwrap()).unwrap();
    let acct_c = CString::new("acct-v2-ffi").unwrap();
    let url_c = CString::new("https://v2.example/login").unwrap();
    let good_c = CString::new("cipher-v2-good").unwrap();
    let tampered_c = CString::new("cipher-v2-tampered").unwrap();
    let mut handle: *mut FwFfiHandle = ptr::null_mut();
    let mut out_json: *mut c_char = ptr::null_mut();

    unsafe {
        assert_eq!(
            fw_ffi_open_readonly(db_c.as_ptr(), &mut handle),
            FwFfiResult::Ok
        );
        assert_eq!(
            fw_ffi_unlock_with_wrapped_key(
                handle,
                acct_c.as_ptr(),
                user_key.as_bytes().as_ptr(),
                user_key.as_bytes().len()
            ),
            FwFfiResult::Ok
        );

        assert_eq!(
            fw_ffi_session_status(handle, &mut out_json),
            FwFfiResult::Ok
        );
        let status = take_and_free_json(out_json);
        assert_eq!(status["profile"], "v2");

        // match_domain must exclude the tampered-signature item.
        out_json = ptr::null_mut();
        assert_eq!(
            fw_ffi_match_domain(handle, url_c.as_ptr(), &mut out_json),
            FwFfiResult::Ok
        );
        let matched = take_and_free_json(out_json);
        let arr = matched.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["id"], "cipher-v2-good");

        // Valid v2 item decrypts cleanly.
        out_json = ptr::null_mut();
        assert_eq!(
            fw_ffi_get_credential(handle, good_c.as_ptr(), &mut out_json),
            FwFfiResult::Ok
        );
        let good = take_and_free_json(out_json);
        assert_eq!(good["name"], "V2 Good");
        assert_eq!(good["profile"], "v2");
        assert_eq!(good["signature"]["status"], "verified");

        // Tampered-signature v2 item fails closed with FW_FFI_SIGNATURE_INVALID.
        out_json = ptr::null_mut();
        assert_eq!(
            fw_ffi_get_credential(handle, tampered_c.as_ptr(), &mut out_json),
            FwFfiResult::SignatureInvalid
        );
        assert!(out_json.is_null());

        // Passkey assertion on tampered-signature item fails closed with FW_FFI_SIGNATURE_INVALID.
        let req_tampered = CString::new(
            json!({
                "rp_id": "v2.example",
                "origin": "https://v2.example",
                "challenge": URL_SAFE_NO_PAD.encode(b"challenge-v2"),
                "credential_id": tampered_cred_id,
                "uv_verified": true
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            fw_ffi_passkey_assert(handle, req_tampered.as_ptr(), &mut out_json),
            FwFfiResult::SignatureInvalid
        );
        assert!(out_json.is_null());

        fw_ffi_lock_and_free(handle);
    }
    drop(store);
}

#[test]
fn test_ffi_profile_hint_mismatch_fails_closed() {
    let tmp = TempDir::new("profile-mismatch");
    let db_path = tmp.path.join("mismatch.db");
    let crypto = DefaultCryptoEngine;
    let user_key = deterministic_user_key();

    let mut store = VaultStore::open(&db_path).expect("open store");
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: AccountId("acct-mismatch".to_string()),
                server_url: "https://vault.example.test".to_string(),
                identity_url: "https://identity.example.test".to_string(),
                email: "mismatch@example.test".to_string(),
                kdf_json: r#"{"kdf":0,"iterations":600000}"#.to_string(),
                encrypted_profile_key: enc_v1(&crypto, &user_key, "v1-envelope"),
                encrypted_private_key: None,
                user_decryption_options_json: None,
                account_revision: None,
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: None,
            },
            ciphers: Vec::new(),
            folders: Vec::new(),
            collections: Vec::new(),
            organizations: Vec::new(),
        })
        .expect("seed mismatch");
    drop(store);

    let db_c = CString::new(db_path.to_str().unwrap()).unwrap();
    let acct_c = CString::new("acct-mismatch").unwrap();
    let mut handle: *mut FwFfiHandle = ptr::null_mut();
    unsafe {
        assert_eq!(
            fw_ffi_open_readonly(db_c.as_ptr(), &mut handle),
            FwFfiResult::Ok
        );
        assert_ne!(
            fw_ffi_unlock_with_wrapped_key(
                handle,
                acct_c.as_ptr(),
                user_key.as_ptr(),
                user_key.len()
            ),
            FwFfiResult::Ok
        );
        let mut out_json: *mut c_char = ptr::null_mut();
        assert_eq!(
            fw_ffi_session_status(handle, &mut out_json),
            FwFfiResult::Ok
        );
        let status = take_and_free_json(out_json);
        assert_eq!(status["unlocked"], false);
        fw_ffi_lock_and_free(handle);
    }
}

#[cfg(unix)]
#[test]
fn test_open_read_only_never_creates_or_chmods_file() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new("ro-no-chmod");
    let missing_path = tmp.path.join("does-not-exist.db");
    assert!(VaultStore::open_read_only(&missing_path).is_err());
    assert!(
        !missing_path.exists(),
        "open_read_only must not create files"
    );

    let db_path = tmp.path.join("existing.db");
    let store = VaultStore::open(&db_path).expect("create db");
    drop(store);

    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o640)).expect("chmod 0640");
    let _ro = VaultStore::open_read_only(&db_path).expect("open read-only");
    let mode = fs::metadata(&db_path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o640, "open_read_only must never chmod the DB file");
}

#[test]
fn test_ffi_passkey_assert_client_data_hash_enforces_uv_and_tamper_guard() {
    use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};

    let tmp = TempDir::new("passkey-cdh");
    let db_path = tmp.path.join("vault-cdh.db");
    let crypto = DefaultCryptoEngine;
    let (sk, vk) = generate_signing_keypair();
    let master_key = MasterKey::new(vec![0x55u8; 32]);
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let wrapped_user_key = wrap_user_key_v2(&master_key, &user_key, Some(&sk)).unwrap();

    let (good_pkcs8_b64, good_pub_sec1) = make_es256_pkcs8_b64();
    let good_cred_id = URL_SAFE_NO_PAD.encode(b"good-cdh-passkey-cred-0000000001");
    let (tampered_pkcs8_b64, _tampered_pub_sec1) = make_es256_pkcs8_b64();
    let tampered_cred_id = URL_SAFE_NO_PAD.encode(b"tampered-cdh-passkey-cred-000002");

    let good_cipher = json!({
        "id": "cipher-cdh-good",
        "type": 1,
        "name": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "Passkey Good"),
        "login": {
            "username": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "alice@cdh.example"),
            "password": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "pw-good"),
            "uris": [{
                "uri": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "https://cdh.example"),
                "match": 0
            }],
            "fido2Credentials": [{
                "credentialId": good_cred_id,
                "keyType": "public-key",
                "keyAlgorithm": "ECDSA",
                "keyCurve": "P-256",
                "keyValue": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, &good_pkcs8_b64),
                "rpId": "cdh.example",
                "rpName": "CDH Example",
                "userHandle": URL_SAFE_NO_PAD.encode(b"user-cdh-good"),
                "userName": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "alice@cdh.example"),
                "counter": 0,
                "discoverable": true,
                "creationDate": "2026-12-24T10:00:00.000Z"
            }]
        }
    });

    let tampered_name_blob = enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "Passkey Bad");
    let (tampered_ct, real_sig) = tampered_name_blob.split_once('|').expect("signed blob");
    let mut bad_sig_bytes = STANDARD.decode(real_sig).expect("decode sig");
    bad_sig_bytes[0] ^= 0xFF;
    let bad_sig = STANDARD.encode(bad_sig_bytes);

    let tampered_cipher = json!({
        "id": "cipher-cdh-tampered",
        "type": 1,
        "name": tampered_ct,
        "fwSignatures": { "name": bad_sig },
        "login": {
            "username": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "mallory@cdh.example"),
            "fido2Credentials": [{
                "credentialId": tampered_cred_id,
                "keyType": "public-key",
                "keyAlgorithm": "ECDSA",
                "keyCurve": "P-256",
                "keyValue": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, &tampered_pkcs8_b64),
                "rpId": "tampered.example",
                "rpName": "Tampered Example",
                "userHandle": URL_SAFE_NO_PAD.encode(b"user-cdh-bad"),
                "counter": 0,
                "discoverable": true,
                "creationDate": "2026-12-24T10:00:00.000Z"
            }]
        }
    });

    let mut store = VaultStore::open(&db_path).expect("open store");
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: AccountId("acct-cdh".to_string()),
                server_url: "https://vault.example.test".to_string(),
                identity_url: "https://identity.example.test".to_string(),
                email: "alice@cdh.example".to_string(),
                kdf_json: r#"{"kdf":1,"iterations":9999,"memory":65536,"parallelism":64}"#
                    .to_string(),
                encrypted_profile_key: wrapped_user_key.0,
                encrypted_private_key: None,
                user_decryption_options_json: Some(
                    json!({ "verifyingKey": STANDARD.encode(vk.as_bytes()) }).to_string(),
                ),
                account_revision: Some("rev-cdh".to_string()),
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: Some(1_766_570_000),
            },
            organizations: Vec::new(),
            collections: Vec::new(),
            folders: Vec::new(),
            ciphers: vec![
                ("cipher-cdh-good".to_string(), good_cipher.to_string()),
                (
                    "cipher-cdh-tampered".to_string(),
                    tampered_cipher.to_string(),
                ),
            ],
        })
        .expect("seed cdh snapshot");
    drop(store);

    let db_c = CString::new(db_path.to_str().unwrap()).unwrap();
    let acct_c = CString::new("acct-cdh").unwrap();
    let hash_32 = [0xABu8; 32];
    let hash_32_b64 = URL_SAFE_NO_PAD.encode(hash_32);
    let mut handle: *mut FwFfiHandle = ptr::null_mut();
    let mut out_json: *mut c_char = ptr::null_mut();

    unsafe {
        assert_eq!(
            fw_ffi_open_readonly(db_c.as_ptr(), &mut handle),
            FwFfiResult::Ok
        );
        assert_eq!(
            fw_ffi_unlock_with_wrapped_key(
                handle,
                acct_c.as_ptr(),
                user_key.as_bytes().as_ptr(),
                user_key.as_bytes().len()
            ),
            FwFfiResult::Ok
        );

        // 1. Valid 32-byte hash with uv_verified=true verifies ES256 signature over authData || clientDataHash.
        let req_uv_true = CString::new(
            json!({
                "rp_id": "cdh.example",
                "client_data_hash": hash_32_b64,
                "credential_id": good_cred_id,
                "user_verification": "required",
                "uv_verified": true
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            fw_ffi_passkey_assert_client_data_hash(handle, req_uv_true.as_ptr(), &mut out_json),
            FwFfiResult::Ok
        );
        let resp = take_and_free_json(out_json);
        assert_eq!(resp["credential_id"], good_cred_id);
        assert_eq!(resp["client_data_json"], "");
        let auth_data = URL_SAFE_NO_PAD
            .decode(resp["authenticator_data"].as_str().unwrap())
            .unwrap();
        assert_eq!(auth_data.len(), 37);
        assert_eq!(auth_data[32], 0x01 | 0x04);
        let sig = URL_SAFE_NO_PAD
            .decode(resp["signature"].as_str().unwrap())
            .unwrap();
        let ret_pub = URL_SAFE_NO_PAD
            .decode(resp["public_key_sec1"].as_str().unwrap())
            .unwrap();
        assert_eq!(ret_pub, good_pub_sec1);
        let mut signed = Vec::with_capacity(auth_data.len() + 32);
        signed.extend_from_slice(&auth_data);
        signed.extend_from_slice(&hash_32);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &ret_pub)
            .verify(&signed, &sig)
            .expect("ES256 signature over authData || clientDataHash must verify");

        // 2. uv_verified=false clears UV bit when preferred.
        let req_uv_false = CString::new(
            json!({
                "rp_id": "cdh.example",
                "client_data_hash": hash_32_b64,
                "credential_id": good_cred_id,
                "user_verification": "preferred",
                "uv_verified": false
            })
            .to_string(),
        )
        .unwrap();
        out_json = ptr::null_mut();
        assert_eq!(
            fw_ffi_passkey_assert_client_data_hash(handle, req_uv_false.as_ptr(), &mut out_json),
            FwFfiResult::Ok
        );
        let resp_no_uv = take_and_free_json(out_json);
        let auth_no_uv = URL_SAFE_NO_PAD
            .decode(resp_no_uv["authenticator_data"].as_str().unwrap())
            .unwrap();
        assert_eq!(auth_no_uv[32], 0x01);

        // 3. Wrong lengths (31 and 33 bytes) return FW_FFI_INVALID_ARG.
        for bad_len in [31usize, 33usize] {
            let bad_hash = URL_SAFE_NO_PAD.encode(vec![0xCDu8; bad_len]);
            let req = CString::new(
                json!({
                    "rp_id": "cdh.example",
                    "client_data_hash": bad_hash,
                    "uv_verified": true
                })
                .to_string(),
            )
            .unwrap();
            out_json = ptr::null_mut();
            assert_eq!(
                fw_ffi_passkey_assert_client_data_hash(handle, req.as_ptr(), &mut out_json),
                FwFfiResult::InvalidArg
            );
            assert!(out_json.is_null());
        }

        // 4. Unknown JSON field returns FW_FFI_INVALID_ARG.
        let req_extra = CString::new(
            json!({
                "rp_id": "cdh.example",
                "client_data_hash": hash_32_b64,
                "unexpected": 123
            })
            .to_string(),
        )
        .unwrap();
        out_json = ptr::null_mut();
        assert_eq!(
            fw_ffi_passkey_assert_client_data_hash(handle, req_extra.as_ptr(), &mut out_json),
            FwFfiResult::InvalidArg
        );
        assert!(out_json.is_null());

        // 5. user_verification: "required" with uv_verified: false (or omitted) returns FW_FFI_INVALID_ARG.
        for req_val in [
            json!({
                "rp_id": "cdh.example",
                "client_data_hash": hash_32_b64,
                "user_verification": "required",
                "uv_verified": false
            }),
            json!({
                "rp_id": "cdh.example",
                "client_data_hash": hash_32_b64,
                "user_verification": "required"
            }),
        ] {
            let req = CString::new(req_val.to_string()).unwrap();
            out_json = ptr::null_mut();
            assert_eq!(
                fw_ffi_passkey_assert_client_data_hash(handle, req.as_ptr(), &mut out_json),
                FwFfiResult::InvalidArg
            );
            assert!(out_json.is_null());
        }

        // 6. Tampered-signature item fails closed with FW_FFI_SIGNATURE_INVALID.
        let req_tampered = CString::new(
            json!({
                "rp_id": "tampered.example",
                "client_data_hash": hash_32_b64,
                "credential_id": tampered_cred_id,
                "uv_verified": true
            })
            .to_string(),
        )
        .unwrap();
        out_json = ptr::null_mut();
        assert_eq!(
            fw_ffi_passkey_assert_client_data_hash(handle, req_tampered.as_ptr(), &mut out_json),
            FwFfiResult::SignatureInvalid
        );
        assert!(out_json.is_null());

        fw_ffi_lock_and_free(handle);
    }
}

#[test]
fn test_ffi_list_passkeys_matches_rp_id_directly_and_excludes_tampered_and_deleted() {
    let tmp = TempDir::new("list-passkeys");
    let db_path = tmp.path.join("vault-list-pk.db");
    let crypto = DefaultCryptoEngine;
    let (sk, vk) = generate_signing_keypair();
    let master_key = MasterKey::new(vec![0x66u8; 32]);
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let wrapped_user_key = wrap_user_key_v2(&master_key, &user_key, Some(&sk)).unwrap();

    let (good_pkcs8_b64, _good_pub) = make_es256_pkcs8_b64();
    let good_cred_id = URL_SAFE_NO_PAD.encode(b"list-pk-good-cred-00000000000001");
    let (tampered_pkcs8_b64, _tampered_pub) = make_es256_pkcs8_b64();
    let tampered_cred_id = URL_SAFE_NO_PAD.encode(b"list-pk-bad-cred-000000000000002");
    let deleted_cred_id = URL_SAFE_NO_PAD.encode(b"list-pk-del-cred-000000000000003");

    // Passkey-only login item with NO URIs at all (must still match via rp_id).
    let good_cipher = json!({
        "id": "cipher-pk-only",
        "type": 1,
        "name": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "Passkey Without URIs"),
        "login": {
            "uris": [],
            "fido2Credentials": [{
                "credentialId": good_cred_id,
                "keyType": "public-key",
                "keyAlgorithm": "ECDSA",
                "keyCurve": "P-256",
                "keyValue": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, &good_pkcs8_b64),
                "rpId": "Example.ORG",
                "rpName": "Example Org",
                "userHandle": URL_SAFE_NO_PAD.encode(b"alice-handle"),
                "userName": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "alice@example.org"),
                "userDisplayName": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "Alice"),
                "counter": 0,
                "discoverable": true,
                "creationDate": "2026-12-25T10:00:00.000Z"
            }]
        }
    });

    let tampered_name_blob = enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "Tampered PK");
    let (tampered_ct, real_sig) = tampered_name_blob.split_once('|').expect("signed blob");
    let mut bad_sig_bytes = STANDARD.decode(real_sig).expect("decode sig");
    bad_sig_bytes[0] ^= 0xFF;
    let bad_sig = STANDARD.encode(bad_sig_bytes);

    let tampered_cipher = json!({
        "id": "cipher-pk-tampered",
        "type": 1,
        "name": tampered_ct,
        "fwSignatures": { "name": bad_sig },
        "login": {
            "uris": [],
            "fido2Credentials": [{
                "credentialId": tampered_cred_id,
                "keyType": "public-key",
                "keyAlgorithm": "ECDSA",
                "keyCurve": "P-256",
                "keyValue": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, &tampered_pkcs8_b64),
                "rpId": "example.org",
                "userHandle": URL_SAFE_NO_PAD.encode(b"mallory-handle"),
                "counter": 0,
                "discoverable": true,
                "creationDate": "2026-12-25T11:00:00.000Z"
            }]
        }
    });

    let deleted_cipher = json!({
        "id": "cipher-pk-deleted",
        "type": 1,
        "deletedDate": "2026-12-25T12:00:00.000Z",
        "name": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "Deleted PK"),
        "login": {
            "uris": [],
            "fido2Credentials": [{
                "credentialId": deleted_cred_id,
                "keyType": "public-key",
                "keyAlgorithm": "ECDSA",
                "keyCurve": "P-256",
                "keyValue": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, &good_pkcs8_b64),
                "rpId": "example.org",
                "userHandle": URL_SAFE_NO_PAD.encode(b"deleted-handle"),
                "counter": 0,
                "discoverable": true,
                "creationDate": "2026-12-25T12:00:00.000Z"
            }]
        }
    });

    let mut store = VaultStore::open(&db_path).expect("open store");
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: AccountId("acct-list-pk".to_string()),
                server_url: "https://vault.example.test".to_string(),
                identity_url: "https://identity.example.test".to_string(),
                email: "alice@example.org".to_string(),
                kdf_json: r#"{"kdf":1,"iterations":9999,"memory":65536,"parallelism":64}"#
                    .to_string(),
                encrypted_profile_key: wrapped_user_key.0,
                encrypted_private_key: None,
                user_decryption_options_json: Some(
                    json!({ "verifyingKey": STANDARD.encode(vk.as_bytes()) }).to_string(),
                ),
                account_revision: Some("rev-list-pk".to_string()),
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: Some(1_766_570_000),
            },
            organizations: Vec::new(),
            collections: Vec::new(),
            folders: Vec::new(),
            ciphers: vec![
                ("cipher-pk-only".to_string(), good_cipher.to_string()),
                (
                    "cipher-pk-tampered".to_string(),
                    tampered_cipher.to_string(),
                ),
                ("cipher-pk-deleted".to_string(), deleted_cipher.to_string()),
            ],
        })
        .expect("seed list-passkeys snapshot");
    drop(store);

    let db_c = CString::new(db_path.to_str().unwrap()).unwrap();
    let acct_c = CString::new("acct-list-pk").unwrap();
    let rp_c = CString::new("example.org").unwrap();
    let other_rp_c = CString::new("other.org").unwrap();
    let empty_c = CString::new("").unwrap();
    let mut handle: *mut FwFfiHandle = ptr::null_mut();
    let mut out_json: *mut c_char = ptr::null_mut();

    unsafe {
        // Null/invalid pointer checks before opening handle.
        assert_eq!(
            fw_ffi_list_passkeys(ptr::null_mut(), rp_c.as_ptr(), &mut out_json),
            FwFfiResult::InvalidArg
        );
        assert!(out_json.is_null());

        assert_eq!(
            fw_ffi_open_readonly(db_c.as_ptr(), &mut handle),
            FwFfiResult::Ok
        );

        // Invalid args and locked checks.
        assert_eq!(
            fw_ffi_list_passkeys(handle, rp_c.as_ptr(), ptr::null_mut()),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_list_passkeys(handle, ptr::null(), &mut out_json),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_list_passkeys(handle, empty_c.as_ptr(), &mut out_json),
            FwFfiResult::InvalidArg
        );
        assert_eq!(
            fw_ffi_list_passkeys(handle, rp_c.as_ptr(), &mut out_json),
            FwFfiResult::Locked
        );
        assert!(out_json.is_null());

        // Unlock and list passkeys directly by rp_id.
        assert_eq!(
            fw_ffi_unlock_with_wrapped_key(
                handle,
                acct_c.as_ptr(),
                user_key.as_bytes().as_ptr(),
                user_key.as_bytes().len()
            ),
            FwFfiResult::Ok
        );

        assert_eq!(
            fw_ffi_list_passkeys(handle, rp_c.as_ptr(), &mut out_json),
            FwFfiResult::Ok
        );
        let listed = take_and_free_json(out_json);
        let arr = listed.as_array().expect("list_passkeys JSON array");
        assert_eq!(arr.len(), 1);
        let pk = arr[0].as_object().expect("passkey summary object");
        assert_eq!(
            pk.get("credential_id").and_then(Value::as_str),
            Some(good_cred_id.as_str())
        );
        assert_eq!(pk.get("rp_id").and_then(Value::as_str), Some("Example.ORG"));
        assert_eq!(
            pk.get("rp_name").and_then(Value::as_str),
            Some("Example Org")
        );
        assert_eq!(
            pk.get("user_name").and_then(Value::as_str),
            Some("alice@example.org")
        );
        assert_eq!(
            pk.get("user_display_name").and_then(Value::as_str),
            Some("Alice")
        );
        assert_eq!(
            pk.get("item_id").and_then(Value::as_str),
            Some("cipher-pk-only")
        );
        assert_eq!(
            pk.get("item_name").and_then(Value::as_str),
            Some("Passkey Without URIs")
        );
        assert!(
            !pk.contains_key("key_value"),
            "fw_ffi_list_passkeys must never expose private key_value"
        );

        // Unmatched rp_id returns empty JSON array.
        out_json = ptr::null_mut();
        assert_eq!(
            fw_ffi_list_passkeys(handle, other_rp_c.as_ptr(), &mut out_json),
            FwFfiResult::Ok
        );
        let empty_list = take_and_free_json(out_json);
        assert_eq!(empty_list.as_array().unwrap().len(), 0);

        fw_ffi_lock_and_free(handle);
    }
}
