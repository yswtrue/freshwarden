//! Lightweight read-only vault session unlocked strictly from a pre-unwrapped `UserKey`.
//!
//! Designed for constrained system extension processes (such as macOS/iOS `.appex`
//! AutoFill/Passkey providers) reading a WAL-mode SQLite mirror alongside `fw-agent` or the
//! main app. Performs zero Argon2id/PBKDF2 derivation, zero network I/O, and zero SQLite writes.

use std::collections::HashMap;

use fw_crypto::{CryptoEngine, CryptoError, EncryptionProfile, SignatureStatus, UserKey};
use fw_storage::{AccountId, VaultStore};
use zeroize::Zeroize;

use crate::error::CoreError;
#[cfg(test)]
use crate::models::{CollectionSummary, FolderItem, OrganizationSummary};
use crate::models::{VaultItem, VaultItemData, VaultItemSummary};
use crate::passkey::{self, PasskeyAssertionRequest, PasskeyAssertionResponse, PasskeySummary};
use crate::session::{
    build_session_from_snapshot, compare_match_summaries, decrypt_private_key,
    finalize_user_profile, find_matching_passkey, find_matching_passkey_by_rp,
    load_verifying_key_from_options, validate_outer_envelope_profile,
};
use crate::uri_match;

/// Read-only in-memory vault view decrypted from a Keychain-wrapped `UserKey`.
///
/// Dropping this value zeroizes all decrypted item fields.
pub struct ReadOnlyVaultSession {
    account_id: AccountId,
    user_profile: EncryptionProfile,
    #[cfg(test)]
    organizations: HashMap<String, OrganizationSummary>,
    #[cfg(test)]
    collections: HashMap<String, CollectionSummary>,
    #[cfg(test)]
    folders: HashMap<String, FolderItem>,
    items: HashMap<String, VaultItem>,
    item_usage: HashMap<String, i64>,
    extra_equivalent_domains: Vec<Vec<String>>,
}

impl Drop for ReadOnlyVaultSession {
    fn drop(&mut self) {
        for item in self.items.values_mut() {
            item.zeroize();
        }
        self.items.clear();
        self.item_usage.clear();
    }
}

impl ReadOnlyVaultSession {
    /// Opens a read-only session for `account_id` against `store` using a pre-unwrapped
    /// `user_key` (never invoking Argon2id/PBKDF2, network APIs, or SQLite writes).
    ///
    /// Reuses [`build_session_from_snapshot`] so organization/collection/folder/cipher
    /// hydration, downgrade guards, and strict collection `readOnly` validation match
    /// [`crate::VaultCore`]. Raw ciphertext JSON buffers are released after hydration to
    /// keep extension memory footprint small.
    pub fn unlock_with_user_key(
        crypto: &dyn CryptoEngine,
        store: &VaultStore,
        account_id: &AccountId,
        user_key: UserKey,
    ) -> Result<Self, CoreError> {
        if user_key.as_bytes().is_empty() {
            return Err(CoreError::Crypto(CryptoError::InvalidKey));
        }

        let profile = store
            .get_account_profile(account_id)?
            .ok_or(CoreError::NotFound)?;
        let outer_profile = validate_outer_envelope_profile(
            &profile.encryption_profile_hint,
            &profile.encrypted_profile_key,
        )?;
        let user_profile =
            finalize_user_profile(&profile.encryption_profile_hint, &outer_profile, &user_key)?;
        let verifying_key =
            load_verifying_key_from_options(profile.user_decryption_options_json.as_deref())?;

        let private_key = decrypt_private_key(
            crypto,
            &user_key,
            verifying_key.as_ref(),
            profile.encrypted_private_key.as_deref(),
        )?;

        let raw_orgs = store.list_raw_organizations(account_id)?;
        let raw_cols = store.list_raw_collections(account_id)?;
        let raw_folders = store.list_raw_folders(account_id)?;
        let raw_ciphers = store.list_raw_ciphers(account_id)?;
        let item_usage = store.list_cipher_usage(account_id)?;

        let staged = build_session_from_snapshot(
            crypto,
            &user_key,
            &user_profile,
            private_key.as_deref().map(Vec::as_slice),
            verifying_key.as_ref(),
            raw_orgs.iter().map(String::as_str),
            raw_cols.iter().map(String::as_str),
            raw_folders.iter().map(String::as_str),
            raw_ciphers.iter().map(String::as_str),
        )?;
        // Drop UserKey, private key, org keys, and redundant raw JSON copies immediately after hydration.
        #[cfg(test)]
        let (organizations, collections, folders, items) = staged.into_readonly_parts();
        #[cfg(not(test))]
        let (_organizations, _collections, _folders, items) = staged.into_readonly_parts();

        Ok(Self {
            account_id: account_id.clone(),
            user_profile,
            #[cfg(test)]
            organizations,
            #[cfg(test)]
            collections,
            #[cfg(test)]
            folders,
            items,
            item_usage,
            extra_equivalent_domains: Vec::new(),
        })
    }

    /// Returns the active account ID for this read-only session.
    pub fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Returns the account's detected [`EncryptionProfile`].
    pub fn user_profile(&self) -> &EncryptionProfile {
        &self.user_profile
    }

    /// Returns the number of active (non-deleted) decrypted items in this session.
    pub fn item_count(&self) -> usize {
        self.items
            .values()
            .filter(|item| item.deleted_date.is_none())
            .count()
    }

    /// Configures user-defined equivalent domain groups for URI matching.
    pub fn set_equivalent_domains(&mut self, groups: Vec<Vec<String>>) {
        self.extra_equivalent_domains = groups;
    }

    /// Returns summaries of active login items matching `url` under Bitwarden URI match rules.
    ///
    /// Items whose signature failed verification are excluded so extensions never offer
    /// tampered credentials for autofill.
    pub fn match_uris(&self, url: &str) -> Vec<VaultItemSummary> {
        let target = uri_match::TargetUri::parse(url);
        let mut matches = Vec::new();
        for item in self.items.values() {
            if item.deleted_date.is_some() || matches!(item.signature, SignatureStatus::Invalid(_))
            {
                continue;
            }
            if let VaultItemData::Login(login) = &item.data {
                if login
                    .uris
                    .iter()
                    .any(|u| target.matches(&u.uri, u.match_type, &self.extra_equivalent_domains))
                {
                    matches
                        .push(item.to_summary_with_usage(self.item_usage.get(&item.id).copied()));
                }
            }
        }
        matches.sort_by(compare_match_summaries);
        matches
    }

    /// Retrieves a single active (non-deleted) decrypted vault item by ID.
    ///
    /// Returns [`CoreError::SignatureInvalid`] if the item's signature failed verification.
    pub fn get_credential(&self, cipher_id: &str) -> Result<VaultItem, CoreError> {
        let item = self.items.get(cipher_id).ok_or(CoreError::NotFound)?;
        if item.deleted_date.is_some() {
            return Err(CoreError::NotFound);
        }
        if matches!(item.signature, SignatureStatus::Invalid(_)) {
            return Err(CoreError::SignatureInvalid);
        }
        Ok(item.clone())
    }

    /// Lists non-secret metadata for active passkeys matching `rp_id` directly via
    /// `fido2_credentials[].rp_id`.
    ///
    /// Ignores deleted items and items whose signature failed verification, and omits private
    /// `key_value` material.
    pub fn list_passkeys(&self, rp_id: &str) -> Vec<PasskeySummary> {
        let Ok(normalized_rp) = passkey::validate_rp_id(rp_id) else {
            return Vec::new();
        };
        let mut results = Vec::new();
        for item in self.items.values() {
            if item.deleted_date.is_some() || matches!(item.signature, SignatureStatus::Invalid(_))
            {
                continue;
            }
            if let VaultItemData::Login(login) = &item.data {
                for cred in &login.fido2_credentials {
                    if cred.rp_id.eq_ignore_ascii_case(&normalized_rp) {
                        results.push(PasskeySummary {
                            credential_id: passkey::credential_id_to_base64url(&cred.credential_id),
                            rp_id: cred.rp_id.clone(),
                            rp_name: cred.rp_name.clone(),
                            user_name: cred.user_name.clone(),
                            user_display_name: cred.user_display_name.clone(),
                            item_id: Some(item.id.clone()),
                            item_name: Some(item.name.clone()),
                            creation_date: cred.creation_date.clone(),
                        });
                    }
                }
            }
        }
        results.sort_by(|a, b| {
            b.creation_date
                .cmp(&a.creation_date)
                .then_with(|| a.item_name.cmp(&b.item_name))
                .then_with(|| a.credential_id.cmp(&b.credential_id))
        });
        results
    }

    /// Signs a WebAuthn ES256 assertion using a matching active passkey credential.
    ///
    /// Preserves `req.uv_verified` accurately without ever forging `UV=1`, and rejects items
    /// whose signature failed verification.
    pub fn passkey_assert(
        &self,
        req: &PasskeyAssertionRequest,
    ) -> Result<PasskeyAssertionResponse, CoreError> {
        passkey::validate_rp_and_origin(&req.rp_id, &req.origin)?;
        let (cred, matched_item) = find_matching_passkey(&self.items, &[], req)?;
        if let Some(item) = matched_item {
            if matches!(item.signature, SignatureStatus::Invalid(_)) {
                return Err(CoreError::SignatureInvalid);
            }
        }
        passkey::sign_assertion(cred, req)
    }

    /// Signs a WebAuthn ES256 assertion over a host-provided 32-byte `clientDataHash`.
    ///
    /// Preserves `uv_verified` strictly without ever forging `UV=1`, returns an empty
    /// `client_data_json` (since the native host owns it), and rejects items whose
    /// signature failed verification.
    pub fn passkey_assert_client_data_hash(
        &self,
        rp_id: &str,
        client_data_hash: &[u8; 32],
        credential_id: Option<&str>,
        uv_verified: bool,
    ) -> Result<PasskeyAssertionResponse, CoreError> {
        let rp_id = passkey::validate_rp_id(rp_id)?;
        let (cred, matched_item) =
            find_matching_passkey_by_rp(&self.items, &[], &rp_id, credential_id)?;
        if let Some(item) = matched_item {
            if matches!(item.signature, SignatureStatus::Invalid(_)) {
                return Err(CoreError::SignatureInvalid);
            }
        }
        passkey::sign_assertion_with_client_data_hash(cred, &rp_id, client_data_hash, uv_verified)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use fw_crypto::{
        generate_signing_keypair, generate_xaes256_gcm_key, wrap_org_key_v2, wrap_user_key_v2,
        ContainerKey, DefaultCryptoEngine, EncryptContext, MasterKey, OrgKey,
    };
    use fw_storage::{StoredAccountProfile, SyncSnapshot};
    use serde_json::json;

    use super::*;

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("fw-ro-unlock-{prefix}-{}-{id}", std::process::id()));
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn enc_v2(
        crypto: &DefaultCryptoEngine,
        container_key: ContainerKey<'_>,
        signing_key: &fw_crypto::SigningKeyHandle,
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

    fn seed_v2_store(
        db_path: &std::path::Path,
        account_id: &str,
        bad_collection_read_only: bool,
    ) -> UserKey {
        let crypto = DefaultCryptoEngine;
        let (sk, vk) = generate_signing_keypair();
        let master_key = MasterKey::new(vec![0x42u8; 32]);
        let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
        let org_key = OrgKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());

        let wrapped_user_key = wrap_user_key_v2(&master_key, &user_key, Some(&sk)).expect("uk");
        let wrapped_org_key = wrap_org_key_v2(&user_key, &org_key, Some(&sk)).expect("ok");

        let enc_priv = enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "v2-priv-key");
        let enc_folder = enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "Work");
        let enc_col = enc_v2(&crypto, ContainerKey::Org(&org_key), &sk, "Engineering");
        let enc_name = enc_v2(&crypto, ContainerKey::Org(&org_key), &sk, "Org Login");
        let enc_user = enc_v2(&crypto, ContainerKey::Org(&org_key), &sk, "eng@example.org");
        let enc_pass = enc_v2(&crypto, ContainerKey::Org(&org_key), &sk, "v2-secret!");
        let enc_uri = enc_v2(
            &crypto,
            ContainerKey::Org(&org_key),
            &sk,
            "https://internal.example.org",
        );

        let read_only_val = if bad_collection_read_only {
            json!("yes")
        } else {
            json!(true)
        };

        let mut store = VaultStore::open(db_path).expect("open store");
        let snapshot = SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: AccountId(account_id.to_string()),
                server_url: "https://vault.example.test".to_string(),
                identity_url: "https://identity.example.test".to_string(),
                email: "alice@example.org".to_string(),
                kdf_json: r#"{"kdf":1,"iterations":9999,"memory":65536,"parallelism":64}"#
                    .to_string(),
                encrypted_profile_key: wrapped_user_key.0,
                encrypted_private_key: Some(enc_priv),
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
                    "name": enc_col,
                    "readOnly": read_only_val,
                })
                .to_string(),
            )],
            folders: vec![(
                "folder-v2".to_string(),
                json!({
                    "id": "folder-v2",
                    "name": enc_folder,
                })
                .to_string(),
            )],
            ciphers: vec![(
                "cipher-v2-org".to_string(),
                json!({
                    "id": "cipher-v2-org",
                    "type": 1,
                    "organizationId": "org-v2",
                    "folderId": "folder-v2",
                    "collectionIds": ["col-v2"],
                    "name": enc_name,
                    "login": {
                        "username": enc_user,
                        "password": enc_pass,
                        "uris": [{ "uri": enc_uri, "match": 0 }],
                    },
                })
                .to_string(),
            )],
        };
        store.replace_sync_snapshot(&snapshot).expect("seed v2");
        drop(store);
        user_key
    }

    #[test]
    fn test_v2_readonly_unlock_hydrates_orgs_collections_folders() {
        let tmp = TempDir::new("v2-hydrate");
        let db_path = tmp.0.join("vault.db");
        let account_id = AccountId("acct-v2".to_string());
        let user_key = seed_v2_store(&db_path, &account_id.0, false);

        let ro = VaultStore::open_read_only(&db_path).expect("open_read_only");
        let session = ReadOnlyVaultSession::unlock_with_user_key(
            &DefaultCryptoEngine,
            &ro,
            &account_id,
            user_key,
        )
        .expect("unlock v2 read-only");
        assert_eq!(session.user_profile(), &EncryptionProfile::V2);
        assert_eq!(session.item_count(), 1);
        assert_eq!(session.organizations.len(), 1);
        assert_eq!(session.collections.len(), 1);
        assert_eq!(session.collections["col-v2"].name, "Engineering");
        assert!(session.collections["col-v2"].read_only);
        assert_eq!(session.folders["folder-v2"].name, "Work");

        let matched = session.match_uris("https://app.example.org/login");
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].id, "cipher-v2-org");
        assert_eq!(matched[0].profile, EncryptionProfile::V2);
        assert_eq!(matched[0].signature, SignatureStatus::Verified);

        let item = session
            .get_credential("cipher-v2-org")
            .expect("get v2 credential");
        assert_eq!(item.name, "Org Login");
        assert_eq!(item.signature, SignatureStatus::Verified);
    }

    #[test]
    fn test_v2_readonly_rejects_non_boolean_collection_read_only() {
        let tmp = TempDir::new("v2-bad-ro");
        let db_path = tmp.0.join("vault.db");
        let account_id = AccountId("acct-v2-bad-ro".to_string());
        let user_key = seed_v2_store(&db_path, &account_id.0, true);

        let ro = VaultStore::open_read_only(&db_path).expect("open_read_only");
        let err = ReadOnlyVaultSession::unlock_with_user_key(
            &DefaultCryptoEngine,
            &ro,
            &account_id,
            user_key,
        )
        .err()
        .expect("non-boolean readOnly must fail");
        assert!(matches!(err, CoreError::InvalidInput(_)));
    }

    #[test]
    fn test_profile_hint_mismatch_blocks_downgrade() {
        let tmp = TempDir::new("downgrade");
        let db_path = tmp.0.join("vault.db");
        let crypto = DefaultCryptoEngine;
        let user_key = UserKey::new(vec![0x55u8; 64]);
        let v1_blob = crypto
            .encrypt_v1(b"v1-key", user_key.as_bytes())
            .expect("encrypt_v1")
            .0;

        let mut store = VaultStore::open(&db_path).expect("open");
        store
            .replace_sync_snapshot(&SyncSnapshot {
                profile: StoredAccountProfile {
                    account_id: AccountId("acct-dg".to_string()),
                    server_url: "https://vault.example.test".to_string(),
                    identity_url: "https://identity.example.test".to_string(),
                    email: "dg@example.test".to_string(),
                    kdf_json: r#"{"kdf":0,"iterations":600000}"#.to_string(),
                    encrypted_profile_key: v1_blob,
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
            .expect("seed");
        drop(store);

        let ro = VaultStore::open_read_only(&db_path).expect("open_read_only");
        let err = ReadOnlyVaultSession::unlock_with_user_key(
            &crypto,
            &ro,
            &AccountId("acct-dg".to_string()),
            user_key,
        )
        .err()
        .expect("downgrade hint mismatch must fail");
        assert_eq!(err, CoreError::Crypto(CryptoError::DowngradeBlocked));
    }

    #[test]
    fn test_readonly_list_passkeys_matches_rp_id_directly_and_ignores_invalid_sig() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use ring::rand::SystemRandom;
        use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

        let tmp = TempDir::new("ro-list-passkeys");
        let db_path = tmp.0.join("vault.db");
        let crypto = DefaultCryptoEngine;
        let (sk, vk) = generate_signing_keypair();
        let master_key = MasterKey::new(vec![0x77u8; 32]);
        let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
        let wrapped_user_key = wrap_user_key_v2(&master_key, &user_key, Some(&sk)).unwrap();

        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .unwrap();
        let kv = URL_SAFE_NO_PAD.encode(pkcs8.as_ref());
        let uuid_str = "550e8400-e29b-41d4-a716-446655440000";
        let expected_b64url = URL_SAFE_NO_PAD.encode([
            0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4, 0xa7, 0x16, 0x44, 0x66, 0x55, 0x44,
            0x00, 0x00,
        ]);

        let signed_bad = enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "Tampered");
        let (bad_base, bad_sig_b64) = signed_bad.split_once('|').unwrap();
        let mut bad_sig_bytes = STANDARD.decode(bad_sig_b64).unwrap();
        let last = bad_sig_bytes.len() - 1;
        bad_sig_bytes[last] ^= 0x01;
        let bad_sig = STANDARD.encode(bad_sig_bytes);

        let mut store = VaultStore::open(&db_path).unwrap();
        store
            .replace_sync_snapshot(&SyncSnapshot {
                profile: StoredAccountProfile {
                    account_id: AccountId("acct-ro-pk".to_string()),
                    server_url: "https://vault.example.test".to_string(),
                    identity_url: "https://identity.example.test".to_string(),
                    email: "alice@example.org".to_string(),
                    kdf_json: r#"{"kdf":0,"kdfIterations":600000}"#.to_string(),
                    encrypted_profile_key: wrapped_user_key.0,
                    encrypted_private_key: None,
                    user_decryption_options_json: Some(
                        json!({ "verifyingKey": STANDARD.encode(vk.as_bytes()) }).to_string(),
                    ),
                    account_revision: None,
                    encryption_profile_hint: "v2".to_string(),
                    last_sync_utc: None,
                },
                organizations: vec![],
                collections: vec![],
                folders: vec![],
                ciphers: vec![
                    // Valid passkey item with NO URIs (must still match by rp_id directly!).
                    (
                        "c-valid".to_string(),
                        json!({
                            "id": "c-valid",
                            "type": 1,
                            "name": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "Passkey Only"),
                            "login": {
                                "uris": [],
                                "fido2Credentials": [{
                                    "credentialId": uuid_str,
                                    "keyType": "public-key",
                                    "keyAlgorithm": "ECDSA",
                                    "keyCurve": "P-256",
                                    "keyValue": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, &kv),
                                    "rpId": "Example.COM",
                                    "rpName": "Example",
                                    "userHandle": "YWxpY2U",
                                    "userName": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "alice"),
                                    "counter": 0,
                                    "discoverable": true,
                                    "creationDate": "2026-12-20T00:00:00.000Z"
                                }]
                            }
                        })
                        .to_string(),
                    ),
                    // Tampered item must be ignored rather than returned.
                    (
                        "c-tampered".to_string(),
                        json!({
                            "id": "c-tampered",
                            "type": 1,
                            "name": bad_base,
                            "fwSignatures": { "name": bad_sig },
                            "login": {
                                "uris": [],
                                "fido2Credentials": [{
                                    "credentialId": "660e8400-e29b-41d4-a716-446655440000",
                                    "keyType": "public-key",
                                    "keyAlgorithm": "ECDSA",
                                    "keyCurve": "P-256",
                                    "keyValue": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, &kv),
                                    "rpId": "example.com",
                                    "userHandle": "Ym9i",
                                    "counter": 0,
                                    "discoverable": true,
                                    "creationDate": "2026-12-21T00:00:00.000Z"
                                }]
                            }
                        })
                        .to_string(),
                    ),
                    // Deleted item must be ignored.
                    (
                        "c-deleted".to_string(),
                        json!({
                            "id": "c-deleted",
                            "type": 1,
                            "deletedDate": "2026-12-22T00:00:00.000Z",
                            "name": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, "Deleted"),
                            "login": {
                                "uris": [],
                                "fido2Credentials": [{
                                    "credentialId": "770e8400-e29b-41d4-a716-446655440000",
                                    "keyType": "public-key",
                                    "keyAlgorithm": "ECDSA",
                                    "keyCurve": "P-256",
                                    "keyValue": enc_v2(&crypto, ContainerKey::User(&user_key), &sk, &kv),
                                    "rpId": "example.com",
                                    "userHandle": "Y2hhcmxpZQ",
                                    "counter": 0,
                                    "discoverable": true,
                                    "creationDate": "2026-12-22T00:00:00.000Z"
                                }]
                            }
                        })
                        .to_string(),
                    ),
                ],
            })
            .unwrap();
        drop(store);

        let ro = VaultStore::open_read_only(&db_path).unwrap();
        let session = ReadOnlyVaultSession::unlock_with_user_key(
            &crypto,
            &ro,
            &AccountId("acct-ro-pk".to_string()),
            user_key,
        )
        .unwrap();

        let listed = session.list_passkeys("example.com");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].credential_id, expected_b64url);
        assert_eq!(listed[0].item_id.as_deref(), Some("c-valid"));
        assert_eq!(listed[0].item_name.as_deref(), Some("Passkey Only"));
        assert_eq!(listed[0].user_name.as_deref(), Some("alice"));
        assert!(session.list_passkeys("other.example.com").is_empty());
        assert!(session.list_passkeys("com").is_empty());
    }

    #[test]
    fn org_profile_hint_rejects_unrecognized_non_empty_and_allows_blank_or_absent() {
        let dir = TempDir::new("org-profile-hint");
        let db_path = dir.0.join("vault.db");
        let account_id = AccountId("acct-ro-org-hint".to_string());
        let user_key = seed_v2_store(&db_path, &account_id.0, false);
        let crypto = DefaultCryptoEngine;

        let load_with_org_hint = |hint_field: Option<(&str, &str)>| {
            let mut store = VaultStore::open(&db_path).expect("open rw store");
            let profile = store
                .get_account_profile(&account_id)
                .expect("load profile")
                .expect("profile present");
            let mut organizations = store
                .list_raw_organizations(&account_id)
                .expect("list orgs");
            let collections = store
                .list_raw_collections(&account_id)
                .expect("list collections");
            let folders = store.list_raw_folders(&account_id).expect("list folders");
            let ciphers = store.list_raw_ciphers(&account_id).expect("list ciphers");
            let mut org_val: serde_json::Value =
                serde_json::from_str(&organizations[0]).expect("parse org json");
            let org_obj = org_val.as_object_mut().expect("org object");
            org_obj.remove("encryptionProfile");
            org_obj.remove("encryption_profile");
            if let Some((k, v)) = hint_field {
                org_obj.insert(k.to_string(), json!(v));
            }
            organizations[0] = org_val.to_string();
            let keyed = |rows: Vec<String>| -> Vec<(String, String)> {
                rows.into_iter()
                    .map(|s| {
                        let v: serde_json::Value = serde_json::from_str(&s).expect("json");
                        let id = v["id"].as_str().expect("id").to_string();
                        (id, s)
                    })
                    .collect()
            };
            let snap = SyncSnapshot {
                profile,
                organizations: keyed(organizations),
                collections: keyed(collections),
                folders: keyed(folders),
                ciphers: keyed(ciphers),
            };
            store.replace_sync_snapshot(&snap).expect("replace snap");
            drop(store);

            let ro = VaultStore::open_read_only(&db_path).expect("open ro store");
            ReadOnlyVaultSession::unlock_with_user_key(
                &crypto,
                &ro,
                &account_id,
                UserKey::new(user_key.as_bytes().to_vec()),
            )
        };

        let err_v3 = load_with_org_hint(Some(("encryptionProfile", "v3")))
            .err()
            .expect("unrecognized org encryptionProfile must fail closed");
        assert_eq!(
            err_v3,
            CoreError::Crypto(fw_crypto::CryptoError::UnsupportedEncryptionVersion(
                "v3".to_string()
            ))
        );

        let err_legacy = load_with_org_hint(Some(("encryption_profile", " legacy ")))
            .err()
            .expect("unrecognized org encryption_profile must fail closed");
        assert_eq!(
            err_legacy,
            CoreError::Crypto(fw_crypto::CryptoError::UnsupportedEncryptionVersion(
                "legacy".to_string()
            ))
        );

        let session_blank = load_with_org_hint(Some(("encryptionProfile", "   ")))
            .expect("whitespace-only org profile hint must be allowed");
        assert_eq!(session_blank.organizations.len(), 1);
        assert_eq!(
            session_blank.organizations["org-v2"].profile,
            EncryptionProfile::V2
        );

        let session_absent =
            load_with_org_hint(None).expect("absent org profile hint must be allowed");
        assert_eq!(session_absent.organizations.len(), 1);
        assert_eq!(
            session_absent.organizations["org-v2"].profile,
            EncryptionProfile::V2
        );
    }
}
