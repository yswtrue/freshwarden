//! Lightweight read-only vault session unlocked strictly from a pre-unwrapped `UserKey`.
//!
//! Designed for constrained system extension processes (such as macOS/iOS `.appex`
//! AutoFill/Passkey providers) reading a WAL-mode SQLite mirror alongside `fw-agent` or the
//! main app. Performs zero Argon2id/PBKDF2 derivation, zero network I/O, and zero SQLite writes.

use std::collections::HashMap;

use fw_crypto::{
    ContainerKey, CryptoEngine, CryptoError, DecryptContext, EncryptedBlob, EncryptionProfile,
    SignatureStatus, UserKey,
};
use fw_storage::{AccountId, VaultStore};

use crate::error::CoreError;
use crate::models::{VaultItem, VaultItemData, VaultItemSummary};
use crate::passkey::{self, PasskeyAssertionRequest, PasskeyAssertionResponse};
use crate::session::{
    build_session_from_snapshot, compare_match_summaries, finalize_user_profile,
    find_matching_passkey, find_matching_passkey_by_rp, load_verifying_key_from_options,
    validate_outer_envelope_profile, UnlockedSession,
};
use crate::uri_match;

/// Read-only in-memory vault view decrypted from a Keychain-wrapped `UserKey`.
///
/// Dropping this value zeroizes all decrypted item fields and key material via
/// [`UnlockedSession`]'s `Drop` implementation.
pub struct ReadOnlyVaultSession {
    account_id: AccountId,
    session: UnlockedSession,
    extra_equivalent_domains: Vec<Vec<String>>,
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

        let private_key = if let Some(ref enc_priv) = profile.encrypted_private_key {
            let dec = crypto.decrypt_auto(
                &EncryptedBlob(enc_priv.clone()),
                &DecryptContext {
                    container_key: ContainerKey::User(&user_key),
                    cipher_key: None,
                    verifying_key: verifying_key.as_ref(),
                    require_signature_if_present: false,
                },
            )?;
            if matches!(dec.signature, SignatureStatus::Invalid(_)) {
                return Err(CoreError::SignatureInvalid);
            }
            Some(dec.plaintext)
        } else {
            None
        };

        let mut session = UnlockedSession {
            account_id: account_id.clone(),
            user_key,
            user_profile,
            private_key,
            signing_key: None,
            verifying_key,
            org_keys: HashMap::new(),
            org_profiles: HashMap::new(),
            org_verifying_keys: HashMap::new(),
            organizations: HashMap::new(),
            collections: HashMap::new(),
            folders: HashMap::new(),
            access_token: None,
            refresh_token: None,
            online: false,
            raw_ciphers: HashMap::new(),
            items: HashMap::new(),
            item_usage: store.list_cipher_usage(account_id)?,
            ephemeral_passkeys: Vec::new(),
        };

        let raw_orgs = store.list_raw_organizations(account_id)?;
        let raw_cols = store.list_raw_collections(account_id)?;
        let raw_folders = store.list_raw_folders(account_id)?;
        let raw_ciphers = store.list_raw_ciphers(account_id)?;

        let staged = build_session_from_snapshot(
            crypto,
            &session,
            raw_orgs.iter().map(String::as_str),
            raw_cols.iter().map(String::as_str),
            raw_folders.iter().map(String::as_str),
            raw_ciphers.iter().map(String::as_str),
        )?;
        staged.apply_to(&mut session);
        // Read-only extensions never edit/re-encode ciphers, so drop redundant raw JSON copies.
        session.raw_ciphers.clear();
        session.raw_ciphers.shrink_to_fit();

        Ok(Self {
            account_id: account_id.clone(),
            session,
            extra_equivalent_domains: Vec::new(),
        })
    }

    /// Returns the active account ID for this read-only session.
    pub fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Returns the account's detected [`EncryptionProfile`].
    pub fn user_profile(&self) -> &EncryptionProfile {
        &self.session.user_profile
    }

    /// Returns the number of active (non-deleted) decrypted items in this session.
    pub fn item_count(&self) -> usize {
        self.session
            .items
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
        let mut matches = Vec::new();
        for item in self.session.items.values() {
            if item.deleted_date.is_some() || matches!(item.signature, SignatureStatus::Invalid(_))
            {
                continue;
            }
            if let VaultItemData::Login(login) = &item.data {
                if login.uris.iter().any(|u| {
                    uri_match::uris_match(url, &u.uri, u.match_type, &self.extra_equivalent_domains)
                }) {
                    matches.push(
                        item.to_summary_with_usage(self.session.item_usage.get(&item.id).copied()),
                    );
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
        let item = self
            .session
            .items
            .get(cipher_id)
            .ok_or(CoreError::NotFound)?;
        if item.deleted_date.is_some() {
            return Err(CoreError::NotFound);
        }
        if matches!(item.signature, SignatureStatus::Invalid(_)) {
            return Err(CoreError::SignatureInvalid);
        }
        Ok(item.clone())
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
        let (cred, matched_item) = find_matching_passkey(&self.session, req)?;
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
            find_matching_passkey_by_rp(&self.session, &rp_id, credential_id)?;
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
        DefaultCryptoEngine, EncryptContext, MasterKey, OrgKey,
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
        assert_eq!(session.session.organizations.len(), 1);
        assert_eq!(session.session.collections.len(), 1);
        assert_eq!(session.session.collections["col-v2"].name, "Engineering");
        assert!(session.session.collections["col-v2"].read_only);
        assert_eq!(session.session.folders["folder-v2"].name, "Work");
        assert!(session.session.raw_ciphers.is_empty());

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
}
