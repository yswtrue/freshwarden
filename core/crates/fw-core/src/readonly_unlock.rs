//! Lightweight read-only vault session unlocked strictly from a pre-unwrapped `UserKey`.
//!
//! Designed for constrained system extension processes (such as macOS/iOS `.appex`
//! AutoFill/Passkey providers) reading a WAL-mode SQLite mirror alongside `fw-agent` or the
//! main app. Performs zero Argon2id/PBKDF2 derivation, zero network I/O, and zero SQLite writes.

use std::collections::HashMap;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use fw_api::RawCipherJson;
use fw_crypto::{
    detect_profile, ContainerKey, CryptoEngine, CryptoError, DecryptContext, EncryptedBlob,
    EncryptionProfile, SignatureStatus, UserKey, VerifyingKeyHandle,
};
use fw_storage::{AccountId, VaultStore};
use serde_json::Value;

use crate::crud;
use crate::error::CoreError;
use crate::models::{
    CollectionSummary, Fido2Credential, OrganizationSummary, VaultItem, VaultItemData,
    VaultItemSummary,
};
use crate::passkey::{self, PasskeyAssertionRequest, PasskeyAssertionResponse};
use crate::session::UnlockedSession;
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
        let user_profile = resolve_profile_checked(
            &profile.encryption_profile_hint,
            &profile.encrypted_profile_key,
        )?;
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

        let raw_orgs = store.list_raw_organizations(account_id)?;
        let raw_cols = store.list_raw_collections(account_id)?;
        let raw_folders = store.list_raw_folders(account_id)?;
        let raw_ciphers = store.list_raw_ciphers(account_id)?;

        let mut org_keys = HashMap::new();
        let mut org_profiles = HashMap::new();
        let mut org_verifying_keys = HashMap::new();
        let mut organizations = HashMap::new();

        for raw_org in &raw_orgs {
            let val: Value = serde_json::from_str(raw_org).map_err(|err| {
                CoreError::InvalidInput(format!("corrupt stored organization JSON: {err}"))
            })?;
            let obj = val.as_object();
            let org_id = get_json_str(obj, &["id", "Id"])
                .ok_or_else(|| CoreError::InvalidInput("organization missing id".into()))?;
            let org_name = get_json_str(obj, &["name", "Name"]).unwrap_or_default();
            let org_enabled = obj
                .and_then(|o| o.get("enabled").or_else(|| o.get("Enabled")))
                .and_then(Value::as_bool)
                .unwrap_or(true);

            if let Some(vk_val) =
                obj.and_then(|o| o.get("verifyingKey").or_else(|| o.get("VerifyingKey")))
            {
                if !vk_val.is_null() {
                    let vk_b64 = vk_val.as_str().ok_or_else(|| {
                        CoreError::InvalidInput("organization verifyingKey must be a string".into())
                    })?;
                    let bytes = STANDARD.decode(vk_b64).map_err(|_| {
                        CoreError::InvalidInput("invalid organization verifyingKey base64".into())
                    })?;
                    org_verifying_keys.insert(org_id.clone(), VerifyingKeyHandle::new(bytes));
                }
            }

            let Some(enc_org_key) = get_json_str(obj, &["key", "Key"]) else {
                organizations.insert(
                    org_id.clone(),
                    OrganizationSummary {
                        id: org_id,
                        name: org_name,
                        profile: EncryptionProfile::Unknown("missing-key".to_string()),
                        enabled: org_enabled,
                    },
                );
                continue;
            };

            let detected = detect_profile(&enc_org_key);
            if let Some(explicit_profile) =
                get_json_str(obj, &["encryptionProfile", "encryption_profile"])
                    .and_then(|s| parse_profile_hint(&s))
            {
                if explicit_profile != detected {
                    if explicit_profile == EncryptionProfile::V2
                        && detected == EncryptionProfile::V1
                    {
                        return Err(CoreError::Crypto(CryptoError::DowngradeBlocked));
                    }
                    return Err(CoreError::Crypto(
                        CryptoError::UnsupportedEncryptionVersion(format!(
                            "org profile hint mismatch: hint={explicit_profile:?}, detected={detected:?}"
                        )),
                    ));
                }
            }

            let org_vk = org_verifying_keys.get(&org_id).or(verifying_key.as_ref());
            let blob = EncryptedBlob(enc_org_key);
            let org_key = match detected {
                EncryptionProfile::V1 => {
                    let priv_bytes = private_key
                        .as_ref()
                        .map(|p| p.as_slice())
                        .ok_or(CoreError::Crypto(CryptoError::InvalidKey))?;
                    crypto.unwrap_org_key_rsa(priv_bytes, &blob)?
                }
                EncryptionProfile::V2 => {
                    let priv_bytes = private_key.as_ref().map(|p| p.as_slice()).unwrap_or(&[]);
                    let (key, sig_status) =
                        crypto.unwrap_org_key_v2(&user_key, priv_bytes, &blob, org_vk)?;
                    if matches!(sig_status, SignatureStatus::Invalid(_)) {
                        return Err(CoreError::SignatureInvalid);
                    }
                    key
                }
                EncryptionProfile::Unknown(ref tag) => {
                    org_profiles.insert(org_id.clone(), EncryptionProfile::Unknown(tag.clone()));
                    organizations.insert(
                        org_id.clone(),
                        OrganizationSummary {
                            id: org_id,
                            name: org_name,
                            profile: EncryptionProfile::Unknown(tag.clone()),
                            enabled: org_enabled,
                        },
                    );
                    continue;
                }
            };

            org_keys.insert(org_id.clone(), org_key);
            org_profiles.insert(org_id.clone(), detected.clone());
            organizations.insert(
                org_id.clone(),
                OrganizationSummary {
                    id: org_id,
                    name: org_name,
                    profile: detected,
                    enabled: org_enabled,
                },
            );
        }

        let mut collections = HashMap::new();
        for raw_col in &raw_cols {
            let val: Value = serde_json::from_str(raw_col).map_err(|err| {
                CoreError::InvalidInput(format!("corrupt stored collection JSON: {err}"))
            })?;
            let obj = val.as_object();
            let col_id = get_json_str(obj, &["id", "Id"])
                .ok_or_else(|| CoreError::InvalidInput("collection missing id".into()))?;
            let organization_id =
                get_json_str(obj, &["organizationId", "OrganizationId"]).unwrap_or_default();
            let read_only = obj
                .and_then(|o| o.get("readOnly").or_else(|| o.get("ReadOnly")))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let hide_passwords = obj
                .and_then(|o| o.get("hidePasswords").or_else(|| o.get("HidePasswords")))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let manage = obj
                .and_then(|o| o.get("manage").or_else(|| o.get("Manage")))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let name = match get_json_str(obj, &["name", "Name"]) {
                None => String::new(),
                Some(raw_name) => match org_keys.get(&organization_id) {
                    Some(org_key) => match detect_profile(&raw_name) {
                        EncryptionProfile::V1 | EncryptionProfile::V2 => {
                            let vk = org_verifying_keys
                                .get(&organization_id)
                                .or(verifying_key.as_ref());
                            let dec = crypto.decrypt_auto(
                                &EncryptedBlob(raw_name),
                                &DecryptContext {
                                    container_key: ContainerKey::Org(org_key),
                                    cipher_key: None,
                                    verifying_key: vk,
                                    require_signature_if_present: false,
                                },
                            )?;
                            if matches!(dec.signature, SignatureStatus::Invalid(_)) {
                                return Err(CoreError::SignatureInvalid);
                            }
                            String::from_utf8(dec.plaintext.to_vec()).map_err(|_| {
                                CoreError::InvalidInput("collection name is not valid UTF-8".into())
                            })?
                        }
                        EncryptionProfile::Unknown(_) => raw_name,
                    },
                    None => raw_name,
                },
            };
            collections.insert(
                col_id.clone(),
                CollectionSummary {
                    id: col_id,
                    organization_id,
                    name,
                    read_only,
                    hide_passwords,
                    manage,
                },
            );
        }

        let mut folders = HashMap::new();
        for raw_folder in &raw_folders {
            let val: Value = serde_json::from_str(raw_folder).map_err(|err| {
                CoreError::InvalidInput(format!("corrupt stored folder JSON: {err}"))
            })?;
            let folder =
                crud::decrypt_folder_value(crypto, &user_key, verifying_key.as_ref(), &val)?;
            folders.insert(folder.id.clone(), folder);
        }

        let mut session = UnlockedSession {
            account_id: account_id.clone(),
            user_key,
            user_profile,
            private_key,
            signing_key: None,
            verifying_key,
            org_keys,
            org_profiles,
            org_verifying_keys,
            organizations,
            collections,
            folders,
            access_token: None,
            refresh_token: None,
            online: false,
            raw_ciphers: HashMap::new(),
            items: HashMap::new(),
            ephemeral_passkeys: Vec::new(),
        };

        for raw_str in &raw_ciphers {
            let raw_cipher: RawCipherJson = serde_json::from_str(raw_str).map_err(|err| {
                CoreError::InvalidInput(format!("corrupt stored cipher JSON: {err}"))
            })?;
            let item = crud::decrypt_cipher(crypto, &session, &raw_cipher)?;
            session.items.insert(item.id.clone(), item);
        }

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
    pub fn match_uris(&self, url: &str) -> Vec<VaultItemSummary> {
        let mut matches = Vec::new();
        for item in self.session.items.values() {
            if item.deleted_date.is_some() {
                continue;
            }
            if let VaultItemData::Login(login) = &item.data {
                if login.uris.iter().any(|u| {
                    uri_match::uris_match(url, &u.uri, u.match_type, &self.extra_equivalent_domains)
                }) {
                    matches.push(item.to_summary());
                }
            }
        }
        matches.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        matches
    }

    /// Retrieves a single active (non-deleted) decrypted vault item by ID.
    pub fn get_credential(&self, cipher_id: &str) -> Result<VaultItem, CoreError> {
        let item = self
            .session
            .items
            .get(cipher_id)
            .ok_or(CoreError::NotFound)?;
        if item.deleted_date.is_some() {
            return Err(CoreError::NotFound);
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
        let (item, cred) = find_matching_passkey(&self.session, req)?;
        if matches!(item.signature, SignatureStatus::Invalid(_)) {
            return Err(CoreError::SignatureInvalid);
        }
        passkey::sign_assertion(cred, req)
    }
}

fn find_matching_passkey<'a>(
    session: &'a UnlockedSession,
    req: &PasskeyAssertionRequest,
) -> Result<(&'a VaultItem, &'a Fido2Credential), CoreError> {
    for item in session.items.values() {
        if item.deleted_date.is_some() {
            continue;
        }
        if let VaultItemData::Login(login) = &item.data {
            for cred in &login.fido2_credentials {
                let id_matches = req
                    .credential_id
                    .as_deref()
                    .is_none_or(|wanted| wanted == cred.credential_id);
                if id_matches && cred.rp_id.eq_ignore_ascii_case(&req.rp_id) {
                    return Ok((item, cred));
                }
            }
        }
    }
    Err(CoreError::NotFound)
}

fn resolve_profile_checked(
    hint: &str,
    encrypted_key: &str,
) -> Result<EncryptionProfile, CoreError> {
    let detected = detect_profile(encrypted_key);
    if let EncryptionProfile::Unknown(tag) = &detected {
        return Err(CoreError::Crypto(
            CryptoError::UnsupportedEncryptionVersion(tag.clone()),
        ));
    }
    if let Some(hint_profile) = parse_profile_hint(hint) {
        if hint_profile != detected {
            if hint_profile == EncryptionProfile::V2 && detected == EncryptionProfile::V1 {
                return Err(CoreError::Crypto(CryptoError::DowngradeBlocked));
            }
            return Err(CoreError::Crypto(
                CryptoError::UnsupportedEncryptionVersion(format!(
                    "profile hint mismatch: hint={hint_profile:?}, detected={detected:?}"
                )),
            ));
        }
    }
    Ok(detected)
}

fn parse_profile_hint(hint: &str) -> Option<EncryptionProfile> {
    match hint.trim().to_ascii_lowercase().as_str() {
        "v1" => Some(EncryptionProfile::V1),
        "v2" => Some(EncryptionProfile::V2),
        _ => None,
    }
}

fn load_verifying_key_from_options(
    user_decryption_options_json: Option<&str>,
) -> Result<Option<VerifyingKeyHandle>, CoreError> {
    let Some(raw_opts) = user_decryption_options_json else {
        return Ok(None);
    };
    let Ok(val) = serde_json::from_str::<Value>(raw_opts) else {
        return Ok(None);
    };
    let Some(vk_b64) = get_json_str(val.as_object(), &["verifyingKey", "VerifyingKey"]) else {
        return Ok(None);
    };
    let bytes = STANDARD
        .decode(vk_b64)
        .map_err(|_| CoreError::InvalidInput("invalid verifyingKey base64 in profile".into()))?;
    Ok(Some(VerifyingKeyHandle::new(bytes)))
}

fn get_json_str(obj: Option<&serde_json::Map<String, Value>>, keys: &[&str]) -> Option<String> {
    let obj = obj?;
    for key in keys {
        if let Some(val) = obj.get(*key).and_then(Value::as_str) {
            return Some(val.to_string());
        }
    }
    None
}
