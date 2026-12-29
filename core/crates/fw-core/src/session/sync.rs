use std::collections::HashMap;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use fw_api::{RawCipherJson, SyncResponse};
use fw_crypto::{
    classify_symmetric_key, detect_profile, ContainerKey, CryptoEngine, CryptoError,
    DecryptContext, EncryptedBlob, EncryptionProfile, MasterKey, UserKey, VerifyingKeyHandle,
};
use fw_storage::{AccountId, StoredAccountProfile, SyncSnapshot};
use serde_json::{Map, Value};

use super::api_call_with_refresh;
use super::auth::parse_kdf_json;
use super::state::{
    decrypt_private_key, decrypt_strict, load_signing_key, load_verifying_key,
    RefreshedSessionKeys, StagedVaultState, UnlockedSession, VaultKeyContext,
};
use super::VaultCore;
use crate::crud;
use crate::error::CoreError;
use crate::models::{CollectionSummary, OrganizationSummary};

impl VaultCore {
    /// Refreshes the ciphertext mirror from `GET /api/sync` and reloads the unlocked session.
    ///
    /// If the session is unlocked in offline mode, attempts [`Self::try_reconnect_online`] first
    /// before failing closed with [`CoreError::NetworkRequired`].
    pub async fn sync(&mut self) -> Result<(), CoreError> {
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        if self
            .session
            .as_ref()
            .is_some_and(|s| !s.online || s.access_token.is_none())
            && self.try_reconnect_online().await
        {
            if self.check_idle_timeout() {
                return Err(CoreError::Locked);
            }
            self.lock_policy.touch(self.clock.as_ref());
            return Ok(());
        }
        let account_id = self.require_online_session()?.account_id.clone();

        let existing = self.store.get_account_profile(&account_id)?;
        let sync_resp = api_call_with_refresh!(self, |token| self.api.sync(token))?;

        let mut snapshot = self.build_sync_snapshot(
            &sync_resp,
            existing.as_ref().map(|p| p.email.as_str()),
            existing.as_ref().map(|p| p.kdf_json.as_str()),
            existing.as_ref().map(|p| p.encrypted_profile_key.as_str()),
            existing
                .as_ref()
                .and_then(|p| p.encrypted_private_key.as_deref()),
        )?;
        let explicit_incoming_hint = get_json_str(
            sync_resp.profile.as_object(),
            &["encryptionProfileHint", "EncryptionProfileHint"],
        );
        let staged = self.stage_live_sync_snapshot(
            existing.as_ref(),
            &mut snapshot,
            explicit_incoming_hint.as_deref(),
        )?;
        self.store.replace_sync_snapshot(&snapshot)?;
        let account_id = snapshot.profile.account_id.clone();
        let refreshed_usage = self.store.list_cipher_usage(&account_id)?;

        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        staged.apply_to(session);
        session.item_usage = refreshed_usage;
        self.lock_policy.touch(self.clock.as_ref());
        Ok(())
    }

    pub(super) fn stage_live_sync_snapshot(
        &self,
        existing: Option<&StoredAccountProfile>,
        snapshot: &mut SyncSnapshot,
        explicit_incoming_hint: Option<&str>,
    ) -> Result<StagedVaultState, CoreError> {
        let session = self.session.as_ref().ok_or(CoreError::Locked)?;

        if snapshot.profile.account_id != session.account_id {
            return Err(CoreError::InvalidInput(format!(
                "sync snapshot account_id mismatch: expected {}, got {}",
                session.account_id.0, snapshot.profile.account_id.0
            )));
        }

        inherit_v2_profile_hint(
            &mut snapshot.profile,
            existing,
            explicit_incoming_hint,
            Some(&session.user_profile),
        );

        // Reject V2 -> V1 profile-hint downgrades fail-closed before touching SQLite.
        check_profile_downgrade(
            existing,
            &snapshot.profile,
            explicit_incoming_hint,
            Some(&session.user_profile),
        )?;

        let outer_profile = validate_outer_envelope_profile(
            &snapshot.profile.encryption_profile_hint,
            &snapshot.profile.encrypted_profile_key,
        )?;
        let _ = finalize_user_profile(
            &snapshot.profile.encryption_profile_hint,
            &outer_profile,
            &session.user_key,
        )?;
        promote_profile_hint(&mut snapshot.profile, &session.user_profile);

        // Decrypt and refresh verifying_key + private_key from the incoming snapshot profile
        // into staging before unwrapping organizations, collections, folders, and ciphers.
        let verifying_key = load_verifying_key(
            self.secrets.as_ref(),
            &snapshot.profile.account_id,
            snapshot.profile.user_decryption_options_json.as_deref(),
        )?;
        let private_key = decrypt_private_key(
            self.crypto.as_ref(),
            &session.user_key,
            verifying_key.as_ref(),
            snapshot.profile.encrypted_private_key.as_deref(),
        )?;

        let mut staged = build_session_from_snapshot(
            self.crypto.as_ref(),
            &session.user_key,
            &session.user_profile,
            private_key.as_deref().map(Vec::as_slice),
            verifying_key.as_ref(),
            snapshot.organizations.iter().map(|(_, v)| v.as_str()),
            snapshot.collections.iter().map(|(_, v)| v.as_str()),
            snapshot.folders.iter().map(|(_, v)| v.as_str()),
            snapshot.ciphers.iter().map(|(_, v)| v.as_str()),
        )?;

        for (org_id, prev_profile) in &session.org_profiles {
            if *prev_profile == EncryptionProfile::V2
                && staged.org_profiles.get(org_id) == Some(&EncryptionProfile::V1)
            {
                return Err(CoreError::Crypto(CryptoError::DowngradeBlocked));
            }
        }

        staged.refreshed_keys = Some(RefreshedSessionKeys {
            private_key,
            verifying_key,
        });
        Ok(staged)
    }

    fn unwrap_user_key_for_profile(
        &self,
        profile: &StoredAccountProfile,
        master_key: &MasterKey,
    ) -> Result<(UserKey, EncryptionProfile, Option<VerifyingKeyHandle>), CoreError> {
        let verifying_key = load_verifying_key(
            self.secrets.as_ref(),
            &profile.account_id,
            profile.user_decryption_options_json.as_deref(),
        )?;

        let outer_profile = validate_outer_envelope_profile(
            &profile.encryption_profile_hint,
            &profile.encrypted_profile_key,
        )?;
        let user_key = match outer_profile {
            EncryptionProfile::V2 => {
                let (key, sig_status) = self.crypto.unwrap_user_key_v2(
                    master_key,
                    &EncryptedBlob(profile.encrypted_profile_key.clone()),
                    verifying_key.as_ref(),
                )?;
                if matches!(sig_status, fw_crypto::SignatureStatus::Invalid(_)) {
                    return Err(CoreError::SignatureInvalid);
                }
                key
            }
            EncryptionProfile::V1 => self.crypto.unwrap_user_key(
                master_key,
                &EncryptedBlob(profile.encrypted_profile_key.clone()),
            )?,
            EncryptionProfile::Unknown(ref tag) => {
                return Err(CoreError::Crypto(
                    CryptoError::UnsupportedEncryptionVersion(tag.clone()),
                ));
            }
        };
        let user_profile =
            finalize_user_profile(&profile.encryption_profile_hint, &outer_profile, &user_key)?;
        Ok((user_key, user_profile, verifying_key))
    }

    pub(super) fn stage_session_from_snapshot_with_master_key(
        &self,
        snapshot: &SyncSnapshot,
        master_key: &MasterKey,
    ) -> Result<UnlockedSession, CoreError> {
        let profile = &snapshot.profile;
        let (user_key, user_profile, verifying_key) =
            self.unwrap_user_key_for_profile(profile, master_key)?;
        let signing_key = load_signing_key(self.secrets.as_ref(), &profile.account_id)?;
        let private_key = decrypt_private_key(
            self.crypto.as_ref(),
            &user_key,
            verifying_key.as_ref(),
            profile.encrypted_private_key.as_deref(),
        )?;

        let staged = build_session_from_snapshot(
            self.crypto.as_ref(),
            &user_key,
            &user_profile,
            private_key.as_deref().map(Vec::as_slice),
            verifying_key.as_ref(),
            snapshot.organizations.iter().map(|(_, v)| v.as_str()),
            snapshot.collections.iter().map(|(_, v)| v.as_str()),
            snapshot.folders.iter().map(|(_, v)| v.as_str()),
            snapshot.ciphers.iter().map(|(_, v)| v.as_str()),
        )?;

        let mut session = UnlockedSession {
            account_id: profile.account_id.clone(),
            user_key,
            user_profile,
            private_key,
            signing_key,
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
            item_usage: HashMap::new(),
            ephemeral_passkeys: Vec::new(),
        };
        staged.apply_to(&mut session);
        Ok(session)
    }

    pub(super) fn open_session_with_master_key(
        &self,
        profile: &StoredAccountProfile,
        master_key: &MasterKey,
    ) -> Result<UnlockedSession, CoreError> {
        let (user_key, user_profile, _verifying_key) =
            self.unwrap_user_key_for_profile(profile, master_key)?;

        self.open_session_with_user_key(profile, user_key, user_profile)
    }

    pub(super) fn open_session_with_user_key(
        &self,
        profile: &StoredAccountProfile,
        user_key: UserKey,
        user_profile: EncryptionProfile,
    ) -> Result<UnlockedSession, CoreError> {
        let signing_key = load_signing_key(self.secrets.as_ref(), &profile.account_id)?;
        let verifying_key = load_verifying_key(
            self.secrets.as_ref(),
            &profile.account_id,
            profile.user_decryption_options_json.as_deref(),
        )?;
        let private_key = decrypt_private_key(
            self.crypto.as_ref(),
            &user_key,
            verifying_key.as_ref(),
            profile.encrypted_private_key.as_deref(),
        )?;

        let raw_orgs = self.store.list_raw_organizations(&profile.account_id)?;
        let raw_cols = self.store.list_raw_collections(&profile.account_id)?;
        let raw_folders = self.store.list_raw_folders(&profile.account_id)?;
        let raw_ciphers = self.store.list_raw_ciphers(&profile.account_id)?;
        let staged = build_session_from_snapshot(
            self.crypto.as_ref(),
            &user_key,
            &user_profile,
            private_key.as_deref().map(Vec::as_slice),
            verifying_key.as_ref(),
            raw_orgs.iter().map(String::as_str),
            raw_cols.iter().map(String::as_str),
            raw_folders.iter().map(String::as_str),
            raw_ciphers.iter().map(String::as_str),
        )?;

        let mut session = UnlockedSession {
            account_id: profile.account_id.clone(),
            user_key,
            user_profile,
            private_key,
            signing_key,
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
            item_usage: self.store.list_cipher_usage(&profile.account_id)?,
            ephemeral_passkeys: Vec::new(),
        };
        staged.apply_to(&mut session);
        Ok(session)
    }

    pub(super) fn build_sync_snapshot(
        &self,
        sync: &SyncResponse,
        fallback_email: Option<&str>,
        fallback_kdf_json: Option<&str>,
        fallback_encrypted_key: Option<&str>,
        fallback_private_key: Option<&str>,
    ) -> Result<SyncSnapshot, CoreError> {
        let profile_obj = sync.profile.as_object();
        let email = get_json_str(profile_obj, &["email", "Email"])
            .or_else(|| fallback_email.map(ToOwned::to_owned))
            .ok_or_else(|| CoreError::InvalidInput("sync profile missing email".into()))?;
        let raw_id = get_json_str(profile_obj, &["id", "Id"])
            .unwrap_or_else(|| format!("{}:{email}", self.api.endpoints().api_url()));
        let encrypted_profile_key = get_json_str(profile_obj, &["key", "Key"])
            .or_else(|| fallback_encrypted_key.map(ToOwned::to_owned))
            .ok_or_else(|| CoreError::InvalidInput("sync profile missing encrypted key".into()))?;
        let encrypted_private_key = get_json_str(profile_obj, &["privateKey", "PrivateKey"])
            .or_else(|| fallback_private_key.map(ToOwned::to_owned));
        let kdf_json = fallback_kdf_json
            .filter(|raw| parse_kdf_json(raw).is_ok())
            .map(ToOwned::to_owned)
            .ok_or_else(|| {
                CoreError::InvalidInput("sync profile missing valid KDF parameters".into())
            })?;

        let user_decryption_options_json = profile_obj
            .and_then(|o| {
                o.get("userDecryptionOptions")
                    .or_else(|| o.get("UserDecryptionOptions"))
            })
            .map(|v| v.to_string());
        let account_revision = get_json_str(profile_obj, &["revisionDate", "RevisionDate"]);

        let encryption_profile_hint = get_json_str(
            profile_obj,
            &["encryptionProfileHint", "EncryptionProfileHint"],
        )
        .filter(|h| !h.trim().is_empty())
        .unwrap_or_else(|| {
            let outer_key_profile = detect_profile(&encrypted_profile_key);
            if outer_key_profile == EncryptionProfile::V2
                || encrypted_private_key.as_deref().map(detect_profile)
                    == Some(EncryptionProfile::V2)
            {
                "v2".to_string()
            } else {
                match outer_key_profile {
                    EncryptionProfile::V2 => "v2".to_string(),
                    // A `2.` outer envelope can wrap either a 64-byte V1 key or a V2 COSE
                    // UserKey on official Bitwarden Cloud, so never synthesize `"v1"` when
                    // `/api/sync` omits `encryptionProfileHint`.
                    EncryptionProfile::V1 => String::new(),
                    EncryptionProfile::Unknown(tag) => tag,
                }
            }
        });

        let ciphers = sync
            .ciphers
            .iter()
            .filter_map(|c| {
                let id = c.id.clone()?;
                let raw_json = serde_json::to_string(c).ok()?;
                Some((id, raw_json))
            })
            .collect();

        let folders = index_json_objects(&sync.folders, &["id", "Id"]);
        let collections = index_json_objects(&sync.collections, &["id", "Id"]);
        let profile_orgs = profile_obj
            .and_then(|o| o.get("organizations").or_else(|| o.get("Organizations")))
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut seen_org_ids = std::collections::HashSet::new();
        let mut organizations = Vec::new();
        for org in sync.organizations.iter().chain(profile_orgs.iter()) {
            if let Some(id) = get_json_str(org.as_object(), &["id", "Id"]) {
                if seen_org_ids.insert(id.clone()) {
                    organizations.push((id, org.to_string()));
                }
            }
        }

        Ok(SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: AccountId(raw_id),
                server_url: self.api.endpoints().api_url().to_string(),
                identity_url: self.api.endpoints().identity_url().to_string(),
                email,
                kdf_json,
                encrypted_profile_key,
                encrypted_private_key,
                user_decryption_options_json,
                account_revision,
                encryption_profile_hint,
                last_sync_utc: Some(self.clock.wall_now()),
            },
            ciphers,
            folders,
            collections,
            organizations,
        })
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_session_from_snapshot<'a>(
    crypto: &dyn CryptoEngine,
    user_key: &UserKey,
    user_profile: &EncryptionProfile,
    private_key: Option<&[u8]>,
    verifying_key: Option<&VerifyingKeyHandle>,
    raw_organizations: impl IntoIterator<Item = &'a str>,
    raw_collections: impl IntoIterator<Item = &'a str>,
    raw_folders: impl IntoIterator<Item = &'a str>,
    raw_ciphers: impl IntoIterator<Item = &'a str>,
) -> Result<StagedVaultState, CoreError> {
    let mut new_org_keys = HashMap::new();
    let mut new_org_profiles = HashMap::new();
    let mut new_org_verifying_keys = HashMap::new();
    let mut new_organizations = HashMap::new();
    let mut new_collections = HashMap::new();
    let mut new_folders = HashMap::new();
    let mut new_raw_ciphers = HashMap::new();
    let mut new_items = HashMap::new();

    for raw_org in raw_organizations {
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
                new_org_verifying_keys.insert(org_id.clone(), VerifyingKeyHandle::new(bytes));
            }
        }
        let Some(enc_org_key) = get_json_str(obj, &["key", "Key"]) else {
            new_organizations.insert(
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
        let explicit_profile = match get_json_str(obj, &["encryptionProfile", "encryption_profile"])
        {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(parse_profile_hint(trimmed).ok_or_else(|| {
                        CoreError::Crypto(CryptoError::UnsupportedEncryptionVersion(
                            trimmed.to_string(),
                        ))
                    })?)
                }
            }
            None => None,
        };
        if let Some(ref ep) = explicit_profile {
            if (*ep == EncryptionProfile::V1 && detected == EncryptionProfile::V2)
                || matches!(detected, EncryptionProfile::Unknown(_))
            {
                return Err(CoreError::Crypto(
                    CryptoError::UnsupportedEncryptionVersion(format!(
                        "org profile hint mismatch: hint={ep:?}, detected={detected:?}"
                    )),
                ));
            }
        }
        let org_vk = new_org_verifying_keys.get(&org_id).or(verifying_key);

        let blob = EncryptedBlob(enc_org_key);
        let org_key = match detected {
            EncryptionProfile::V1 => {
                let priv_bytes = private_key.ok_or(CoreError::Crypto(CryptoError::InvalidKey))?;
                crypto.unwrap_org_key_rsa(priv_bytes, &blob)?
            }
            EncryptionProfile::V2 => {
                let priv_bytes = private_key.unwrap_or(&[]);
                let (key, sig_status) =
                    crypto.unwrap_org_key_v2(user_key, priv_bytes, &blob, org_vk)?;
                if matches!(sig_status, fw_crypto::SignatureStatus::Invalid(_)) {
                    return Err(CoreError::SignatureInvalid);
                }
                key
            }
            EncryptionProfile::Unknown(ref tag) => {
                new_org_profiles.insert(org_id.clone(), EncryptionProfile::Unknown(tag.clone()));
                new_organizations.insert(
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

        let actual = classify_symmetric_key(org_key.as_bytes());
        if matches!(actual, EncryptionProfile::Unknown(_)) {
            return Err(CoreError::Crypto(CryptoError::InvalidKey));
        }
        if actual == EncryptionProfile::V1
            && (explicit_profile == Some(EncryptionProfile::V2)
                || detected == EncryptionProfile::V2)
        {
            return Err(CoreError::Crypto(CryptoError::DowngradeBlocked));
        }

        new_org_keys.insert(org_id.clone(), org_key);
        new_org_profiles.insert(org_id.clone(), actual.clone());
        new_organizations.insert(
            org_id.clone(),
            OrganizationSummary {
                id: org_id,
                name: org_name,
                profile: actual,
                enabled: org_enabled,
            },
        );
    }

    for raw_col in raw_collections {
        let val: Value = serde_json::from_str(raw_col).map_err(|err| {
            CoreError::InvalidInput(format!("corrupt stored collection JSON: {err}"))
        })?;
        let obj = val.as_object();
        let col_id = get_json_str(obj, &["id", "Id"])
            .ok_or_else(|| CoreError::InvalidInput("collection missing id".into()))?;
        let organization_id =
            get_json_str(obj, &["organizationId", "OrganizationId"]).unwrap_or_default();
        let read_only = match obj.and_then(|o| o.get("readOnly").or_else(|| o.get("ReadOnly"))) {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(CoreError::InvalidInput(
                    "collection readOnly flag must be a boolean".into(),
                ));
            }
        };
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
            Some(raw_name) => match new_org_keys.get(&organization_id) {
                Some(org_key) => match detect_profile(&raw_name) {
                    EncryptionProfile::V1 | EncryptionProfile::V2 => {
                        let vk = new_org_verifying_keys
                            .get(&organization_id)
                            .or(verifying_key);
                        let dec = decrypt_strict(
                            crypto,
                            &EncryptedBlob(raw_name),
                            &DecryptContext {
                                container_key: ContainerKey::Org(org_key),
                                cipher_key: None,
                                verifying_key: vk,
                                require_signature_if_present: false,
                            },
                        )?;
                        String::from_utf8(dec.plaintext.to_vec()).map_err(|_| {
                            CoreError::InvalidInput("collection name is not valid UTF-8".into())
                        })?
                    }
                    EncryptionProfile::Unknown(_) => raw_name,
                },
                None => raw_name,
            },
        };
        new_collections.insert(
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

    for raw_folder in raw_folders {
        let val: Value = serde_json::from_str(raw_folder)
            .map_err(|err| CoreError::InvalidInput(format!("corrupt stored folder JSON: {err}")))?;
        let folder = crud::decrypt_folder_value(crypto, user_key, verifying_key, &val)?;
        new_folders.insert(folder.id.clone(), folder);
    }

    let key_ctx = VaultKeyContext {
        user_key,
        user_profile,
        verifying_key,
        org_keys: &new_org_keys,
        org_profiles: &new_org_profiles,
        org_verifying_keys: &new_org_verifying_keys,
    };

    for raw_str in raw_ciphers {
        let raw_cipher: RawCipherJson = serde_json::from_str(raw_str)
            .map_err(|err| CoreError::InvalidInput(format!("corrupt stored cipher JSON: {err}")))?;
        let item = crud::decrypt_cipher(crypto, &key_ctx, &raw_cipher)?;
        let id = item.id.clone();
        new_raw_ciphers.insert(id.clone(), raw_cipher);
        new_items.insert(id, item);
    }

    Ok(StagedVaultState {
        refreshed_keys: None,
        org_keys: new_org_keys,
        org_profiles: new_org_profiles,
        org_verifying_keys: new_org_verifying_keys,
        organizations: new_organizations,
        collections: new_collections,
        folders: new_folders,
        raw_ciphers: new_raw_ciphers,
        items: new_items,
    })
}

pub(crate) fn validate_outer_envelope_profile(
    hint: &str,
    encrypted_key: &str,
) -> Result<EncryptionProfile, CoreError> {
    let detected = detect_profile(encrypted_key);
    if let EncryptionProfile::Unknown(tag) = &detected {
        return Err(CoreError::Crypto(
            CryptoError::UnsupportedEncryptionVersion(tag.clone()),
        ));
    }
    let trimmed_hint = hint.trim();
    let parsed_hint = parse_profile_hint(trimmed_hint);
    if !trimmed_hint.is_empty() && parsed_hint.is_none() {
        return Err(CoreError::Crypto(
            CryptoError::UnsupportedEncryptionVersion(trimmed_hint.to_string()),
        ));
    }
    if parsed_hint == Some(EncryptionProfile::V1) && detected == EncryptionProfile::V2 {
        return Err(CoreError::Crypto(
            CryptoError::UnsupportedEncryptionVersion(format!(
                "profile hint mismatch: hint={:?}, detected={detected:?}",
                EncryptionProfile::V1
            )),
        ));
    }
    Ok(detected)
}

pub(crate) fn finalize_user_profile(
    hint: &str,
    outer_profile: &EncryptionProfile,
    user_key: &UserKey,
) -> Result<EncryptionProfile, CoreError> {
    let actual = classify_symmetric_key(user_key.as_bytes());
    if matches!(actual, EncryptionProfile::Unknown(_)) {
        return Err(CoreError::Crypto(CryptoError::InvalidKey));
    }
    if actual == EncryptionProfile::V1
        && (parse_profile_hint(hint) == Some(EncryptionProfile::V2)
            || *outer_profile == EncryptionProfile::V2)
    {
        return Err(CoreError::Crypto(CryptoError::DowngradeBlocked));
    }
    Ok(actual)
}

/// Preserves/inherits `"v2"` when `/api/sync` omits `encryptionProfileHint` on a `2.`-wrapped
/// `UserKey` and either the stored account profile or the active/unwrapped key is already V2.
///
/// Never masks an explicit server hint (such as `"v1"`), which must still trip
/// [`check_profile_downgrade`].
pub(super) fn inherit_v2_profile_hint(
    incoming: &mut StoredAccountProfile,
    existing: Option<&StoredAccountProfile>,
    explicit_incoming_hint: Option<&str>,
    current_user_profile: Option<&EncryptionProfile>,
) {
    let has_explicit_hint = explicit_incoming_hint.is_some_and(|h| !h.trim().is_empty());
    if has_explicit_hint || !incoming.encryption_profile_hint.trim().is_empty() {
        return;
    }
    let existing_is_v2 = existing.is_some_and(|p| {
        parse_profile_hint(&p.encryption_profile_hint) == Some(EncryptionProfile::V2)
            || detect_profile(&p.encrypted_profile_key) == EncryptionProfile::V2
    });
    if existing_is_v2 || current_user_profile == Some(&EncryptionProfile::V2) {
        incoming.encryption_profile_hint = "v2".to_string();
    }
}

/// Promotes `encryption_profile_hint` to `"v2"` whenever the unwrapped/active `UserKey` is V2
/// (or populates `"v1"` once an omitted hint has been confirmed as V1) before persisting to SQLite.
pub(super) fn promote_profile_hint(
    profile: &mut StoredAccountProfile,
    actual_user_profile: &EncryptionProfile,
) {
    match actual_user_profile {
        EncryptionProfile::V2 => {
            profile.encryption_profile_hint = "v2".to_string();
        }
        EncryptionProfile::V1 if profile.encryption_profile_hint.trim().is_empty() => {
            profile.encryption_profile_hint = "v1".to_string();
        }
        _ => {}
    }
}

/// Rejects V2 -> V1 account profile downgrades fail-closed before touching SQLite.
///
/// Note: a V2 COSE `UserKey` legitimately lives inside a `2.` V1 outer envelope on official
/// Bitwarden Cloud when `/api/sync` omits `encryptionProfileHint`, so only treat it as a
/// downgrade when the stored hint/outer key was already V2 or the server explicitly sends a V1
/// hint for a V2 session/account.
pub(super) fn check_profile_downgrade(
    existing: Option<&StoredAccountProfile>,
    incoming: &StoredAccountProfile,
    explicit_incoming_hint: Option<&str>,
    current_user_profile: Option<&EncryptionProfile>,
) -> Result<(), CoreError> {
    let existing_hint = existing.and_then(|p| parse_profile_hint(&p.encryption_profile_hint));
    let existing_outer = existing.map(|p| detect_profile(&p.encrypted_profile_key));
    let incoming_hint = parse_profile_hint(&incoming.encryption_profile_hint);
    let explicit_hint = explicit_incoming_hint.and_then(parse_profile_hint);
    let incoming_outer = detect_profile(&incoming.encrypted_profile_key);
    if (existing_hint == Some(EncryptionProfile::V2)
        && incoming_hint == Some(EncryptionProfile::V1))
        || (existing_outer == Some(EncryptionProfile::V2)
            && incoming_outer == EncryptionProfile::V1)
        || (existing_hint == Some(EncryptionProfile::V2)
            && explicit_hint == Some(EncryptionProfile::V1))
        || (current_user_profile == Some(&EncryptionProfile::V2)
            && explicit_hint == Some(EncryptionProfile::V1))
    {
        return Err(CoreError::Crypto(CryptoError::DowngradeBlocked));
    }
    Ok(())
}

pub(super) fn parse_profile_hint(hint: &str) -> Option<EncryptionProfile> {
    match hint.trim().to_ascii_lowercase().as_str() {
        "v1" => Some(EncryptionProfile::V1),
        "v2" => Some(EncryptionProfile::V2),
        _ => None,
    }
}

pub(super) fn get_json_str(obj: Option<&Map<String, Value>>, keys: &[&str]) -> Option<String> {
    let map = obj?;
    keys.iter()
        .find_map(|k| map.get(*k).and_then(Value::as_str))
        .map(ToOwned::to_owned)
}

pub(super) fn extract_user_decryption_options(kdf_json: Option<&str>) -> Option<String> {
    let raw = kdf_json?;
    let val: Value = serde_json::from_str(raw).ok()?;
    let obj = val.as_object()?;
    obj.get("userDecryptionOptions")
        .or_else(|| obj.get("UserDecryptionOptions"))
        .filter(|v| !v.is_null())
        .map(|v| v.to_string())
}

fn index_json_objects(items: &[Value], id_keys: &[&str]) -> Vec<(String, String)> {
    items
        .iter()
        .filter_map(|item| {
            let id = get_json_str(item.as_object(), id_keys)?;
            Some((id, item.to_string()))
        })
        .collect()
}
