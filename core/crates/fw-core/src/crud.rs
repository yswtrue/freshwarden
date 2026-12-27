use std::collections::HashSet;

use chrono::{SecondsFormat, Utc};
use fw_api::RawCipherJson;
use fw_crypto::{
    classify_symmetric_key, detect_profile, extract_blob_wrapped_cek_profile, is_cipher_blob,
    CipherKey, ContainerKey, CryptoEngine, CryptoError, DecryptContext, EncryptContext,
    EncryptedBlob, EncryptionProfile, SignatureStatus, SigningKeyHandle, UserKey,
    VerifyingKeyHandle,
};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::error::CoreError;
use crate::models::{
    AttachmentMeta, BankAccountData, CardData, CipherType, CollectionSummary, CustomField,
    DriversLicenseData, Fido2Credential, FolderItem, IdentityData, LoginData, LoginUri,
    NewVaultItem, OrganizationSummary, PassportData, SecureNoteData, SshKeyData, UriMatchType,
    VaultItem, VaultItemData,
};
use crate::session::{api_call_with_refresh, UnlockedSession, VaultCore};

const FW_SIGNATURES_KEY: &str = "fwSignatures";

impl VaultCore {
    /// Creates a new vault item on the server, persists its ciphertext mirror, and caches it.
    pub async fn create_item(&mut self, item: NewVaultItem) -> Result<VaultItem, CoreError> {
        let (account_id, body) = {
            if self.check_idle_timeout() {
                return Err(CoreError::Locked);
            }
            let crypto = self.crypto.as_ref();
            let session = require_online_ref(self.session.as_ref())?;
            check_collections_writable(
                session,
                item.organization_id.as_deref(),
                &item.collection_ids,
            )?;

            let (container_key, container_profile) =
                resolve_container(session, item.organization_id.as_deref())?;
            if let EncryptionProfile::Unknown(tag) = &container_profile {
                return Err(CoreError::Crypto(
                    CryptoError::UnsupportedEncryptionVersion(tag.clone()),
                ));
            }

            let cipher_key = crypto.generate_cipher_key(&container_profile)?;
            let mut raw = RawCipherJson {
                id: None,
                organization_id: item.organization_id.clone(),
                folder_id: item.folder_id.clone(),
                cipher_type: item.data.cipher_type().as_u8(),
                name: None,
                key: None,
                revision_date: None,
                deleted_date: None,
                favorite: item.favorite,
                reprompt: Some(item.reprompt),
                collection_ids: item.collection_ids.clone(),
                extra: Map::new(),
            };

            let signing_key =
                resolve_signing_key(session, item.organization_id.as_deref(), &container_profile);
            let mut sigs = Map::new();
            let wrap_key_ctx = EncryptContext {
                container_profile: container_profile.clone(),
                container_key: dup_container_key(&container_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key,
                allow_explicit_org_v1_downgrade: false,
            };
            raw.key = Some(encrypt_wire_field(
                crypto,
                cipher_key.as_bytes(),
                &wrap_key_ctx,
                "key",
                &mut sigs,
            )?);

            let field_ctx = EncryptContext {
                container_profile,
                container_key,
                existing_item_profile: None,
                cipher_key: Some(&cipher_key),
                signing_key,
                allow_explicit_org_v1_downgrade: false,
            };
            let draft = VaultItem {
                id: String::new(),
                name: item.name,
                notes: item.notes,
                folder_id: item.folder_id,
                organization_id: item.organization_id,
                collection_ids: item.collection_ids,
                favorite: item.favorite,
                reprompt: item.reprompt,
                revision_date: None,
                deleted_date: None,
                fields: item.fields,
                attachments: Vec::new(),
                data: item.data,
                profile: field_ctx.container_profile.clone(),
                signature: SignatureStatus::Missing,
            };
            encode_item_into_raw(crypto, &draft, None, &field_ctx, &mut raw, &mut sigs)?;
            apply_signatures_map(&mut raw, sigs);

            (session.account_id.clone(), raw)
        };

        let saved = api_call_with_refresh!(self, |token| self.api.create_cipher(token, &body))?;
        let saved_id = saved
            .id
            .clone()
            .ok_or_else(|| CoreError::InvalidInput("server response missing cipher id".into()))?;
        let decrypted = {
            let session = self.session.as_ref().ok_or(CoreError::Locked)?;
            decrypt_cipher(self.crypto.as_ref(), session, &saved)?
        };
        let raw_json = serde_json::to_string(&saved)
            .map_err(|err| CoreError::InvalidInput(format!("failed to serialize cipher: {err}")))?;
        self.store
            .upsert_raw_cipher(&account_id, &saved_id, &raw_json)?;

        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        session.raw_ciphers.insert(saved_id.clone(), saved);
        session.items.insert(saved_id, decrypted.clone());
        self.lock_policy.touch(self.clock.as_ref());
        Ok(decrypted)
    }

    /// Updates an existing cipher while preserving unknown JSON fields, encryption profile,
    /// and `revisionDate`. Blocks invalid signatures and read-only collections fail-closed.
    pub async fn update_item(
        &mut self,
        id: &str,
        patch: VaultItem,
    ) -> Result<VaultItem, CoreError> {
        let (account_id, body) = {
            if self.check_idle_timeout() {
                return Err(CoreError::Locked);
            }
            let crypto = self.crypto.as_ref();
            let session = require_online_ref(self.session.as_ref())?;
            let existing = session.items.get(id).ok_or(CoreError::NotFound)?;
            let original_raw = session.raw_ciphers.get(id).ok_or(CoreError::NotFound)?;

            if raw_cipher_blob_str(original_raw).is_none() && has_partial_data(original_raw) {
                return Err(CoreError::Crypto(
                    CryptoError::UnsupportedEncryptionVersion("partial-data".into()),
                ));
            }

            if matches!(existing.signature, SignatureStatus::Invalid(_)) {
                return Err(CoreError::SignatureInvalid);
            }
            check_collections_writable(
                session,
                existing.organization_id.as_deref(),
                &existing.collection_ids,
            )?;
            check_collections_writable(
                session,
                patch
                    .organization_id
                    .as_deref()
                    .or(existing.organization_id.as_deref()),
                &patch.collection_ids,
            )?;

            let (container_key, container_profile) =
                resolve_container(session, existing.organization_id.as_deref())?;
            if let EncryptionProfile::Unknown(tag) = &existing.profile {
                return Err(CoreError::Crypto(
                    CryptoError::UnsupportedEncryptionVersion(tag.clone()),
                ));
            }
            if existing.profile == EncryptionProfile::V2
                && container_profile == EncryptionProfile::V1
            {
                return Err(CoreError::DowngradeConfirmationRequired {
                    from: EncryptionProfile::V2,
                    to: EncryptionProfile::V1,
                });
            }

            let target_profile = existing.profile.clone();
            let verifying_key = resolve_verifying_key(session, existing.organization_id.as_deref());
            let (cipher_key, _) =
                unwrap_cipher_key(crypto, original_raw, &container_key, verifying_key)?;
            let signing_key = resolve_signing_key(
                session,
                existing.organization_id.as_deref(),
                &target_profile,
            );

            let orig_blob_str = raw_cipher_blob_str(original_raw).map(ToOwned::to_owned);
            let mut out = original_raw.clone();
            out.id = Some(id.to_string());
            out.organization_id = existing.organization_id.clone();
            out.folder_id = patch.folder_id.clone();
            out.favorite = patch.favorite;
            out.reprompt = Some(patch.reprompt);
            out.collection_ids = patch.collection_ids.clone();
            out.revision_date = existing.revision_date.clone();
            out.cipher_type = patch.data.cipher_type().as_u8();

            // Rebuild fwSignatures cleanly from preserved metadata (key & attachments) plus
            // freshly encrypted fields so removed indices or old cipher types never leave stale sigs.
            let mut sigs = preserved_non_field_signatures(original_raw);
            let field_ctx = EncryptContext {
                container_profile: target_profile,
                container_key,
                existing_item_profile: Some(existing.profile.clone()),
                cipher_key: cipher_key.as_ref(),
                signing_key,
                allow_explicit_org_v1_downgrade: false,
            };
            if let Some(blob_str) = orig_blob_str {
                let orig_dec_ctx = DecryptContext {
                    container_key: dup_container_key(&field_ctx.container_key),
                    cipher_key: cipher_key.as_ref(),
                    verifying_key,
                    require_signature_if_present: false,
                };
                let unsealed = crypto.unseal_cipher_blob(&blob_str, &orig_dec_ctx)?;
                let mut content: Map<String, Value> = serde_json::from_slice(unsealed.as_slice())
                    .map_err(|_| {
                    CoreError::InvalidInput("invalid cipher blob content JSON".into())
                })?;
                patch_cipher_blob_content(&mut content, &patch, Some(existing));
                let encoded = Zeroizing::new(serde_json::to_vec(&content).map_err(|err| {
                    CoreError::InvalidInput(format!("failed to encode cipher blob content: {err}"))
                })?);
                let sealed = crypto.seal_cipher_blob(encoded.as_slice(), &field_ctx)?;
                clear_legacy_cipher_fields(&mut out);
                out.extra.insert("data".to_string(), Value::String(sealed));
            } else {
                // Official Bitwarden servers return a serialized `data`/`Data` snapshot string and
                // prefer it over top-level fields on PUT; strip the stale snapshot so updates apply.
                out.extra.remove("data");
                out.extra.remove("Data");
                if original_raw.cipher_type != out.cipher_type {
                    for type_key in [
                        "login",
                        "card",
                        "identity",
                        "secureNote",
                        "sshKey",
                        "bankAccount",
                        "driversLicense",
                        "passport",
                    ] {
                        out.extra.remove(type_key);
                    }
                }
                encode_item_into_raw(
                    crypto,
                    &patch,
                    Some(existing),
                    &field_ctx,
                    &mut out,
                    &mut sigs,
                )?;
            }
            apply_signatures_map(&mut out, sigs);

            (session.account_id.clone(), out)
        };

        let saved = api_call_with_refresh!(self, |token| self.api.update_cipher(token, id, &body))?;
        let decrypted = {
            let session = self.session.as_ref().ok_or(CoreError::Locked)?;
            decrypt_cipher(self.crypto.as_ref(), session, &saved)?
        };
        let raw_json = serde_json::to_string(&saved)
            .map_err(|err| CoreError::InvalidInput(format!("failed to serialize cipher: {err}")))?;
        self.store.upsert_raw_cipher(&account_id, id, &raw_json)?;

        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        session.raw_ciphers.insert(id.to_string(), saved);
        session.items.insert(id.to_string(), decrypted.clone());
        self.lock_policy.touch(self.clock.as_ref());
        Ok(decrypted)
    }

    /// Moves a cipher into an organization. Moving `V2 -> V1` requires `confirm_v1_downgrade == true`.
    pub async fn move_item_to_org(
        &mut self,
        id: &str,
        org_id: &str,
        collection_ids: Vec<String>,
        confirm_v1_downgrade: bool,
    ) -> Result<VaultItem, CoreError> {
        let (account_id, body) = {
            if self.check_idle_timeout() {
                return Err(CoreError::Locked);
            }
            let crypto = self.crypto.as_ref();
            let session = require_online_ref(self.session.as_ref())?;
            let existing = session.items.get(id).ok_or(CoreError::NotFound)?;
            let original_raw = session.raw_ciphers.get(id).ok_or(CoreError::NotFound)?;

            if raw_cipher_blob_str(original_raw).is_none() && has_partial_data(original_raw) {
                return Err(CoreError::Crypto(
                    CryptoError::UnsupportedEncryptionVersion("partial-data".into()),
                ));
            }

            if matches!(existing.signature, SignatureStatus::Invalid(_)) {
                return Err(CoreError::SignatureInvalid);
            }
            check_collections_writable(
                session,
                existing.organization_id.as_deref(),
                &existing.collection_ids,
            )?;
            check_collections_writable(session, Some(org_id), &collection_ids)?;

            let org_key = session.org_keys.get(org_id).ok_or(CoreError::NotFound)?;
            let org_profile = session
                .org_profiles
                .get(org_id)
                .ok_or(CoreError::NotFound)?
                .clone();

            if let EncryptionProfile::Unknown(tag) = &org_profile {
                return Err(CoreError::Crypto(
                    CryptoError::UnsupportedEncryptionVersion(tag.clone()),
                ));
            }
            if existing.profile == EncryptionProfile::V2
                && org_profile == EncryptionProfile::V1
                && !confirm_v1_downgrade
            {
                return Err(CoreError::DowngradeConfirmationRequired {
                    from: EncryptionProfile::V2,
                    to: EncryptionProfile::V1,
                });
            }

            let allow_downgrade = existing.profile == EncryptionProfile::V2
                && org_profile == EncryptionProfile::V1
                && confirm_v1_downgrade;
            let signing_key = resolve_signing_key(session, Some(org_id), &org_profile);

            // Fail closed rather than stranding legacy or malformed attachments encrypted under the old cipher key.
            if existing.attachments.iter().any(|att| att.key.is_none()) {
                return Err(CoreError::InvalidInput(
                    "cannot move item with legacy keyless attachment while rotating cipher key"
                        .into(),
                ));
            }
            if let Some(Value::Array(arr)) = original_raw.extra.get("attachments") {
                for val in arr {
                    let Some(att_obj) = val.as_object() else {
                        return Err(CoreError::InvalidInput(
                            "cannot move item with malformed attachment entry while rotating cipher key"
                                .into(),
                        ));
                    };
                    let has_valid_id = att_obj
                        .get("id")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty());
                    if !has_valid_id {
                        return Err(CoreError::InvalidInput(
                            "cannot move item with attachment missing valid id while rotating cipher key"
                                .into(),
                        ));
                    }
                    let has_valid_key = att_obj
                        .get("key")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.trim().is_empty());
                    if !has_valid_key {
                        return Err(CoreError::InvalidInput(
                            "cannot move item with legacy keyless attachment while rotating cipher key"
                                .into(),
                        ));
                    }
                }
            }

            let orig_blob_str = raw_cipher_blob_str(original_raw).map(ToOwned::to_owned);
            let new_cipher_key = crypto.generate_cipher_key(&org_profile)?;
            let mut out = original_raw.clone();
            out.id = Some(id.to_string());
            out.organization_id = Some(org_id.to_string());
            out.collection_ids = collection_ids.clone();
            out.revision_date = existing.revision_date.clone();

            let mut sigs = Map::new();
            let wrap_ctx = EncryptContext {
                container_profile: org_profile.clone(),
                container_key: ContainerKey::Org(org_key),
                existing_item_profile: Some(existing.profile.clone()),
                cipher_key: None,
                signing_key,
                allow_explicit_org_v1_downgrade: allow_downgrade,
            };
            out.key = Some(encrypt_wire_field(
                crypto,
                new_cipher_key.as_bytes(),
                &wrap_ctx,
                "key",
                &mut sigs,
            )?);

            let field_ctx = EncryptContext {
                container_profile: org_profile,
                container_key: ContainerKey::Org(org_key),
                existing_item_profile: Some(existing.profile.clone()),
                cipher_key: Some(&new_cipher_key),
                signing_key,
                allow_explicit_org_v1_downgrade: allow_downgrade,
            };
            let has_password_history = original_raw
                .extra
                .get("passwordHistory")
                .and_then(Value::as_array)
                .is_some_and(|arr| !arr.is_empty());
            let need_old_decrypt =
                orig_blob_str.is_some() || !existing.attachments.is_empty() || has_password_history;
            let old_key_state = if need_old_decrypt {
                let old_container =
                    resolve_container(session, existing.organization_id.as_deref())?.0;
                let old_vk = resolve_verifying_key(session, existing.organization_id.as_deref());
                let (old_ck, _) = unwrap_cipher_key(crypto, original_raw, &old_container, old_vk)?;
                Some((old_container, old_vk, old_ck))
            } else {
                None
            };
            if let Some(blob_str) = orig_blob_str {
                let (old_container, old_vk, old_ck) = old_key_state
                    .as_ref()
                    .expect("old_key_state populated when orig_blob_str is Some");
                let old_dec_ctx = DecryptContext {
                    container_key: dup_container_key(old_container),
                    cipher_key: old_ck.as_ref(),
                    verifying_key: *old_vk,
                    require_signature_if_present: false,
                };
                let unsealed = crypto.unseal_cipher_blob(&blob_str, &old_dec_ctx)?;
                let sealed = crypto.seal_cipher_blob(unsealed.as_slice(), &field_ctx)?;
                clear_legacy_cipher_fields(&mut out);
                out.extra.insert("data".to_string(), Value::String(sealed));
            } else {
                out.extra.remove("data");
                out.extra.remove("Data");
                encode_item_into_raw(
                    crypto,
                    existing,
                    Some(existing),
                    &field_ctx,
                    &mut out,
                    &mut sigs,
                )?;
                // Re-encrypt passwordHistory[*].password under the rotated cipher key (fail closed).
                if let Some(Value::Array(arr)) = out.extra.get_mut("passwordHistory") {
                    if !arr.is_empty() {
                        let (old_container, old_vk, old_ck) = old_key_state
                            .as_ref()
                            .expect("old_key_state populated when passwordHistory non-empty");
                        let old_sigs = existing_signatures_map(original_raw);
                        let old_dec_ctx = DecryptContext {
                            container_key: dup_container_key(old_container),
                            cipher_key: old_ck.as_ref(),
                            verifying_key: *old_vk,
                            require_signature_if_present: false,
                        };
                        for (hist_idx, entry) in arr.iter_mut().enumerate() {
                            let Some(hist_obj) = entry.as_object_mut() else {
                                return Err(CoreError::InvalidInput(
                                    "malformed passwordHistory entry".into(),
                                ));
                            };
                            if let Some(pw_val) = hist_obj.get("password") {
                                if !pw_val.is_null() {
                                    let raw_pw = pw_val.as_str().ok_or_else(|| {
                                        CoreError::InvalidInput(
                                            "passwordHistory password must be a string".into(),
                                        )
                                    })?;
                                    let field_path = format!("passwordHistory.{hist_idx}.password");
                                    let blob = build_signed_blob(raw_pw, &field_path, &old_sigs);
                                    let dec_pw = crypto.decrypt_auto(&blob, &old_dec_ctx)?;
                                    if matches!(dec_pw.signature, SignatureStatus::Invalid(_)) {
                                        return Err(CoreError::SignatureInvalid);
                                    }
                                    let reenc_pw = encrypt_wire_field(
                                        crypto,
                                        dec_pw.plaintext.as_slice(),
                                        &field_ctx,
                                        &field_path,
                                        &mut sigs,
                                    )?;
                                    hist_obj
                                        .insert("password".to_string(), Value::String(reenc_pw));
                                }
                            }
                        }
                    }
                }
            }
            // Re-encrypt attachment metadata filenames/keys matched by attachment ID (not index).
            if !existing.attachments.is_empty() {
                let (old_container, old_vk, old_ck) = old_key_state
                    .as_ref()
                    .expect("old_key_state populated when attachments non-empty");
                let old_sigs = existing_signatures_map(original_raw);
                let old_dec_ctx = DecryptContext {
                    container_key: dup_container_key(old_container),
                    cipher_key: old_ck.as_ref(),
                    verifying_key: *old_vk,
                    require_signature_if_present: false,
                };
                if let Some(Value::Array(arr)) = out.extra.get_mut("attachments") {
                    for (raw_idx, item_val) in arr.iter_mut().enumerate() {
                        let Some(att_obj) = item_val.as_object_mut() else {
                            continue;
                        };
                        let Some(att_id) = att_obj
                            .get("id")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                        else {
                            continue;
                        };
                        let Some(att) = existing.attachments.iter().find(|a| a.id == att_id) else {
                            continue;
                        };
                        let enc_name = encrypt_wire_field(
                            crypto,
                            att.file_name.as_bytes(),
                            &field_ctx,
                            &format!("attachments.{raw_idx}.fileName"),
                            &mut sigs,
                        )?;
                        att_obj.insert("fileName".to_string(), Value::String(enc_name));
                        if let Some(ref enc_att_key) = att.key {
                            let att_key_blob = build_signed_blob(
                                enc_att_key,
                                &format!("attachments.{raw_idx}.key"),
                                &old_sigs,
                            );
                            let dec_key = crypto.decrypt_auto(&att_key_blob, &old_dec_ctx)?;
                            if matches!(dec_key.signature, SignatureStatus::Invalid(_)) {
                                return Err(CoreError::SignatureInvalid);
                            }
                            let reenc_key = encrypt_wire_field(
                                crypto,
                                dec_key.plaintext.as_slice(),
                                &field_ctx,
                                &format!("attachments.{raw_idx}.key"),
                                &mut sigs,
                            )?;
                            att_obj.insert("key".to_string(), Value::String(reenc_key));
                        }
                    }
                }
            }
            apply_signatures_map(&mut out, sigs);

            (session.account_id.clone(), out)
        };

        let saved = api_call_with_refresh!(self, |token| self.api.update_cipher(token, id, &body))?;
        let decrypted = {
            let session = self.session.as_ref().ok_or(CoreError::Locked)?;
            decrypt_cipher(self.crypto.as_ref(), session, &saved)?
        };
        let raw_json = serde_json::to_string(&saved)
            .map_err(|err| CoreError::InvalidInput(format!("failed to serialize cipher: {err}")))?;
        self.store.upsert_raw_cipher(&account_id, id, &raw_json)?;

        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        session.raw_ciphers.insert(id.to_string(), saved);
        session.items.insert(id.to_string(), decrypted.clone());
        self.lock_policy.touch(self.clock.as_ref());
        Ok(decrypted)
    }

    /// Moves a cipher to trash on the server and mirrors its `deletedDate` locally.
    pub async fn trash_item(&mut self, id: &str) -> Result<(), CoreError> {
        let account_id = {
            let session = self.require_online_session()?;
            let existing = session.items.get(id).ok_or(CoreError::NotFound)?;
            check_collections_writable(
                session,
                existing.organization_id.as_deref(),
                &existing.collection_ids,
            )?;
            session.account_id.clone()
        };

        api_call_with_refresh!(self, |token| self.api.soft_delete_cipher(token, id))?;

        let deleted_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        if let Some(raw) = session.raw_ciphers.get_mut(id) {
            raw.deleted_date = Some(deleted_at.clone());
            let raw_json = serde_json::to_string(raw).map_err(|err| {
                CoreError::InvalidInput(format!("failed to serialize cipher: {err}"))
            })?;
            self.store.upsert_raw_cipher(&account_id, id, &raw_json)?;
        }
        if let Some(item) = session.items.get_mut(id) {
            item.deleted_date = Some(deleted_at);
        }
        self.lock_policy.touch(self.clock.as_ref());
        Ok(())
    }

    /// Restores a trashed cipher on the server and updates the local mirror.
    pub async fn restore_item(&mut self, id: &str) -> Result<VaultItem, CoreError> {
        let account_id = {
            let session = self.require_online_session()?;
            let existing = session.items.get(id).ok_or(CoreError::NotFound)?;
            check_collections_writable(
                session,
                existing.organization_id.as_deref(),
                &existing.collection_ids,
            )?;
            session.account_id.clone()
        };

        let saved = api_call_with_refresh!(self, |token| self.api.restore_cipher(token, id))?;
        let decrypted = {
            let session = self.session.as_ref().ok_or(CoreError::Locked)?;
            decrypt_cipher(self.crypto.as_ref(), session, &saved)?
        };
        let raw_json = serde_json::to_string(&saved)
            .map_err(|err| CoreError::InvalidInput(format!("failed to serialize cipher: {err}")))?;
        self.store.upsert_raw_cipher(&account_id, id, &raw_json)?;

        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        session.raw_ciphers.insert(id.to_string(), saved);
        session.items.insert(id.to_string(), decrypted.clone());
        self.lock_policy.touch(self.clock.as_ref());
        Ok(decrypted)
    }

    /// Permanently deletes a cipher on the server and removes it from the local mirror.
    pub async fn delete_item(&mut self, id: &str) -> Result<(), CoreError> {
        let account_id = {
            let session = self.require_online_session()?;
            let existing = session.items.get(id).ok_or(CoreError::NotFound)?;
            check_collections_writable(
                session,
                existing.organization_id.as_deref(),
                &existing.collection_ids,
            )?;
            session.account_id.clone()
        };

        api_call_with_refresh!(self, |token| self.api.delete_cipher_permanent(token, id))?;
        self.store.delete_raw_cipher(&account_id, id)?;

        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        session.raw_ciphers.remove(id);
        session.items.remove(id);
        session.item_usage.remove(id);
        self.lock_policy.touch(self.clock.as_ref());
        Ok(())
    }

    /// Encrypts and uploads an attachment for `cipher_id`, storing only encrypted bytes locally.
    pub async fn upload_attachment(
        &mut self,
        cipher_id: &str,
        file_name: &str,
        plaintext_bytes: &[u8],
    ) -> Result<VaultItem, CoreError> {
        let (account_id, file_name_enc, key_enc, encrypted_bytes, prev_ids) = {
            if self.check_idle_timeout() {
                return Err(CoreError::Locked);
            }
            let crypto = self.crypto.as_ref();
            let session = require_online_ref(self.session.as_ref())?;
            let existing = session.items.get(cipher_id).ok_or(CoreError::NotFound)?;
            let original_raw = session
                .raw_ciphers
                .get(cipher_id)
                .ok_or(CoreError::NotFound)?;

            if matches!(existing.signature, SignatureStatus::Invalid(_)) {
                return Err(CoreError::SignatureInvalid);
            }
            check_collections_writable(
                session,
                existing.organization_id.as_deref(),
                &existing.collection_ids,
            )?;

            let (container_key, _) =
                resolve_container(session, existing.organization_id.as_deref())?;
            let verifying_key = resolve_verifying_key(session, existing.organization_id.as_deref());
            let (cipher_key, _) =
                unwrap_cipher_key(crypto, original_raw, &container_key, verifying_key)?;
            let att_key = crypto.generate_cipher_key(&existing.profile)?;

            // Attachment encryption strictly omits detached signing keys (fw-crypto fails closed).
            let att_ctx = EncryptContext {
                container_profile: existing.profile.clone(),
                container_key: dup_container_key(&container_key),
                existing_item_profile: Some(existing.profile.clone()),
                cipher_key: Some(&att_key),
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            };
            let encrypted_bytes = crypto.encrypt_attachment_auto(plaintext_bytes, &att_ctx)?;

            let meta_ctx = EncryptContext {
                container_profile: existing.profile.clone(),
                container_key,
                existing_item_profile: Some(existing.profile.clone()),
                cipher_key: cipher_key.as_ref(),
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            };
            let file_name_enc = crypto
                .encrypt_for_container(file_name.as_bytes(), &meta_ctx)?
                .0;
            let key_enc = crypto
                .encrypt_for_container(att_key.as_bytes(), &meta_ctx)?
                .0;
            let prev_ids: Vec<String> = existing.attachments.iter().map(|a| a.id.clone()).collect();

            (
                session.account_id.clone(),
                file_name_enc,
                key_enc,
                encrypted_bytes,
                prev_ids,
            )
        };

        let saved = api_call_with_refresh!(self, |token| self.api.upload_attachment(
            token,
            cipher_id,
            &file_name_enc,
            &key_enc,
            encrypted_bytes.clone(),
        ))?;
        let decrypted = {
            let session = self.session.as_ref().ok_or(CoreError::Locked)?;
            decrypt_cipher(self.crypto.as_ref(), session, &saved)?
        };
        let raw_json = serde_json::to_string(&saved)
            .map_err(|err| CoreError::InvalidInput(format!("failed to serialize cipher: {err}")))?;
        self.store
            .upsert_raw_cipher(&account_id, cipher_id, &raw_json)?;

        if let Some(new_att) = decrypted
            .attachments
            .iter()
            .find(|a| !prev_ids.contains(&a.id))
        {
            self.store.put_encrypted_attachment(
                &account_id,
                cipher_id,
                &new_att.id,
                &encrypted_bytes,
            )?;
        }
        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        session.raw_ciphers.insert(cipher_id.to_string(), saved);
        session
            .items
            .insert(cipher_id.to_string(), decrypted.clone());
        self.lock_policy.touch(self.clock.as_ref());
        Ok(decrypted)
    }

    /// Loads encrypted attachment bytes (from cache or server) and decrypts them into memory.
    pub async fn download_attachment(
        &mut self,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        let (account_id, att_profile, enc_att_key, cached) = {
            let session = self.require_unlocked()?;
            let item = session.items.get(cipher_id).ok_or(CoreError::NotFound)?;
            if matches!(item.signature, SignatureStatus::Invalid(_)) {
                return Err(CoreError::SignatureInvalid);
            }
            let att = item
                .attachments
                .iter()
                .find(|a| a.id == attachment_id)
                .ok_or(CoreError::NotFound)?;
            let cached = self.store.get_encrypted_attachment(
                &session.account_id,
                cipher_id,
                attachment_id,
            )?;
            (
                session.account_id.clone(),
                att.profile.clone(),
                att.key.clone(),
                cached,
            )
        };

        let encrypted_bytes =
            match cached {
                Some(bytes) => bytes,
                None => {
                    let fetched = api_call_with_refresh!(self, |token| self
                        .api
                        .download_attachment(token, cipher_id, attachment_id))?;
                    self.store.put_encrypted_attachment(
                        &account_id,
                        cipher_id,
                        attachment_id,
                        &fetched,
                    )?;
                    fetched
                }
            };

        let session = self.require_unlocked()?;
        let existing = session.items.get(cipher_id).ok_or(CoreError::NotFound)?;
        let raw = session
            .raw_ciphers
            .get(cipher_id)
            .ok_or(CoreError::NotFound)?;
        let (container_key, _) = resolve_container(session, existing.organization_id.as_deref())?;
        let verifying_key = resolve_verifying_key(session, existing.organization_id.as_deref());
        let (cipher_key, _) =
            unwrap_cipher_key(self.crypto.as_ref(), raw, &container_key, verifying_key)?;
        let (att_key, resolved_profile) = if let Some(ref enc_key) = enc_att_key {
            let dec_ctx = DecryptContext {
                container_key: dup_container_key(&container_key),
                cipher_key: cipher_key.as_ref(),
                verifying_key,
                require_signature_if_present: false,
            };
            let sig_meta = existing_signatures_map(raw);
            let att_raw_idx = find_attachment_index_by_id(raw, attachment_id);
            let key_blob = match att_raw_idx {
                Some(idx) => {
                    build_signed_blob(enc_key, &format!("attachments.{idx}.key"), &sig_meta)
                }
                None => EncryptedBlob(enc_key.clone()),
            };
            let dec_key = self.crypto.decrypt_auto(&key_blob, &dec_ctx)?;
            if matches!(dec_key.signature, SignatureStatus::Invalid(_)) {
                return Err(CoreError::SignatureInvalid);
            }
            let key_profile = classify_symmetric_key(dec_key.plaintext.as_slice());
            (
                Some(CipherKey::new(dec_key.plaintext.to_vec())),
                key_profile,
            )
        } else {
            (cipher_key, att_profile)
        };

        let att_dec_ctx = DecryptContext {
            container_key,
            cipher_key: att_key.as_ref(),
            verifying_key,
            require_signature_if_present: false,
        };
        let plaintext = self.crypto.decrypt_attachment_auto(
            &encrypted_bytes,
            &resolved_profile,
            &att_dec_ctx,
        )?;
        Ok(plaintext)
    }

    /// Lists decrypted folders in the unlocked session.
    pub fn list_folders(&self) -> Result<Vec<FolderItem>, CoreError> {
        let session = self.require_unlocked()?;
        let mut folders: Vec<FolderItem> = session.folders.values().cloned().collect();
        folders.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(folders)
    }

    /// Lists organization collections synced into the unlocked session.
    pub fn list_collections(&self) -> Result<Vec<CollectionSummary>, CoreError> {
        let session = self.require_unlocked()?;
        let mut cols: Vec<CollectionSummary> = session.collections.values().cloned().collect();
        cols.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(cols)
    }

    /// Lists organizations synced into the unlocked session.
    pub fn list_organizations(&self) -> Result<Vec<OrganizationSummary>, CoreError> {
        let session = self.require_unlocked()?;
        let mut orgs: Vec<OrganizationSummary> = session.organizations.values().cloned().collect();
        orgs.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(orgs)
    }

    /// Encrypts and creates a folder on the server and persists it in SQLite.
    pub async fn create_folder(&mut self, name: &str) -> Result<FolderItem, CoreError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidInput(
                "folder name cannot be empty".into(),
            ));
        }
        let (account_id, name_enc) = {
            if self.check_idle_timeout() {
                return Err(CoreError::Locked);
            }
            let session = require_online_ref(self.session.as_ref())?;
            if let EncryptionProfile::Unknown(tag) = &session.user_profile {
                return Err(CoreError::Crypto(
                    CryptoError::UnsupportedEncryptionVersion(tag.clone()),
                ));
            }
            let ctx = EncryptContext {
                container_profile: session.user_profile.clone(),
                container_key: ContainerKey::User(&session.user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            };
            let name_enc = self
                .crypto
                .encrypt_for_container(trimmed.as_bytes(), &ctx)?
                .0;
            (session.account_id.clone(), name_enc)
        };

        let saved = api_call_with_refresh!(self, |token| self.api.create_folder(token, &name_enc))?;
        let session = self.session.as_ref().ok_or(CoreError::Locked)?;
        let folder = decrypt_folder_value(
            self.crypto.as_ref(),
            &session.user_key,
            session.verifying_key.as_ref(),
            &saved,
        )?;
        self.store
            .upsert_raw_folder(&account_id, &folder.id, &saved.to_string())?;
        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        session.folders.insert(folder.id.clone(), folder.clone());
        self.lock_policy.touch(self.clock.as_ref());
        Ok(folder)
    }

    /// Encrypts and renames an existing folder on the server and updates SQLite.
    pub async fn update_folder(&mut self, id: &str, name: &str) -> Result<FolderItem, CoreError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidInput(
                "folder name cannot be empty".into(),
            ));
        }
        let (account_id, name_enc) = {
            if self.check_idle_timeout() {
                return Err(CoreError::Locked);
            }
            let session = require_online_ref(self.session.as_ref())?;
            if !session.folders.contains_key(id) {
                return Err(CoreError::NotFound);
            }
            if let EncryptionProfile::Unknown(tag) = &session.user_profile {
                return Err(CoreError::Crypto(
                    CryptoError::UnsupportedEncryptionVersion(tag.clone()),
                ));
            }
            let ctx = EncryptContext {
                container_profile: session.user_profile.clone(),
                container_key: ContainerKey::User(&session.user_key),
                existing_item_profile: Some(session.user_profile.clone()),
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            };
            let name_enc = self
                .crypto
                .encrypt_for_container(trimmed.as_bytes(), &ctx)?
                .0;
            (session.account_id.clone(), name_enc)
        };

        let saved =
            api_call_with_refresh!(self, |token| self.api.update_folder(token, id, &name_enc))?;
        let session = self.session.as_ref().ok_or(CoreError::Locked)?;
        let folder = decrypt_folder_value(
            self.crypto.as_ref(),
            &session.user_key,
            session.verifying_key.as_ref(),
            &saved,
        )?;
        self.store
            .upsert_raw_folder(&account_id, &folder.id, &saved.to_string())?;
        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        session.folders.insert(folder.id.clone(), folder.clone());
        self.lock_policy.touch(self.clock.as_ref());
        Ok(folder)
    }

    /// Deletes a folder on the server, removes it from SQLite, and clears matching item folder IDs.
    pub async fn delete_folder(&mut self, id: &str) -> Result<(), CoreError> {
        let account_id = {
            if self.check_idle_timeout() {
                return Err(CoreError::Locked);
            }
            let session = require_online_ref(self.session.as_ref())?;
            if !session.folders.contains_key(id) {
                return Err(CoreError::NotFound);
            }
            session.account_id.clone()
        };

        api_call_with_refresh!(self, |token| self.api.delete_folder(token, id))?;
        self.store.delete_raw_folder(&account_id, id)?;
        let mut updated_raws = Vec::new();
        {
            let session = self.session.as_mut().ok_or(CoreError::Locked)?;
            session.folders.remove(id);
            for (cipher_id, raw) in session.raw_ciphers.iter_mut() {
                if raw.folder_id.as_deref() == Some(id) {
                    raw.folder_id = None;
                    let raw_json = serde_json::to_string(raw).map_err(|err| {
                        CoreError::InvalidInput(format!("failed to serialize cipher: {err}"))
                    })?;
                    updated_raws.push((cipher_id.clone(), raw_json));
                }
            }
            for item in session.items.values_mut() {
                if item.folder_id.as_deref() == Some(id) {
                    item.folder_id = None;
                }
            }
        }
        for (cipher_id, raw_json) in updated_raws {
            self.store
                .upsert_raw_cipher(&account_id, &cipher_id, &raw_json)?;
        }
        self.lock_policy.touch(self.clock.as_ref());
        Ok(())
    }
}

pub(crate) fn decrypt_folder_value(
    crypto: &dyn CryptoEngine,
    user_key: &UserKey,
    verifying_key: Option<&VerifyingKeyHandle>,
    val: &Value,
) -> Result<FolderItem, CoreError> {
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::InvalidInput("folder JSON must be an object".into()))?;
    let id = obj
        .get("id")
        .or_else(|| obj.get("Id"))
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::InvalidInput("folder missing id".into()))?
        .to_string();
    let enc_name = obj
        .get("name")
        .or_else(|| obj.get("Name"))
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::InvalidInput("folder missing name".into()))?;
    let profile = detect_profile(enc_name);
    if let EncryptionProfile::Unknown(tag) = profile {
        return Err(CoreError::Crypto(
            CryptoError::UnsupportedEncryptionVersion(tag),
        ));
    }
    let dec = crypto.decrypt_auto(
        &EncryptedBlob(enc_name.to_string()),
        &DecryptContext {
            container_key: ContainerKey::User(user_key),
            cipher_key: None,
            verifying_key,
            require_signature_if_present: false,
        },
    )?;
    if matches!(dec.signature, SignatureStatus::Invalid(_)) {
        return Err(CoreError::SignatureInvalid);
    }
    let name = String::from_utf8(dec.plaintext.to_vec())
        .map_err(|_| CoreError::InvalidInput("folder name is not valid UTF-8".into()))?;
    let revision_date = obj
        .get("revisionDate")
        .or_else(|| obj.get("RevisionDate"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    Ok(FolderItem {
        id,
        name,
        revision_date,
    })
}

pub(crate) fn decrypt_cipher(
    crypto: &dyn CryptoEngine,
    session: &UnlockedSession,
    raw: &RawCipherJson,
) -> Result<VaultItem, CoreError> {
    let id = raw
        .id
        .clone()
        .ok_or_else(|| CoreError::InvalidInput("cipher missing id".into()))?;
    let cipher_type = CipherType::from_u8(raw.cipher_type).ok_or_else(|| {
        CoreError::InvalidInput(format!("unsupported cipher type: {}", raw.cipher_type))
    })?;

    let (container_key, container_profile) =
        resolve_container(session, raw.organization_id.as_deref())?;
    let verifying_key = resolve_verifying_key(session, raw.organization_id.as_deref());
    let (cipher_key, key_sig) = unwrap_cipher_key(crypto, raw, &container_key, verifying_key)?;

    let dec_ctx = DecryptContext {
        container_key,
        cipher_key: cipher_key.as_ref(),
        verifying_key,
        require_signature_if_present: false,
    };
    let sig_meta = existing_signatures_map(raw);
    let mut agg_sig = SignatureStatus::Missing;
    merge_signature_status(&mut agg_sig, key_sig);
    let blob_str_opt = raw_cipher_blob_str(raw);
    let mut detected_profile = raw
        .key
        .as_deref()
        .map(detect_profile)
        .or_else(|| blob_str_opt.and_then(extract_blob_wrapped_cek_profile))
        .or_else(|| raw.name.as_deref().map(detect_profile))
        .unwrap_or(container_profile);

    let mut attachments = Vec::new();
    if let Some(Value::Array(arr)) = raw.extra.get("attachments") {
        for (idx, val) in arr.iter().enumerate() {
            if let Some(obj) = val.as_object() {
                let Some(att_id) = get_str(obj, "id") else {
                    continue;
                };
                let file_name = decrypt_opt_field(
                    crypto,
                    get_str(obj, "fileName"),
                    &format!("attachments.{idx}.fileName"),
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?
                .unwrap_or_default();
                let key = get_str(obj, "key").map(ToOwned::to_owned);
                let mut key_profile_opt = None;
                if let Some(ref enc_key) = key {
                    let key_blob =
                        build_signed_blob(enc_key, &format!("attachments.{idx}.key"), &sig_meta);
                    let dec_key = crypto.decrypt_auto(&key_blob, &dec_ctx)?;
                    merge_profile(&mut detected_profile, dec_key.profile);
                    merge_signature_status(&mut agg_sig, dec_key.signature);
                    key_profile_opt = Some(classify_symmetric_key(dec_key.plaintext.as_slice()));
                }
                let size = obj
                    .get("size")
                    .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse::<u64>().ok()));
                let profile = key_profile_opt.unwrap_or_else(|| detected_profile.clone());
                attachments.push(AttachmentMeta {
                    id: att_id.to_string(),
                    file_name,
                    size,
                    key,
                    profile,
                });
            }
        }
    }

    if let Some(blob_str) = blob_str_opt {
        let (name, notes, fields, data) =
            decrypt_cipher_blob_content(crypto, blob_str, cipher_type, &dec_ctx)?;
        return Ok(VaultItem {
            id,
            name,
            notes,
            folder_id: raw.folder_id.clone(),
            organization_id: raw.organization_id.clone(),
            collection_ids: raw.collection_ids.clone(),
            favorite: raw.favorite,
            reprompt: raw.reprompt.unwrap_or(0),
            revision_date: raw.revision_date.clone(),
            deleted_date: raw.deleted_date.clone(),
            fields,
            attachments,
            data,
            profile: detected_profile,
            signature: agg_sig,
        });
    }

    if has_partial_data(raw) {
        return Err(CoreError::Crypto(
            CryptoError::UnsupportedEncryptionVersion("partial-data".into()),
        ));
    }

    let name = decrypt_opt_field(
        crypto,
        raw.name.as_deref(),
        "name",
        &sig_meta,
        &dec_ctx,
        &mut agg_sig,
        &mut detected_profile,
    )?
    .unwrap_or_default();
    let notes = decrypt_opt_field(
        crypto,
        get_str(&raw.extra, "notes"),
        "notes",
        &sig_meta,
        &dec_ctx,
        &mut agg_sig,
        &mut detected_profile,
    )?;

    let mut fields = Vec::new();
    if let Some(Value::Array(arr)) = raw.extra.get("fields") {
        for (idx, val) in arr.iter().enumerate() {
            if let Some(obj) = val.as_object() {
                let field_type = obj.get("type").and_then(Value::as_u64).unwrap_or(0) as u8;
                let fname = decrypt_opt_field(
                    crypto,
                    get_str(obj, "name"),
                    &format!("fields.{idx}.name"),
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?;
                let fval = decrypt_opt_field(
                    crypto,
                    get_str(obj, "value"),
                    &format!("fields.{idx}.value"),
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?;
                let linked_id = obj
                    .get("linkedId")
                    .and_then(Value::as_u64)
                    .map(|n| n as u32);
                fields.push(CustomField {
                    field_type,
                    name: fname,
                    value: fval,
                    linked_id,
                });
            }
        }
    }

    let data = match cipher_type {
        CipherType::Login => {
            let obj = raw.extra.get("login").and_then(Value::as_object);
            let username = decrypt_opt_field(
                crypto,
                obj.and_then(|o| get_str(o, "username")),
                "login.username",
                &sig_meta,
                &dec_ctx,
                &mut agg_sig,
                &mut detected_profile,
            )?;
            let password = decrypt_opt_field(
                crypto,
                obj.and_then(|o| get_str(o, "password")),
                "login.password",
                &sig_meta,
                &dec_ctx,
                &mut agg_sig,
                &mut detected_profile,
            )?;
            let totp = decrypt_opt_field(
                crypto,
                obj.and_then(|o| get_str(o, "totp")),
                "login.totp",
                &sig_meta,
                &dec_ctx,
                &mut agg_sig,
                &mut detected_profile,
            )?;
            let mut uris = Vec::new();
            if let Some(Value::Array(arr)) = obj.and_then(|o| o.get("uris")) {
                for (idx, u) in arr.iter().enumerate() {
                    if let Some(uo) = u.as_object() {
                        if let Some(uri) = decrypt_opt_field(
                            crypto,
                            get_str(uo, "uri"),
                            &format!("login.uris.{idx}.uri"),
                            &sig_meta,
                            &dec_ctx,
                            &mut agg_sig,
                            &mut detected_profile,
                        )? {
                            let match_code =
                                uo.get("match").and_then(Value::as_u64).map(|n| n as u8);
                            uris.push(LoginUri {
                                uri,
                                match_type: match_code.map(|c| UriMatchType::from_code(Some(c))),
                            });
                        }
                    }
                }
            }
            let mut fido2_credentials = Vec::new();
            if let Some(Value::Array(arr)) = obj.and_then(|o| o.get("fido2Credentials")) {
                for (idx, c) in arr.iter().enumerate() {
                    if let Some(co) = c.as_object() {
                        let credential_id = decrypt_fido2_compat_field(
                            crypto,
                            get_str(co, "credentialId"),
                            &format!("login.fido2Credentials.{idx}.credentialId"),
                            &sig_meta,
                            &dec_ctx,
                            &mut agg_sig,
                            &mut detected_profile,
                        )?
                        .unwrap_or_default();
                        let key_type = decrypt_fido2_compat_field(
                            crypto,
                            get_str(co, "keyType"),
                            &format!("login.fido2Credentials.{idx}.keyType"),
                            &sig_meta,
                            &dec_ctx,
                            &mut agg_sig,
                            &mut detected_profile,
                        )?
                        .unwrap_or_else(|| "public-key".to_string());
                        let key_algorithm = decrypt_fido2_compat_field(
                            crypto,
                            get_str(co, "keyAlgorithm"),
                            &format!("login.fido2Credentials.{idx}.keyAlgorithm"),
                            &sig_meta,
                            &dec_ctx,
                            &mut agg_sig,
                            &mut detected_profile,
                        )?
                        .unwrap_or_else(|| "ECDSA".to_string());
                        let key_curve = decrypt_fido2_compat_field(
                            crypto,
                            get_str(co, "keyCurve"),
                            &format!("login.fido2Credentials.{idx}.keyCurve"),
                            &sig_meta,
                            &dec_ctx,
                            &mut agg_sig,
                            &mut detected_profile,
                        )?
                        .unwrap_or_else(|| "P-256".to_string());
                        let key_value = decrypt_opt_field(
                            crypto,
                            get_str(co, "keyValue"),
                            &format!("login.fido2Credentials.{idx}.keyValue"),
                            &sig_meta,
                            &dec_ctx,
                            &mut agg_sig,
                            &mut detected_profile,
                        )?
                        .unwrap_or_default();
                        let rp_id = decrypt_fido2_compat_field(
                            crypto,
                            get_str(co, "rpId"),
                            &format!("login.fido2Credentials.{idx}.rpId"),
                            &sig_meta,
                            &dec_ctx,
                            &mut agg_sig,
                            &mut detected_profile,
                        )?
                        .unwrap_or_default();
                        let rp_name = decrypt_fido2_compat_field(
                            crypto,
                            get_str(co, "rpName"),
                            &format!("login.fido2Credentials.{idx}.rpName"),
                            &sig_meta,
                            &dec_ctx,
                            &mut agg_sig,
                            &mut detected_profile,
                        )?;
                        let user_handle = decrypt_fido2_compat_field(
                            crypto,
                            get_str(co, "userHandle"),
                            &format!("login.fido2Credentials.{idx}.userHandle"),
                            &sig_meta,
                            &dec_ctx,
                            &mut agg_sig,
                            &mut detected_profile,
                        )?
                        .unwrap_or_default();
                        let user_name = decrypt_opt_field(
                            crypto,
                            get_str(co, "userName"),
                            &format!("login.fido2Credentials.{idx}.userName"),
                            &sig_meta,
                            &dec_ctx,
                            &mut agg_sig,
                            &mut detected_profile,
                        )?;
                        let user_display_name = decrypt_opt_field(
                            crypto,
                            get_str(co, "userDisplayName"),
                            &format!("login.fido2Credentials.{idx}.userDisplayName"),
                            &sig_meta,
                            &dec_ctx,
                            &mut agg_sig,
                            &mut detected_profile,
                        )?;
                        let counter = match co.get("counter") {
                            Some(Value::String(s)) => decrypt_fido2_compat_field(
                                crypto,
                                Some(s.as_str()),
                                &format!("login.fido2Credentials.{idx}.counter"),
                                &sig_meta,
                                &dec_ctx,
                                &mut agg_sig,
                                &mut detected_profile,
                            )?
                            .and_then(|v| v.trim().parse::<u32>().ok())
                            .unwrap_or(0),
                            Some(Value::Number(n)) => {
                                n.as_u64().unwrap_or(0).min(u64::from(u32::MAX)) as u32
                            }
                            _ => 0,
                        };
                        let discoverable = match co.get("discoverable") {
                            Some(Value::String(s)) => decrypt_fido2_compat_field(
                                crypto,
                                Some(s.as_str()),
                                &format!("login.fido2Credentials.{idx}.discoverable"),
                                &sig_meta,
                                &dec_ctx,
                                &mut agg_sig,
                                &mut detected_profile,
                            )?
                            .map(|v| !v.trim().eq_ignore_ascii_case("false"))
                            .unwrap_or(true),
                            Some(Value::Bool(b)) => *b,
                            _ => true,
                        };
                        fido2_credentials.push(Fido2Credential {
                            credential_id,
                            key_type,
                            key_algorithm,
                            key_curve,
                            key_value,
                            rp_id,
                            rp_name,
                            user_handle,
                            user_name,
                            user_display_name,
                            counter,
                            discoverable,
                            creation_date: get_str(co, "creationDate")
                                .unwrap_or_default()
                                .to_string(),
                        });
                    }
                }
            }
            VaultItemData::Login(LoginData {
                username,
                password,
                totp,
                uris,
                fido2_credentials,
            })
        }
        CipherType::SecureNote => {
            let note_type = raw
                .extra
                .get("secureNote")
                .and_then(Value::as_object)
                .and_then(|o| o.get("type"))
                .and_then(Value::as_u64)
                .unwrap_or(0) as u8;
            VaultItemData::SecureNote(SecureNoteData { note_type })
        }
        CipherType::Card => {
            let obj = raw.extra.get("card").and_then(Value::as_object);
            VaultItemData::Card(CardData {
                cardholder_name: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "cardholderName")),
                    "card.cardholderName",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                brand: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "brand")),
                    "card.brand",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                number: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "number")),
                    "card.number",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                exp_month: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "expMonth")),
                    "card.expMonth",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                exp_year: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "expYear")),
                    "card.expYear",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                code: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "code")),
                    "card.code",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
            })
        }
        CipherType::Identity => {
            let obj = raw.extra.get("identity").and_then(Value::as_object);
            VaultItemData::Identity(Box::new(IdentityData {
                title: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "title")),
                    "identity.title",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                first_name: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "firstName")),
                    "identity.firstName",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                middle_name: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "middleName")),
                    "identity.middleName",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                last_name: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "lastName")),
                    "identity.lastName",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                address1: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "address1")),
                    "identity.address1",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                address2: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "address2")),
                    "identity.address2",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                address3: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "address3")),
                    "identity.address3",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                city: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "city")),
                    "identity.city",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                state: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "state")),
                    "identity.state",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                postal_code: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "postalCode")),
                    "identity.postalCode",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                country: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "country")),
                    "identity.country",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                company: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "company")),
                    "identity.company",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                email: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "email")),
                    "identity.email",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                phone: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "phone")),
                    "identity.phone",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                ssn: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "ssn")),
                    "identity.ssn",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                username: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "username")),
                    "identity.username",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                passport_number: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "passportNumber")),
                    "identity.passportNumber",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                license_number: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "licenseNumber")),
                    "identity.licenseNumber",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
            }))
        }
        CipherType::SshKey => {
            let obj = raw.extra.get("sshKey").and_then(Value::as_object);
            VaultItemData::SshKey(SshKeyData {
                private_key: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "privateKey")),
                    "sshKey.privateKey",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                public_key: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "publicKey")),
                    "sshKey.publicKey",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                key_fingerprint: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "keyFingerprint")),
                    "sshKey.keyFingerprint",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
            })
        }
        CipherType::BankAccount => {
            let obj = raw.extra.get("bankAccount").and_then(Value::as_object);
            VaultItemData::BankAccount(Box::new(BankAccountData {
                bank_name: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "bankName")),
                    "bankAccount.bankName",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                name_on_account: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "nameOnAccount")),
                    "bankAccount.nameOnAccount",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                account_type: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "accountType")),
                    "bankAccount.accountType",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                account_number: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "accountNumber")),
                    "bankAccount.accountNumber",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                routing_number: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "routingNumber")),
                    "bankAccount.routingNumber",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                branch_number: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "branchNumber")),
                    "bankAccount.branchNumber",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                pin: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "pin")),
                    "bankAccount.pin",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                swift_code: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "swiftCode")),
                    "bankAccount.swiftCode",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                iban: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "iban")),
                    "bankAccount.iban",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                bank_contact_phone: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "bankContactPhone")),
                    "bankAccount.bankContactPhone",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
            }))
        }
        CipherType::DriversLicense => {
            let obj = raw.extra.get("driversLicense").and_then(Value::as_object);
            VaultItemData::DriversLicense(Box::new(DriversLicenseData {
                first_name: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "firstName")),
                    "driversLicense.firstName",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                middle_name: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "middleName")),
                    "driversLicense.middleName",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                last_name: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "lastName")),
                    "driversLicense.lastName",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                date_of_birth: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "dateOfBirth")),
                    "driversLicense.dateOfBirth",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                license_number: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "licenseNumber")),
                    "driversLicense.licenseNumber",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                issuing_country: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "issuingCountry")),
                    "driversLicense.issuingCountry",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                issuing_state: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "issuingState")),
                    "driversLicense.issuingState",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                issue_date: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "issueDate")),
                    "driversLicense.issueDate",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                expiration_date: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "expirationDate")),
                    "driversLicense.expirationDate",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                issuing_authority: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "issuingAuthority")),
                    "driversLicense.issuingAuthority",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                license_class: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "licenseClass")),
                    "driversLicense.licenseClass",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
            }))
        }
        CipherType::Passport => {
            let obj = raw.extra.get("passport").and_then(Value::as_object);
            VaultItemData::Passport(Box::new(PassportData {
                surname: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "surname")),
                    "passport.surname",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                given_name: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "givenName")),
                    "passport.givenName",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                date_of_birth: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "dateOfBirth")),
                    "passport.dateOfBirth",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                sex: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "sex")),
                    "passport.sex",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                birth_place: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "birthPlace")),
                    "passport.birthPlace",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                nationality: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "nationality")),
                    "passport.nationality",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                issuing_country: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "issuingCountry")),
                    "passport.issuingCountry",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                passport_number: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "passportNumber")),
                    "passport.passportNumber",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                passport_type: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "passportType")),
                    "passport.passportType",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                national_identification_number: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "nationalIdentificationNumber")),
                    "passport.nationalIdentificationNumber",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                issuing_authority: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "issuingAuthority")),
                    "passport.issuingAuthority",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                issue_date: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "issueDate")),
                    "passport.issueDate",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
                expiration_date: decrypt_opt_field(
                    crypto,
                    obj.and_then(|o| get_str(o, "expirationDate")),
                    "passport.expirationDate",
                    &sig_meta,
                    &dec_ctx,
                    &mut agg_sig,
                    &mut detected_profile,
                )?,
            }))
        }
    };

    Ok(VaultItem {
        id,
        name,
        notes,
        folder_id: raw.folder_id.clone(),
        organization_id: raw.organization_id.clone(),
        collection_ids: raw.collection_ids.clone(),
        favorite: raw.favorite,
        reprompt: raw.reprompt.unwrap_or(0),
        revision_date: raw.revision_date.clone(),
        deleted_date: raw.deleted_date.clone(),
        fields,
        attachments,
        data,
        profile: detected_profile,
        signature: agg_sig,
    })
}

fn encode_item_into_raw(
    crypto: &dyn CryptoEngine,
    item: &VaultItem,
    old_item: Option<&VaultItem>,
    ctx: &EncryptContext<'_>,
    out: &mut RawCipherJson,
    sigs: &mut Map<String, Value>,
) -> Result<(), CoreError> {
    out.name = Some(encrypt_wire_field(
        crypto,
        item.name.as_bytes(),
        ctx,
        "name",
        sigs,
    )?);
    set_opt_enc_field(
        crypto,
        &mut out.extra,
        "notes",
        item.notes.as_deref(),
        ctx,
        "notes",
        sigs,
    )?;

    if !item.fields.is_empty() || out.extra.contains_key("fields") {
        let old_raw_fields = out
            .extra
            .get("fields")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let old_field_raw_indices: Vec<usize> = old_raw_fields
            .iter()
            .enumerate()
            .filter_map(|(i, v)| v.is_object().then_some(i))
            .collect();
        let mut used_field_indices = HashSet::new();
        let mut arr = Vec::with_capacity(item.fields.len());
        for (idx, field) in item.fields.iter().enumerate() {
            let mut obj = old_item
                .and_then(|old| {
                    old.fields
                        .iter()
                        .zip(old_field_raw_indices.iter().copied())
                        .find(|(of, raw_idx)| {
                            !used_field_indices.contains(raw_idx)
                                && of.field_type == field.field_type
                                && of.name == field.name
                        })
                        .map(|(_, raw_idx)| raw_idx)
                })
                .and_then(|raw_idx| {
                    used_field_indices.insert(raw_idx);
                    old_raw_fields.get(raw_idx)
                })
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            obj.insert("type".to_string(), Value::from(field.field_type));
            set_opt_enc_field(
                crypto,
                &mut obj,
                "name",
                field.name.as_deref(),
                ctx,
                &format!("fields.{idx}.name"),
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                &mut obj,
                "value",
                field.value.as_deref(),
                ctx,
                &format!("fields.{idx}.value"),
                sigs,
            )?;
            if let Some(linked) = field.linked_id {
                obj.insert("linkedId".to_string(), Value::from(linked));
            }
            arr.push(Value::Object(obj));
        }
        out.extra.insert("fields".to_string(), Value::Array(arr));
    }

    match &item.data {
        VaultItemData::Login(login) => {
            let obj = ensure_object_mut(&mut out.extra, "login");
            set_opt_enc_field(
                crypto,
                obj,
                "username",
                login.username.as_deref(),
                ctx,
                "login.username",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "password",
                login.password.as_deref(),
                ctx,
                "login.password",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "totp",
                login.totp.as_deref(),
                ctx,
                "login.totp",
                sigs,
            )?;

            let old_raw_uris = obj
                .get("uris")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let old_uri_raw_indices: Vec<usize> = old_raw_uris
                .iter()
                .enumerate()
                .filter_map(|(i, v)| {
                    v.as_object()
                        .and_then(|o| o.get("uri"))
                        .and_then(Value::as_str)
                        .map(|_| i)
                })
                .collect();
            let old_login_uris = old_item.and_then(|old| match &old.data {
                VaultItemData::Login(l) => Some(l.uris.as_slice()),
                _ => None,
            });
            let mut used_uri_indices = HashSet::new();
            let mut uri_arr = Vec::with_capacity(login.uris.len());
            for (idx, u) in login.uris.iter().enumerate() {
                let mut uo = old_login_uris
                    .and_then(|olds| {
                        olds.iter()
                            .zip(old_uri_raw_indices.iter().copied())
                            .find(|(ou, raw_idx)| {
                                !used_uri_indices.contains(raw_idx) && ou.uri == u.uri
                            })
                            .map(|(_, raw_idx)| raw_idx)
                    })
                    .and_then(|raw_idx| {
                        used_uri_indices.insert(raw_idx);
                        old_raw_uris.get(raw_idx)
                    })
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                let enc_uri = encrypt_wire_field(
                    crypto,
                    u.uri.as_bytes(),
                    ctx,
                    &format!("login.uris.{idx}.uri"),
                    sigs,
                )?;
                uo.insert("uri".to_string(), Value::String(enc_uri));
                match u.match_type {
                    Some(mt) => {
                        uo.insert("match".to_string(), Value::from(mt.to_code()));
                    }
                    None => {
                        uo.insert("match".to_string(), Value::Null);
                    }
                }
                uri_arr.push(Value::Object(uo));
            }
            obj.insert("uris".to_string(), Value::Array(uri_arr));

            if !login.fido2_credentials.is_empty() || obj.contains_key("fido2Credentials") {
                let old_raw_creds = obj
                    .get("fido2Credentials")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let mut cred_arr = Vec::with_capacity(login.fido2_credentials.len());
                for (idx, cred) in login.fido2_credentials.iter().enumerate() {
                    let mut co = old_raw_creds
                        .iter()
                        .filter_map(Value::as_object)
                        .find(|o| {
                            o.get("credentialId").and_then(Value::as_str)
                                == Some(cred.credential_id.as_str())
                        })
                        .or_else(|| old_raw_creds.get(idx).and_then(Value::as_object))
                        .cloned()
                        .unwrap_or_default();
                    let enc_cred_id = encrypt_wire_field(
                        crypto,
                        cred.credential_id.as_bytes(),
                        ctx,
                        &format!("login.fido2Credentials.{idx}.credentialId"),
                        sigs,
                    )?;
                    co.insert("credentialId".to_string(), Value::String(enc_cred_id));
                    let enc_key_type = encrypt_wire_field(
                        crypto,
                        cred.key_type.as_bytes(),
                        ctx,
                        &format!("login.fido2Credentials.{idx}.keyType"),
                        sigs,
                    )?;
                    co.insert("keyType".to_string(), Value::String(enc_key_type));
                    let enc_key_alg = encrypt_wire_field(
                        crypto,
                        cred.key_algorithm.as_bytes(),
                        ctx,
                        &format!("login.fido2Credentials.{idx}.keyAlgorithm"),
                        sigs,
                    )?;
                    co.insert("keyAlgorithm".to_string(), Value::String(enc_key_alg));
                    let enc_key_curve = encrypt_wire_field(
                        crypto,
                        cred.key_curve.as_bytes(),
                        ctx,
                        &format!("login.fido2Credentials.{idx}.keyCurve"),
                        sigs,
                    )?;
                    co.insert("keyCurve".to_string(), Value::String(enc_key_curve));
                    let enc_kv = encrypt_wire_field(
                        crypto,
                        cred.key_value.as_bytes(),
                        ctx,
                        &format!("login.fido2Credentials.{idx}.keyValue"),
                        sigs,
                    )?;
                    co.insert("keyValue".to_string(), Value::String(enc_kv));
                    let enc_rp_id = encrypt_wire_field(
                        crypto,
                        cred.rp_id.as_bytes(),
                        ctx,
                        &format!("login.fido2Credentials.{idx}.rpId"),
                        sigs,
                    )?;
                    co.insert("rpId".to_string(), Value::String(enc_rp_id));
                    set_opt_enc_field(
                        crypto,
                        &mut co,
                        "rpName",
                        cred.rp_name.as_deref(),
                        ctx,
                        &format!("login.fido2Credentials.{idx}.rpName"),
                        sigs,
                    )?;
                    let enc_user_handle = encrypt_wire_field(
                        crypto,
                        cred.user_handle.as_bytes(),
                        ctx,
                        &format!("login.fido2Credentials.{idx}.userHandle"),
                        sigs,
                    )?;
                    co.insert("userHandle".to_string(), Value::String(enc_user_handle));
                    set_opt_enc_field(
                        crypto,
                        &mut co,
                        "userName",
                        cred.user_name.as_deref(),
                        ctx,
                        &format!("login.fido2Credentials.{idx}.userName"),
                        sigs,
                    )?;
                    set_opt_enc_field(
                        crypto,
                        &mut co,
                        "userDisplayName",
                        cred.user_display_name.as_deref(),
                        ctx,
                        &format!("login.fido2Credentials.{idx}.userDisplayName"),
                        sigs,
                    )?;
                    let enc_counter = encrypt_wire_field(
                        crypto,
                        cred.counter.to_string().as_bytes(),
                        ctx,
                        &format!("login.fido2Credentials.{idx}.counter"),
                        sigs,
                    )?;
                    co.insert("counter".to_string(), Value::String(enc_counter));
                    let enc_discoverable = encrypt_wire_field(
                        crypto,
                        if cred.discoverable { "true" } else { "false" }.as_bytes(),
                        ctx,
                        &format!("login.fido2Credentials.{idx}.discoverable"),
                        sigs,
                    )?;
                    co.insert("discoverable".to_string(), Value::String(enc_discoverable));
                    co.insert(
                        "creationDate".to_string(),
                        Value::String(cred.creation_date.clone()),
                    );
                    cred_arr.push(Value::Object(co));
                }
                obj.insert("fido2Credentials".to_string(), Value::Array(cred_arr));
            }
        }
        VaultItemData::SecureNote(note) => {
            let obj = ensure_object_mut(&mut out.extra, "secureNote");
            obj.insert("type".to_string(), Value::from(note.note_type));
        }
        VaultItemData::Card(card) => {
            let obj = ensure_object_mut(&mut out.extra, "card");
            set_opt_enc_field(
                crypto,
                obj,
                "cardholderName",
                card.cardholder_name.as_deref(),
                ctx,
                "card.cardholderName",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "brand",
                card.brand.as_deref(),
                ctx,
                "card.brand",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "number",
                card.number.as_deref(),
                ctx,
                "card.number",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "expMonth",
                card.exp_month.as_deref(),
                ctx,
                "card.expMonth",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "expYear",
                card.exp_year.as_deref(),
                ctx,
                "card.expYear",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "code",
                card.code.as_deref(),
                ctx,
                "card.code",
                sigs,
            )?;
        }
        VaultItemData::Identity(id) => {
            let obj = ensure_object_mut(&mut out.extra, "identity");
            set_opt_enc_field(
                crypto,
                obj,
                "title",
                id.title.as_deref(),
                ctx,
                "identity.title",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "firstName",
                id.first_name.as_deref(),
                ctx,
                "identity.firstName",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "middleName",
                id.middle_name.as_deref(),
                ctx,
                "identity.middleName",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "lastName",
                id.last_name.as_deref(),
                ctx,
                "identity.lastName",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "address1",
                id.address1.as_deref(),
                ctx,
                "identity.address1",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "address2",
                id.address2.as_deref(),
                ctx,
                "identity.address2",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "address3",
                id.address3.as_deref(),
                ctx,
                "identity.address3",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "city",
                id.city.as_deref(),
                ctx,
                "identity.city",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "state",
                id.state.as_deref(),
                ctx,
                "identity.state",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "postalCode",
                id.postal_code.as_deref(),
                ctx,
                "identity.postalCode",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "country",
                id.country.as_deref(),
                ctx,
                "identity.country",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "company",
                id.company.as_deref(),
                ctx,
                "identity.company",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "email",
                id.email.as_deref(),
                ctx,
                "identity.email",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "phone",
                id.phone.as_deref(),
                ctx,
                "identity.phone",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "ssn",
                id.ssn.as_deref(),
                ctx,
                "identity.ssn",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "username",
                id.username.as_deref(),
                ctx,
                "identity.username",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "passportNumber",
                id.passport_number.as_deref(),
                ctx,
                "identity.passportNumber",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "licenseNumber",
                id.license_number.as_deref(),
                ctx,
                "identity.licenseNumber",
                sigs,
            )?;
        }
        VaultItemData::SshKey(ssh) => {
            let obj = ensure_object_mut(&mut out.extra, "sshKey");
            set_opt_enc_field(
                crypto,
                obj,
                "privateKey",
                ssh.private_key.as_deref(),
                ctx,
                "sshKey.privateKey",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "publicKey",
                ssh.public_key.as_deref(),
                ctx,
                "sshKey.publicKey",
                sigs,
            )?;
            set_opt_enc_field(
                crypto,
                obj,
                "keyFingerprint",
                ssh.key_fingerprint.as_deref(),
                ctx,
                "sshKey.keyFingerprint",
                sigs,
            )?;
        }
        VaultItemData::BankAccount(bank) => {
            let obj = ensure_object_mut(&mut out.extra, "bankAccount");
            for (json_key, value, sig_path) in [
                (
                    "bankName",
                    bank.bank_name.as_deref(),
                    "bankAccount.bankName",
                ),
                (
                    "nameOnAccount",
                    bank.name_on_account.as_deref(),
                    "bankAccount.nameOnAccount",
                ),
                (
                    "accountType",
                    bank.account_type.as_deref(),
                    "bankAccount.accountType",
                ),
                (
                    "accountNumber",
                    bank.account_number.as_deref(),
                    "bankAccount.accountNumber",
                ),
                (
                    "routingNumber",
                    bank.routing_number.as_deref(),
                    "bankAccount.routingNumber",
                ),
                (
                    "branchNumber",
                    bank.branch_number.as_deref(),
                    "bankAccount.branchNumber",
                ),
                ("pin", bank.pin.as_deref(), "bankAccount.pin"),
                (
                    "swiftCode",
                    bank.swift_code.as_deref(),
                    "bankAccount.swiftCode",
                ),
                ("iban", bank.iban.as_deref(), "bankAccount.iban"),
                (
                    "bankContactPhone",
                    bank.bank_contact_phone.as_deref(),
                    "bankAccount.bankContactPhone",
                ),
            ] {
                set_opt_enc_field(crypto, obj, json_key, value, ctx, sig_path, sigs)?;
            }
        }
        VaultItemData::DriversLicense(dl) => {
            let obj = ensure_object_mut(&mut out.extra, "driversLicense");
            for (json_key, value, sig_path) in [
                (
                    "firstName",
                    dl.first_name.as_deref(),
                    "driversLicense.firstName",
                ),
                (
                    "middleName",
                    dl.middle_name.as_deref(),
                    "driversLicense.middleName",
                ),
                (
                    "lastName",
                    dl.last_name.as_deref(),
                    "driversLicense.lastName",
                ),
                (
                    "dateOfBirth",
                    dl.date_of_birth.as_deref(),
                    "driversLicense.dateOfBirth",
                ),
                (
                    "licenseNumber",
                    dl.license_number.as_deref(),
                    "driversLicense.licenseNumber",
                ),
                (
                    "issuingCountry",
                    dl.issuing_country.as_deref(),
                    "driversLicense.issuingCountry",
                ),
                (
                    "issuingState",
                    dl.issuing_state.as_deref(),
                    "driversLicense.issuingState",
                ),
                (
                    "issueDate",
                    dl.issue_date.as_deref(),
                    "driversLicense.issueDate",
                ),
                (
                    "expirationDate",
                    dl.expiration_date.as_deref(),
                    "driversLicense.expirationDate",
                ),
                (
                    "issuingAuthority",
                    dl.issuing_authority.as_deref(),
                    "driversLicense.issuingAuthority",
                ),
                (
                    "licenseClass",
                    dl.license_class.as_deref(),
                    "driversLicense.licenseClass",
                ),
            ] {
                set_opt_enc_field(crypto, obj, json_key, value, ctx, sig_path, sigs)?;
            }
        }
        VaultItemData::Passport(passport) => {
            let obj = ensure_object_mut(&mut out.extra, "passport");
            for (json_key, value, sig_path) in [
                ("surname", passport.surname.as_deref(), "passport.surname"),
                (
                    "givenName",
                    passport.given_name.as_deref(),
                    "passport.givenName",
                ),
                (
                    "dateOfBirth",
                    passport.date_of_birth.as_deref(),
                    "passport.dateOfBirth",
                ),
                ("sex", passport.sex.as_deref(), "passport.sex"),
                (
                    "birthPlace",
                    passport.birth_place.as_deref(),
                    "passport.birthPlace",
                ),
                (
                    "nationality",
                    passport.nationality.as_deref(),
                    "passport.nationality",
                ),
                (
                    "issuingCountry",
                    passport.issuing_country.as_deref(),
                    "passport.issuingCountry",
                ),
                (
                    "passportNumber",
                    passport.passport_number.as_deref(),
                    "passport.passportNumber",
                ),
                (
                    "passportType",
                    passport.passport_type.as_deref(),
                    "passport.passportType",
                ),
                (
                    "nationalIdentificationNumber",
                    passport.national_identification_number.as_deref(),
                    "passport.nationalIdentificationNumber",
                ),
                (
                    "issuingAuthority",
                    passport.issuing_authority.as_deref(),
                    "passport.issuingAuthority",
                ),
                (
                    "issueDate",
                    passport.issue_date.as_deref(),
                    "passport.issueDate",
                ),
                (
                    "expirationDate",
                    passport.expiration_date.as_deref(),
                    "passport.expirationDate",
                ),
            ] {
                set_opt_enc_field(crypto, obj, json_key, value, ctx, sig_path, sigs)?;
            }
        }
    }

    Ok(())
}

/// Strips any local `|<b64(CoseSign1)>` framing produced by `fw-crypto` so wire cipher fields
/// always carry exact official `7.<b64(CoseEncrypt0)>`, storing detached signatures in `fwSignatures`.
fn encrypt_wire_field(
    crypto: &dyn CryptoEngine,
    plaintext: &[u8],
    ctx: &EncryptContext<'_>,
    field_path: &str,
    sigs: &mut Map<String, Value>,
) -> Result<String, CoreError> {
    let blob = crypto.encrypt_for_container(plaintext, ctx)?;
    if blob.0.starts_with("7.") {
        if let Some((wire_ct, sig_b64)) = blob.0.split_once('|') {
            sigs.insert(field_path.to_string(), Value::String(sig_b64.to_string()));
            return Ok(wire_ct.to_string());
        }
    }
    sigs.remove(field_path);
    Ok(blob.0)
}

fn build_signed_blob(raw: &str, field_path: &str, sig_meta: &Map<String, Value>) -> EncryptedBlob {
    if raw.starts_with("7.") && !raw.contains('|') {
        if let Some(sig) = sig_meta.get(field_path).and_then(Value::as_str) {
            return EncryptedBlob(format!("{raw}|{sig}"));
        }
    }
    EncryptedBlob(raw.to_string())
}

fn looks_like_enc_string(raw: &str) -> bool {
    if let Some(rest) = raw.strip_prefix("2.") {
        return rest.split('|').count() == 3;
    }
    if let Some(rest) = raw.strip_prefix("0.") {
        return rest.split('|').count() == 2;
    }
    if let Some(rest) = raw.strip_prefix("7.") {
        return !rest.contains('.') && rest.len() >= 16;
    }
    false
}

fn decrypt_fido2_compat_field(
    crypto: &dyn CryptoEngine,
    raw_value: Option<&str>,
    field_path: &str,
    sig_meta: &Map<String, Value>,
    ctx: &DecryptContext<'_>,
    agg_sig: &mut SignatureStatus,
    detected_profile: &mut EncryptionProfile,
) -> Result<Option<String>, CoreError> {
    let Some(raw) = raw_value else {
        return Ok(None);
    };
    if looks_like_enc_string(raw) {
        decrypt_opt_field(
            crypto,
            Some(raw),
            field_path,
            sig_meta,
            ctx,
            agg_sig,
            detected_profile,
        )
    } else {
        Ok(Some(raw.to_string()))
    }
}

fn decrypt_opt_field(
    crypto: &dyn CryptoEngine,
    raw_value: Option<&str>,
    field_path: &str,
    sig_meta: &Map<String, Value>,
    ctx: &DecryptContext<'_>,
    agg_sig: &mut SignatureStatus,
    detected_profile: &mut EncryptionProfile,
) -> Result<Option<String>, CoreError> {
    let Some(raw) = raw_value else {
        return Ok(None);
    };
    let blob = build_signed_blob(raw, field_path, sig_meta);

    let dec = crypto.decrypt_auto(&blob, ctx)?;
    merge_profile(detected_profile, dec.profile);
    merge_signature_status(agg_sig, dec.signature);

    let text = std::str::from_utf8(dec.plaintext.as_slice())
        .map_err(|_| CoreError::InvalidInput(format!("decrypted field {field_path} is not UTF-8")))?
        .to_string();
    Ok(Some(text))
}

fn merge_signature_status(agg: &mut SignatureStatus, incoming: SignatureStatus) {
    match (&*agg, incoming) {
        (SignatureStatus::Invalid(_), _) => {}
        (_, SignatureStatus::Invalid(reason)) => *agg = SignatureStatus::Invalid(reason),
        (SignatureStatus::Missing, SignatureStatus::Verified) => *agg = SignatureStatus::Verified,
        _ => {}
    }
}

fn merge_profile(current: &mut EncryptionProfile, incoming: EncryptionProfile) {
    match (&*current, incoming) {
        (EncryptionProfile::Unknown(_), _) => {}
        (_, EncryptionProfile::Unknown(tag)) => *current = EncryptionProfile::Unknown(tag),
        (EncryptionProfile::V2, EncryptionProfile::V1) => {}
        (_, other) => *current = other,
    }
}

fn require_online_ref(session: Option<&UnlockedSession>) -> Result<&UnlockedSession, CoreError> {
    let s = session.ok_or(CoreError::Locked)?;
    if !s.online || s.access_token.is_none() {
        return Err(CoreError::NetworkRequired);
    }
    Ok(s)
}

fn dup_container_key<'a>(key: &ContainerKey<'a>) -> ContainerKey<'a> {
    match key {
        ContainerKey::User(u) => ContainerKey::User(u),
        ContainerKey::Org(o) => ContainerKey::Org(o),
    }
}

fn unwrap_cipher_key(
    crypto: &dyn CryptoEngine,
    raw: &RawCipherJson,
    container_key: &ContainerKey<'_>,
    verifying_key: Option<&VerifyingKeyHandle>,
) -> Result<(Option<CipherKey>, SignatureStatus), CoreError> {
    let Some(ref enc_key) = raw.key else {
        return Ok((None, SignatureStatus::Missing));
    };
    let sig_meta = existing_signatures_map(raw);
    let blob = build_signed_blob(enc_key, "key", &sig_meta);
    let (cipher_key, signature) = crypto.unwrap_cipher_key(
        &blob,
        &DecryptContext {
            container_key: dup_container_key(container_key),
            cipher_key: None,
            verifying_key,
            require_signature_if_present: false,
        },
    )?;
    Ok((Some(cipher_key), signature))
}

fn resolve_container<'a>(
    session: &'a UnlockedSession,
    org_id: Option<&str>,
) -> Result<(ContainerKey<'a>, EncryptionProfile), CoreError> {
    match org_id {
        Some(id) => {
            let org_key = session.org_keys.get(id).ok_or(CoreError::NotFound)?;
            let org_profile = session
                .org_profiles
                .get(id)
                .cloned()
                .unwrap_or(EncryptionProfile::Unknown("unknown".to_string()));
            Ok((ContainerKey::Org(org_key), org_profile))
        }
        None => Ok((
            ContainerKey::User(&session.user_key),
            session.user_profile.clone(),
        )),
    }
}

fn resolve_verifying_key<'a>(
    session: &'a UnlockedSession,
    org_id: Option<&str>,
) -> Option<&'a VerifyingKeyHandle> {
    org_id
        .and_then(|id| session.org_verifying_keys.get(id))
        .or(session.verifying_key.as_ref())
}

fn resolve_signing_key<'a>(
    session: &'a UnlockedSession,
    org_id: Option<&str>,
    profile: &EncryptionProfile,
) -> Option<&'a SigningKeyHandle> {
    if *profile != EncryptionProfile::V2 {
        return None;
    }
    // Never sign org items with the user's personal signing key because read-back verifies
    // against the org verifying key (until org signing keys are provisioned).
    if org_id.is_some() {
        return None;
    }
    session.signing_key.as_ref()
}

pub(crate) fn check_item_writable_for_update(
    session: &UnlockedSession,
    cipher_id: &str,
) -> Result<(), CoreError> {
    let existing = session.items.get(cipher_id).ok_or(CoreError::NotFound)?;
    let original_raw = session
        .raw_ciphers
        .get(cipher_id)
        .ok_or(CoreError::NotFound)?;

    if raw_cipher_blob_str(original_raw).is_none() && has_partial_data(original_raw) {
        return Err(CoreError::Crypto(
            CryptoError::UnsupportedEncryptionVersion("partial-data".into()),
        ));
    }
    if matches!(existing.signature, SignatureStatus::Invalid(_)) {
        return Err(CoreError::SignatureInvalid);
    }
    check_collections_writable(
        session,
        existing.organization_id.as_deref(),
        &existing.collection_ids,
    )?;
    let (_, container_profile) = resolve_container(session, existing.organization_id.as_deref())?;
    if let EncryptionProfile::Unknown(tag) = &existing.profile {
        return Err(CoreError::Crypto(
            CryptoError::UnsupportedEncryptionVersion(tag.clone()),
        ));
    }
    if existing.profile == EncryptionProfile::V2 && container_profile == EncryptionProfile::V1 {
        return Err(CoreError::DowngradeConfirmationRequired {
            from: EncryptionProfile::V2,
            to: EncryptionProfile::V1,
        });
    }
    Ok(())
}

pub(crate) fn check_collections_writable(
    session: &UnlockedSession,
    org_id: Option<&str>,
    collection_ids: &[String],
) -> Result<(), CoreError> {
    let Some(expected_org_id) = org_id else {
        return Ok(());
    };
    if collection_ids.is_empty() {
        return Err(CoreError::ReadOnlyCollection);
    }
    for col_id in collection_ids {
        match session.collections.get(col_id) {
            Some(c) if !c.read_only && c.organization_id == expected_org_id => {}
            _ => return Err(CoreError::ReadOnlyCollection),
        }
    }
    Ok(())
}

fn preserved_non_field_signatures(raw: &RawCipherJson) -> Map<String, Value> {
    let mut kept = Map::new();
    for (k, v) in existing_signatures_map(raw) {
        if k == "key" || k.starts_with("attachments.") || k.starts_with("passwordHistory.") {
            kept.insert(k, v);
        }
    }
    kept
}

fn find_attachment_index_by_id(raw: &RawCipherJson, attachment_id: &str) -> Option<usize> {
    raw.extra
        .get("attachments")
        .and_then(Value::as_array)?
        .iter()
        .position(|v| {
            v.as_object()
                .and_then(|o| o.get("id"))
                .and_then(Value::as_str)
                == Some(attachment_id)
        })
}

fn existing_signatures_map(raw: &RawCipherJson) -> Map<String, Value> {
    raw.extra
        .get(FW_SIGNATURES_KEY)
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

fn apply_signatures_map(raw: &mut RawCipherJson, sigs: Map<String, Value>) {
    if sigs.is_empty() {
        raw.extra.remove(FW_SIGNATURES_KEY);
    } else {
        raw.extra
            .insert(FW_SIGNATURES_KEY.to_string(), Value::Object(sigs));
    }
}

fn set_opt_enc_field(
    crypto: &dyn CryptoEngine,
    obj: &mut Map<String, Value>,
    json_key: &str,
    value: Option<&str>,
    ctx: &EncryptContext<'_>,
    field_path: &str,
    sigs: &mut Map<String, Value>,
) -> Result<(), CoreError> {
    match value {
        Some(text) => {
            let enc = encrypt_wire_field(crypto, text.as_bytes(), ctx, field_path, sigs)?;
            obj.insert(json_key.to_string(), Value::String(enc));
        }
        None => {
            sigs.remove(field_path);
            if obj.contains_key(json_key) {
                obj.insert(json_key.to_string(), Value::Null);
            }
        }
    }
    Ok(())
}

fn ensure_object_mut<'a>(map: &'a mut Map<String, Value>, key: &str) -> &'a mut Map<String, Value> {
    let entry = map
        .entry(key.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !entry.is_object() {
        *entry = Value::Object(Map::new());
    }
    entry.as_object_mut().expect("ensured JSON object")
}

fn get_str<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key).and_then(Value::as_str)
}

fn raw_cipher_blob_str(raw: &RawCipherJson) -> Option<&str> {
    let s = raw
        .extra
        .get("data")
        .or_else(|| raw.extra.get("Data"))
        .and_then(Value::as_str)?;
    is_cipher_blob(s).then_some(s)
}

fn has_partial_data(raw: &RawCipherJson) -> bool {
    raw.extra
        .get("partialData")
        .or_else(|| raw.extra.get("PartialData"))
        .is_some_and(|v| match v {
            Value::String(s) => !s.trim().is_empty(),
            Value::Object(map) => !map.is_empty(),
            _ => false,
        })
}

fn clear_legacy_cipher_fields(out: &mut RawCipherJson) {
    out.name = None;
    for key in [
        "Data",
        "notes",
        "fields",
        "login",
        "card",
        "identity",
        "secureNote",
        "sshKey",
        "bankAccount",
        "driversLicense",
        "passport",
        "passwordHistory",
    ] {
        out.extra.remove(key);
    }
}

fn decrypt_cipher_blob_content(
    crypto: &dyn CryptoEngine,
    blob_str: &str,
    cipher_type: CipherType,
    dec_ctx: &DecryptContext<'_>,
) -> Result<(String, Option<String>, Vec<CustomField>, VaultItemData), CoreError> {
    let unsealed = crypto.unseal_cipher_blob(blob_str, dec_ctx)?;
    let content: Map<String, Value> = serde_json::from_slice(unsealed.as_slice())
        .map_err(|_| CoreError::InvalidInput("invalid cipher blob content JSON".into()))?;

    let name = get_str(&content, "name").unwrap_or_default().to_string();
    let notes = get_str(&content, "notes").map(ToOwned::to_owned);

    let mut fields = Vec::new();
    if let Some(Value::Array(arr)) = content.get("fields") {
        for val in arr {
            if let Some(obj) = val.as_object() {
                let field_type = obj.get("type").and_then(Value::as_u64).unwrap_or(0) as u8;
                let fname = get_str(obj, "name").map(ToOwned::to_owned);
                let fval = get_str(obj, "value").map(ToOwned::to_owned);
                let linked_id = obj
                    .get("linkedId")
                    .and_then(Value::as_u64)
                    .map(|n| n as u32);
                fields.push(CustomField {
                    field_type,
                    name: fname,
                    value: fval,
                    linked_id,
                });
            }
        }
    }

    let type_obj = content.get("typeData").and_then(Value::as_object);
    let data = match cipher_type {
        CipherType::Login => {
            let username = type_obj.and_then(|o| get_str(o, "username").map(ToOwned::to_owned));
            let password = type_obj.and_then(|o| get_str(o, "password").map(ToOwned::to_owned));
            let totp = type_obj.and_then(|o| get_str(o, "totp").map(ToOwned::to_owned));
            let mut uris = Vec::new();
            if let Some(Value::Array(arr)) = type_obj.and_then(|o| o.get("uris")) {
                for u in arr {
                    if let Some(uo) = u.as_object() {
                        if let Some(uri) = get_str(uo, "uri") {
                            let match_code =
                                uo.get("match").and_then(Value::as_u64).map(|n| n as u8);
                            uris.push(LoginUri {
                                uri: uri.to_string(),
                                match_type: match_code.map(|c| UriMatchType::from_code(Some(c))),
                            });
                        }
                    }
                }
            }
            let mut fido2_credentials = Vec::new();
            if let Some(Value::Array(arr)) = type_obj.and_then(|o| o.get("fido2Credentials")) {
                for c in arr {
                    if let Some(co) = c.as_object() {
                        let counter = co
                            .get("counter")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                            .min(u64::from(u32::MAX)) as u32;
                        fido2_credentials.push(Fido2Credential {
                            credential_id: get_str(co, "credentialId")
                                .unwrap_or_default()
                                .to_string(),
                            key_type: get_str(co, "keyType").unwrap_or("public-key").to_string(),
                            key_algorithm: get_str(co, "keyAlgorithm")
                                .unwrap_or("ECDSA")
                                .to_string(),
                            key_curve: get_str(co, "keyCurve").unwrap_or("P-256").to_string(),
                            key_value: get_str(co, "keyValue").unwrap_or_default().to_string(),
                            rp_id: get_str(co, "rpId").unwrap_or_default().to_string(),
                            rp_name: get_str(co, "rpName").map(ToOwned::to_owned),
                            user_handle: get_str(co, "userHandle").unwrap_or_default().to_string(),
                            user_name: get_str(co, "userName").map(ToOwned::to_owned),
                            user_display_name: get_str(co, "userDisplayName")
                                .map(ToOwned::to_owned),
                            counter,
                            discoverable: co
                                .get("discoverable")
                                .and_then(Value::as_bool)
                                .unwrap_or(true),
                            creation_date: get_str(co, "creationDate")
                                .unwrap_or_default()
                                .to_string(),
                        });
                    }
                }
            }
            VaultItemData::Login(LoginData {
                username,
                password,
                totp,
                uris,
                fido2_credentials,
            })
        }
        CipherType::SecureNote => {
            let note_type = type_obj
                .and_then(|o| o.get("secureNoteType").or_else(|| o.get("type")))
                .and_then(Value::as_u64)
                .unwrap_or(0) as u8;
            VaultItemData::SecureNote(SecureNoteData { note_type })
        }
        CipherType::Card => VaultItemData::Card(CardData {
            cardholder_name: type_obj
                .and_then(|o| get_str(o, "cardholderName").map(ToOwned::to_owned)),
            brand: type_obj.and_then(|o| get_str(o, "brand").map(ToOwned::to_owned)),
            number: type_obj.and_then(|o| get_str(o, "number").map(ToOwned::to_owned)),
            exp_month: type_obj.and_then(|o| get_str(o, "expMonth").map(ToOwned::to_owned)),
            exp_year: type_obj.and_then(|o| get_str(o, "expYear").map(ToOwned::to_owned)),
            code: type_obj.and_then(|o| get_str(o, "code").map(ToOwned::to_owned)),
        }),
        CipherType::Identity => VaultItemData::Identity(Box::new(IdentityData {
            title: type_obj.and_then(|o| get_str(o, "title").map(ToOwned::to_owned)),
            first_name: type_obj.and_then(|o| get_str(o, "firstName").map(ToOwned::to_owned)),
            middle_name: type_obj.and_then(|o| get_str(o, "middleName").map(ToOwned::to_owned)),
            last_name: type_obj.and_then(|o| get_str(o, "lastName").map(ToOwned::to_owned)),
            address1: type_obj.and_then(|o| get_str(o, "address1").map(ToOwned::to_owned)),
            address2: type_obj.and_then(|o| get_str(o, "address2").map(ToOwned::to_owned)),
            address3: type_obj.and_then(|o| get_str(o, "address3").map(ToOwned::to_owned)),
            city: type_obj.and_then(|o| get_str(o, "city").map(ToOwned::to_owned)),
            state: type_obj.and_then(|o| get_str(o, "state").map(ToOwned::to_owned)),
            postal_code: type_obj.and_then(|o| get_str(o, "postalCode").map(ToOwned::to_owned)),
            country: type_obj.and_then(|o| get_str(o, "country").map(ToOwned::to_owned)),
            company: type_obj.and_then(|o| get_str(o, "company").map(ToOwned::to_owned)),
            email: type_obj.and_then(|o| get_str(o, "email").map(ToOwned::to_owned)),
            phone: type_obj.and_then(|o| get_str(o, "phone").map(ToOwned::to_owned)),
            ssn: type_obj.and_then(|o| get_str(o, "ssn").map(ToOwned::to_owned)),
            username: type_obj.and_then(|o| get_str(o, "username").map(ToOwned::to_owned)),
            passport_number: type_obj
                .and_then(|o| get_str(o, "passportNumber").map(ToOwned::to_owned)),
            license_number: type_obj
                .and_then(|o| get_str(o, "licenseNumber").map(ToOwned::to_owned)),
        })),
        CipherType::SshKey => VaultItemData::SshKey(SshKeyData {
            private_key: type_obj.and_then(|o| get_str(o, "privateKey").map(ToOwned::to_owned)),
            public_key: type_obj.and_then(|o| get_str(o, "publicKey").map(ToOwned::to_owned)),
            key_fingerprint: type_obj.and_then(|o| {
                get_str(o, "fingerprint")
                    .or_else(|| get_str(o, "keyFingerprint"))
                    .map(ToOwned::to_owned)
            }),
        }),
        CipherType::BankAccount => VaultItemData::BankAccount(Box::new(BankAccountData {
            bank_name: type_obj.and_then(|o| get_str(o, "bankName").map(ToOwned::to_owned)),
            name_on_account: type_obj
                .and_then(|o| get_str(o, "nameOnAccount").map(ToOwned::to_owned)),
            account_type: type_obj.and_then(|o| get_str(o, "accountType").map(ToOwned::to_owned)),
            account_number: type_obj
                .and_then(|o| get_str(o, "accountNumber").map(ToOwned::to_owned)),
            routing_number: type_obj
                .and_then(|o| get_str(o, "routingNumber").map(ToOwned::to_owned)),
            branch_number: type_obj.and_then(|o| get_str(o, "branchNumber").map(ToOwned::to_owned)),
            pin: type_obj.and_then(|o| get_str(o, "pin").map(ToOwned::to_owned)),
            swift_code: type_obj.and_then(|o| get_str(o, "swiftCode").map(ToOwned::to_owned)),
            iban: type_obj.and_then(|o| get_str(o, "iban").map(ToOwned::to_owned)),
            bank_contact_phone: type_obj
                .and_then(|o| get_str(o, "bankContactPhone").map(ToOwned::to_owned)),
        })),
        CipherType::DriversLicense => VaultItemData::DriversLicense(Box::new(DriversLicenseData {
            first_name: type_obj.and_then(|o| get_str(o, "firstName").map(ToOwned::to_owned)),
            middle_name: type_obj.and_then(|o| get_str(o, "middleName").map(ToOwned::to_owned)),
            last_name: type_obj.and_then(|o| get_str(o, "lastName").map(ToOwned::to_owned)),
            date_of_birth: type_obj.and_then(|o| get_str(o, "dateOfBirth").map(ToOwned::to_owned)),
            license_number: type_obj
                .and_then(|o| get_str(o, "licenseNumber").map(ToOwned::to_owned)),
            issuing_country: type_obj
                .and_then(|o| get_str(o, "issuingCountry").map(ToOwned::to_owned)),
            issuing_state: type_obj.and_then(|o| get_str(o, "issuingState").map(ToOwned::to_owned)),
            issue_date: type_obj.and_then(|o| get_str(o, "issueDate").map(ToOwned::to_owned)),
            expiration_date: type_obj
                .and_then(|o| get_str(o, "expirationDate").map(ToOwned::to_owned)),
            issuing_authority: type_obj
                .and_then(|o| get_str(o, "issuingAuthority").map(ToOwned::to_owned)),
            license_class: type_obj.and_then(|o| get_str(o, "licenseClass").map(ToOwned::to_owned)),
        })),
        CipherType::Passport => VaultItemData::Passport(Box::new(PassportData {
            surname: type_obj.and_then(|o| get_str(o, "surname").map(ToOwned::to_owned)),
            given_name: type_obj.and_then(|o| get_str(o, "givenName").map(ToOwned::to_owned)),
            date_of_birth: type_obj.and_then(|o| get_str(o, "dateOfBirth").map(ToOwned::to_owned)),
            sex: type_obj.and_then(|o| get_str(o, "sex").map(ToOwned::to_owned)),
            birth_place: type_obj.and_then(|o| get_str(o, "birthPlace").map(ToOwned::to_owned)),
            nationality: type_obj.and_then(|o| get_str(o, "nationality").map(ToOwned::to_owned)),
            issuing_country: type_obj
                .and_then(|o| get_str(o, "issuingCountry").map(ToOwned::to_owned)),
            passport_number: type_obj
                .and_then(|o| get_str(o, "passportNumber").map(ToOwned::to_owned)),
            passport_type: type_obj.and_then(|o| get_str(o, "passportType").map(ToOwned::to_owned)),
            national_identification_number: type_obj
                .and_then(|o| get_str(o, "nationalIdentificationNumber").map(ToOwned::to_owned)),
            issuing_authority: type_obj
                .and_then(|o| get_str(o, "issuingAuthority").map(ToOwned::to_owned)),
            issue_date: type_obj.and_then(|o| get_str(o, "issueDate").map(ToOwned::to_owned)),
            expiration_date: type_obj
                .and_then(|o| get_str(o, "expirationDate").map(ToOwned::to_owned)),
        })),
    };

    Ok((name, notes, fields, data))
}

fn set_opt_plain_field(obj: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    match value {
        Some(text) => {
            obj.insert(key.to_string(), Value::String(text.to_string()));
        }
        None => {
            obj.insert(key.to_string(), Value::Null);
        }
    }
}

fn patch_cipher_blob_content(
    content: &mut Map<String, Value>,
    item: &VaultItem,
    old_item: Option<&VaultItem>,
) {
    content.insert("name".to_string(), Value::String(item.name.clone()));
    set_opt_plain_field(content, "notes", item.notes.as_deref());

    if item.fields.is_empty() {
        content.remove("fields");
    } else {
        let old_raw_fields = content
            .get("fields")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let old_field_raw_indices: Vec<usize> = old_raw_fields
            .iter()
            .enumerate()
            .filter_map(|(i, v)| v.is_object().then_some(i))
            .collect();
        let mut used_field_indices = HashSet::new();
        let mut arr = Vec::with_capacity(item.fields.len());
        for field in &item.fields {
            let mut obj = old_item
                .and_then(|old| {
                    old.fields
                        .iter()
                        .zip(old_field_raw_indices.iter().copied())
                        .find(|(of, raw_idx)| {
                            !used_field_indices.contains(raw_idx)
                                && of.field_type == field.field_type
                                && of.name == field.name
                        })
                        .map(|(_, raw_idx)| raw_idx)
                })
                .and_then(|raw_idx| {
                    used_field_indices.insert(raw_idx);
                    old_raw_fields.get(raw_idx)
                })
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            obj.insert("type".to_string(), Value::from(field.field_type));
            set_opt_plain_field(&mut obj, "name", field.name.as_deref());
            set_opt_plain_field(&mut obj, "value", field.value.as_deref());
            match field.linked_id {
                Some(linked) => {
                    obj.insert("linkedId".to_string(), Value::from(linked));
                }
                None => {
                    obj.insert("linkedId".to_string(), Value::Null);
                }
            }
            arr.push(Value::Object(obj));
        }
        content.insert("fields".to_string(), Value::Array(arr));
    }

    let expected_tag = match &item.data {
        VaultItemData::Login(_) => "login",
        VaultItemData::SecureNote(_) => "secureNote",
        VaultItemData::Card(_) => "card",
        VaultItemData::Identity(_) => "identity",
        VaultItemData::SshKey(_) => "sshKey",
        VaultItemData::BankAccount(_) => "bankAccount",
        VaultItemData::DriversLicense(_) => "driversLicense",
        VaultItemData::Passport(_) => "passport",
    };
    let mut type_obj = content
        .get("typeData")
        .and_then(Value::as_object)
        .filter(|o| o.get("type").and_then(Value::as_str) == Some(expected_tag))
        .cloned()
        .unwrap_or_default();
    type_obj.insert("type".to_string(), Value::String(expected_tag.to_string()));

    match &item.data {
        VaultItemData::Login(login) => {
            set_opt_plain_field(&mut type_obj, "username", login.username.as_deref());
            set_opt_plain_field(&mut type_obj, "password", login.password.as_deref());
            set_opt_plain_field(&mut type_obj, "totp", login.totp.as_deref());
            if login.uris.is_empty() {
                type_obj.remove("uris");
            } else {
                let old_raw_uris = type_obj
                    .get("uris")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let old_uri_raw_indices: Vec<usize> = old_raw_uris
                    .iter()
                    .enumerate()
                    .filter_map(|(i, v)| v.is_object().then_some(i))
                    .collect();
                let old_login_uris = old_item.and_then(|old| match &old.data {
                    VaultItemData::Login(l) => Some(l.uris.as_slice()),
                    _ => None,
                });
                let mut used_uri_indices = HashSet::new();
                let mut uri_arr = Vec::with_capacity(login.uris.len());
                for u in &login.uris {
                    let mut uo = old_login_uris
                        .and_then(|olds| {
                            olds.iter()
                                .zip(old_uri_raw_indices.iter().copied())
                                .find(|(ou, raw_idx)| {
                                    !used_uri_indices.contains(raw_idx) && ou.uri == u.uri
                                })
                                .map(|(_, raw_idx)| raw_idx)
                        })
                        .and_then(|raw_idx| {
                            used_uri_indices.insert(raw_idx);
                            old_raw_uris.get(raw_idx)
                        })
                        .and_then(Value::as_object)
                        .cloned()
                        .unwrap_or_default();
                    uo.insert("uri".to_string(), Value::String(u.uri.clone()));
                    match u.match_type {
                        Some(mt) => {
                            uo.insert("match".to_string(), Value::from(mt.to_code()));
                        }
                        None => {
                            uo.insert("match".to_string(), Value::Null);
                        }
                    }
                    uri_arr.push(Value::Object(uo));
                }
                type_obj.insert("uris".to_string(), Value::Array(uri_arr));
            }
            if login.fido2_credentials.is_empty() {
                type_obj.remove("fido2Credentials");
            } else {
                let old_raw_creds = type_obj
                    .get("fido2Credentials")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let mut cred_arr = Vec::with_capacity(login.fido2_credentials.len());
                for cred in &login.fido2_credentials {
                    let mut co = old_raw_creds
                        .iter()
                        .filter_map(Value::as_object)
                        .find(|o| {
                            o.get("credentialId").and_then(Value::as_str)
                                == Some(cred.credential_id.as_str())
                        })
                        .cloned()
                        .unwrap_or_default();
                    co.insert(
                        "credentialId".to_string(),
                        Value::String(cred.credential_id.clone()),
                    );
                    co.insert("keyType".to_string(), Value::String(cred.key_type.clone()));
                    co.insert(
                        "keyAlgorithm".to_string(),
                        Value::String(cred.key_algorithm.clone()),
                    );
                    co.insert(
                        "keyCurve".to_string(),
                        Value::String(cred.key_curve.clone()),
                    );
                    co.insert(
                        "keyValue".to_string(),
                        Value::String(cred.key_value.clone()),
                    );
                    co.insert("rpId".to_string(), Value::String(cred.rp_id.clone()));
                    set_opt_plain_field(&mut co, "rpName", cred.rp_name.as_deref());
                    set_opt_plain_field(
                        &mut co,
                        "userHandle",
                        (!cred.user_handle.is_empty()).then_some(cred.user_handle.as_str()),
                    );
                    set_opt_plain_field(&mut co, "userName", cred.user_name.as_deref());
                    set_opt_plain_field(
                        &mut co,
                        "userDisplayName",
                        cred.user_display_name.as_deref(),
                    );
                    co.insert("counter".to_string(), Value::from(u64::from(cred.counter)));
                    co.insert("discoverable".to_string(), Value::Bool(cred.discoverable));
                    let creation_date = if cred.creation_date.is_empty() {
                        Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
                    } else {
                        cred.creation_date.clone()
                    };
                    co.insert("creationDate".to_string(), Value::String(creation_date));
                    cred_arr.push(Value::Object(co));
                }
                type_obj.insert("fido2Credentials".to_string(), Value::Array(cred_arr));
            }
        }
        VaultItemData::SecureNote(note) => {
            type_obj.insert("secureNoteType".to_string(), Value::from(note.note_type));
        }
        VaultItemData::Card(card) => {
            set_opt_plain_field(
                &mut type_obj,
                "cardholderName",
                card.cardholder_name.as_deref(),
            );
            set_opt_plain_field(&mut type_obj, "brand", card.brand.as_deref());
            set_opt_plain_field(&mut type_obj, "number", card.number.as_deref());
            set_opt_plain_field(&mut type_obj, "expMonth", card.exp_month.as_deref());
            set_opt_plain_field(&mut type_obj, "expYear", card.exp_year.as_deref());
            set_opt_plain_field(&mut type_obj, "code", card.code.as_deref());
        }
        VaultItemData::Identity(id) => {
            set_opt_plain_field(&mut type_obj, "title", id.title.as_deref());
            set_opt_plain_field(&mut type_obj, "firstName", id.first_name.as_deref());
            set_opt_plain_field(&mut type_obj, "middleName", id.middle_name.as_deref());
            set_opt_plain_field(&mut type_obj, "lastName", id.last_name.as_deref());
            set_opt_plain_field(&mut type_obj, "address1", id.address1.as_deref());
            set_opt_plain_field(&mut type_obj, "address2", id.address2.as_deref());
            set_opt_plain_field(&mut type_obj, "address3", id.address3.as_deref());
            set_opt_plain_field(&mut type_obj, "city", id.city.as_deref());
            set_opt_plain_field(&mut type_obj, "state", id.state.as_deref());
            set_opt_plain_field(&mut type_obj, "postalCode", id.postal_code.as_deref());
            set_opt_plain_field(&mut type_obj, "country", id.country.as_deref());
            set_opt_plain_field(&mut type_obj, "company", id.company.as_deref());
            set_opt_plain_field(&mut type_obj, "email", id.email.as_deref());
            set_opt_plain_field(&mut type_obj, "phone", id.phone.as_deref());
            set_opt_plain_field(&mut type_obj, "ssn", id.ssn.as_deref());
            set_opt_plain_field(&mut type_obj, "username", id.username.as_deref());
            set_opt_plain_field(
                &mut type_obj,
                "passportNumber",
                id.passport_number.as_deref(),
            );
            set_opt_plain_field(&mut type_obj, "licenseNumber", id.license_number.as_deref());
        }
        VaultItemData::SshKey(ssh) => {
            type_obj.insert(
                "privateKey".to_string(),
                Value::String(ssh.private_key.clone().unwrap_or_default()),
            );
            type_obj.insert(
                "publicKey".to_string(),
                Value::String(ssh.public_key.clone().unwrap_or_default()),
            );
            type_obj.insert(
                "fingerprint".to_string(),
                Value::String(ssh.key_fingerprint.clone().unwrap_or_default()),
            );
        }
        VaultItemData::BankAccount(bank) => {
            set_opt_plain_field(&mut type_obj, "bankName", bank.bank_name.as_deref());
            set_opt_plain_field(
                &mut type_obj,
                "nameOnAccount",
                bank.name_on_account.as_deref(),
            );
            set_opt_plain_field(&mut type_obj, "accountType", bank.account_type.as_deref());
            set_opt_plain_field(
                &mut type_obj,
                "accountNumber",
                bank.account_number.as_deref(),
            );
            set_opt_plain_field(
                &mut type_obj,
                "routingNumber",
                bank.routing_number.as_deref(),
            );
            set_opt_plain_field(&mut type_obj, "branchNumber", bank.branch_number.as_deref());
            set_opt_plain_field(&mut type_obj, "pin", bank.pin.as_deref());
            set_opt_plain_field(&mut type_obj, "swiftCode", bank.swift_code.as_deref());
            set_opt_plain_field(&mut type_obj, "iban", bank.iban.as_deref());
            set_opt_plain_field(
                &mut type_obj,
                "bankContactPhone",
                bank.bank_contact_phone.as_deref(),
            );
        }
        VaultItemData::DriversLicense(dl) => {
            set_opt_plain_field(&mut type_obj, "firstName", dl.first_name.as_deref());
            set_opt_plain_field(&mut type_obj, "middleName", dl.middle_name.as_deref());
            set_opt_plain_field(&mut type_obj, "lastName", dl.last_name.as_deref());
            set_opt_plain_field(&mut type_obj, "dateOfBirth", dl.date_of_birth.as_deref());
            set_opt_plain_field(&mut type_obj, "licenseNumber", dl.license_number.as_deref());
            set_opt_plain_field(
                &mut type_obj,
                "issuingCountry",
                dl.issuing_country.as_deref(),
            );
            set_opt_plain_field(&mut type_obj, "issuingState", dl.issuing_state.as_deref());
            set_opt_plain_field(&mut type_obj, "issueDate", dl.issue_date.as_deref());
            set_opt_plain_field(
                &mut type_obj,
                "expirationDate",
                dl.expiration_date.as_deref(),
            );
            set_opt_plain_field(
                &mut type_obj,
                "issuingAuthority",
                dl.issuing_authority.as_deref(),
            );
            set_opt_plain_field(&mut type_obj, "licenseClass", dl.license_class.as_deref());
        }
        VaultItemData::Passport(passport) => {
            set_opt_plain_field(&mut type_obj, "surname", passport.surname.as_deref());
            set_opt_plain_field(&mut type_obj, "givenName", passport.given_name.as_deref());
            set_opt_plain_field(
                &mut type_obj,
                "dateOfBirth",
                passport.date_of_birth.as_deref(),
            );
            set_opt_plain_field(&mut type_obj, "sex", passport.sex.as_deref());
            set_opt_plain_field(&mut type_obj, "birthPlace", passport.birth_place.as_deref());
            set_opt_plain_field(
                &mut type_obj,
                "nationality",
                passport.nationality.as_deref(),
            );
            set_opt_plain_field(
                &mut type_obj,
                "issuingCountry",
                passport.issuing_country.as_deref(),
            );
            set_opt_plain_field(
                &mut type_obj,
                "passportNumber",
                passport.passport_number.as_deref(),
            );
            set_opt_plain_field(
                &mut type_obj,
                "passportType",
                passport.passport_type.as_deref(),
            );
            set_opt_plain_field(
                &mut type_obj,
                "nationalIdentificationNumber",
                passport.national_identification_number.as_deref(),
            );
            set_opt_plain_field(
                &mut type_obj,
                "issuingAuthority",
                passport.issuing_authority.as_deref(),
            );
            set_opt_plain_field(&mut type_obj, "issueDate", passport.issue_date.as_deref());
            set_opt_plain_field(
                &mut type_obj,
                "expirationDate",
                passport.expiration_date.as_deref(),
            );
        }
    }

    content.insert("typeData".to_string(), Value::Object(type_obj));
}
