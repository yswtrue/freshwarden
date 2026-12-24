use std::collections::HashSet;

use chrono::{SecondsFormat, Utc};
use fw_api::RawCipherJson;
use fw_crypto::{
    detect_profile, CipherKey, ContainerKey, CryptoEngine, CryptoError, DecryptContext,
    EncryptContext, EncryptedBlob, EncryptionProfile, SignatureStatus, SigningKeyHandle, UserKey,
    VerifyingKeyHandle,
};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::error::{map_write_api_error, CoreError};
use crate::models::{
    AttachmentMeta, CardData, CipherType, CollectionSummary, CustomField, Fido2Credential,
    FolderItem, IdentityData, LoginData, LoginUri, NewVaultItem, OrganizationSummary,
    SecureNoteData, SshKeyData, UriMatchType, VaultItem, VaultItemData,
};
use crate::session::{UnlockedSession, VaultCore};

const FW_SIGNATURES_KEY: &str = "fwSignatures";

impl VaultCore {
    /// Creates a new vault item on the server, persists its ciphertext mirror, and caches it.
    pub async fn create_item(&mut self, item: NewVaultItem) -> Result<VaultItem, CoreError> {
        let (account_id, token, body) = {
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

            (
                session.account_id.clone(),
                session
                    .access_token
                    .as_ref()
                    .ok_or(CoreError::NetworkRequired)?
                    .clone(),
                raw,
            )
        };

        let saved = self
            .api
            .create_cipher(token.as_str(), &body)
            .await
            .map_err(map_write_api_error)?;
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        let saved_id = saved
            .id
            .clone()
            .ok_or_else(|| CoreError::InvalidInput("server response missing cipher id".into()))?;
        let raw_json = serde_json::to_string(&saved)
            .map_err(|err| CoreError::InvalidInput(format!("failed to serialize cipher: {err}")))?;
        self.store
            .upsert_raw_cipher(&account_id, &saved_id, &raw_json)?;

        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        let decrypted = decrypt_cipher(self.crypto.as_ref(), session, &saved)?;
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
        let (account_id, token, body) = {
            if self.check_idle_timeout() {
                return Err(CoreError::Locked);
            }
            let crypto = self.crypto.as_ref();
            let session = require_online_ref(self.session.as_ref())?;
            let existing = session.items.get(id).ok_or(CoreError::NotFound)?;
            let original_raw = session.raw_ciphers.get(id).ok_or(CoreError::NotFound)?;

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

            let mut out = original_raw.clone();
            // Official Bitwarden servers return a serialized `data`/`Data` snapshot string and
            // prefer it over top-level fields on PUT; strip the stale snapshot so updates apply.
            out.extra.remove("data");
            out.extra.remove("Data");
            out.id = Some(id.to_string());
            out.organization_id = existing.organization_id.clone();
            out.folder_id = patch.folder_id.clone();
            out.favorite = patch.favorite;
            out.reprompt = Some(patch.reprompt);
            out.collection_ids = patch.collection_ids.clone();
            out.revision_date = existing.revision_date.clone();
            out.cipher_type = patch.data.cipher_type().as_u8();

            if original_raw.cipher_type != out.cipher_type {
                for type_key in ["login", "card", "identity", "secureNote", "sshKey"] {
                    out.extra.remove(type_key);
                }
            }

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
            encode_item_into_raw(
                crypto,
                &patch,
                Some(existing),
                &field_ctx,
                &mut out,
                &mut sigs,
            )?;
            apply_signatures_map(&mut out, sigs);

            (
                session.account_id.clone(),
                session
                    .access_token
                    .as_ref()
                    .ok_or(CoreError::NetworkRequired)?
                    .clone(),
                out,
            )
        };

        let saved = self
            .api
            .update_cipher(token.as_str(), id, &body)
            .await
            .map_err(map_write_api_error)?;
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        let raw_json = serde_json::to_string(&saved)
            .map_err(|err| CoreError::InvalidInput(format!("failed to serialize cipher: {err}")))?;
        self.store.upsert_raw_cipher(&account_id, id, &raw_json)?;

        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        let decrypted = decrypt_cipher(self.crypto.as_ref(), session, &saved)?;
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
        let (account_id, token, body) = {
            if self.check_idle_timeout() {
                return Err(CoreError::Locked);
            }
            let crypto = self.crypto.as_ref();
            let session = require_online_ref(self.session.as_ref())?;
            let existing = session.items.get(id).ok_or(CoreError::NotFound)?;
            let original_raw = session.raw_ciphers.get(id).ok_or(CoreError::NotFound)?;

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

            let new_cipher_key = crypto.generate_cipher_key(&org_profile)?;
            let mut out = original_raw.clone();
            out.extra.remove("data");
            out.extra.remove("Data");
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
            encode_item_into_raw(
                crypto,
                existing,
                Some(existing),
                &field_ctx,
                &mut out,
                &mut sigs,
            )?;
            // Re-encrypt attachment metadata filenames/keys matched by attachment ID (not index).
            if !existing.attachments.is_empty() {
                let old_container =
                    resolve_container(session, existing.organization_id.as_deref())?.0;
                let old_vk = resolve_verifying_key(session, existing.organization_id.as_deref());
                let (old_ck, _) = unwrap_cipher_key(crypto, original_raw, &old_container, old_vk)?;
                let old_sigs = existing_signatures_map(original_raw);
                let old_dec_ctx = DecryptContext {
                    container_key: old_container,
                    cipher_key: old_ck.as_ref(),
                    verifying_key: old_vk,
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

            (
                session.account_id.clone(),
                session
                    .access_token
                    .as_ref()
                    .ok_or(CoreError::NetworkRequired)?
                    .clone(),
                out,
            )
        };

        let saved = self
            .api
            .update_cipher(token.as_str(), id, &body)
            .await
            .map_err(map_write_api_error)?;
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        let raw_json = serde_json::to_string(&saved)
            .map_err(|err| CoreError::InvalidInput(format!("failed to serialize cipher: {err}")))?;
        self.store.upsert_raw_cipher(&account_id, id, &raw_json)?;

        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        let decrypted = decrypt_cipher(self.crypto.as_ref(), session, &saved)?;
        session.raw_ciphers.insert(id.to_string(), saved);
        session.items.insert(id.to_string(), decrypted.clone());
        self.lock_policy.touch(self.clock.as_ref());
        Ok(decrypted)
    }

    /// Moves a cipher to trash on the server and mirrors its `deletedDate` locally.
    pub async fn trash_item(&mut self, id: &str) -> Result<(), CoreError> {
        let (account_id, token) = {
            let session = self.require_online_session()?;
            let existing = session.items.get(id).ok_or(CoreError::NotFound)?;
            check_collections_writable(
                session,
                existing.organization_id.as_deref(),
                &existing.collection_ids,
            )?;
            (
                session.account_id.clone(),
                session
                    .access_token
                    .as_ref()
                    .ok_or(CoreError::NetworkRequired)?
                    .clone(),
            )
        };

        self.api
            .soft_delete_cipher(token.as_str(), id)
            .await
            .map_err(map_write_api_error)?;
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }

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
        let (account_id, token) = {
            let session = self.require_online_session()?;
            let existing = session.items.get(id).ok_or(CoreError::NotFound)?;
            check_collections_writable(
                session,
                existing.organization_id.as_deref(),
                &existing.collection_ids,
            )?;
            (
                session.account_id.clone(),
                session
                    .access_token
                    .as_ref()
                    .ok_or(CoreError::NetworkRequired)?
                    .clone(),
            )
        };

        let saved = self
            .api
            .restore_cipher(token.as_str(), id)
            .await
            .map_err(map_write_api_error)?;
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        let raw_json = serde_json::to_string(&saved)
            .map_err(|err| CoreError::InvalidInput(format!("failed to serialize cipher: {err}")))?;
        self.store.upsert_raw_cipher(&account_id, id, &raw_json)?;

        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        let decrypted = decrypt_cipher(self.crypto.as_ref(), session, &saved)?;
        session.raw_ciphers.insert(id.to_string(), saved);
        session.items.insert(id.to_string(), decrypted.clone());
        self.lock_policy.touch(self.clock.as_ref());
        Ok(decrypted)
    }

    /// Permanently deletes a cipher on the server and removes it from the local mirror.
    pub async fn delete_item(&mut self, id: &str) -> Result<(), CoreError> {
        let (account_id, token) = {
            let session = self.require_online_session()?;
            let existing = session.items.get(id).ok_or(CoreError::NotFound)?;
            check_collections_writable(
                session,
                existing.organization_id.as_deref(),
                &existing.collection_ids,
            )?;
            (
                session.account_id.clone(),
                session
                    .access_token
                    .as_ref()
                    .ok_or(CoreError::NetworkRequired)?
                    .clone(),
            )
        };

        self.api
            .delete_cipher_permanent(token.as_str(), id)
            .await
            .map_err(map_write_api_error)?;
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        self.store.delete_raw_cipher(&account_id, id)?;

        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        session.raw_ciphers.remove(id);
        session.items.remove(id);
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
        let (account_id, token, file_name_enc, key_enc, encrypted_bytes, prev_ids) = {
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
                session
                    .access_token
                    .as_ref()
                    .ok_or(CoreError::NetworkRequired)?
                    .clone(),
                file_name_enc,
                key_enc,
                encrypted_bytes,
                prev_ids,
            )
        };

        let saved = self
            .api
            .upload_attachment(
                token.as_str(),
                cipher_id,
                &file_name_enc,
                &key_enc,
                encrypted_bytes.clone(),
            )
            .await
            .map_err(map_write_api_error)?;
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        let raw_json = serde_json::to_string(&saved)
            .map_err(|err| CoreError::InvalidInput(format!("failed to serialize cipher: {err}")))?;
        self.store
            .upsert_raw_cipher(&account_id, cipher_id, &raw_json)?;

        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        let decrypted = decrypt_cipher(self.crypto.as_ref(), session, &saved)?;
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
        let (account_id, att_profile, enc_att_key, cached, token_opt) = {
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
                session
                    .online
                    .then(|| session.access_token.clone())
                    .flatten(),
            )
        };

        let encrypted_bytes = match cached {
            Some(bytes) => bytes,
            None => {
                let token = token_opt.ok_or(CoreError::NetworkRequired)?;
                let fetched = self
                    .api
                    .download_attachment(token.as_str(), cipher_id, attachment_id)
                    .await
                    .map_err(map_write_api_error)?;
                if self.check_idle_timeout() {
                    return Err(CoreError::Locked);
                }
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
        let att_key = if let Some(ref enc_key) = enc_att_key {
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
            Some(CipherKey::new(dec_key.plaintext.to_vec()))
        } else {
            cipher_key
        };

        let att_dec_ctx = DecryptContext {
            container_key,
            cipher_key: att_key.as_ref(),
            verifying_key,
            require_signature_if_present: false,
        };
        let plaintext =
            self.crypto
                .decrypt_attachment_auto(&encrypted_bytes, &att_profile, &att_dec_ctx)?;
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
        let (account_id, token, name_enc) = {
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
            (
                session.account_id.clone(),
                session
                    .access_token
                    .as_ref()
                    .ok_or(CoreError::NetworkRequired)?
                    .clone(),
                name_enc,
            )
        };

        let saved = self
            .api
            .create_folder(token.as_str(), &name_enc)
            .await
            .map_err(map_write_api_error)?;
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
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
        let (account_id, token, name_enc) = {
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
            (
                session.account_id.clone(),
                session
                    .access_token
                    .as_ref()
                    .ok_or(CoreError::NetworkRequired)?
                    .clone(),
                name_enc,
            )
        };

        let saved = self
            .api
            .update_folder(token.as_str(), id, &name_enc)
            .await
            .map_err(map_write_api_error)?;
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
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
        let (account_id, token) = {
            if self.check_idle_timeout() {
                return Err(CoreError::Locked);
            }
            let session = require_online_ref(self.session.as_ref())?;
            if !session.folders.contains_key(id) {
                return Err(CoreError::NotFound);
            }
            (
                session.account_id.clone(),
                session
                    .access_token
                    .as_ref()
                    .ok_or(CoreError::NetworkRequired)?
                    .clone(),
            )
        };

        self.api
            .delete_folder(token.as_str(), id)
            .await
            .map_err(map_write_api_error)?;
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        self.store.delete_raw_folder(&account_id, id)?;
        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        session.folders.remove(id);
        for item in session.items.values_mut() {
            if item.folder_id.as_deref() == Some(id) {
                item.folder_id = None;
            }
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
    let mut detected_profile = raw
        .key
        .as_deref()
        .or(raw.name.as_deref())
        .map(detect_profile)
        .unwrap_or(container_profile);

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
                if let Some(ref enc_key) = key {
                    let key_blob =
                        build_signed_blob(enc_key, &format!("attachments.{idx}.key"), &sig_meta);
                    let dec_key = crypto.decrypt_auto(&key_blob, &dec_ctx)?;
                    merge_profile(&mut detected_profile, dec_key.profile);
                    merge_signature_status(&mut agg_sig, dec_key.signature);
                }
                let size = obj
                    .get("size")
                    .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse::<u64>().ok()));
                let profile = key
                    .as_deref()
                    .map(detect_profile)
                    .unwrap_or_else(|| detected_profile.clone());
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
                        let credential_id =
                            get_str(co, "credentialId").unwrap_or_default().to_string();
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
                        fido2_credentials.push(Fido2Credential {
                            credential_id,
                            key_type: get_str(co, "keyType").unwrap_or("public-key").to_string(),
                            key_algorithm: get_str(co, "keyAlgorithm")
                                .unwrap_or("ECDSA")
                                .to_string(),
                            key_curve: get_str(co, "keyCurve").unwrap_or("P-256").to_string(),
                            key_value,
                            rp_id: get_str(co, "rpId").unwrap_or_default().to_string(),
                            rp_name: get_str(co, "rpName").map(ToOwned::to_owned),
                            user_handle: get_str(co, "userHandle").unwrap_or_default().to_string(),
                            user_name,
                            user_display_name,
                            counter: co.get("counter").and_then(Value::as_u64).unwrap_or(0) as u32,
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
                    let enc_kv = encrypt_wire_field(
                        crypto,
                        cred.key_value.as_bytes(),
                        ctx,
                        &format!("login.fido2Credentials.{idx}.keyValue"),
                        sigs,
                    )?;
                    co.insert("keyValue".to_string(), Value::String(enc_kv));
                    co.insert("rpId".to_string(), Value::String(cred.rp_id.clone()));
                    if let Some(ref rn) = cred.rp_name {
                        co.insert("rpName".to_string(), Value::String(rn.clone()));
                    }
                    co.insert(
                        "userHandle".to_string(),
                        Value::String(cred.user_handle.clone()),
                    );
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
                    co.insert("counter".to_string(), Value::from(cred.counter));
                    co.insert("discoverable".to_string(), Value::from(cred.discoverable));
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
    let dec = crypto.decrypt_auto(
        &blob,
        &DecryptContext {
            container_key: dup_container_key(container_key),
            cipher_key: None,
            verifying_key,
            require_signature_if_present: false,
        },
    )?;
    Ok((Some(CipherKey::new(dec.plaintext.to_vec())), dec.signature))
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

pub(crate) fn check_collections_writable(
    session: &UnlockedSession,
    org_id: Option<&str>,
    collection_ids: &[String],
) -> Result<(), CoreError> {
    if org_id.is_none() {
        return Ok(());
    }
    for col_id in collection_ids {
        match session.collections.get(col_id) {
            Some(c) if !c.read_only => {}
            _ => return Err(CoreError::ReadOnlyCollection),
        }
    }
    Ok(())
}

fn preserved_non_field_signatures(raw: &RawCipherJson) -> Map<String, Value> {
    let mut kept = Map::new();
    for (k, v) in existing_signatures_map(raw) {
        if k == "key" || k.starts_with("attachments.") {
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
