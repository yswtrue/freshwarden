use chrono::{SecondsFormat, Utc};
use fw_api::RawCipherJson;
use fw_crypto::{CryptoError, DecryptContext, EncryptContext, EncryptionProfile, SignatureStatus};
use fw_storage::AccountId;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::cipher_codec::{
    decrypt_cipher, encode_item_into_raw, encrypt_wire_field, patch_cipher_blob_content,
};
use super::guards::{
    apply_signatures_map, check_collections_writable, check_item_writable_for_update,
    clear_legacy_cipher_fields, dup_container_key, preserved_non_field_signatures,
    raw_cipher_blob_str, require_online_ref, resolve_container, resolve_signing_key,
    resolve_verifying_key, unwrap_cipher_key,
};
use crate::error::CoreError;
use crate::models::{NewVaultItem, VaultItem};
use crate::session::{api_call_with_refresh, VaultCore};

impl VaultCore {
    pub(super) fn commit_saved_cipher(
        &mut self,
        account_id: &AccountId,
        id: &str,
        saved: RawCipherJson,
    ) -> Result<VaultItem, CoreError> {
        let decrypted = {
            let session = self.session.as_ref().ok_or(CoreError::Locked)?;
            let keys = session.key_context();
            decrypt_cipher(self.crypto.as_ref(), &keys, &saved)?
        };
        let raw_json = serde_json::to_string(&saved)
            .map_err(|err| CoreError::InvalidInput(format!("failed to serialize cipher: {err}")))?;
        self.store.upsert_raw_cipher(account_id, id, &raw_json)?;

        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        session.raw_ciphers.insert(id.to_string(), saved);
        session.items.insert(id.to_string(), decrypted.clone());
        self.lock_policy.touch(self.clock.as_ref());
        Ok(decrypted)
    }

    /// Creates a new vault item on the server, persists its ciphertext mirror, and caches it.
    pub async fn create_item(&mut self, item: NewVaultItem) -> Result<VaultItem, CoreError> {
        let (account_id, body) = {
            if self.check_idle_timeout() {
                return Err(CoreError::Locked);
            }
            let crypto = self.crypto.as_ref();
            let session = require_online_ref(self.session.as_ref())?;
            if item.organization_id.is_none() && !item.collection_ids.is_empty() {
                return Err(CoreError::InvalidInput(
                    "personal items cannot belong to organization collections".into(),
                ));
            }
            check_collections_writable(
                session,
                item.organization_id.as_deref(),
                &item.collection_ids,
            )?;

            let keys = session.key_context();
            let (container_key, container_profile) =
                resolve_container(&keys, item.organization_id.as_deref())?;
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

        let saved = if body.organization_id.is_some() {
            let cols = body.collection_ids.clone();
            api_call_with_refresh!(self, |token| self
                .api
                .create_org_cipher(token, &body, &cols))?
        } else {
            api_call_with_refresh!(self, |token| self.api.create_cipher(token, &body))?
        };
        let saved_id = saved
            .id
            .clone()
            .ok_or_else(|| CoreError::InvalidInput("server response missing cipher id".into()))?;
        self.commit_saved_cipher(&account_id, &saved_id, saved)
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
            check_item_writable_for_update(session, id)?;

            let existing = session.items.get(id).ok_or(CoreError::NotFound)?;
            let original_raw = session.raw_ciphers.get(id).ok_or(CoreError::NotFound)?;

            if patch.organization_id.is_some() && patch.organization_id != existing.organization_id
            {
                return Err(CoreError::InvalidInput(
                    "cannot change item organization via update_item; use move_item_to_org".into(),
                ));
            }
            if existing.organization_id.is_none() && !patch.collection_ids.is_empty() {
                return Err(CoreError::InvalidInput(
                    "personal items cannot belong to organization collections".into(),
                ));
            }

            check_collections_writable(
                session,
                existing.organization_id.as_deref(),
                &patch.collection_ids,
            )?;

            let keys = session.key_context();
            let (container_key, _) = resolve_container(&keys, existing.organization_id.as_deref())?;
            let target_profile = existing.profile.clone();
            let verifying_key = resolve_verifying_key(&keys, existing.organization_id.as_deref());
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
                let blob_ctx = EncryptContext {
                    container_profile: field_ctx.container_profile.clone(),
                    container_key: dup_container_key(&field_ctx.container_key),
                    existing_item_profile: field_ctx.existing_item_profile.clone(),
                    cipher_key: field_ctx.cipher_key,
                    signing_key: None,
                    allow_explicit_org_v1_downgrade: field_ctx.allow_explicit_org_v1_downgrade,
                };
                let sealed = crypto.seal_cipher_blob(encoded.as_slice(), &blob_ctx)?;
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
        self.commit_saved_cipher(&account_id, id, saved)
    }

    /// Moves a cipher to trash on the server and mirrors its `deletedDate` locally.
    pub async fn trash_item(&mut self, id: &str) -> Result<(), CoreError> {
        let account_id = {
            let session = self.require_online_session()?;
            let existing = session.items.get(id).ok_or(CoreError::NotFound)?;
            if matches!(existing.signature, SignatureStatus::Invalid(_)) {
                return Err(CoreError::SignatureInvalid);
            }
            check_collections_writable(
                session,
                existing.organization_id.as_deref(),
                &existing.collection_ids,
            )?;
            session.account_id.clone()
        };

        api_call_with_refresh!(self, |token| self.api.soft_delete_cipher(token, id))?;

        let deleted_at = chrono::DateTime::from_timestamp_millis(self.clock.wall_now_ms())
            .unwrap_or_else(Utc::now)
            .to_rfc3339_opts(SecondsFormat::Millis, true);
        let serialized_update = {
            let session = self.session.as_ref().ok_or(CoreError::Locked)?;
            if let Some(raw) = session.raw_ciphers.get(id) {
                let mut cloned = raw.clone();
                cloned.deleted_date = Some(deleted_at.clone());
                let raw_json = serde_json::to_string(&cloned).map_err(|err| {
                    CoreError::InvalidInput(format!("failed to serialize cipher: {err}"))
                })?;
                Some(raw_json)
            } else {
                None
            }
        };
        if let Some(raw_json) = serialized_update {
            self.store.upsert_raw_cipher(&account_id, id, &raw_json)?;
        }
        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        if let Some(raw) = session.raw_ciphers.get_mut(id) {
            raw.deleted_date = Some(deleted_at.clone());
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
            if matches!(existing.signature, SignatureStatus::Invalid(_)) {
                return Err(CoreError::SignatureInvalid);
            }
            check_collections_writable(
                session,
                existing.organization_id.as_deref(),
                &existing.collection_ids,
            )?;
            session.account_id.clone()
        };

        let saved = api_call_with_refresh!(self, |token| self.api.restore_cipher(token, id))?;
        self.commit_saved_cipher(&account_id, id, saved)
    }

    /// Permanently deletes a cipher on the server and removes it from the local mirror.
    pub async fn delete_item(&mut self, id: &str) -> Result<(), CoreError> {
        let account_id = {
            let session = self.require_online_session()?;
            let existing = session.items.get(id).ok_or(CoreError::NotFound)?;
            if matches!(existing.signature, SignatureStatus::Invalid(_)) {
                return Err(CoreError::SignatureInvalid);
            }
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
}
