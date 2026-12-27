use bytes::Bytes;
use fw_crypto::{
    classify_symmetric_key, DecryptContext, EncryptContext, EncryptedBlob, SignatureStatus,
};
use zeroize::Zeroizing;

use super::guards::{
    build_signed_blob, check_collections_writable, dup_container_key, existing_signatures_map,
    find_attachment_index_by_id, require_online_ref, resolve_container, resolve_verifying_key,
    unwrap_cipher_key,
};
use crate::error::CoreError;
use crate::models::VaultItem;
use crate::session::{api_call_with_refresh, VaultCore};

impl VaultCore {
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

            let keys = session.key_context();
            let (container_key, _) = resolve_container(&keys, existing.organization_id.as_deref())?;
            let verifying_key = resolve_verifying_key(&keys, existing.organization_id.as_deref());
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
            let encrypted_bytes =
                Bytes::from(crypto.encrypt_attachment_auto(plaintext_bytes, &att_ctx)?);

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
        let decrypted = self.commit_saved_cipher(&account_id, cipher_id, saved)?;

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

        let (encrypted_bytes, was_cached) =
            match cached {
                Some(bytes) => (bytes, true),
                None => {
                    let fetched = api_call_with_refresh!(self, |token| self
                        .api
                        .download_attachment(token, cipher_id, attachment_id))?;
                    (fetched, false)
                }
            };

        let plaintext = {
            let session = self.require_unlocked()?;
            let existing = session.items.get(cipher_id).ok_or(CoreError::NotFound)?;
            let raw = session
                .raw_ciphers
                .get(cipher_id)
                .ok_or(CoreError::NotFound)?;
            let keys = session.key_context();
            let (container_key, _) = resolve_container(&keys, existing.organization_id.as_deref())?;
            let verifying_key = resolve_verifying_key(&keys, existing.organization_id.as_deref());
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
                        build_signed_blob(enc_key, &format!("attachments.{idx}.key"), sig_meta)
                    }
                    None => EncryptedBlob(enc_key.clone()),
                };
                let (att_key, sig_status) = self.crypto.unwrap_cipher_key(&key_blob, &dec_ctx)?;
                if matches!(sig_status, SignatureStatus::Invalid(_)) {
                    return Err(CoreError::SignatureInvalid);
                }
                let key_profile = classify_symmetric_key(att_key.as_bytes());
                (Some(att_key), key_profile)
            } else {
                (cipher_key, att_profile)
            };

            let att_dec_ctx = DecryptContext {
                container_key,
                cipher_key: att_key.as_ref(),
                verifying_key,
                require_signature_if_present: false,
            };
            self.crypto.decrypt_attachment_auto(
                &encrypted_bytes,
                &resolved_profile,
                &att_dec_ctx,
            )?
        };

        if !was_cached {
            self.store.put_encrypted_attachment(
                &account_id,
                cipher_id,
                attachment_id,
                &encrypted_bytes,
            )?;
        }
        Ok(plaintext)
    }
}
