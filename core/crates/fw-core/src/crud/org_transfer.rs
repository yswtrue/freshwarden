use fw_crypto::{
    classify_symmetric_key, ContainerKey, CryptoError, DecryptContext, EncryptContext,
    EncryptionProfile, SignatureStatus,
};
use serde_json::{Map, Value};

use super::cipher_codec::{encode_item_into_raw, encrypt_wire_field};
use super::guards::{
    apply_signatures_map, build_signed_blob, check_collections_writable,
    clear_legacy_cipher_fields, dup_container_key, existing_signatures_map, has_partial_data,
    raw_cipher_blob_str, require_online_ref, resolve_container, resolve_signing_key,
    resolve_verifying_key, unwrap_cipher_key,
};
use crate::error::CoreError;
use crate::models::VaultItem;
use crate::session::{api_call_with_refresh, decrypt_strict, VaultCore};

impl VaultCore {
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
            let keys = session.key_context();
            let old_key_state = if need_old_decrypt {
                let old_container =
                    resolve_container(&keys, existing.organization_id.as_deref())?.0;
                let old_vk = resolve_verifying_key(&keys, existing.organization_id.as_deref());
                let (old_ck, _) = unwrap_cipher_key(crypto, original_raw, &old_container, old_vk)?;
                Some((old_container, old_vk, old_ck))
            } else {
                None
            };
            let old_sigs = existing_signatures_map(original_raw);
            if let Some(blob_str) = orig_blob_str {
                let (old_container, old_vk, old_ck) = old_key_state
                    .as_ref()
                    .ok_or(CoreError::Crypto(CryptoError::InvalidKey))?;
                let old_dec_ctx = DecryptContext {
                    container_key: dup_container_key(old_container),
                    cipher_key: old_ck.as_ref(),
                    verifying_key: *old_vk,
                    require_signature_if_present: false,
                };
                let unsealed = crypto.unseal_cipher_blob(&blob_str, &old_dec_ctx)?;
                let blob_ctx = EncryptContext {
                    container_profile: field_ctx.container_profile.clone(),
                    container_key: dup_container_key(&field_ctx.container_key),
                    existing_item_profile: field_ctx.existing_item_profile.clone(),
                    cipher_key: field_ctx.cipher_key,
                    signing_key: None,
                    allow_explicit_org_v1_downgrade: field_ctx.allow_explicit_org_v1_downgrade,
                };
                let sealed = crypto.seal_cipher_blob(unsealed.as_slice(), &blob_ctx)?;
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
                            .ok_or(CoreError::Crypto(CryptoError::InvalidKey))?;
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
                                    let blob = build_signed_blob(raw_pw, &field_path, old_sigs);
                                    let dec_pw = decrypt_strict(crypto, &blob, &old_dec_ctx)?;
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
                    .ok_or(CoreError::Crypto(CryptoError::InvalidKey))?;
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
                                old_sigs,
                            );
                            let (att_key, sig_status) =
                                crypto.unwrap_cipher_key(&att_key_blob, &old_dec_ctx)?;
                            if matches!(sig_status, SignatureStatus::Invalid(_)) {
                                return Err(CoreError::SignatureInvalid);
                            }
                            if matches!(
                                classify_symmetric_key(att_key.as_bytes()),
                                EncryptionProfile::Unknown(_)
                            ) {
                                return Err(CoreError::Crypto(CryptoError::InvalidKey));
                            }
                            let reenc_key = encrypt_wire_field(
                                crypto,
                                att_key.as_bytes(),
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
        self.commit_saved_cipher(&account_id, id, saved)
    }
}
