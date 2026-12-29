//! Cipher wire-format decryption and encryption codecs (legacy field-by-field and sealed blobs).

mod blob;
mod legacy;

use fw_api::RawCipherJson;
use fw_crypto::{
    classify_symmetric_key, detect_profile, extract_blob_wrapped_cek_profile, CipherKey,
    CryptoEngine, CryptoError, DecryptContext, EncryptContext, EncryptionProfile, SignatureStatus,
};
use serde_json::{Map, Value};

use super::guards::{
    build_signed_blob, existing_signatures_map, has_partial_data, raw_cipher_blob_str,
    resolve_container, resolve_verifying_key, unwrap_cipher_key,
};
use crate::error::CoreError;
use crate::models::{AttachmentMeta, CipherType, VaultItem};
use crate::session::VaultKeyContext;

pub(super) use blob::patch_cipher_blob_content;
pub(super) use legacy::encode_item_into_raw;

/// Stateful helper for decrypting legacy cipher fields while accumulating signature and
/// encryption profile metadata.
pub(super) struct FieldDecryptor<'a> {
    crypto: &'a dyn CryptoEngine,
    sig_meta: Option<&'a Map<String, Value>>,
    ctx: &'a DecryptContext<'a>,
    agg_sig: SignatureStatus,
    detected_profile: EncryptionProfile,
}

impl<'a> FieldDecryptor<'a> {
    fn new(
        crypto: &'a dyn CryptoEngine,
        sig_meta: Option<&'a Map<String, Value>>,
        ctx: &'a DecryptContext<'a>,
        initial_sig: SignatureStatus,
        initial_profile: EncryptionProfile,
    ) -> Self {
        let mut agg_sig = SignatureStatus::Missing;
        merge_signature_status(&mut agg_sig, initial_sig);
        Self {
            crypto,
            sig_meta,
            ctx,
            agg_sig,
            detected_profile: initial_profile,
        }
    }

    pub(super) fn opt(
        &mut self,
        raw_value: Option<&str>,
        field_path: &str,
    ) -> Result<Option<String>, CoreError> {
        let Some(raw) = raw_value else {
            return Ok(None);
        };
        let blob = build_signed_blob(raw, field_path, self.sig_meta);
        let dec = self.crypto.decrypt_auto(&blob, self.ctx)?;
        merge_profile(&mut self.detected_profile, dec.profile);
        merge_signature_status(&mut self.agg_sig, dec.signature);

        let text = std::str::from_utf8(dec.plaintext.as_slice())
            .map_err(|_| {
                CoreError::InvalidInput(format!("decrypted field {field_path} is not UTF-8"))
            })?
            .to_string();
        Ok(Some(text))
    }

    pub(super) fn obj_field(
        &mut self,
        obj: Option<&Map<String, Value>>,
        json_key: &str,
        field_path: &str,
    ) -> Result<Option<String>, CoreError> {
        self.opt(obj.and_then(|o| get_str(o, json_key)), field_path)
    }

    pub(super) fn fido2_compat(
        &mut self,
        raw_value: Option<&str>,
        field_path: &str,
    ) -> Result<Option<String>, CoreError> {
        let Some(raw) = raw_value else {
            return Ok(None);
        };
        if looks_like_enc_string(raw) {
            self.opt(Some(raw), field_path)
        } else {
            Ok(Some(raw.to_string()))
        }
    }

    fn unwrap_key(&mut self, raw_value: &str, field_path: &str) -> Result<CipherKey, CoreError> {
        let blob = build_signed_blob(raw_value, field_path, self.sig_meta);
        let (key, signature) = self.crypto.unwrap_cipher_key(&blob, self.ctx)?;
        merge_profile(&mut self.detected_profile, detect_profile(raw_value));
        merge_signature_status(&mut self.agg_sig, signature);
        Ok(key)
    }

    fn into_metadata(self) -> (EncryptionProfile, SignatureStatus) {
        (self.detected_profile, self.agg_sig)
    }
}

/// Stateful helper for encrypting legacy cipher fields and recording detached v2 signatures.
pub(super) struct FieldEncryptor<'a> {
    crypto: &'a dyn CryptoEngine,
    ctx: &'a EncryptContext<'a>,
    sigs: &'a mut Map<String, Value>,
}

impl<'a> FieldEncryptor<'a> {
    pub(super) fn new(
        crypto: &'a dyn CryptoEngine,
        ctx: &'a EncryptContext<'a>,
        sigs: &'a mut Map<String, Value>,
    ) -> Self {
        Self { crypto, ctx, sigs }
    }

    pub(super) fn wire(&mut self, plaintext: &[u8], field_path: &str) -> Result<String, CoreError> {
        encrypt_wire_field(self.crypto, plaintext, self.ctx, field_path, self.sigs)
    }

    pub(super) fn set_opt(
        &mut self,
        obj: &mut Map<String, Value>,
        json_key: &str,
        value: Option<&str>,
        field_path: &str,
    ) -> Result<(), CoreError> {
        match value {
            Some(text) => {
                let enc = self.wire(text.as_bytes(), field_path)?;
                obj.insert(json_key.to_string(), Value::String(enc));
            }
            None => {
                self.sigs.remove(field_path);
                if obj.contains_key(json_key) {
                    obj.insert(json_key.to_string(), Value::Null);
                }
            }
        }
        Ok(())
    }

    pub(super) fn set_opt_fields(
        &mut self,
        obj: &mut Map<String, Value>,
        prefix: &str,
        fields: &[(&str, Option<&str>)],
    ) -> Result<(), CoreError> {
        for &(json_key, value) in fields {
            let field_path = format!("{prefix}.{json_key}");
            self.set_opt(obj, json_key, value, &field_path)?;
        }
        Ok(())
    }
}

pub(crate) fn decrypt_cipher(
    crypto: &dyn CryptoEngine,
    keys: &VaultKeyContext<'_>,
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
        resolve_container(keys, raw.organization_id.as_deref())?;
    let verifying_key = resolve_verifying_key(keys, raw.organization_id.as_deref());
    let (cipher_key, key_sig) = unwrap_cipher_key(crypto, raw, &container_key, verifying_key)?;

    let dec_ctx = DecryptContext {
        container_key,
        cipher_key: cipher_key.as_ref(),
        verifying_key,
        require_signature_if_present: false,
    };
    let sig_meta = existing_signatures_map(raw);
    let blob_str_opt = raw_cipher_blob_str(raw);
    let initial_profile = if let Some(ref ck) = cipher_key {
        let classified = classify_symmetric_key(ck.as_bytes());
        if matches!(classified, EncryptionProfile::Unknown(_)) {
            return Err(CoreError::Crypto(CryptoError::InvalidKey));
        }
        classified
    } else {
        blob_str_opt
            .and_then(extract_blob_wrapped_cek_profile)
            .or_else(|| raw.name.as_deref().map(detect_profile))
            .unwrap_or(container_profile)
    };

    let mut dec = FieldDecryptor::new(crypto, sig_meta, &dec_ctx, key_sig, initial_profile);

    let mut attachments = Vec::new();
    if let Some(Value::Array(arr)) = raw.extra.get("attachments") {
        for (idx, val) in arr.iter().enumerate() {
            if let Some(obj) = val.as_object() {
                let Some(att_id) = get_str(obj, "id") else {
                    continue;
                };
                let file_name = dec
                    .opt(
                        get_str(obj, "fileName"),
                        &format!("attachments.{idx}.fileName"),
                    )?
                    .unwrap_or_default();
                let key = get_str(obj, "key").map(ToOwned::to_owned);
                let mut key_profile_opt = None;
                if let Some(ref enc_key) = key {
                    let dec_key = dec.unwrap_key(enc_key, &format!("attachments.{idx}.key"))?;
                    // Classify during vault unlock without locking out items carrying legacy or
                    // unusual attachment keys; attachment download/transfer paths enforce key format.
                    key_profile_opt = Some(classify_symmetric_key(dec_key.as_bytes()));
                }
                let size = obj
                    .get("size")
                    .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse::<u64>().ok()));
                let profile = key_profile_opt.unwrap_or_else(|| dec.detected_profile.clone());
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
            blob::decrypt_cipher_blob_content(crypto, blob_str, cipher_type, &dec_ctx)?;
        let (profile, signature) = dec.into_metadata();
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
            profile,
            signature,
        });
    }

    if has_partial_data(raw) {
        return Err(CoreError::Crypto(
            CryptoError::UnsupportedEncryptionVersion("partial-data".into()),
        ));
    }

    let (name, notes, fields, data) = legacy::decrypt_legacy_cipher(&mut dec, raw, cipher_type)?;
    let (profile, signature) = dec.into_metadata();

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
        profile,
        signature,
    })
}

/// Strips any local `|<b64(CoseSign1)>` framing produced by `fw-crypto` so wire cipher fields
/// always carry exact official `7.<b64(CoseEncrypt0)>`, storing detached signatures in `fwSignatures`.
pub(super) fn encrypt_wire_field(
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

pub(super) fn ensure_object_mut<'a>(
    map: &'a mut Map<String, Value>,
    key: &str,
) -> &'a mut Map<String, Value> {
    let entry = map
        .entry(key.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !entry.is_object() {
        *entry = Value::Object(Map::new());
    }
    match entry {
        Value::Object(obj) => obj,
        _ => unreachable!("entry was replaced with Value::Object"),
    }
}

pub(super) fn get_str<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key).and_then(Value::as_str)
}

fn looks_like_enc_string(raw: &str) -> bool {
    if let Some(rest) = raw.strip_prefix("2.") {
        return rest.split('|').count() == 3;
    }
    if let Some(rest) = raw.strip_prefix("0.") {
        return rest.split('|').count() == 2;
    }
    if let Some(rest) = raw.strip_prefix("7.") {
        return rest.len() >= 16
            && !rest.contains('.')
            && rest.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_' | b'|')
            });
    }
    false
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_looks_like_enc_string_type7_avoids_short_plaintext_false_positives() {
        assert!(!looks_like_enc_string("7."));
        assert!(!looks_like_enc_string("7.com"));
        assert!(!looks_like_enc_string("7.user"));
        assert!(!looks_like_enc_string("7.example.com"));
        assert!(!looks_like_enc_string("7.short!invalid!chars!"));
        assert!(looks_like_enc_string("7.g1hHpQEDA3gjYXBw"));
        assert!(looks_like_enc_string("7.g1hHpQEDA3gjYXBw|QUJDREVGRw=="));
    }
}
