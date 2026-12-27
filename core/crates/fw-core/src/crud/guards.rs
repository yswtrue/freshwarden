use fw_api::RawCipherJson;
use fw_crypto::{
    is_cipher_blob, CipherKey, ContainerKey, CryptoEngine, CryptoError, DecryptContext,
    EncryptedBlob, EncryptionProfile, SignatureStatus, SigningKeyHandle, VerifyingKeyHandle,
};
use serde_json::{Map, Value};

use crate::error::CoreError;
use crate::session::{UnlockedSession, VaultKeyContext};

pub(super) const FW_SIGNATURES_KEY: &str = "fwSignatures";

pub(super) fn require_online_ref(
    session: Option<&UnlockedSession>,
) -> Result<&UnlockedSession, CoreError> {
    let s = session.ok_or(CoreError::Locked)?;
    if !s.online || s.access_token.is_none() {
        return Err(CoreError::NetworkRequired);
    }
    Ok(s)
}

pub(super) fn dup_container_key<'a>(key: &ContainerKey<'a>) -> ContainerKey<'a> {
    match key {
        ContainerKey::User(u) => ContainerKey::User(u),
        ContainerKey::Org(o) => ContainerKey::Org(o),
    }
}

pub(super) fn unwrap_cipher_key(
    crypto: &dyn CryptoEngine,
    raw: &RawCipherJson,
    container_key: &ContainerKey<'_>,
    verifying_key: Option<&VerifyingKeyHandle>,
) -> Result<(Option<CipherKey>, SignatureStatus), CoreError> {
    let Some(ref enc_key) = raw.key else {
        return Ok((None, SignatureStatus::Missing));
    };
    let sig_meta = existing_signatures_map(raw);
    let blob = build_signed_blob(enc_key, "key", sig_meta);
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

pub(super) fn resolve_container<'a>(
    keys: &'a VaultKeyContext<'a>,
    org_id: Option<&str>,
) -> Result<(ContainerKey<'a>, EncryptionProfile), CoreError> {
    match org_id {
        Some(id) => {
            let org_key = keys.org_keys.get(id).ok_or(CoreError::NotFound)?;
            let org_profile = keys
                .org_profiles
                .get(id)
                .cloned()
                .unwrap_or(EncryptionProfile::Unknown("unknown".to_string()));
            Ok((ContainerKey::Org(org_key), org_profile))
        }
        None => Ok((ContainerKey::User(keys.user_key), keys.user_profile.clone())),
    }
}

pub(super) fn resolve_verifying_key<'a>(
    keys: &'a VaultKeyContext<'a>,
    org_id: Option<&str>,
) -> Option<&'a VerifyingKeyHandle> {
    org_id
        .and_then(|id| keys.org_verifying_keys.get(id))
        .or(keys.verifying_key)
}

pub(super) fn resolve_signing_key<'a>(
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
    let keys = session.key_context();
    let (_, container_profile) = resolve_container(&keys, existing.organization_id.as_deref())?;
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

pub(super) fn existing_signatures_map(raw: &RawCipherJson) -> Option<&Map<String, Value>> {
    raw.extra.get(FW_SIGNATURES_KEY).and_then(Value::as_object)
}

pub(super) fn preserved_non_field_signatures(raw: &RawCipherJson) -> Map<String, Value> {
    let mut kept = Map::new();
    if let Some(map) = existing_signatures_map(raw) {
        for (k, v) in map {
            if k == "key" || k.starts_with("attachments.") || k.starts_with("passwordHistory.") {
                kept.insert(k.clone(), v.clone());
            }
        }
    }
    kept
}

pub(super) fn apply_signatures_map(raw: &mut RawCipherJson, sigs: Map<String, Value>) {
    if sigs.is_empty() {
        raw.extra.remove(FW_SIGNATURES_KEY);
    } else {
        raw.extra
            .insert(FW_SIGNATURES_KEY.to_string(), Value::Object(sigs));
    }
}

pub(super) fn build_signed_blob(
    raw: &str,
    field_path: &str,
    sig_meta: Option<&Map<String, Value>>,
) -> EncryptedBlob {
    if raw.starts_with("7.") && !raw.contains('|') {
        if let Some(sig) = sig_meta
            .and_then(|m| m.get(field_path))
            .and_then(Value::as_str)
        {
            return EncryptedBlob(format!("{raw}|{sig}"));
        }
    }
    EncryptedBlob(raw.to_string())
}

pub(super) fn find_attachment_index_by_id(
    raw: &RawCipherJson,
    attachment_id: &str,
) -> Option<usize> {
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

pub(super) fn raw_cipher_blob_str(raw: &RawCipherJson) -> Option<&str> {
    let s = raw
        .extra
        .get("data")
        .or_else(|| raw.extra.get("Data"))
        .and_then(Value::as_str)?;
    is_cipher_blob(s).then_some(s)
}

pub(super) fn has_partial_data(raw: &RawCipherJson) -> bool {
    raw.extra
        .get("partialData")
        .or_else(|| raw.extra.get("PartialData"))
        .is_some_and(|v| match v {
            Value::String(s) => !s.trim().is_empty(),
            Value::Object(map) => !map.is_empty(),
            _ => false,
        })
}

pub(super) fn clear_legacy_cipher_fields(out: &mut RawCipherJson) {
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
