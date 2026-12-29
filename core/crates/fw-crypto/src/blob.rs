use bitwarden_crypto::{
    safe::{DataEnvelope, DataEnvelopeError, DataEnvelopeNamespace, SealableVersionedData},
    EncString, KeyStore,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    error::CryptoError,
    router::{detect_profile, select_decrypt_key},
    signing::{split_signed_blob, verify_detached_if_present, DOMAIN_ENC_DATA},
    types::{CipherKey, DecryptContext, EncryptedBlob, EncryptionProfile, SignatureStatus},
    v1::KeyStoreIds,
    v2,
};

const SUPPORTED_BLOB_FORMAT_VERSION: u8 = 1;
const SUPPORTED_BLOB_CONTENT_VERSION: &str = "1";

/// Returns `true` when `raw` is a JSON object carrying a top-level `format_version` key
/// (matching Vaultwarden `is_data_blob_encrypted` and Bitwarden `SealedCipherBlob`).
pub fn is_cipher_blob(raw: &str) -> bool {
    let trimmed = raw.trim_start();
    if !trimmed.starts_with('{')
        || (!trimmed.contains("format_version") && !trimmed.contains("\\u"))
    {
        return false;
    }

    #[derive(Deserialize)]
    struct FormatVersionProbe {
        #[allow(dead_code)]
        format_version: serde::de::IgnoredAny,
    }

    serde_json::from_str::<FormatVersionProbe>(trimmed).is_ok()
}

/// Extracts the encryption profile of a sealed cipher blob's `wrapped_cek` field, if present.
pub fn extract_blob_wrapped_cek_profile(opaque_blob: &str) -> Option<EncryptionProfile> {
    let value: serde_json::Value = serde_json::from_str(opaque_blob).ok()?;
    let wrapped_cek = value.as_object()?.get("wrapped_cek")?.as_str()?;
    Some(detect_profile(wrapped_cek))
}

#[derive(Serialize, Deserialize)]
struct SealedCipherBlobWire {
    format_version: u8,
    wrapped_cek: EncString,
    envelope: DataEnvelope,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct VersionedVaultBlob {
    version: String,
    content: serde_json::Value,
}

impl SealableVersionedData for VersionedVaultBlob {
    const NAMESPACE: DataEnvelopeNamespace = DataEnvelopeNamespace::VaultItem;
}

fn map_envelope_error(err: DataEnvelopeError) -> CryptoError {
    match err {
        DataEnvelopeError::Decryption
        | DataEnvelopeError::WrongKey
        | DataEnvelopeError::InvalidNamespace
        | DataEnvelopeError::KeyStore => CryptoError::DecryptionFailed,
        DataEnvelopeError::Encryption => CryptoError::InvalidKey,
        DataEnvelopeError::CoseDecoding
        | DataEnvelopeError::Decoding
        | DataEnvelopeError::Encoding
        | DataEnvelopeError::UnsupportedContentFormat
        | DataEnvelopeError::Parsing(_) => CryptoError::InvalidEncoding(err.to_string()),
    }
}

/// Unseals a `SealedCipherBlob` (`format_version: 1`) JSON string and returns its inner
/// `content` JSON object bytes in a zeroizing buffer.
pub(crate) fn unseal_cipher_blob(
    opaque_blob: &str,
    wrapping_key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let value: serde_json::Value = serde_json::from_str(opaque_blob)
        .map_err(|_| CryptoError::InvalidEncoding("invalid sealed cipher blob JSON".into()))?;
    let Some(obj) = value.as_object() else {
        return Err(CryptoError::InvalidEncoding(
            "sealed cipher blob must be a JSON object".into(),
        ));
    };
    let Some(version_val) = obj.get("format_version") else {
        return Err(CryptoError::InvalidEncoding(
            "sealed cipher blob missing format_version".into(),
        ));
    };
    let Some(format_version) = version_val.as_u64() else {
        return Err(CryptoError::InvalidEncoding(
            "sealed cipher blob format_version must be an integer".into(),
        ));
    };
    if format_version != u64::from(SUPPORTED_BLOB_FORMAT_VERSION) {
        return Err(CryptoError::UnsupportedEncryptionVersion(format!(
            "cipher-blob-v{format_version}"
        )));
    }

    let wire: SealedCipherBlobWire = serde_json::from_value(value)
        .map_err(|_| CryptoError::InvalidEncoding("invalid sealed cipher blob".into()))?;

    let sym_key = v2::symmetric_key_from_any_bytes(wrapping_key)?;
    let store: KeyStore<KeyStoreIds> = KeyStore::default();
    let mut ctx = store.context_mut();
    let slot = ctx.add_local_symmetric_key(sym_key);

    let unsealed: VersionedVaultBlob = wire
        .envelope
        .unseal_with_wrapping_key(&slot, &wire.wrapped_cek, &mut ctx)
        .map_err(map_envelope_error)?;

    if unsealed.version != SUPPORTED_BLOB_CONTENT_VERSION {
        return Err(CryptoError::UnsupportedEncryptionVersion(format!(
            "cipher-blob-content-v{}",
            unsealed.version
        )));
    }
    if !unsealed.content.is_object() {
        return Err(CryptoError::InvalidEncoding(
            "sealed cipher blob content must be a JSON object".into(),
        ));
    }

    let bytes = serde_json::to_vec(&unsealed.content)
        .map_err(|_| CryptoError::InvalidEncoding("failed to encode cipher blob content".into()))?;
    Ok(Zeroizing::new(bytes))
}

/// Seals a JSON object representing `CipherBlobV1` content into a `SealedCipherBlob`
/// (`format_version: 1`) opaque JSON string.
pub(crate) fn seal_cipher_blob(
    content_json: &[u8],
    wrapping_key: &[u8],
) -> Result<String, CryptoError> {
    let content: serde_json::Value = serde_json::from_slice(content_json)
        .map_err(|_| CryptoError::InvalidEncoding("invalid cipher blob content JSON".into()))?;
    if !content.is_object() {
        return Err(CryptoError::InvalidEncoding(
            "cipher blob content must be a JSON object".into(),
        ));
    }

    let versioned = VersionedVaultBlob {
        version: SUPPORTED_BLOB_CONTENT_VERSION.to_string(),
        content,
    };

    let sym_key = v2::symmetric_key_from_any_bytes(wrapping_key)?;
    let store: KeyStore<KeyStoreIds> = KeyStore::default();
    let mut ctx = store.context_mut();
    let slot = ctx.add_local_symmetric_key(sym_key);

    let (envelope, wrapped_cek) = DataEnvelope::seal_with_wrapping_key(versioned, &slot, &mut ctx)
        .map_err(map_envelope_error)?;

    let wire = SealedCipherBlobWire {
        format_version: SUPPORTED_BLOB_FORMAT_VERSION,
        wrapped_cek,
        envelope,
    };
    serde_json::to_string(&wire)
        .map_err(|_| CryptoError::InvalidEncoding("failed to encode sealed cipher blob".into()))
}

/// Attempts to unwrap a per-cipher symmetric key using `KeyStoreContext::unwrap_symmetric_key`
/// so both upstream `ContentFormat::CoseKey` / `BitwardenLegacyKey` cipher keys unwrap cleanly.
///
/// Returns `Ok(None)` when the caller should fall back to `decrypt_auto` (for example,
/// FreshWarden's existing `OctetStream`-wrapped `7.` cipher keys).
pub(crate) fn try_unwrap_cipher_key(
    blob: &EncryptedBlob,
    ctx: &DecryptContext<'_>,
) -> Result<Option<(CipherKey, SignatureStatus)>, CryptoError> {
    let (base, sig_opt) = split_signed_blob(&blob.0)?;
    if let EncryptionProfile::Unknown(tag) = detect_profile(base) {
        return Err(CryptoError::UnsupportedEncryptionVersion(tag));
    }
    let Ok(enc) = EncString::parse_strict(base) else {
        return Ok(None);
    };
    let Ok(sym_container) = v2::symmetric_key_from_any_bytes(select_decrypt_key(ctx)) else {
        return Ok(None);
    };

    let store: KeyStore<KeyStoreIds> = KeyStore::default();
    let mut ks_ctx = store.context_mut();
    let container_slot = ks_ctx.add_local_symmetric_key(sym_container);
    let Ok(unwrapped_slot) = ks_ctx.unwrap_symmetric_key(container_slot, &enc) else {
        return Ok(None);
    };

    #[allow(deprecated)]
    let sym = ks_ctx
        .dangerous_get_symmetric_key(unwrapped_slot)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let cipher_key = CipherKey::new(sym.to_encoded().as_ref().to_vec());

    let signature = if base.starts_with("7.") {
        verify_detached_if_present(
            DOMAIN_ENC_DATA,
            base,
            sig_opt,
            ctx.verifying_key,
            ctx.require_signature_if_present,
        )?
    } else {
        SignatureStatus::Missing
    };

    Ok(Some((cipher_key, signature)))
}

#[cfg(test)]
mod tests {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use bitwarden_crypto::{KeyStore, SymmetricCryptoKey, SymmetricKeyAlgorithm};
    use serde_json::json;

    use super::*;
    use crate::{
        types::{ContainerKey, EncryptContext, UserKey},
        v1::{CryptoEngine, DefaultCryptoEngine},
        v2::generate_xaes256_gcm_key,
    };

    const TEST_VECTOR_WRAPPING_KEY: &str =
        "ytx2yTeNHMbFXIV0Et+PdH12TP6Od/SSJPryvQPqh3xacJI6Z1f3fyRjvNa5mhq/jncIN6KRkv+2j3EaS2D9cA==";
    const TEST_VECTOR_SEALED_BLOB: &str = r#"{"format_version":1,"wrapped_cek":"2.lWM2PaWJINJGmKz4FMN8ew==|bZ5qtkbxjniS1098TVzm63IKQOUgffznGkPP9LqvT5i7Y9wLjlhpxAB2h3icZvgGGtlMBWv5I21GnlcNjG830EBFyC+VaaeJtJoslu0+zpo=|jy4zv45oVDgbBV9N+E38I1KKHgMbZ+agJvGgHH+82Ls=","envelope":"g1hHpQEDA3gjYXBwbGljYXRpb24veC5iaXR3YXJkZW4uY2Jvci1wYWRkZWQEUOsIztihvsPzeLfnHjp76pY6AAE4gQI6AAE4gAGhBUzhTmCubZnEmR36ZJtYcUPFbv7gfSbFKNpQVoO/LB0Rc+xusns6bnK5oX972HnKQ6JRX4lYGrHoXxQFU15WJFqEVFR9QJf3wb3UjdVQ9d0aIGZuPr3H+TGr8rNk0UrEDcPsPrLEoEMkPgXqCwpd9aevAJM/6UqnzsqEK4NSBBTT"}"#;

    fn v1_key_bytes() -> Vec<u8> {
        let mut key = vec![0x11u8; 32];
        key.extend(vec![0x22u8; 32]);
        key
    }

    #[test]
    fn test_is_cipher_blob() {
        assert!(is_cipher_blob(TEST_VECTOR_SEALED_BLOB));
        assert!(!is_cipher_blob(r#"{"Name":"legacy"}"#));
        assert!(!is_cipher_blob("not-json"));
        assert!(!is_cipher_blob("[]"));
    }

    #[test]
    fn test_extract_blob_wrapped_cek_profile() {
        assert_eq!(
            extract_blob_wrapped_cek_profile(TEST_VECTOR_SEALED_BLOB),
            Some(EncryptionProfile::V1)
        );
        assert_eq!(
            extract_blob_wrapped_cek_profile(r#"{"Name":"legacy"}"#),
            None
        );
    }

    #[test]
    fn test_official_sealed_blob_test_vector() {
        let key_bytes = STANDARD.decode(TEST_VECTOR_WRAPPING_KEY).expect("b64 key");
        let plaintext = unseal_cipher_blob(TEST_VECTOR_SEALED_BLOB, &key_bytes)
            .expect("unseal official vector");
        let val: serde_json::Value = serde_json::from_slice(&plaintext).expect("valid json");
        assert_eq!(val["name"], json!("Test Cipher"));
        assert_eq!(val["notes"], json!("Some notes"));
        assert_eq!(val["typeData"]["type"], json!("secureNote"));
        assert_eq!(val["typeData"]["secureNoteType"], json!(0));
    }

    #[test]
    fn test_seal_unseal_round_trip_v1_and_v2() {
        let content = json!({
            "name": "Example Login",
            "notes": "note body",
            "typeData": {
                "type": "login",
                "username": "alice@example.com",
                "password": "super-secret-value!",
                "uris": [{ "uri": "https://example.com", "match": 0 }],
                "httpAuthenticationEnabled": false
            },
            "passwordHistory": [{ "password": "old", "lastUsedDate": "2024-01-01T00:00:00Z" }]
        });
        let content_bytes = serde_json::to_vec(&content).expect("serialize");

        for key in [
            v1_key_bytes(),
            generate_xaes256_gcm_key().as_bytes().to_vec(),
        ] {
            let sealed = seal_cipher_blob(&content_bytes, &key).expect("seal");
            assert!(is_cipher_blob(&sealed));
            let unsealed = unseal_cipher_blob(&sealed, &key).expect("unseal");
            let parsed: serde_json::Value = serde_json::from_slice(&unsealed).expect("json");
            assert_eq!(parsed, content);
        }
    }

    #[test]
    fn test_unseal_unsupported_format_version_fails_closed() {
        let mut val: serde_json::Value =
            serde_json::from_str(TEST_VECTOR_SEALED_BLOB).expect("parse vector");
        val["format_version"] = json!(99);
        let key_bytes = STANDARD.decode(TEST_VECTOR_WRAPPING_KEY).expect("b64 key");
        let err = unseal_cipher_blob(&val.to_string(), &key_bytes).expect_err("must reject v99");
        assert_eq!(
            err,
            CryptoError::UnsupportedEncryptionVersion("cipher-blob-v99".to_string())
        );
    }

    #[test]
    fn test_unseal_wrong_key_fails_closed() {
        let wrong_key = v1_key_bytes();
        let err =
            unseal_cipher_blob(TEST_VECTOR_SEALED_BLOB, &wrong_key).expect_err("must fail decrypt");
        assert_eq!(err, CryptoError::DecryptionFailed);
    }

    #[test]
    fn test_unwrap_cipher_key_cose_and_legacy_and_octet_stream() {
        let engine = DefaultCryptoEngine;

        // 1. Official COSE ContentFormat::CoseKey wrapped under a V2 XAES-256-GCM user key.
        let store: KeyStore<KeyStoreIds> = KeyStore::default();
        let mut ks_ctx = store.context_mut();
        let user_key_raw = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::XAes256Gcm);
        let cipher_key_raw = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::XAes256Gcm);
        let expected_ck_bytes = cipher_key_raw.to_encoded().as_ref().to_vec();
        let user_slot = ks_ctx.add_local_symmetric_key(user_key_raw.clone());
        let cipher_slot = ks_ctx.add_local_symmetric_key(cipher_key_raw);
        let wrapped_cose = ks_ctx
            .wrap_symmetric_key(user_slot, cipher_slot)
            .expect("wrap cose key");
        let v2_user_key = UserKey::new(user_key_raw.to_encoded().as_ref().to_vec());
        let dec_ctx_v2 = DecryptContext {
            container_key: ContainerKey::User(&v2_user_key),
            cipher_key: None,
            verifying_key: None,
            require_signature_if_present: false,
        };
        let (unwrapped_cose, _) = engine
            .unwrap_cipher_key(&EncryptedBlob(wrapped_cose.to_string()), &dec_ctx_v2)
            .expect("unwrap official cose key");
        assert_eq!(unwrapped_cose.as_bytes(), expected_ck_bytes.as_slice());

        // 2. Legacy V1 `2.` wrapped key.
        let v1_user = UserKey::new(v1_key_bytes());
        let legacy_ck = engine
            .generate_cipher_key(&EncryptionProfile::V1)
            .expect("v1 ck");
        let wrapped_v1 = engine
            .encrypt_v1(legacy_ck.as_bytes(), v1_user.as_bytes())
            .expect("wrap v1");
        let dec_ctx_v1 = DecryptContext {
            container_key: ContainerKey::User(&v1_user),
            cipher_key: None,
            verifying_key: None,
            require_signature_if_present: false,
        };
        let (unwrapped_v1, _) = engine
            .unwrap_cipher_key(&wrapped_v1, &dec_ctx_v1)
            .expect("unwrap v1 key");
        assert_eq!(unwrapped_v1.as_bytes(), legacy_ck.as_bytes());

        // 3. FreshWarden OctetStream-wrapped `7.` cipher key fallback.
        let fw_ck = engine
            .generate_cipher_key(&EncryptionProfile::V2)
            .expect("v2 ck");
        let wrapped_fw = engine
            .encrypt_for_container(
                fw_ck.as_bytes(),
                &EncryptContext {
                    container_profile: EncryptionProfile::V2,
                    container_key: ContainerKey::User(&v2_user_key),
                    existing_item_profile: None,
                    cipher_key: None,
                    signing_key: None,
                    allow_explicit_org_v1_downgrade: false,
                },
            )
            .expect("wrap fw octet stream");
        let (unwrapped_fw, _) = engine
            .unwrap_cipher_key(&wrapped_fw, &dec_ctx_v2)
            .expect("unwrap fw octet stream key");
        assert_eq!(unwrapped_fw.as_bytes(), fw_ck.as_bytes());
    }

    #[test]
    fn test_unwrap_cipher_key_uses_cipher_key_for_cose_attachment_key() {
        use crate::signing::{generate_signing_keypair, sign_detached_payload, DOMAIN_ENC_DATA};

        let engine = DefaultCryptoEngine;
        let store: KeyStore<KeyStoreIds> = KeyStore::default();
        let mut ks_ctx = store.context_mut();

        // Distinct user key (container) and per-cipher key; attachment key is wrapped under
        // the per-cipher key using official Bitwarden ContentFormat::CoseKey.
        let user_key_raw = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::XAes256Gcm);
        let cipher_key_raw = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::XAes256Gcm);
        let att_key_raw = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::XAes256Gcm);
        let expected_att_bytes = att_key_raw.to_encoded().as_ref().to_vec();

        let cipher_slot = ks_ctx.add_local_symmetric_key(cipher_key_raw.clone());
        let att_slot = ks_ctx.add_local_symmetric_key(att_key_raw);
        let wrapped_cose_att = ks_ctx
            .wrap_symmetric_key(cipher_slot, att_slot)
            .expect("wrap cose attachment key under cipher key")
            .to_string();

        let v2_user_key = UserKey::new(user_key_raw.to_encoded().as_ref().to_vec());
        let v2_cipher_key = CipherKey::new(cipher_key_raw.to_encoded().as_ref().to_vec());
        let (sk, vk) = generate_signing_keypair();
        let dec_ctx = DecryptContext {
            container_key: ContainerKey::User(&v2_user_key),
            cipher_key: Some(&v2_cipher_key),
            verifying_key: Some(&vk),
            require_signature_if_present: false,
        };

        // decrypt_auto returns raw unpadded ContentFormat::CoseKey bytes that fail key
        // classification/decryption, whereas unwrap_cipher_key unwraps via KeyStore using
        // select_decrypt_key(ctx) (ctx.cipher_key, not ctx.container_key).
        let raw_dec = engine
            .decrypt_auto(&EncryptedBlob(wrapped_cose_att.clone()), &dec_ctx)
            .expect("decrypt_auto decrypts COSE_Encrypt0 payload bytes");
        assert!(
            matches!(
                v2::classify_symmetric_key(&raw_dec.plaintext),
                EncryptionProfile::Unknown(_)
            ),
            "raw ContentFormat::CoseKey bytes must not classify as a valid encoded key without unwrap_cipher_key"
        );

        // unwrap_cipher_key must select ctx.cipher_key (not ctx.container_key).
        let (unwrapped, sig_missing) = engine
            .unwrap_cipher_key(&EncryptedBlob(wrapped_cose_att.clone()), &dec_ctx)
            .expect("unwrap cose attachment key with ctx.cipher_key");
        assert_eq!(unwrapped.as_bytes(), expected_att_bytes.as_slice());
        assert_eq!(
            v2::classify_symmetric_key(unwrapped.as_bytes()),
            EncryptionProfile::V2
        );
        assert_eq!(sig_missing, SignatureStatus::Missing);

        // Valid detached signature verifies; tampered detached signature reports Invalid.
        let valid_sig = sign_detached_payload(&sk, DOMAIN_ENC_DATA, &wrapped_cose_att)
            .expect("sign cose attachment key");
        let signed_blob = EncryptedBlob(format!("{wrapped_cose_att}|{valid_sig}"));
        let (unwrapped_signed, sig_verified) = engine
            .unwrap_cipher_key(&signed_blob, &dec_ctx)
            .expect("unwrap signed cose attachment key");
        assert_eq!(unwrapped_signed.as_bytes(), expected_att_bytes.as_slice());
        assert_eq!(sig_verified, SignatureStatus::Verified);

        let mut bad_sig_bytes = STANDARD.decode(&valid_sig).expect("decode sig");
        bad_sig_bytes[0] ^= 0xff;
        let tampered_blob = EncryptedBlob(format!(
            "{wrapped_cose_att}|{}",
            STANDARD.encode(&bad_sig_bytes)
        ));
        let (_, sig_invalid) = engine
            .unwrap_cipher_key(&tampered_blob, &dec_ctx)
            .expect("returns Invalid status when require_signature_if_present is false");
        assert!(matches!(sig_invalid, SignatureStatus::Invalid(_)));
    }

    #[test]
    fn test_unseal_unsupported_inner_version_fails_closed() {
        let store: KeyStore<KeyStoreIds> = KeyStore::default();
        let mut ctx = store.context_mut();
        let wrapping_key = generate_xaes256_gcm_key();
        let sym_key = v2::symmetric_key_from_any_bytes(wrapping_key.as_bytes()).expect("sym key");
        let slot = ctx.add_local_symmetric_key(sym_key);

        let versioned = VersionedVaultBlob {
            version: "2".to_string(),
            content: json!({ "name": "future" }),
        };
        let (envelope, wrapped_cek) =
            DataEnvelope::seal_with_wrapping_key(versioned, &slot, &mut ctx).expect("seal v2");
        let wire = SealedCipherBlobWire {
            format_version: 1,
            wrapped_cek,
            envelope,
        };
        let opaque = serde_json::to_string(&wire).expect("serialize");

        let err = unseal_cipher_blob(&opaque, wrapping_key.as_bytes())
            .expect_err("inner version 2 must fail closed");
        assert_eq!(
            err,
            CryptoError::UnsupportedEncryptionVersion("cipher-blob-content-v2".to_string())
        );
    }

    #[test]
    fn test_seal_cipher_blob_rejects_signing_key() {
        use crate::signing::generate_signing_keypair;

        let engine = DefaultCryptoEngine;
        let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
        let (sk, _vk) = generate_signing_keypair();
        let err = engine
            .seal_cipher_blob(
                br#"{"name":"demo"}"#,
                &EncryptContext {
                    container_profile: EncryptionProfile::V2,
                    container_key: ContainerKey::User(&user_key),
                    existing_item_profile: None,
                    cipher_key: None,
                    signing_key: Some(&sk),
                    allow_explicit_org_v1_downgrade: false,
                },
            )
            .expect_err("seal_cipher_blob must reject signing_key");
        assert_eq!(
            err,
            CryptoError::UnsupportedEncryptionVersion("v2-cipher-blob-signature".to_string())
        );
    }

    #[test]
    fn test_unwrap_cipher_key_rejects_non_key_plaintext_on_fallback() {
        let engine = DefaultCryptoEngine;
        let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
        let wrapped_garbage = engine
            .encrypt_for_container(
                b"not-a-symmetric-key",
                &EncryptContext {
                    container_profile: EncryptionProfile::V2,
                    container_key: ContainerKey::User(&user_key),
                    existing_item_profile: None,
                    cipher_key: None,
                    signing_key: None,
                    allow_explicit_org_v1_downgrade: false,
                },
            )
            .expect("encrypt garbage");
        let err = engine
            .unwrap_cipher_key(
                &wrapped_garbage,
                &DecryptContext {
                    container_key: ContainerKey::User(&user_key),
                    cipher_key: None,
                    verifying_key: None,
                    require_signature_if_present: false,
                },
            )
            .expect_err("unwrap_cipher_key must reject invalid key bytes");
        assert_eq!(err, CryptoError::InvalidKey);
    }

    #[test]
    fn test_official_sdk_cbor_vectors_all_cipher_types() {
        use bitwarden_crypto::{BitwardenLegacyKeyBytes, SymmetricCryptoKey};

        const VECTORS: &[(&str, &str, &str, &str)] = &[
            (
                "secureNote",
                "pQEEAlCaokgVSxN9/91ldE8dxO6XAwMEgQQgWCDewhgXk6Aa3zs1Z/sEWOamUZNd6gUAnw1LLv5Y9zfewAQEBAQ=",
                "g1hHpQEDA3gjYXBwbGljYXRpb24veC5iaXR3YXJkZW4uY2Jvci1wYWRkZWQEUJqiSBVLE33/3WV0Tx3E7pc6AAE4gQI6AAE4gAGhBUz7JektkAWXSeN3039YdmbFif4KFhV4rp2Y+bo965vKZ5hf7DP7BYUGJsygeRN0e30k0JYiYcrQoLusbdqV/mM4KYvxvmsaHUoxTOkjcIvIWHZDsrZTiykwPKDuwhM/0YOv1j5hodQAN1l3s47clSMoRZj7o1y9133O3ew3R4gJPUivgZU=",
                "Test Secure Note",
            ),
            (
                "login",
                "pQEEAlAPiJuk0g1gP+wJaLiQu5I8AwMEgQQgWCAj4jncSOTYNONjGNiV6dS5cI0dHd2CT+WZd+U4Ico24wQEBAQ=",
                "g1hHpQEDA3gjYXBwbGljYXRpb24veC5iaXR3YXJkZW4uY2Jvci1wYWRkZWQEUA+Im6TSDWA/7AlouJC7kjw6AAE4gQI6AAE4gAGhBUz9wJ+LiuSbPq/KWCdZAvXL/naP/T1Nwq6W5PifCb3wLwRX9GG3+q1E6LyKy4CXFUPTqo6H8zprGTa37Zi+Jim3/B2VUSwU2TWx/tks4w5uSD8kMlGFst3FDp6Z5kIYJqhdU/QTZ+7a7AqSPknMjCqvyQ5uOP+MfXm2K8atZrrudZExbprYD028P0zaJlSZYyshziyZvZ0PRNu3JI/4gAd+HmCL9/xCiraq+d43CSo8JLhcD5OY+2BB3wrjwLGGcmPrSMfMN4/OvYWZhm03bJUli3tLhJ9Q8GWydCyukg2pw7DuQu0BAAM6tMAOOfuRXw/X2cKoH9TWBlstsb8l9ILKJBqWQzn9dIWlphyCq/7bBsUyk9W828e6B7uYJIpkdTXRqmmyWdvgtZXFoDDYnoVBskngsefHtkI4G0CFSnNPO6T69aJHSSDAxwHGZpkoXXA8AYl5WmDcLmj9luODqEnc9GcqPvwHIPG5g8pkWZvO171yJKtj4tiSgjwOYa5b52XePsP6HZvu92Tx2Ttz50ic+NXvvLIhzRb9dGdUaiJtqK+apBl4DYyyU/2BMcDN5YTqCh3C3/dy8LXua52uMy6A8OkGpB/3vWtdIUYgkj7+AJ6iVTTW5fcveG7xk56icr0iBMf66W1EnHXov2/ElzumXoTWJSOl0+kr0FnxLv3JlhJ3cm3k5qQSIpYX19cUyMh+yGAvQ7bmemailRXEeXUbFSFQF78oWciqVOrLtIREaOMK27lM+jcWm9btjsIRxLuyFD5EJBoTgOlA+kZMn4pFWz2AEywVloyeXTBzNSnuUF7CiXorG5V3XGm9sPubbibQkqjMt4y0oFtngqHXKnKfvSUZ5+o6lhYOGYNK2TiBIJgAXMB8Sfo1J/45zWtKSKWsa2mdKGQ9tm8Kr+O/8I0zegdrWyUS7kYwDzKJj1TGxRQLVLwgzNYCK+oXvmpkC2KIQ/lPg+/zMVW7w9WpycDiC5EacgEedlXdSA5dtiA2RlHnBrK764JJ1PPAGFtUn3lwbsae",
                "Test Login",
            ),
            (
                "card",
                "pQEEAlCOneAvUpRs1bkY1G9d0HxpAwMEgQQgWCD9DYLYWqJdpI8czBpGAOv6kXC9q1se0Er1YsR/1QGADgQEBAQ=",
                "g1hHpQEDA3gjYXBwbGljYXRpb24veC5iaXR3YXJkZW4uY2Jvci1wYWRkZWQEUI6d4C9SlGzVuRjUb13QfGk6AAE4gQI6AAE4gAGhBUwA8OpzwwkmV3h49A5YtnbGJfwOcro4wPy7oz94jSe3lOzZ8HWApuTBdb+bbMWgE41aFA4dIOpK75sJ6tyOfSjne2hXbaFodCiV0NQTFaySxTmlvGy5jkM1V4QNRb3oqZpjHS3OQKofYPMPF9Ej/5ZiDLtMbg3dr2fDGv6lp88/eWbVk99axYsu5ha2tBnAF7/oOMH7kL13ZeQKTQDhDs3eD/4WQmO0QkhSjqzYY+/YOQYqhlU5kXkgEC5fyEXC2T99lcTZ",
                "Test Card",
            ),
            (
                "identity",
                "pQEEAlAMZd6ap8zi/tpJkrHNH8XYAwMEgQQgWCBkTwn0OLhmIkJo1OOX5oASqjxdJHJyKkgVvq04Kmm4/QQEBAQ=",
                "g1hHpQEDA3gjYXBwbGljYXRpb24veC5iaXR3YXJkZW4uY2Jvci1wYWRkZWQEUAxl3pqnzOL+2kmSsc0fxdg6AAE4gQI6AAE4gAGhBUx20m3PMk2HXJqRp8RZAZcwDPowg8xsr9fSA6TTgc/GQeOtPQDxRAoBPySS2ynlUIiXSn61JiwwVmPhx14jxXcSEm9CFkv2iAvc67ucwBWfv8hCG0j+piB1rYEuJe10V8Vb4U3x55HKSN/xI+Psqx5WL9iJNOLmTe+WxrHQLKMoapAdoEZ8lTGAX6x9zIY3niJ7Ct77yL5JycFkpdrXPcCxsBdw6zxxQwsx4RKz33CmCl9GKOMm8MiefWWOfyy1PD0U2M2+rnCDxcQ5Dk4rR8A+xQbHC5fAVkLtuYxYE0fdHwW+WQh6rMtOTAFz/0Gi66mb3RHhXgsj8UkA/reu+frAAPDsV+zNkcQg2Ff07iQPYRMbZH/mAaIUE00IwhhacaiRlyrRzcR/lXdx0rABOBdR36XgowFQql9cHRgRJC7FpGgRr0vyh81DHLC4q3mtHMykGCkeSi1Gn7c5kAKiss8gAdPlULVQf2l8GpDwtZK4y813h87DQasND/3XlDMLiZlf39B3f22VdEU9VGYKYXguDQxThPUvCBQ2NWC9FnVvjGZ39aR6Gw==",
                "Test Identity",
            ),
            (
                "sshKey",
                "pQEEAlBqlZpO8adnuQ/yGgGMfkzFAwMEgQQgWCD55+AbYHk2ymJGpP0aMwzUVGg2Yt6ZJuPA5o4aLWexrAQEBAQ=",
                "g1hHpQEDA3gjYXBwbGljYXRpb24veC5iaXR3YXJkZW4uY2Jvci1wYWRkZWQEUGqVmk7xp2e5D/IaAYx+TMU6AAE4gQI6AAE4gAGhBUwJ4TzekCspCMVPjshZAUtpSZuvn2qgDLC1A0ZWiO4cxKJ/I1Xo1dMeqXpMPwBtXmV/wiOe9korAocRWsDM52BwEHJEXQa1hOi70IlD6y4awMjUgjoNNtRqgr4MHRjcs/muGA7OL6GDiZZJMBM7coRY21jtIDu8Iedcf0ExsrSAWJ0KcNAZCRzs99fAY9F2bBBZfxdKulRL9sfVp+ClgWjXTpPHyX1Rj22G+IiA4a+mL6H8Ofv898HTUH8ia7jyoloT/1ZiQZk5Ma1OLz/viy8HIgbF5G66bJTCDoggDZyW27x8Uz1NKAsxXh0XbwRCGXTZqTyE6O4jP6lEaDj/K9kVxsYXAY4GzlfIiL3Ui3WzPDHxNhJ0vBZne1lL8/XMeDM1PDWrnx8iqSW7W/Nj54QZ5aBeTehoOLziNH7gkNH3VUp1gsGyFwmwTq399GqeP5uFEfv8I3LXP4wW",
                "Test SSH Key",
            ),
            (
                "bankAccount",
                "pQEEAlBRIdXqvrNOfkzeLHxjudmcAwMEgQQgWCDIEqq6E9Dq35sIu0/PTsgNL2eeXWx8bpYKF0/vwkCrnAQEBAQ=",
                "g1hHpQEDA3gjYXBwbGljYXRpb24veC5iaXR3YXJkZW4uY2Jvci1wYWRkZWQEUFEh1eq+s05+TN4sfGO52Zw6AAE4gQI6AAE4gAGhBUw1W01pp8/7T74igmFZAUPOFKq8Oa0lA6sBTD+HzsbHfCs34ObvbS2wdRKTE/byFr0XUUe52I2K5woob2a88V3uo+Z5RUGoMAoMDa112jTE9G0STkHW/a2NQcf+MymjDYJpXcvk1apUWGHoaP3zMEwpn66TruyhygeNKi+/9NEzAcGw4aFdihsuFkwnv/BcHu1taA3QrmApluvlm0Nz5HFA/AZ+7Xsji1cavU1z5SwFE4oYhr5WNWrd1iq6Jobse+stYIPqvglAlbBxVMviFtF69I8KjUAzlrncirxlPTYpdnjlACcKYNKpUQKDd2HR7/V1/LLN+loyd7Zf5RYnmxjhhYITRPC29mzWKmclKR8gqMA0owUi3JZUV3AAXOEeHuvwLQDyq5LAltWYg5rL7Qnh9UrvUAmIKQw03UTI/GAsW4CZ8QjotHnu/YnKP0n9npUCPw==",
                "Test Bank Account",
            ),
            (
                "passport",
                "pQEEAlAdd8yJ1rFEAWuksaEb7KB9AwMEgQQgWCC4bMyBmuJbMrswZCSjLRdwkadM2KpUPyuxV4BAWi0RkAQEBAQ=",
                "g1hHpQEDA3gjYXBwbGljYXRpb24veC5iaXR3YXJkZW4uY2Jvci1wYWRkZWQEUB13zInWsUQBa6SxoRvsoH06AAE4gQI6AAE4gAGhBUyuATHGH/+PUzxQ1PBZAX7OOV2WTlm8knramEjS2jv3JtN0XcvlWEODa69gMimmlHN/ar3BRiMsa1aE5Fgp7utumJAWmgoSry5hhuxC6s3XuBcjmnJp1cVDvDT641b/JXGXKrLCMg6Bam9J4g1q+cvhVJwI7I6ysHBWlBp0Ej/iX8ePx1zgiADvswvdy6zDPTODk6qAJ+3mZyWdKs7OzNexPUz7TJtrBgCuPxduCsfLiTHAQARV9KEF9Z/KHflEYN3Kmvp6iFqbNFp5DhC/9auESP03Hsdnmf6lYBJWIA5Hzmntmw3YUvQzvCImT8vXDqpI1KeWK+1L1kuZhIWSq8/iCssAtn2S+WIS0frIKXlkblbHv7BDDfcz88dZH4Ev5sr3kAQuoeV3ec352g4ewhRLOD+1fXaCsQtyPF/SvqOLjZYxWfW0qcBJ5MK2XeuMoVGLYguvZ+S9Xr++vG7hjGMbu/Ztia+56NoaCDNkBE/E+Uv0t8C/3f0biGgDOH+WZZvw3+KiTRNwjcPL28qc",
                "Test Passport",
            ),
            (
                "driversLicense",
                "pQEEAlAh7X5+MDiYrWLAVtBecSZDAwMEgQQgWCAFjJ1GLG3Vc0lzbpWcZfPTG9/ukLIAet+2fHkMr8MvAAQEBAQ=",
                "g1hHpQEDA3gjYXBwbGljYXRpb24veC5iaXR3YXJkZW4uY2Jvci1wYWRkZWQEUCHtfn4wOJitYsBW0F5xJkM6AAE4gQI6AAE4gAGhBUzpEmg3TfBSO0qSElFZAVFcHN2SAyu3qBqVEwtz7oYZEfhB34ZWFkZEbgXSwDqsoAXsEiSRi3BCJhZlLppI9UMFkRFQ1OtGCA4rjFsE6wdxjXDhJYbX+PMuP878Y42mZlvJBUfEPd06Loi5ZUos4XdZ3NKdmBSJTyvsPE4GvA+pes5d0iN6SK5vRd/t42wHEriEvPpcAPsbFPV6p94B+278sGk4KGv6tEz5pnCx1D3wjTmwMCfQXdhqyaQI+K6Sm3W+3PT3HR4OwgBuxrr1snpDOpPcrd+jwowlyvYV+Jug2ajl31gYWPq2IGF9MMikVly7e34d5U6RIGUI3QtVOcjp3B8T4IcifctbSA4kSaqRFxi6q7QKxN5HOFu6wcGe4e+c+VQIbbUWV4i6c5AE4l3zYZJARpWO3sHoVxcecKlVQe62TZ96avZGyWhr+ieIedrglPId8aiky9pUfcUSHqdx",
                "Test Driver's License",
            ),
        ];

        let wrapping_key = generate_xaes256_gcm_key();
        let sym_wrap = v2::symmetric_key_from_any_bytes(wrapping_key.as_bytes()).expect("wrap key");

        for (expected_tag, cek_b64, env_b64, expected_name) in VECTORS {
            let cek_bytes = STANDARD.decode(cek_b64).expect("cek b64");
            let cek =
                SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(cek_bytes.as_slice()))
                    .expect("parse cek");
            let store: KeyStore<KeyStoreIds> = KeyStore::default();
            let mut ks_ctx = store.context_mut();
            let wrap_slot = ks_ctx.add_local_symmetric_key(sym_wrap.clone());
            let cek_slot = ks_ctx.add_local_symmetric_key(cek);
            let wrapped_cek = ks_ctx
                .wrap_symmetric_key(wrap_slot, cek_slot)
                .expect("wrap cek");
            let sealed = serde_json::to_string(&json!({
                "format_version": 1,
                "wrapped_cek": wrapped_cek.to_string(),
                "envelope": env_b64,
            }))
            .expect("serialize sealed blob");

            let plaintext =
                unseal_cipher_blob(&sealed, wrapping_key.as_bytes()).expect("unseal sdk vector");
            let parsed: serde_json::Value = serde_json::from_slice(&plaintext).expect("valid json");
            assert_eq!(parsed["name"], json!(expected_name));
            assert_eq!(parsed["typeData"]["type"], json!(expected_tag));
        }
    }
}
