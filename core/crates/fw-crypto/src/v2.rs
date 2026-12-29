use std::str::FromStr;

use bitwarden_crypto::{
    BitwardenLegacyKeyBytes, EncString, KeyDecryptable, KeyEncryptable, KeyStore,
    MasterKey as BwMasterKey, OctetStreamBytes, PrivateKey, PublicKey,
    PublicKeyEncryptionAlgorithm, SymmetricCryptoKey, SymmetricKeyAlgorithm, UnsignedSharedKey,
    UnsignedSharedKeyNamespace, XChaCha20Poly1305Key,
};
use bitwarden_crypto_primitives::hkdf;
use coset::{iana::KeyOperation, RegisteredLabelWithPrivate};
use zeroize::Zeroizing;

use crate::{
    error::CryptoError,
    router::detect_profile,
    signing::{
        sign_detached_payload, split_signed_blob, verify_detached_if_present, DOMAIN_ORG_KEY,
        DOMAIN_USER_KEY,
    },
    types::{
        CipherKey, EncryptedBlob, EncryptionProfile, MasterKey, OrgKey, SignatureStatus,
        SigningKeyHandle, UserKey, VerifyingKeyHandle,
    },
    v1::KeyStoreIds,
};

const MASTER_KEY_LEN: usize = 32;
const COSE_KEY_ID_LEN: usize = 16;
const MIN_PADDED_COSE_KEY_LEN: usize = 65;
const XAES_256_GCM_COSE_ALG: i64 = -70010;
const HKDF_INFO_MASTER_WRAP_KEY: &[u8] = b"fw-crypto:v2:master-wrap-key";
const HKDF_INFO_MASTER_WRAP_KID: &[u8] = b"fw-crypto:v2:master-wrap-kid";

pub(crate) const V2_ATTACHMENT_DISCRIMINATOR: u8 = 0x07;

/// Generates a fresh v2 XAES-256-GCM symmetric cipher key encoded as a padded COSE key.
pub fn generate_xaes256_gcm_key() -> CipherKey {
    let key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::XAes256Gcm);
    CipherKey::new(key.to_encoded().as_ref().to_vec())
}

/// Generates a fresh v2 XChaCha20-Poly1305 symmetric cipher key encoded as a padded COSE key.
pub fn generate_xchacha20_poly1305_key() -> CipherKey {
    let key = SymmetricCryptoKey::XChaCha20Poly1305Key(XChaCha20Poly1305Key::make());
    CipherKey::new(key.to_encoded().as_ref().to_vec())
}

/// Generates a composite ML-KEM-1024 + ECDH-P384 keypair for v2 organization key sharing.
///
/// Returns `(encoded_public_key, zeroizing_encoded_private_key)`.
pub fn generate_org_keypair_v2() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
    let private_key = PrivateKey::make(PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384);
    let public_key = private_key.to_public_key();
    let pub_encoded = public_key
        .to_encoded()
        .map_err(|_| CryptoError::InvalidKey)?;
    let priv_encoded = private_key
        .to_encoded()
        .map_err(|_| CryptoError::InvalidKey)?;
    Ok((pub_encoded, priv_encoded))
}

/// Encapsulates an organization key to a composite ML-KEM-1024 + ECDH-P384 public key.
pub fn encapsulate_org_key_v2(
    public_key_bytes: &[u8],
    org_key: &OrgKey,
    signing_key: Option<&SigningKeyHandle>,
) -> Result<EncryptedBlob, CryptoError> {
    let public_key =
        PublicKey::from_encoded(public_key_bytes).map_err(|_| CryptoError::InvalidKey)?;
    let sym_org_key = symmetric_key_from_any_bytes(org_key.as_bytes())?;

    let key_store: KeyStore<KeyStoreIds> = KeyStore::default();
    let mut ctx = key_store.context_mut();
    let org_slot = ctx.add_local_symmetric_key(sym_org_key);
    let shared_key = UnsignedSharedKey::encapsulate(
        org_slot,
        &public_key,
        UnsignedSharedKeyNamespace::OrganizationKey,
        &ctx,
    )
    .map_err(|_| CryptoError::InvalidKey)?;

    let base = shared_key.to_string();
    attach_optional_signature(base, DOMAIN_ORG_KEY, signing_key)
}

/// Wraps a user key under a master key using a v2 COSE_Encrypt0 XAES-256-GCM envelope.
///
/// Note: upstream `bitwarden-crypto 4.0.0` `MasterKey::decrypt_user_key` rejects `7.` COSE_Encrypt0
/// user keys, so `fw-crypto` derives an HKDF-SHA256 XAES-256-GCM wrapping key from the master key
/// for `7.` user-key envelopes while still accepting upstream `0.`/`2.` wrapped COSE user keys.
pub fn wrap_user_key_v2(
    master_key: &MasterKey,
    user_key: &UserKey,
    signing_key: Option<&SigningKeyHandle>,
) -> Result<EncryptedBlob, CryptoError> {
    let _validated = symmetric_key_from_any_bytes(user_key.as_bytes())?;
    let wrapping_key = derive_master_wrapping_key_v2(master_key)?;
    let enc = (&OctetStreamBytes::from(user_key.as_bytes()))
        .encrypt_with_key(&wrapping_key)
        .map_err(|_| CryptoError::InvalidKey)?;
    attach_optional_signature(enc.to_string(), DOMAIN_USER_KEY, signing_key)
}

/// Wraps an organization key under a v2 user key using COSE_Encrypt0 with optional signature.
pub fn wrap_org_key_v2(
    user_key: &UserKey,
    org_key: &OrgKey,
    signing_key: Option<&SigningKeyHandle>,
) -> Result<EncryptedBlob, CryptoError> {
    let _validated = symmetric_key_from_any_bytes(org_key.as_bytes())?;
    let base_blob = encrypt_v2(org_key.as_bytes(), user_key.as_bytes())?;
    attach_optional_signature(base_blob.0, DOMAIN_ORG_KEY, signing_key)
}

fn attach_optional_signature(
    base: String,
    domain: &str,
    signing_key: Option<&SigningKeyHandle>,
) -> Result<EncryptedBlob, CryptoError> {
    if let Some(sk) = signing_key {
        let sig_b64 = sign_detached_payload(sk, domain, &base)?;
        Ok(EncryptedBlob(format!("{base}|{sig_b64}")))
    } else {
        Ok(EncryptedBlob(base))
    }
}

/// Classifies decrypted symmetric key bytes (`UserKey` / `OrgKey` / `CipherKey`) into
/// `EncryptionProfile::V1` (64-byte legacy AES-CBC-HMAC) or `EncryptionProfile::V2`
/// (COSE XAES-256-GCM / XChaCha20-Poly1305).
pub fn classify_symmetric_key(key: &[u8]) -> EncryptionProfile {
    match SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(key)) {
        Ok(SymmetricCryptoKey::Aes256CbcHmacKey(_)) => EncryptionProfile::V1,
        Ok(SymmetricCryptoKey::XAes256GcmKey(_) | SymmetricCryptoKey::XChaCha20Poly1305Key(_)) => {
            EncryptionProfile::V2
        }
        Ok(SymmetricCryptoKey::Aes256CbcKey(_) | SymmetricCryptoKey::Aes256GcmKey(_)) | Err(_) => {
            EncryptionProfile::Unknown("invalid-key".to_string())
        }
    }
}

fn symmetric_key_from_v2_bytes(key: &[u8]) -> Result<SymmetricCryptoKey, CryptoError> {
    let parsed = symmetric_key_from_any_bytes(key)?;
    match parsed {
        SymmetricCryptoKey::XAes256GcmKey(_) | SymmetricCryptoKey::XChaCha20Poly1305Key(_) => {
            Ok(parsed)
        }
        _ => Err(CryptoError::InvalidKey),
    }
}

pub(crate) fn symmetric_key_from_any_bytes(key: &[u8]) -> Result<SymmetricCryptoKey, CryptoError> {
    let parsed = SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(key))
        .map_err(|_| CryptoError::InvalidKey)?;
    match parsed {
        SymmetricCryptoKey::Aes256CbcKey(_) => Err(CryptoError::InvalidKey),
        other => Ok(other),
    }
}

fn pkcs7_pad_cose_key(bytes: &mut Vec<u8>) {
    let pad_len = MIN_PADDED_COSE_KEY_LEN.saturating_sub(bytes.len()).max(1);
    debug_assert!(pad_len <= u8::MAX as usize);
    bytes.resize(bytes.len() + pad_len, pad_len as u8);
}

fn derive_master_wrapping_key_v2(
    master_key: &MasterKey,
) -> Result<SymmetricCryptoKey, CryptoError> {
    if master_key.as_bytes().len() != MASTER_KEY_LEN {
        return Err(CryptoError::InvalidKey);
    }

    let mut enc_key = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    let mut key_id = [0u8; COSE_KEY_ID_LEN];
    hkdf::derive(
        None,
        master_key.as_bytes(),
        HKDF_INFO_MASTER_WRAP_KEY,
        enc_key.as_mut_slice(),
    )
    .map_err(|_| CryptoError::InvalidKey)?;
    hkdf::derive(
        None,
        master_key.as_bytes(),
        HKDF_INFO_MASTER_WRAP_KID,
        &mut key_id,
    )
    .map_err(|_| CryptoError::InvalidKey)?;

    let mut cose_key = coset::CoseKeyBuilder::new_symmetric_key(enc_key.to_vec())
        .key_id(key_id.to_vec())
        .add_key_op(KeyOperation::Encrypt)
        .add_key_op(KeyOperation::Decrypt)
        .add_key_op(KeyOperation::WrapKey)
        .add_key_op(KeyOperation::UnwrapKey)
        .build();
    cose_key.alg = Some(RegisteredLabelWithPrivate::PrivateUse(
        XAES_256_GCM_COSE_ALG,
    ));

    let mut serialized = Zeroizing::new(
        coset::CborSerializable::to_vec(cose_key).map_err(|_| CryptoError::InvalidKey)?,
    );
    pkcs7_pad_cose_key(&mut serialized);

    SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(serialized.as_slice()))
        .map_err(|_| CryptoError::InvalidKey)
}

pub(crate) fn encrypt_v2(plaintext: &[u8], key: &[u8]) -> Result<EncryptedBlob, CryptoError> {
    let sym_key = symmetric_key_from_v2_bytes(key)?;
    let enc = (&OctetStreamBytes::from(plaintext))
        .encrypt_with_key(&sym_key)
        .map_err(|_| CryptoError::InvalidKey)?;
    Ok(EncryptedBlob(enc.to_string()))
}

pub(crate) fn decrypt_v2(
    blob: &EncryptedBlob,
    key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let sym_key = symmetric_key_from_any_bytes(key)?;
    if !blob.0.starts_with("7.") {
        return match detect_profile(&blob.0) {
            EncryptionProfile::Unknown(tag) => Err(CryptoError::UnsupportedEncryptionVersion(tag)),
            _ => Err(CryptoError::DecryptionFailed),
        };
    }

    let enc = EncString::parse_strict(&blob.0).map_err(|_| CryptoError::DecryptionFailed)?;
    let plaintext: Vec<u8> = enc
        .decrypt_with_key(&sym_key)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(Zeroizing::new(plaintext))
}

pub(crate) fn encrypt_attachment_v2(data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let sym_key = symmetric_key_from_v2_bytes(key)?;
    let enc = (&OctetStreamBytes::from(data))
        .encrypt_with_key(&sym_key)
        .map_err(|_| CryptoError::InvalidKey)?;
    enc.to_buffer().map_err(|_| CryptoError::InvalidKey)
}

pub(crate) fn decrypt_attachment_v2(
    data: &[u8],
    key: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let sym_key = symmetric_key_from_any_bytes(key)?;
    let Some(&discriminator) = data.first() else {
        return Err(CryptoError::DecryptionFailed);
    };
    if discriminator != V2_ATTACHMENT_DISCRIMINATOR {
        return Err(CryptoError::UnsupportedEncryptionVersion(format!(
            "0x{discriminator:02x}"
        )));
    }

    let enc = EncString::from_buffer(data).map_err(|_| CryptoError::DecryptionFailed)?;
    let plaintext: Vec<u8> = enc
        .decrypt_with_key(&sym_key)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(Zeroizing::new(plaintext))
}

pub(crate) fn unwrap_user_key_v2(
    master_key: &MasterKey,
    encrypted_key: &EncryptedBlob,
    verifying_key: Option<&VerifyingKeyHandle>,
) -> Result<(UserKey, SignatureStatus), CryptoError> {
    let (base, sig_opt) = split_signed_blob(&encrypted_key.0)?;
    match detect_profile(base) {
        EncryptionProfile::Unknown(tag) => Err(CryptoError::UnsupportedEncryptionVersion(tag)),
        EncryptionProfile::V1 => {
            if !base.starts_with("0.") && !base.starts_with("2.") {
                let prefix = base
                    .split_once('.')
                    .map(|(p, _)| format!("{p}."))
                    .unwrap_or_default();
                return Err(CryptoError::UnsupportedEncryptionVersion(prefix));
            }
            let bw_mk = BwMasterKey::try_from(master_key.as_bytes().to_vec())
                .map_err(|_| CryptoError::InvalidKey)?;
            let enc = EncString::parse_strict(base).map_err(|_| CryptoError::DecryptionFailed)?;
            let sym_key = bw_mk
                .decrypt_user_key(enc)
                .map_err(|_| CryptoError::DecryptionFailed)?;
            Ok((
                UserKey::new(sym_key.to_encoded().as_ref().to_vec()),
                SignatureStatus::Missing,
            ))
        }
        EncryptionProfile::V2 => {
            if !base.starts_with("7.") {
                return Err(CryptoError::UnsupportedEncryptionVersion(
                    "cose-asymmetric".to_string(),
                ));
            }
            let wrapping_key = derive_master_wrapping_key_v2(master_key)?;
            let enc = EncString::parse_strict(base).map_err(|_| CryptoError::DecryptionFailed)?;
            let raw_key_bytes: Zeroizing<Vec<u8>> = Zeroizing::new(
                enc.decrypt_with_key(&wrapping_key)
                    .map_err(|_| CryptoError::DecryptionFailed)?,
            );
            let sym_key = symmetric_key_from_any_bytes(raw_key_bytes.as_slice())?;
            let sig_status =
                verify_detached_if_present(DOMAIN_USER_KEY, base, sig_opt, verifying_key, false)?;
            Ok((
                UserKey::new(sym_key.to_encoded().as_ref().to_vec()),
                sig_status,
            ))
        }
    }
}

fn decrypt_private_key_if_encrypted(
    user_key: &UserKey,
    private_key_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if private_key_bytes.is_empty() {
        return Err(CryptoError::InvalidKey);
    }

    if let Ok(as_str) = std::str::from_utf8(private_key_bytes) {
        if let Some((prefix, _)) = as_str.split_once('.') {
            if prefix == "0" && as_str.contains('|') {
                return Err(CryptoError::UnsupportedEncryptionVersion("0.".to_string()));
            }
            if matches!(prefix, "2" | "7") {
                let enc =
                    EncString::parse_strict(as_str).map_err(|_| CryptoError::DecryptionFailed)?;
                let sym_user_key = symmetric_key_from_any_bytes(user_key.as_bytes())?;
                let dec: Vec<u8> = enc
                    .decrypt_with_key(&sym_user_key)
                    .map_err(|_| CryptoError::DecryptionFailed)?;
                return Ok(Zeroizing::new(dec));
            }
        }
    }

    let mut out = Zeroizing::new(Vec::with_capacity(private_key_bytes.len()));
    out.extend_from_slice(private_key_bytes);
    Ok(out)
}

fn decapsulate_org_key_asymmetric(
    user_key: &UserKey,
    private_key_bytes: &[u8],
    base: &str,
) -> Result<OrgKey, CryptoError> {
    let priv_encoded = decrypt_private_key_if_encrypted(user_key, private_key_bytes)?;
    let private_key =
        PrivateKey::from_encoded(priv_encoded.as_slice()).map_err(|_| CryptoError::InvalidKey)?;
    let shared_key =
        UnsignedSharedKey::from_str(base).map_err(|_| CryptoError::DecryptionFailed)?;

    let key_store: KeyStore<KeyStoreIds> = KeyStore::default();
    let mut ctx = key_store.context_mut();
    let priv_slot = ctx.add_local_private_key(private_key);
    let org_slot = shared_key
        .decapsulate(
            priv_slot,
            UnsignedSharedKeyNamespace::OrganizationKey,
            &mut ctx,
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    #[allow(deprecated)]
    let sym_key = ctx
        .dangerous_get_symmetric_key(org_slot)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(OrgKey::new(sym_key.to_encoded().as_ref().to_vec()))
}

pub(crate) fn unwrap_org_key_v2(
    user_key: &UserKey,
    private_key_bytes: &[u8],
    encrypted_org_key: &EncryptedBlob,
    verifying_key: Option<&VerifyingKeyHandle>,
) -> Result<(OrgKey, SignatureStatus), CryptoError> {
    let (base, sig_opt) = split_signed_blob(&encrypted_org_key.0)?;
    match detect_profile(base) {
        EncryptionProfile::Unknown(tag) => Err(CryptoError::UnsupportedEncryptionVersion(tag)),
        EncryptionProfile::V1 => {
            if !base.starts_with("3.") && !base.starts_with("4.") {
                let prefix = base
                    .split_once('.')
                    .map(|(p, _)| format!("{p}."))
                    .unwrap_or_else(|| "unknown".to_string());
                return Err(CryptoError::UnsupportedEncryptionVersion(prefix));
            }
            let org_key = decapsulate_org_key_asymmetric(user_key, private_key_bytes, base)?;
            Ok((org_key, SignatureStatus::Missing))
        }
        EncryptionProfile::V2 => {
            let org_key = if base.starts_with("7.") {
                let raw_org_bytes =
                    decrypt_v2(&EncryptedBlob(base.to_string()), user_key.as_bytes())?;
                let sym_key = symmetric_key_from_any_bytes(raw_org_bytes.as_slice())?;
                OrgKey::new(sym_key.to_encoded().as_ref().to_vec())
            } else {
                decapsulate_org_key_asymmetric(user_key, private_key_bytes, base)?
            };

            let sig_status =
                verify_detached_if_present(DOMAIN_ORG_KEY, base, sig_opt, verifying_key, false)?;
            Ok((org_key, sig_status))
        }
    }
}

#[cfg(test)]
mod tests {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    use super::*;

    /// Official upstream `bitwarden-crypto` COSE_Encrypt0 vector encrypted with
    /// `Aes256CbcHmacKey` (`0..64`) over `b"Message test vector"`.
    const OFFICIAL_AES256_CBC_HMAC_COSE_ENCRYPT0: &[u8] = &[
        131, 88, 28, 163, 1, 58, 0, 1, 17, 122, 3, 24, 42, 4, 80, 172, 78, 207, 251, 46, 8, 122,
        89, 24, 13, 29, 209, 153, 80, 184, 233, 161, 5, 80, 55, 75, 115, 189, 172, 49, 197, 173,
        86, 194, 208, 7, 37, 220, 26, 141, 88, 64, 126, 139, 170, 11, 45, 71, 157, 51, 11, 88, 143,
        209, 55, 20, 233, 101, 18, 59, 6, 218, 67, 253, 125, 84, 62, 121, 185, 250, 218, 33, 162,
        128, 77, 180, 157, 50, 13, 17, 9, 106, 214, 220, 241, 165, 121, 26, 202, 211, 185, 2, 17,
        180, 133, 229, 38, 180, 249, 13, 113, 124, 67, 36, 112, 254,
    ];

    #[test]
    fn test_type7_cose_decrypt_accepts_aes256_cbc_hmac_key_while_encrypt_rejects_v1_key() {
        let v1_key_bytes: Vec<u8> = (0u8..64).collect();
        let sym_v1 = symmetric_key_from_any_bytes(&v1_key_bytes).expect("parse 64-byte v1 key");
        assert!(matches!(sym_v1, SymmetricCryptoKey::Aes256CbcHmacKey(_)));

        let wire = format!(
            "7.{}",
            STANDARD.encode(OFFICIAL_AES256_CBC_HMAC_COSE_ENCRYPT0)
        );
        let dec = decrypt_v2(&EncryptedBlob(wire), &v1_key_bytes)
            .expect("decrypt_v2 must accept Aes256CbcHmac key for type 7.");
        assert_eq!(dec.as_slice(), b"Message test vector");

        let mut att_buf = Vec::with_capacity(1 + OFFICIAL_AES256_CBC_HMAC_COSE_ENCRYPT0.len());
        att_buf.push(V2_ATTACHMENT_DISCRIMINATOR);
        att_buf.extend_from_slice(OFFICIAL_AES256_CBC_HMAC_COSE_ENCRYPT0);
        let dec_att = decrypt_attachment_v2(&att_buf, &v1_key_bytes)
            .expect("decrypt_attachment_v2 must accept Aes256CbcHmac key for 0x07");
        assert_eq!(dec_att.as_slice(), b"Message test vector");

        // Encrypt paths must remain strictly restricted to V2 keys (XAES-256-GCM / XChaCha20).
        assert_eq!(
            encrypt_v2(b"nope", &v1_key_bytes).unwrap_err(),
            CryptoError::InvalidKey
        );
        assert_eq!(
            encrypt_attachment_v2(b"nope", &v1_key_bytes).unwrap_err(),
            CryptoError::InvalidKey
        );
    }

    #[test]
    fn test_decrypt_private_key_rejects_type0_and_malformed_type2_or_type7() {
        let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
        let type0 = b"0.tn/heK4HLbbEe+yEkC+kvw==|8QM94f7aVTtjm/bmvRdVxOxiLiiZtHYYO7+oBdjFCkilncesx0iVrXPl+tMKqW+Jo7+FtZdPNsTrL6RdoG7i5QbCRVwK+9010+xm7MTQY8s=";
        assert_eq!(
            decrypt_private_key_if_encrypted(&user_key, type0).unwrap_err(),
            CryptoError::UnsupportedEncryptionVersion("0.".to_string())
        );
        assert_eq!(
            decrypt_private_key_if_encrypted(&user_key, b"7.not-valid-cose").unwrap_err(),
            CryptoError::DecryptionFailed
        );
        assert_eq!(
            decrypt_private_key_if_encrypted(&user_key, b"2.broken").unwrap_err(),
            CryptoError::DecryptionFailed
        );
    }
}
