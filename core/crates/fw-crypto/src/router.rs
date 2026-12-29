use std::str::FromStr;

use bitwarden_crypto::UnsignedSharedKey;
use zeroize::Zeroizing;

use crate::{
    blob,
    error::CryptoError,
    signing::{
        sign_detached_payload, split_signed_blob, verify_detached_if_present, DOMAIN_ENC_DATA,
    },
    types::{
        CipherKey, DecryptContext, DecryptedPayload, EncryptContext, EncryptedBlob,
        EncryptionProfile, SignatureStatus,
    },
    v1::CryptoEngine,
    v2,
};

/// Classifies an encrypted Bitwarden string into `V1`, `V2`, or `Unknown(tag)`.
pub fn detect_profile(raw: &str) -> EncryptionProfile {
    if let Some((prefix, _)) = raw.split_once('.') {
        return match prefix {
            "0" | "2" | "3" | "4" => EncryptionProfile::V1,
            "7" => EncryptionProfile::V2,
            other => EncryptionProfile::Unknown(format!("{other}.")),
        };
    }

    let base = match split_signed_blob(raw) {
        Ok((b, _)) => b,
        Err(_) => return EncryptionProfile::Unknown("unknown".to_string()),
    };

    if let Ok(UnsignedSharedKey::CoseEncrypt { .. }) = UnsignedSharedKey::from_str(base) {
        return EncryptionProfile::V2;
    }

    EncryptionProfile::Unknown("unknown".to_string())
}

fn check_encrypt_guards(ctx: &EncryptContext<'_>) -> Result<(), CryptoError> {
    if let EncryptionProfile::Unknown(tag) = &ctx.container_profile {
        return Err(CryptoError::UnsupportedEncryptionVersion(tag.clone()));
    }
    if let Some(EncryptionProfile::Unknown(tag)) = &ctx.existing_item_profile {
        return Err(CryptoError::UnsupportedEncryptionVersion(tag.clone()));
    }
    if ctx.existing_item_profile == Some(EncryptionProfile::V2)
        && ctx.container_profile == EncryptionProfile::V1
        && !ctx.allow_explicit_org_v1_downgrade
    {
        return Err(CryptoError::DowngradeBlocked);
    }
    if ctx.container_profile == EncryptionProfile::V1 && ctx.signing_key.is_some() {
        return Err(CryptoError::UnsupportedEncryptionVersion(
            "v1-signature".to_string(),
        ));
    }
    Ok(())
}

fn select_encrypt_key<'a>(ctx: &'a EncryptContext<'a>) -> &'a [u8] {
    ctx.cipher_key
        .map(|k| k.as_bytes())
        .unwrap_or_else(|| ctx.container_key.as_bytes())
}

pub(crate) fn select_decrypt_key<'a>(ctx: &'a DecryptContext<'a>) -> &'a [u8] {
    ctx.cipher_key
        .map(|k| k.as_bytes())
        .unwrap_or_else(|| ctx.container_key.as_bytes())
}

pub(crate) fn encrypt_for_container<E: CryptoEngine>(
    engine: &E,
    plaintext: &[u8],
    ctx: &EncryptContext<'_>,
) -> Result<EncryptedBlob, CryptoError> {
    check_encrypt_guards(ctx)?;
    let key = select_encrypt_key(ctx);

    match ctx.container_profile {
        EncryptionProfile::V1 => engine.encrypt_v1(plaintext, key),
        EncryptionProfile::V2 => {
            let blob = v2::encrypt_v2(plaintext, key)?;
            if let Some(sk) = ctx.signing_key {
                let sig_b64 = sign_detached_payload(sk, DOMAIN_ENC_DATA, &blob.0)?;
                Ok(EncryptedBlob(format!("{}|{sig_b64}", blob.0)))
            } else {
                Ok(blob)
            }
        }
        EncryptionProfile::Unknown(ref tag) => {
            Err(CryptoError::UnsupportedEncryptionVersion(tag.clone()))
        }
    }
}

pub(crate) fn decrypt_auto<E: CryptoEngine>(
    engine: &E,
    blob: &EncryptedBlob,
    ctx: &DecryptContext<'_>,
) -> Result<DecryptedPayload, CryptoError> {
    let (base, sig_opt) = split_signed_blob(&blob.0)?;
    let profile = detect_profile(base);
    let key = select_decrypt_key(ctx);

    match profile {
        EncryptionProfile::Unknown(tag) => Err(CryptoError::UnsupportedEncryptionVersion(tag)),
        EncryptionProfile::V1 => {
            let plaintext = engine.decrypt_v1(&EncryptedBlob(base.to_string()), key)?;
            Ok(DecryptedPayload {
                plaintext,
                profile: EncryptionProfile::V1,
                signature: SignatureStatus::Missing,
            })
        }
        EncryptionProfile::V2 => {
            let plaintext = v2::decrypt_v2(&EncryptedBlob(base.to_string()), key)?;
            let signature = verify_detached_if_present(
                DOMAIN_ENC_DATA,
                base,
                sig_opt,
                ctx.verifying_key,
                ctx.require_signature_if_present,
            )?;
            Ok(DecryptedPayload {
                plaintext,
                profile: EncryptionProfile::V2,
                signature,
            })
        }
    }
}

pub(crate) fn encrypt_attachment_auto<E: CryptoEngine>(
    engine: &E,
    data: &[u8],
    ctx: &EncryptContext<'_>,
) -> Result<Vec<u8>, CryptoError> {
    check_encrypt_guards(ctx)?;
    let key = select_encrypt_key(ctx);

    match ctx.container_profile {
        EncryptionProfile::V1 => engine.encrypt_attachment_v1(data, key),
        EncryptionProfile::V2 => {
            if ctx.signing_key.is_some() {
                return Err(CryptoError::UnsupportedEncryptionVersion(
                    "v2-attachment-signature".to_string(),
                ));
            }
            v2::encrypt_attachment_v2(data, key)
        }
        EncryptionProfile::Unknown(ref tag) => {
            Err(CryptoError::UnsupportedEncryptionVersion(tag.clone()))
        }
    }
}

pub(crate) fn unwrap_cipher_key_auto<E: CryptoEngine>(
    engine: &E,
    blob: &EncryptedBlob,
    ctx: &DecryptContext<'_>,
) -> Result<(CipherKey, SignatureStatus), CryptoError> {
    if let Some(res) = blob::try_unwrap_cipher_key(blob, ctx)? {
        return Ok(res);
    }
    let dec = decrypt_auto(engine, blob, ctx)?;
    if matches!(
        v2::classify_symmetric_key(dec.plaintext.as_slice()),
        EncryptionProfile::Unknown(_)
    ) {
        return Err(CryptoError::InvalidKey);
    }
    Ok((CipherKey::new(dec.plaintext.to_vec()), dec.signature))
}

pub(crate) fn unseal_cipher_blob_auto(
    opaque_blob: &str,
    ctx: &DecryptContext<'_>,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let key = select_decrypt_key(ctx);
    blob::unseal_cipher_blob(opaque_blob, key)
}

pub(crate) fn seal_cipher_blob_auto(
    content_json: &[u8],
    ctx: &EncryptContext<'_>,
) -> Result<String, CryptoError> {
    check_encrypt_guards(ctx)?;
    if ctx.signing_key.is_some() {
        return Err(CryptoError::UnsupportedEncryptionVersion(
            "v2-cipher-blob-signature".to_string(),
        ));
    }
    let key = select_encrypt_key(ctx);
    blob::seal_cipher_blob(content_json, key)
}

pub(crate) fn decrypt_attachment_auto<E: CryptoEngine>(
    engine: &E,
    data: &[u8],
    profile: &EncryptionProfile,
    ctx: &DecryptContext<'_>,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if let EncryptionProfile::Unknown(tag) = profile {
        return Err(CryptoError::UnsupportedEncryptionVersion(tag.clone()));
    }

    let key = select_decrypt_key(ctx);
    let Some(&discriminator) = data.first() else {
        return Err(CryptoError::DecryptionFailed);
    };

    match discriminator {
        0x02 => {
            if *profile == EncryptionProfile::V2
                || v2::classify_symmetric_key(key) == EncryptionProfile::V2
            {
                return Err(CryptoError::DowngradeBlocked);
            }
            engine.decrypt_attachment_v1(data, key)
        }
        v2::V2_ATTACHMENT_DISCRIMINATOR => v2::decrypt_attachment_v2(data, key),
        other => Err(CryptoError::UnsupportedEncryptionVersion(format!(
            "0x{other:02x}"
        ))),
    }
}
