use bitwarden_crypto_primitives::{hkdf, random};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::kdf::{self, KdfConfig};
use crate::types::{EncryptedBlob, MasterKey};
use crate::v1::{CryptoEngine, DefaultCryptoEngine};

/// Default PBKDF2-SHA256 iteration count for Bitwarden password-protected JSON exports.
pub const DEFAULT_EXPORT_KDF_ITERATIONS: u32 = 600_000;

const EXPORT_SALT_LEN: usize = 32;
const EXPORT_VALIDATION_LEN: usize = 16;
const STRETCHED_PART_LEN: usize = 32;
const STRETCHED_KEY_LEN: usize = 64;
const KDF_TYPE_PBKDF2_SHA256: u8 = 0;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PasswordProtectedExportEnvelope {
    encrypted: bool,
    password_protected: bool,
    salt: String,
    kdf_type: u8,
    kdf_iterations: u32,
    #[serde(rename = "encKeyValidation_DO_NOT_EDIT")]
    enc_key_validation: String,
    data: String,
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn stretch_export_key(
    master_key: &MasterKey,
) -> Result<Zeroizing<[u8; STRETCHED_KEY_LEN]>, CryptoError> {
    let mut stretched = Zeroizing::new([0u8; STRETCHED_KEY_LEN]);
    hkdf::expand(
        master_key.as_bytes(),
        b"enc",
        &mut stretched[..STRETCHED_PART_LEN],
    )
    .map_err(|_| CryptoError::InvalidKey)?;
    hkdf::expand(
        master_key.as_bytes(),
        b"mac",
        &mut stretched[STRETCHED_PART_LEN..],
    )
    .map_err(|_| CryptoError::InvalidKey)?;
    Ok(stretched)
}

/// Encrypts a plaintext vault JSON document into Bitwarden's password-protected encrypted JSON
/// export format (`encrypted: true`, `passwordProtected: true`, PBKDF2-SHA256 + AES-256-CBC-HMAC).
///
/// The generated salt is lowercase hex so `BwMasterKey::derive`'s email normalization leaves it
/// bit-for-bit identical across Bitwarden clients.
pub fn encrypt_password_protected_export(
    plaintext_json: &[u8],
    export_password: &str,
    kdf_iterations: u32,
) -> Result<Zeroizing<String>, CryptoError> {
    if export_password.is_empty() {
        return Err(CryptoError::KdfError(
            "export password must not be empty".to_string(),
        ));
    }
    if kdf_iterations == 0 {
        return Err(CryptoError::KdfError(
            "export KDF iterations must be > 0".to_string(),
        ));
    }

    let mut salt_bytes = [0u8; EXPORT_SALT_LEN];
    random::fill_bytes(&mut salt_bytes);
    let salt = hex_encode_lower(&salt_bytes);

    let mut validation_bytes = [0u8; EXPORT_VALIDATION_LEN];
    random::fill_bytes(&mut validation_bytes);
    let validation_token = Zeroizing::new(hex_encode_lower(&validation_bytes));

    let master_key = kdf::derive_master_key(
        &salt,
        export_password,
        &KdfConfig::Pbkdf2Sha256 {
            iterations: kdf_iterations,
        },
    )?;
    let stretched = stretch_export_key(&master_key)?;
    let engine = DefaultCryptoEngine;

    let enc_key_validation =
        engine.encrypt_v1(validation_token.as_bytes(), stretched.as_slice())?;
    let data = engine.encrypt_v1(plaintext_json, stretched.as_slice())?;

    let envelope = PasswordProtectedExportEnvelope {
        encrypted: true,
        password_protected: true,
        salt,
        kdf_type: KDF_TYPE_PBKDF2_SHA256,
        kdf_iterations,
        enc_key_validation: enc_key_validation.0,
        data: data.0,
    };

    let json = serde_json::to_string_pretty(&envelope)
        .map_err(|err| CryptoError::InvalidEncoding(err.to_string()))?;
    Ok(Zeroizing::new(json))
}

/// Decrypts a Bitwarden password-protected encrypted JSON export back to its plaintext JSON bytes.
///
/// Fails closed if the envelope flags/KDF are invalid, the password is wrong (verified against
/// `encKeyValidation_DO_NOT_EDIT`), or any HMAC fails verification.
pub fn decrypt_password_protected_export(
    encrypted_json: &str,
    export_password: &str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if export_password.is_empty() {
        return Err(CryptoError::DecryptionFailed);
    }

    let envelope: PasswordProtectedExportEnvelope =
        serde_json::from_str(encrypted_json).map_err(|_| CryptoError::DecryptionFailed)?;

    if !envelope.encrypted || !envelope.password_protected {
        return Err(CryptoError::DecryptionFailed);
    }
    if envelope.kdf_type != KDF_TYPE_PBKDF2_SHA256 || envelope.kdf_iterations == 0 {
        return Err(CryptoError::UnsupportedEncryptionVersion(format!(
            "export-kdf-{}",
            envelope.kdf_type
        )));
    }
    if envelope.salt.is_empty() {
        return Err(CryptoError::DecryptionFailed);
    }

    let master_key = kdf::derive_master_key(
        &envelope.salt,
        export_password,
        &KdfConfig::Pbkdf2Sha256 {
            iterations: envelope.kdf_iterations,
        },
    )?;
    let stretched = stretch_export_key(&master_key)?;
    let engine = DefaultCryptoEngine;

    // Validate the password canary before attempting to decrypt the full vault payload.
    let _validation = engine.decrypt_v1(
        &EncryptedBlob(envelope.enc_key_validation),
        stretched.as_slice(),
    )?;

    engine.decrypt_v1(&EncryptedBlob(envelope.data), stretched.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_protected_export_roundtrip_and_guards() {
        let sample = br#"{"encrypted":false,"folders":[],"items":[{"name":"demo"}]}"#;
        let enc = encrypt_password_protected_export(sample, "correct-export-pass", 5_000)
            .expect("encrypt export");

        let parsed: serde_json::Value = serde_json::from_str(enc.as_str()).expect("valid json");
        assert_eq!(parsed["encrypted"], serde_json::json!(true));
        assert_eq!(parsed["passwordProtected"], serde_json::json!(true));
        assert_eq!(parsed["kdfType"], serde_json::json!(0));
        assert_eq!(parsed["kdfIterations"], serde_json::json!(5_000));
        let salt = parsed["salt"].as_str().expect("salt string");
        assert_eq!(salt.len(), EXPORT_SALT_LEN * 2);
        assert_eq!(salt, salt.to_ascii_lowercase());
        assert!(parsed["encKeyValidation_DO_NOT_EDIT"]
            .as_str()
            .unwrap()
            .starts_with("2."));
        assert!(parsed["data"].as_str().unwrap().starts_with("2."));

        let dec = decrypt_password_protected_export(enc.as_str(), "correct-export-pass")
            .expect("decrypt export");
        assert_eq!(dec.as_slice(), sample);

        // Wrong password must fail closed.
        let wrong = decrypt_password_protected_export(enc.as_str(), "wrong-password");
        assert!(wrong.is_err());

        // Empty password must fail closed on both encrypt and decrypt.
        assert!(encrypt_password_protected_export(sample, "", 5_000).is_err());
        assert!(decrypt_password_protected_export(enc.as_str(), "").is_err());

        // Tampered data MAC must fail closed.
        let mut tampered = parsed;
        let orig = tampered["data"].as_str().unwrap().to_string();
        let mut chars: Vec<char> = orig.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
        tampered["data"] = serde_json::json!(chars.into_iter().collect::<String>());
        let tampered_str = serde_json::to_string(&tampered).unwrap();
        assert!(decrypt_password_protected_export(&tampered_str, "correct-export-pass").is_err());
    }
}
