use bitwarden_crypto::{EncString, KeyDecryptable, KeyEncryptable, PinKey};
use bitwarden_crypto_primitives::random;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::kdf::KdfConfig;

/// Default PBKDF2-SHA256 iteration count for Bitwarden password-protected JSON exports.
pub const DEFAULT_EXPORT_KDF_ITERATIONS: u32 = 600_000;

const EXPORT_SALT_LEN: usize = 32;
const EXPORT_VALIDATION_LEN: usize = 16;
const KDF_TYPE_PBKDF2_SHA256: u8 = 0;
const KDF_TYPE_ARGON2ID: u8 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PasswordProtectedExportEnvelope {
    encrypted: bool,
    password_protected: bool,
    salt: String,
    kdf_type: u8,
    kdf_iterations: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_memory: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_parallelism: Option<u32>,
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

fn derive_export_pin_key(
    export_password: &str,
    salt: &str,
    kdf: &KdfConfig,
) -> Result<PinKey, CryptoError> {
    let bw_kdf = kdf.to_bw_kdf()?;
    // Official Bitwarden password-protected exports use case-sensitive raw salt bytes
    // (unlike account MasterKey derivation which lowercases email addresses).
    PinKey::derive(export_password.as_bytes(), salt.as_bytes(), &bw_kdf)
        .map_err(|err| CryptoError::KdfError(err.to_string()))
}

/// Encrypts a plaintext vault JSON document into Bitwarden's password-protected encrypted JSON
/// export format (`encrypted: true`, `passwordProtected: true`, PBKDF2-SHA256 + AES-256-CBC-HMAC).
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
    let plaintext_str = std::str::from_utf8(plaintext_json)
        .map_err(|err| CryptoError::InvalidEncoding(err.to_string()))?;

    let mut salt_bytes = [0u8; EXPORT_SALT_LEN];
    random::fill_bytes(&mut salt_bytes);
    let salt = hex_encode_lower(&salt_bytes);

    let mut validation_bytes = [0u8; EXPORT_VALIDATION_LEN];
    random::fill_bytes(&mut validation_bytes);
    let validation_token = Zeroizing::new(hex_encode_lower(&validation_bytes));

    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: kdf_iterations,
    };
    let pin_key = derive_export_pin_key(export_password, &salt, &kdf)?;

    let enc_key_validation = validation_token
        .as_str()
        .to_string()
        .encrypt_with_key(&pin_key)
        .map_err(|_| CryptoError::InvalidKey)?;
    let data = plaintext_str
        .to_string()
        .encrypt_with_key(&pin_key)
        .map_err(|_| CryptoError::InvalidKey)?;

    let envelope = PasswordProtectedExportEnvelope {
        encrypted: true,
        password_protected: true,
        salt,
        kdf_type: KDF_TYPE_PBKDF2_SHA256,
        kdf_iterations,
        kdf_memory: None,
        kdf_parallelism: None,
        enc_key_validation: enc_key_validation.to_string(),
        data: data.to_string(),
    };

    let json = serde_json::to_string_pretty(&envelope)
        .map_err(|err| CryptoError::InvalidEncoding(err.to_string()))?;
    Ok(Zeroizing::new(json))
}

/// Decrypts a Bitwarden password-protected encrypted JSON export back to its plaintext JSON bytes.
///
/// Supports both PBKDF2-SHA256 (`kdfType == 0`) and Argon2id (`kdfType == 1` with `kdfMemory`
/// and `kdfParallelism`) using case-sensitive raw `salt` bytes. Fails closed if the envelope
/// flags/KDF are invalid, the password is wrong (verified against `encKeyValidation_DO_NOT_EDIT`),
/// or any HMAC fails verification.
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
    if envelope.salt.is_empty() {
        return Err(CryptoError::DecryptionFailed);
    }

    let kdf = match envelope.kdf_type {
        KDF_TYPE_PBKDF2_SHA256 => {
            if envelope.kdf_iterations == 0 {
                return Err(CryptoError::UnsupportedEncryptionVersion(format!(
                    "export-kdf-{}",
                    envelope.kdf_type
                )));
            }
            KdfConfig::Pbkdf2Sha256 {
                iterations: envelope.kdf_iterations,
            }
        }
        KDF_TYPE_ARGON2ID => {
            let memory_mb = envelope
                .kdf_memory
                .filter(|&m| m > 0)
                .ok_or_else(|| CryptoError::KdfError("export Argon2id missing kdfMemory".into()))?;
            let parallelism = envelope.kdf_parallelism.filter(|&p| p > 0).ok_or_else(|| {
                CryptoError::KdfError("export Argon2id missing kdfParallelism".into())
            })?;
            if envelope.kdf_iterations == 0 {
                return Err(CryptoError::KdfError(
                    "export Argon2id iterations must be > 0".into(),
                ));
            }
            KdfConfig::Argon2id {
                iterations: envelope.kdf_iterations,
                memory_mb,
                parallelism,
            }
        }
        other => {
            return Err(CryptoError::UnsupportedEncryptionVersion(format!(
                "export-kdf-{other}"
            )));
        }
    };

    if !envelope.enc_key_validation.starts_with("2.") || !envelope.data.starts_with("2.") {
        return Err(CryptoError::DecryptionFailed);
    }

    let pin_key = derive_export_pin_key(export_password, &envelope.salt, &kdf)?;

    // Validate the password canary before attempting to decrypt the full vault payload.
    let validation_enc = EncString::parse_strict(&envelope.enc_key_validation)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let _validation: Zeroizing<String> = Zeroizing::new(
        validation_enc
            .decrypt_with_key(&pin_key)
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );

    let data_enc =
        EncString::parse_strict(&envelope.data).map_err(|_| CryptoError::DecryptionFailed)?;
    let plaintext: String = data_enc
        .decrypt_with_key(&pin_key)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(Zeroizing::new(plaintext.into_bytes()))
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

    #[test]
    fn password_protected_export_supports_mixed_case_salt_and_argon2id() {
        let sample = br#"{"encrypted":false,"folders":[],"items":[{"name":"official-bw"}]}"#;
        let mixed_case_salt = "AbCdEf0123456789XyZwVuTsRqPoNmLk";

        // 1. Official Bitwarden PBKDF2 export with mixed-case salt (kdfType == 0).
        let pbkdf2_kdf = KdfConfig::Pbkdf2Sha256 { iterations: 5_000 };
        let pbkdf2_pin = derive_export_pin_key("Export-Pass-1", mixed_case_salt, &pbkdf2_kdf)
            .expect("derive pbkdf2 pin key");
        let val_ct = "validation-token-01"
            .to_string()
            .encrypt_with_key(&pbkdf2_pin)
            .expect("encrypt validation");
        let data_ct = std::str::from_utf8(sample)
            .unwrap()
            .to_string()
            .encrypt_with_key(&pbkdf2_pin)
            .expect("encrypt data");
        let pbkdf2_json = serde_json::json!({
            "encrypted": true,
            "passwordProtected": true,
            "salt": mixed_case_salt,
            "kdfType": 0,
            "kdfIterations": 5_000,
            "encKeyValidation_DO_NOT_EDIT": val_ct.to_string(),
            "data": data_ct.to_string(),
        })
        .to_string();
        let dec_pbkdf2 = decrypt_password_protected_export(&pbkdf2_json, "Export-Pass-1")
            .expect("decrypt official mixed-case PBKDF2 export");
        assert_eq!(dec_pbkdf2.as_slice(), sample);

        // Lowercasing the mixed-case salt must fail decryption (proving case-sensitivity).
        let lower_salt_json = serde_json::json!({
            "encrypted": true,
            "passwordProtected": true,
            "salt": mixed_case_salt.to_ascii_lowercase(),
            "kdfType": 0,
            "kdfIterations": 5_000,
            "encKeyValidation_DO_NOT_EDIT": val_ct.to_string(),
            "data": data_ct.to_string(),
        })
        .to_string();
        assert!(decrypt_password_protected_export(&lower_salt_json, "Export-Pass-1").is_err());

        // 2. Official Bitwarden Argon2id export with mixed-case salt (kdfType == 1).
        let argon2_kdf = KdfConfig::Argon2id {
            iterations: 2,
            memory_mb: 16,
            parallelism: 1,
        };
        let argon2_pin = derive_export_pin_key("Export-Pass-2", mixed_case_salt, &argon2_kdf)
            .expect("derive argon2 pin key");
        let a2_val = "argon2-validation"
            .to_string()
            .encrypt_with_key(&argon2_pin)
            .expect("encrypt argon2 validation");
        let a2_data = std::str::from_utf8(sample)
            .unwrap()
            .to_string()
            .encrypt_with_key(&argon2_pin)
            .expect("encrypt argon2 data");
        let argon2_json = serde_json::json!({
            "encrypted": true,
            "passwordProtected": true,
            "salt": mixed_case_salt,
            "kdfType": 1,
            "kdfIterations": 2,
            "kdfMemory": 16,
            "kdfParallelism": 1,
            "encKeyValidation_DO_NOT_EDIT": a2_val.to_string(),
            "data": a2_data.to_string(),
        })
        .to_string();
        let dec_argon2 = decrypt_password_protected_export(&argon2_json, "Export-Pass-2")
            .expect("decrypt official Argon2id export");
        assert_eq!(dec_argon2.as_slice(), sample);
        assert!(decrypt_password_protected_export(&argon2_json, "wrong-pass").is_err());

        // Missing Argon2id memory/parallelism fails closed.
        let missing_mem = serde_json::json!({
            "encrypted": true,
            "passwordProtected": true,
            "salt": mixed_case_salt,
            "kdfType": 1,
            "kdfIterations": 2,
            "kdfParallelism": 1,
            "encKeyValidation_DO_NOT_EDIT": a2_val.to_string(),
            "data": a2_data.to_string(),
        })
        .to_string();
        assert!(decrypt_password_protected_export(&missing_mem, "Export-Pass-2").is_err());
    }
}
