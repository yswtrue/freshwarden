use std::num::NonZeroU32;

use bitwarden_crypto::{HashPurpose, Kdf as BwKdf, MasterKey as BwMasterKey};

use crate::{error::CryptoError, types::MasterKey};

/// Key derivation function parameters supported for Bitwarden accounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KdfConfig {
    Pbkdf2Sha256 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_mb: u32,
        parallelism: u32,
    },
}

impl KdfConfig {
    pub(crate) fn to_bw_kdf(&self) -> Result<BwKdf, CryptoError> {
        match *self {
            KdfConfig::Pbkdf2Sha256 { iterations } => Ok(BwKdf::PBKDF2 {
                iterations: NonZeroU32::new(iterations)
                    .ok_or_else(|| CryptoError::KdfError("PBKDF2 iterations must be > 0".into()))?,
            }),
            KdfConfig::Argon2id {
                iterations,
                memory_mb,
                parallelism,
            } => {
                // bitwarden-crypto multiplies `memory` by 1024 with unchecked u32 arithmetic.
                memory_mb.checked_mul(1024).ok_or_else(|| {
                    CryptoError::KdfError("Argon2id memory_mb overflows u32 KiB".into())
                })?;
                Ok(BwKdf::Argon2id {
                    iterations: NonZeroU32::new(iterations).ok_or_else(|| {
                        CryptoError::KdfError("Argon2id iterations must be > 0".into())
                    })?,
                    memory: NonZeroU32::new(memory_mb).ok_or_else(|| {
                        CryptoError::KdfError("Argon2id memory_mb must be > 0".into())
                    })?,
                    parallelism: NonZeroU32::new(parallelism).ok_or_else(|| {
                        CryptoError::KdfError("Argon2id parallelism must be > 0".into())
                    })?,
                })
            }
        }
    }
}

pub(crate) fn derive_master_key(
    email: &str,
    password: &str,
    kdf: &KdfConfig,
) -> Result<MasterKey, CryptoError> {
    let bw_kdf = kdf.to_bw_kdf()?;
    // Note: bitwarden_crypto::MasterKey::derive takes (password, email, kdf) and normalizes email.
    let bw_mk = BwMasterKey::derive(password, email, &bw_kdf)
        .map_err(|err| CryptoError::KdfError(err.to_string()))?;
    // B64::into_bytes() returns the raw 32-byte key (not base64 text), moving the single
    // heap allocation directly into Zeroizing<Vec<u8>> without an unzeroized intermediate copy.
    Ok(MasterKey::new(bw_mk.to_base64().into_bytes()))
}

pub(crate) fn hash_master_password(
    password: &str,
    master_key: &MasterKey,
) -> Result<String, CryptoError> {
    let bw_mk = BwMasterKey::try_from(master_key.as_bytes().to_vec())
        .map_err(|_| CryptoError::InvalidKey)?;
    Ok(bw_mk
        .derive_master_key_hash(password.as_bytes(), HashPurpose::ServerAuthorization)
        .to_string())
}
