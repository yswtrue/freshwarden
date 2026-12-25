//! Cryptographic primitives and isolated `bitwarden-crypto` adapter.

mod blob;
mod error;
mod export;
mod kdf;
mod router;
mod signing;
mod types;
mod v1;
mod v2;

pub use blob::{extract_blob_wrapped_cek_profile, is_cipher_blob};
pub use error::CryptoError;
pub use export::{
    decrypt_password_protected_export, encrypt_password_protected_export,
    DEFAULT_EXPORT_KDF_ITERATIONS,
};
pub use kdf::KdfConfig;
pub use router::detect_profile;
pub use signing::generate_signing_keypair;
pub use types::{
    CipherKey, ContainerKey, DecryptContext, DecryptedPayload, EncryptContext, EncryptedBlob,
    EncryptionProfile, MasterKey, OrgKey, SignatureStatus, SigningKeyHandle, UserKey,
    VerifyingKeyHandle,
};
pub use v1::{CryptoEngine, DefaultCryptoEngine};
pub use v2::{
    classify_symmetric_key, encapsulate_org_key_v2, generate_org_keypair_v2,
    generate_xaes256_gcm_key, generate_xchacha20_poly1305_key, wrap_org_key_v2, wrap_user_key_v2,
};
