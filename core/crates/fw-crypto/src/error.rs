use thiserror::Error;

/// Errors returned by `fw-crypto` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    #[error("invalid cryptographic key")]
    InvalidKey,
    #[error("decryption failed")]
    DecryptionFailed,
    #[error("invalid message authentication code")]
    InvalidMac,
    #[error("unsupported encryption version: {0}")]
    UnsupportedEncryptionVersion(String),
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    #[error("encryption downgrade blocked")]
    DowngradeBlocked,
    #[error("KDF error: {0}")]
    KdfError(String),
    #[error("invalid encoding: {0}")]
    InvalidEncoding(String),
}
