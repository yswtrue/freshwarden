use fw_api::ApiError;
use fw_crypto::{CryptoError, EncryptionProfile};
use fw_storage::StorageError;
use thiserror::Error;

/// Domain errors returned by [`crate::VaultCore`] and supporting helpers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreError {
    #[error("vault is locked")]
    Locked,
    #[error("network connection required")]
    NetworkRequired,
    #[error("explicit confirmation required to downgrade encryption from {from:?} to {to:?}")]
    DowngradeConfirmationRequired {
        from: EncryptionProfile,
        to: EncryptionProfile,
    },
    #[error("collection is read-only")]
    ReadOnlyCollection,
    #[error("item signature is invalid")]
    SignatureInvalid,
    #[error("credential already exists in excluded list")]
    CredentialExcluded,
    #[error("revision conflict")]
    Conflict,
    #[error("item not found")]
    NotFound,
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("api error: {0}")]
    Api(#[from] ApiError),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

pub(crate) fn map_write_api_error(err: ApiError) -> CoreError {
    match err {
        ApiError::NetworkUnavailable(_) => CoreError::NetworkRequired,
        ApiError::RevisionConflict => CoreError::Conflict,
        other => CoreError::Api(other),
    }
}
