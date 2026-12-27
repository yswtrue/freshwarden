use base64::{engine::general_purpose::STANDARD, Engine as _};
use bitwarden_crypto::{
    CoseKeyBytes, CoseSerializable, CoseSign1Bytes, Signature, SignatureAlgorithm, SigningKey,
    SigningNamespace, VerifyingKey,
};

use crate::{
    error::CryptoError,
    types::{SignatureStatus, SigningKeyHandle, VerifyingKeyHandle},
};

pub(crate) const DOMAIN_ENC_DATA: &str = "fw-crypto:v2:enc:";
pub(crate) const DOMAIN_USER_KEY: &str = "fw-crypto:v2:user-key:";
pub(crate) const DOMAIN_ORG_KEY: &str = "fw-crypto:v2:org-key:";

/// Generates a fresh ML-DSA-44 signing keypair encoded as COSE keys.
pub fn generate_signing_keypair() -> (SigningKeyHandle, VerifyingKeyHandle) {
    let signing_key = SigningKey::make(SignatureAlgorithm::MlDsa44);
    let verifying_key = signing_key.to_verifying_key();
    let sk_handle = SigningKeyHandle::new(signing_key.to_cose().to_vec());
    let vk_handle = VerifyingKeyHandle::new(verifying_key.to_cose().to_vec());
    (sk_handle, vk_handle)
}

/// Splits an optional `|<base64(CoseSign1)>` detached signature suffix from v2 payloads.
///
/// Legacy `0.`, `2.`, `3.`, `4.` strings and unknown prefixed strings (e.g. `99.foo|bar`)
/// are returned untouched so their native parsing and fail-closed version checks apply.
pub(crate) fn split_signed_blob(raw: &str) -> Result<(&str, Option<&str>), CryptoError> {
    let supports_detached_sig = raw.starts_with("7.") || !raw.contains('.');
    if !supports_detached_sig {
        return Ok((raw, None));
    }

    let Some((base, sig)) = raw.split_once('|') else {
        return Ok((raw, None));
    };
    if base.is_empty() || sig.is_empty() || sig.contains('|') {
        return Err(CryptoError::DecryptionFailed);
    }
    Ok((base, Some(sig)))
}

/// Signs `domain || payload` as a detached COSE `CoseSign1` signature encoded in standard base64.
///
/// Note: `bitwarden-crypto 4.0.0` exposes only `SignedPublicKey` and `SecurityState` in
/// `SigningNamespace`. We pair `SigningNamespace::SecurityState` with an explicit payload domain
/// prefix so signatures cannot be substituted across protocols or object types.
pub(crate) fn sign_detached_payload(
    signing_key: &SigningKeyHandle,
    domain: &str,
    payload: &str,
) -> Result<String, CryptoError> {
    let key_bytes = CoseKeyBytes::from(signing_key.as_bytes());
    let sk = SigningKey::from_cose(&key_bytes).map_err(|_| CryptoError::InvalidKey)?;
    let message = format!("{domain}{payload}");
    let (sig, _serialized) = sk
        .sign_detached(&message, &SigningNamespace::SecurityState)
        .map_err(|_| CryptoError::InvalidKey)?;
    Ok(STANDARD.encode(sig.to_cose().as_ref()))
}

/// Verifies an optional detached base64-encoded COSE `CoseSign1` signature over
/// `domain || payload`.
///
/// Returns [`SignatureStatus::Missing`] when `sig_opt` is `None`. When
/// `require_if_present` is `true`, an invalid signature fails closed with
/// [`CryptoError::InvalidSignature`].
pub(crate) fn verify_detached_if_present(
    domain: &str,
    payload: &str,
    sig_opt: Option<&str>,
    verifying_key: Option<&VerifyingKeyHandle>,
    require_if_present: bool,
) -> Result<SignatureStatus, CryptoError> {
    let Some(sig_b64) = sig_opt else {
        return Ok(SignatureStatus::Missing);
    };
    let status = verify_detached_payload(domain, payload, sig_b64, verifying_key);
    if require_if_present {
        if let SignatureStatus::Invalid(reason) = status {
            return Err(CryptoError::InvalidSignature(reason));
        }
    }
    Ok(status)
}

/// Verifies a detached base64-encoded COSE `CoseSign1` signature over `domain || payload`.
pub(crate) fn verify_detached_payload(
    domain: &str,
    payload: &str,
    sig_b64: &str,
    verifying_key: Option<&VerifyingKeyHandle>,
) -> SignatureStatus {
    let Some(vk_handle) = verifying_key else {
        return SignatureStatus::Invalid("missing verifying key".to_string());
    };

    let vk = match VerifyingKey::from_cose(&CoseKeyBytes::from(vk_handle.as_bytes())) {
        Ok(vk) => vk,
        Err(_) => return SignatureStatus::Invalid("invalid verifying key".to_string()),
    };

    let sig_bytes = match STANDARD.decode(sig_b64) {
        Ok(bytes) => bytes,
        Err(_) => return SignatureStatus::Invalid("invalid signature base64".to_string()),
    };

    let signature = match Signature::from_cose(&CoseSign1Bytes::from(sig_bytes)) {
        Ok(sig) => sig,
        Err(_) => return SignatureStatus::Invalid("invalid COSE signature encoding".to_string()),
    };

    let message = format!("{domain}{payload}");
    let mut encoded = Vec::new();
    if ciborium::ser::into_writer(&message, &mut encoded).is_err() {
        return SignatureStatus::Invalid("failed to encode signed payload".to_string());
    }

    if signature.verify(&encoded, &vk, &SigningNamespace::SecurityState) {
        SignatureStatus::Verified
    } else {
        SignatureStatus::Invalid("signature verification failed".to_string())
    }
}
