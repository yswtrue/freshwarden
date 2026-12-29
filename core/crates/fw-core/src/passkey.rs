use std::fmt;

use base64::alphabet;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine as _;
use chrono::{SecondsFormat, Utc};
use ciborium::value::Value as CborValue;
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde_json::json;
use url::Url;
use zeroize::Zeroizing;

use crate::error::CoreError;
use crate::models::Fido2Credential;
use crate::uri_match::MULTI_PART_PUBLIC_SUFFIXES;

const CREDENTIAL_ID_BYTES: usize = 16;
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const URL_SAFE_LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);
const STANDARD_LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);
/// WebAuthn authenticator data flag: User Present (bit 0).
pub const FLAGS_UP: u8 = 0x01;
/// WebAuthn authenticator data flag: User Verified (bit 2).
pub const FLAGS_UV: u8 = 0x04;
/// WebAuthn authenticator data flag: Attested credential data included (bit 6).
pub const FLAGS_AT: u8 = 0x40;

/// Request payload for creating a WebAuthn ES256 passkey credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyCreateRequest {
    pub rp_id: String,
    pub rp_name: String,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub challenge: Vec<u8>,
    pub origin: String,
    pub cipher_id: Option<String>,
    pub uv_verified: bool,
    pub exclude_credential_ids: Vec<String>,
}

/// Output produced by [`create_passkey`].
#[derive(Clone, PartialEq, Eq)]
pub struct PasskeyCreateResponse {
    pub credential: Fido2Credential,
    pub credential_id: String,
    pub public_key_sec1: Vec<u8>,
    pub public_key_cose: Vec<u8>,
    pub public_key_spki: Option<String>,
    pub authenticator_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub client_data_json: Vec<u8>,
}

impl fmt::Debug for PasskeyCreateResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyCreateResponse")
            .field("credential_id", &self.credential_id)
            .field("public_key_sec1_len", &self.public_key_sec1.len())
            .field("has_public_key_spki", &self.public_key_spki.is_some())
            .field("attestation_object_len", &self.attestation_object.len())
            .finish()
    }
}

/// Request payload for signing a WebAuthn ES256 assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyAssertionRequest {
    pub rp_id: String,
    pub challenge: Vec<u8>,
    pub origin: String,
    pub credential_id: Option<String>,
    pub uv_verified: bool,
    pub allow_credential_ids: Vec<String>,
}

/// Non-secret metadata describing a matching passkey available in the vault or session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeySummary {
    pub credential_id: String,
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub item_id: Option<String>,
    pub item_name: Option<String>,
    pub creation_date: String,
}

/// Candidate Login item returned for browser Passkey registration targeting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyCreateCandidate {
    pub id: String,
    pub name: String,
    pub username: Option<String>,
    pub writable: bool,
    pub reason: Option<String>,
}

/// Pre-creation context returned to browser extensions before asking the user where to save.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyCreateContext {
    pub online: bool,
    pub excluded_match: bool,
    pub candidates: Vec<PasskeyCreateCandidate>,
}

/// WebAuthn assertion output returned by [`sign_assertion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyAssertionResponse {
    pub credential_id: String,
    pub user_handle: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub signature: Vec<u8>,
    pub public_key_sec1: Vec<u8>,
}

/// Generates an ES256 (P-256 + SHA-256) WebAuthn credential and `none` attestation object.
pub(crate) fn create_passkey(
    req: &PasskeyCreateRequest,
) -> Result<PasskeyCreateResponse, CoreError> {
    let rp_id = validate_rp_and_origin(&req.rp_id, &req.origin)?;

    let rng = SystemRandom::new();
    let mut cred_id_bytes = [0u8; CREDENTIAL_ID_BYTES];
    rng.fill(&mut cred_id_bytes)
        .map_err(|_| CoreError::InvalidInput("OS CSPRNG unavailable".into()))?;
    // Emit a Bitwarden-compatible RFC 4122 v4 UUID for stored `Fido2Credential.credential_id`,
    // while returning base64url(raw_bytes) in WebAuthn `PasskeyCreateResponse.credential_id`.
    cred_id_bytes[6] = (cred_id_bytes[6] & 0x0f) | 0x40;
    cred_id_bytes[8] = (cred_id_bytes[8] & 0x3f) | 0x80;
    let stored_credential_id = format_uuid(&cred_id_bytes);
    let credential_id = URL_SAFE_NO_PAD.encode(cred_id_bytes);

    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| CoreError::InvalidInput("failed to generate ES256 passkey".into()))?;
    let pkcs8_bytes = Zeroizing::new(pkcs8.as_ref().to_vec());
    let key_pair = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        pkcs8_bytes.as_slice(),
        &rng,
    )
    .map_err(|_| CoreError::InvalidInput("failed to parse generated ES256 keypair".into()))?;

    let public_key_sec1 = key_pair.public_key().as_ref().to_vec();
    let public_key_cose = encode_cose_es256_public_key(&public_key_sec1)?;
    let public_key_spki =
        Some(URL_SAFE_NO_PAD.encode(encode_spki_p256_public_key(&public_key_sec1)?));

    let rp_id_hash = digest::digest(&digest::SHA256, rp_id.as_bytes());
    let mut authenticator_data =
        Vec::with_capacity(37 + 18 + cred_id_bytes.len() + public_key_cose.len());
    authenticator_data.extend_from_slice(rp_id_hash.as_ref());
    let flags = FLAGS_UP | FLAGS_AT | if req.uv_verified { FLAGS_UV } else { 0 };
    authenticator_data.push(flags);
    authenticator_data.extend_from_slice(&0u32.to_be_bytes()); // initial sign count
    authenticator_data.extend_from_slice(&[0u8; 16]); // AAGUID
    authenticator_data.extend_from_slice(&(cred_id_bytes.len() as u16).to_be_bytes());
    authenticator_data.extend_from_slice(&cred_id_bytes);
    authenticator_data.extend_from_slice(&public_key_cose);

    let attestation_value = CborValue::Map(vec![
        (
            CborValue::Text("fmt".to_string()),
            CborValue::Text("none".to_string()),
        ),
        (
            CborValue::Text("attStmt".to_string()),
            CborValue::Map(vec![]),
        ),
        (
            CborValue::Text("authData".to_string()),
            CborValue::Bytes(authenticator_data.clone()),
        ),
    ]);
    let mut attestation_object = Vec::new();
    ciborium::ser::into_writer(&attestation_value, &mut attestation_object)
        .map_err(|err| CoreError::InvalidInput(format!("CBOR encode failed: {err}")))?;

    let client_data_json = serde_json::to_vec(&json!({
        "type": "webauthn.create",
        "challenge": URL_SAFE_NO_PAD.encode(&req.challenge),
        "origin": req.origin,
        "crossOrigin": false,
    }))
    .map_err(|err| CoreError::InvalidInput(format!("clientDataJSON encode failed: {err}")))?;

    let credential = Fido2Credential {
        credential_id: stored_credential_id,
        key_type: "public-key".to_string(),
        key_algorithm: "ECDSA".to_string(),
        key_curve: "P-256".to_string(),
        key_value: URL_SAFE_NO_PAD.encode(pkcs8_bytes.as_slice()),
        rp_id,
        rp_name: Some(req.rp_name.clone()),
        user_handle: URL_SAFE_NO_PAD.encode(&req.user_id),
        user_name: Some(req.user_name.clone()),
        user_display_name: Some(req.user_display_name.clone()),
        counter: 0,
        discoverable: true,
        creation_date: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
    };

    Ok(PasskeyCreateResponse {
        credential,
        credential_id,
        public_key_sec1,
        public_key_cose,
        public_key_spki,
        authenticator_data,
        attestation_object,
        client_data_json,
    })
}

/// Signs a WebAuthn ES256 assertion over `authenticatorData || SHA-256(clientDataJSON)`.
pub(crate) fn sign_assertion(
    cred: &Fido2Credential,
    req: &PasskeyAssertionRequest,
) -> Result<PasskeyAssertionResponse, CoreError> {
    let rp_id = validate_rp_and_origin(&req.rp_id, &req.origin)?;

    let client_data_json = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": URL_SAFE_NO_PAD.encode(&req.challenge),
        "origin": req.origin,
        "crossOrigin": false,
    }))
    .map_err(|err| CoreError::InvalidInput(format!("clientDataJSON encode failed: {err}")))?;

    let client_data_digest = digest::digest(&digest::SHA256, &client_data_json);
    let client_data_hash: [u8; 32] = client_data_digest
        .as_ref()
        .try_into()
        .map_err(|_| CoreError::InvalidInput("unexpected SHA-256 digest length".into()))?;

    sign_assertion_digest(
        cred,
        &rp_id,
        &client_data_hash,
        client_data_json,
        req.uv_verified,
    )
}

/// Signs a WebAuthn ES256 assertion over `authenticatorData || clientDataHash`.
///
/// Intended for OS credential providers (Android `CredentialProviderService`,
/// iOS/macOS `ASCredentialProviderViewController`) where the host owns `clientDataJSON`.
/// Sets `FLAGS_UV` strictly from `uv_verified` and returns an empty `client_data_json`.
pub fn sign_assertion_with_client_data_hash(
    cred: &Fido2Credential,
    rp_id: &str,
    client_data_hash: &[u8; 32],
    uv_verified: bool,
) -> Result<PasskeyAssertionResponse, CoreError> {
    let rp_id = validate_rp_id(rp_id)?;
    sign_assertion_digest(cred, &rp_id, client_data_hash, Vec::new(), uv_verified)
}

fn sign_assertion_digest(
    cred: &Fido2Credential,
    rp_id: &str,
    client_data_hash: &[u8; 32],
    client_data_json: Vec<u8>,
    uv_verified: bool,
) -> Result<PasskeyAssertionResponse, CoreError> {
    if !cred.rp_id.eq_ignore_ascii_case(rp_id) {
        return Err(CoreError::InvalidInput("passkey rp_id mismatch".into()));
    }

    let rng = SystemRandom::new();
    let pkcs8_bytes = Zeroizing::new(
        decode_base64_lenient(&cred.key_value)
            .map_err(|_| CoreError::InvalidInput("invalid passkey private key encoding".into()))?,
    );
    let key_pair = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        pkcs8_bytes.as_slice(),
        &rng,
    )
    .map_err(|_| CoreError::InvalidInput("invalid passkey PKCS#8 key".into()))?;

    let public_key_sec1 = key_pair.public_key().as_ref().to_vec();
    let user_handle = decode_base64_lenient(&cred.user_handle)
        .map_err(|_| CoreError::InvalidInput("invalid passkey user handle encoding".into()))?;

    // Synced passkeys whose counter increments are not persisted emit signCount = 0 per WebAuthn.
    let rp_id_hash = digest::digest(&digest::SHA256, rp_id.as_bytes());
    let mut authenticator_data = Vec::with_capacity(37);
    authenticator_data.extend_from_slice(rp_id_hash.as_ref());
    let flags = FLAGS_UP | if uv_verified { FLAGS_UV } else { 0 };
    authenticator_data.push(flags);
    authenticator_data.extend_from_slice(&0u32.to_be_bytes());

    let mut signed_msg = Vec::with_capacity(authenticator_data.len() + 32);
    signed_msg.extend_from_slice(&authenticator_data);
    signed_msg.extend_from_slice(client_data_hash);

    let signature = key_pair
        .sign(&rng, &signed_msg)
        .map_err(|_| CoreError::InvalidInput("failed to sign passkey assertion".into()))?;

    Ok(PasskeyAssertionResponse {
        credential_id: credential_id_to_base64url(&cred.credential_id),
        user_handle,
        authenticator_data,
        client_data_json,
        signature: signature.as_ref().to_vec(),
        public_key_sec1,
    })
}

pub(crate) fn validate_rp_id(raw_rp_id: &str) -> Result<String, CoreError> {
    let rp_id = raw_rp_id.trim().to_ascii_lowercase();
    if rp_id.is_empty() || rp_id.starts_with('.') || rp_id.ends_with('.') {
        return Err(CoreError::InvalidInput("invalid WebAuthn rp_id".into()));
    }
    let ip_candidate = rp_id
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&rp_id);
    let is_bracketed_ipv6 = rp_id.starts_with('[')
        && rp_id.ends_with(']')
        && ip_candidate.parse::<std::net::Ipv6Addr>().is_ok();
    let is_ip = is_bracketed_ipv6 || rp_id.parse::<std::net::Ipv4Addr>().is_ok();
    if !is_bracketed_ipv6
        && rp_id.bytes().any(|b| {
            b.is_ascii_whitespace() || matches!(b, b'/' | b':' | b'?' | b'#' | b'[' | b']')
        })
    {
        return Err(CoreError::InvalidInput("invalid WebAuthn rp_id".into()));
    }
    if rp_id != "localhost"
        && !is_ip
        && (!rp_id.contains('.') || MULTI_PART_PUBLIC_SUFFIXES.contains(&rp_id.as_str()))
    {
        return Err(CoreError::InvalidInput(
            "rp_id must not be a bare public suffix".into(),
        ));
    }
    Ok(rp_id)
}

pub(crate) fn validate_rp_and_origin(
    raw_rp_id: &str,
    raw_origin: &str,
) -> Result<String, CoreError> {
    let rp_id = validate_rp_id(raw_rp_id)?;
    let ip_candidate = rp_id
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&rp_id);
    let is_ip = (rp_id.starts_with('[')
        && rp_id.ends_with(']')
        && ip_candidate.parse::<std::net::Ipv6Addr>().is_ok())
        || rp_id.parse::<std::net::Ipv4Addr>().is_ok();

    let origin = Url::parse(raw_origin.trim())
        .map_err(|err| CoreError::InvalidInput(format!("invalid WebAuthn origin: {err}")))?;
    if !origin.username().is_empty()
        || origin.password().is_some()
        || origin.query().is_some()
        || origin.fragment().is_some()
        || !matches!(origin.path(), "" | "/")
    {
        return Err(CoreError::InvalidInput(
            "WebAuthn origin must be a bare scheme://host[:port]".into(),
        ));
    }

    let origin_host = origin
        .host_str()
        .ok_or_else(|| CoreError::InvalidInput("WebAuthn origin missing host".into()))?
        .to_ascii_lowercase();
    let is_loopback = matches!(origin_host.as_str(), "localhost" | "127.0.0.1" | "[::1]");
    match origin.scheme() {
        "https" => {}
        "http" if is_loopback => {}
        _ => {
            return Err(CoreError::InvalidInput(
                "WebAuthn origin must use https (or http for localhost/127.0.0.1)".into(),
            ));
        }
    }

    let domain_matches =
        origin_host == rp_id || (!is_ip && origin_host.ends_with(&format!(".{rp_id}")));
    if !domain_matches {
        return Err(CoreError::InvalidInput(
            "WebAuthn origin host does not match rp_id".into(),
        ));
    }

    Ok(rp_id)
}

fn encode_cose_es256_public_key(sec1: &[u8]) -> Result<Vec<u8>, CoreError> {
    if sec1.len() != 65 || sec1[0] != 0x04 {
        return Err(CoreError::InvalidInput(
            "expected 65-byte uncompressed P-256 public key".into(),
        ));
    }
    let x = sec1[1..33].to_vec();
    let y = sec1[33..65].to_vec();
    let map = CborValue::Map(vec![
        (CborValue::Integer(1.into()), CborValue::Integer(2.into())), // kty: EC2
        (
            CborValue::Integer(3.into()),
            CborValue::Integer((-7).into()),
        ), // alg: ES256
        (
            CborValue::Integer((-1).into()),
            CborValue::Integer(1.into()),
        ), // crv: P-256
        (CborValue::Integer((-2).into()), CborValue::Bytes(x)),
        (CborValue::Integer((-3).into()), CborValue::Bytes(y)),
    ]);
    let mut out = Vec::new();
    ciborium::ser::into_writer(&map, &mut out)
        .map_err(|err| CoreError::InvalidInput(format!("COSE key encode failed: {err}")))?;
    Ok(out)
}

fn encode_spki_p256_public_key(sec1: &[u8]) -> Result<Vec<u8>, CoreError> {
    if sec1.len() != 65 || sec1[0] != 0x04 {
        return Err(CoreError::InvalidInput(
            "expected 65-byte uncompressed P-256 public key".into(),
        ));
    }
    let mut spki = Vec::with_capacity(P256_SPKI_PREFIX.len() + sec1.len());
    spki.extend_from_slice(&P256_SPKI_PREFIX);
    spki.extend_from_slice(sec1);
    Ok(spki)
}

fn decode_base64_lenient(raw: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let trimmed = raw.trim();
    URL_SAFE_LENIENT
        .decode(trimmed)
        .or_else(|_| STANDARD_LENIENT.decode(trimmed))
}

fn format_uuid(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(36);
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn parse_hyphenated_uuid(raw: &str) -> Option<[u8; 16]> {
    let bytes = raw.as_bytes();
    if bytes.len() != 36
        || bytes[8] != b'-'
        || bytes[13] != b'-'
        || bytes[18] != b'-'
        || bytes[23] != b'-'
    {
        return None;
    }
    let mut out = [0u8; 16];
    let mut out_idx = 0usize;
    let mut i = 0usize;
    while i < 36 {
        if bytes[i] == b'-' {
            i += 1;
            continue;
        }
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out[out_idx] = (hi << 4) | lo;
        out_idx += 1;
        i += 2;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes a Bitwarden/WebAuthn credential ID to its raw bytes.
///
/// Accepts:
/// 1. 16-byte hyphenated UUID (standard Bitwarden representation),
/// 2. `b64.<base64url>` (Bitwarden representation for non-16-byte IDs),
/// 3. Raw base64url (with or without `=` padding).
pub(crate) fn decode_credential_id_bytes(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(uuid_bytes) = parse_hyphenated_uuid(trimmed) {
        return Some(uuid_bytes.to_vec());
    }
    if let Some(rest) = trimmed.strip_prefix("b64.") {
        return decode_base64_lenient(rest).ok();
    }
    decode_base64_lenient(trimmed).ok()
}

/// Compares two passkey credential IDs across Bitwarden (`UUID` / `b64.<b64url>`) and WebAuthn
/// (`base64url`) representations by normalizing to raw bytes.
pub(crate) fn credential_ids_match(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    match (decode_credential_id_bytes(a), decode_credential_id_bytes(b)) {
        (Some(ba), Some(bb)) => ba == bb,
        _ => false,
    }
}

/// Normalizes a stored credential ID to unpadded base64url raw bytes for WebAuthn responses,
/// falling back to the original string only if it is not a recognized binary encoding.
pub(crate) fn credential_id_to_base64url(raw: &str) -> String {
    match decode_credential_id_bytes(raw) {
        Some(bytes) => URL_SAFE_NO_PAD.encode(bytes),
        None => raw.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_rp_id_rejects_multi_tenant_suffixes_and_accepts_ipv6_loopback() {
        assert!(validate_rp_id("vercel.app").is_err());
        assert!(validate_rp_id("netlify.app").is_err());
        assert!(validate_rp_id("amazonaws.com").is_err());
        assert!(validate_rp_id("co.id").is_err());
        assert!(validate_rp_id("[127.0.0.1]").is_err());
        assert!(validate_rp_id("[example.com]").is_err());
        assert_eq!(
            validate_rp_and_origin("[::1]", "http://[::1]:8080").expect("ipv6 loopback"),
            "[::1]"
        );
    }
}
