use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{SecondsFormat, Utc};
use ciborium::value::Value as CborValue;
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::json;
use zeroize::Zeroizing;

use crate::error::CoreError;
use crate::models::Fido2Credential;

const CREDENTIAL_ID_BYTES: usize = 32;
/// WebAuthn authenticator data flags: UP (0x01) | UV (0x04) | AT (0x40).
const FLAGS_ATTESTED: u8 = 0x45;
/// WebAuthn authenticator data flags: UP (0x01) | UV (0x04).
const FLAGS_ASSERTED: u8 = 0x05;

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
}

/// Output produced by [`create_passkey`].
#[derive(Clone, PartialEq, Eq)]
pub struct PasskeyCreateResponse {
    pub credential: Fido2Credential,
    pub credential_id: String,
    pub public_key_sec1: Vec<u8>,
    pub public_key_cose: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub client_data_json: Vec<u8>,
}

impl fmt::Debug for PasskeyCreateResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyCreateResponse")
            .field("credential_id", &self.credential_id)
            .field("public_key_sec1_len", &self.public_key_sec1.len())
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
pub(crate) fn create_passkey(req: &PasskeyCreateRequest) -> Result<PasskeyCreateResponse, CoreError> {
    if req.rp_id.trim().is_empty() {
        return Err(CoreError::InvalidInput("rp_id must not be empty".into()));
    }

    let rng = SystemRandom::new();
    let mut cred_id_bytes = [0u8; CREDENTIAL_ID_BYTES];
    rng.fill(&mut cred_id_bytes)
        .map_err(|_| CoreError::InvalidInput("OS CSPRNG unavailable".into()))?;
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

    let rp_id_hash = digest::digest(&digest::SHA256, req.rp_id.as_bytes());
    let mut authenticator_data = Vec::with_capacity(37 + 18 + cred_id_bytes.len() + public_key_cose.len());
    authenticator_data.extend_from_slice(rp_id_hash.as_ref());
    authenticator_data.push(FLAGS_ATTESTED);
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
        (CborValue::Text("attStmt".to_string()), CborValue::Map(vec![])),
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
        credential_id: credential_id.clone(),
        key_type: "public-key".to_string(),
        key_algorithm: "ECDSA".to_string(),
        key_curve: "P-256".to_string(),
        key_value: URL_SAFE_NO_PAD.encode(pkcs8_bytes.as_slice()),
        rp_id: req.rp_id.clone(),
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
    if !cred.rp_id.eq_ignore_ascii_case(&req.rp_id) {
        return Err(CoreError::InvalidInput("passkey rp_id mismatch".into()));
    }

    let rng = SystemRandom::new();
    let pkcs8_bytes = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(&cred.key_value)
            .map_err(|_| CoreError::InvalidInput("invalid passkey private key encoding".into()))?,
    );
    let key_pair = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        pkcs8_bytes.as_slice(),
        &rng,
    )
    .map_err(|_| CoreError::InvalidInput("invalid passkey PKCS#8 key".into()))?;

    let public_key_sec1 = key_pair.public_key().as_ref().to_vec();
    let user_handle = URL_SAFE_NO_PAD
        .decode(&cred.user_handle)
        .map_err(|_| CoreError::InvalidInput("invalid passkey user handle encoding".into()))?;

    let client_data_json = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": URL_SAFE_NO_PAD.encode(&req.challenge),
        "origin": req.origin,
        "crossOrigin": false,
    }))
    .map_err(|err| CoreError::InvalidInput(format!("clientDataJSON encode failed: {err}")))?;

    let next_counter = cred.counter.saturating_add(1);
    let rp_id_hash = digest::digest(&digest::SHA256, req.rp_id.as_bytes());
    let mut authenticator_data = Vec::with_capacity(37);
    authenticator_data.extend_from_slice(rp_id_hash.as_ref());
    authenticator_data.push(FLAGS_ASSERTED);
    authenticator_data.extend_from_slice(&next_counter.to_be_bytes());

    let client_data_hash = digest::digest(&digest::SHA256, &client_data_json);
    let mut signed_msg = Vec::with_capacity(authenticator_data.len() + 32);
    signed_msg.extend_from_slice(&authenticator_data);
    signed_msg.extend_from_slice(client_data_hash.as_ref());

    let signature = key_pair
        .sign(&rng, &signed_msg)
        .map_err(|_| CoreError::InvalidInput("failed to sign passkey assertion".into()))?;

    Ok(PasskeyAssertionResponse {
        credential_id: cred.credential_id.clone(),
        user_handle,
        authenticator_data,
        client_data_json,
        signature: signature.as_ref().to_vec(),
        public_key_sec1,
    })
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
        (CborValue::Integer(3.into()), CborValue::Integer((-7).into())), // alg: ES256
        (CborValue::Integer((-1).into()), CborValue::Integer(1.into())), // crv: P-256
        (CborValue::Integer((-2).into()), CborValue::Bytes(x)),
        (CborValue::Integer((-3).into()), CborValue::Bytes(y)),
    ]);
    let mut out = Vec::new();
    ciborium::ser::into_writer(&map, &mut out)
        .map_err(|err| CoreError::InvalidInput(format!("COSE key encode failed: {err}")))?;
    Ok(out)
}
