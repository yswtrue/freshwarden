use std::fmt;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use data_encoding::BASE32_NOPAD;
use ring::hmac;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CoreError;

/// Hash algorithm used for HOTP / TOTP generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

/// Parsed OTP provisioning specification from an `otpauth://` or `otpauth-migration://` URI.
#[derive(Clone, PartialEq, Eq)]
pub struct OtpAuthSpec {
    pub secret: Zeroizing<Vec<u8>>,
    pub issuer: Option<String>,
    pub account_name: Option<String>,
    pub algorithm: OtpAlgorithm,
    pub digits: u32,
    pub period: u64,
    pub is_hotp: bool,
    pub counter: Option<u64>,
}

impl fmt::Debug for OtpAuthSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpAuthSpec")
            .field("secret", &"[REDACTED]")
            .field("issuer", &self.issuer)
            .field("account_name", &self.account_name)
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("is_hotp", &self.is_hotp)
            .field("counter", &self.counter)
            .finish()
    }
}

/// Computed TOTP code paired with its interval metadata.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub period: u64,
    pub remaining_secs: u64,
}

impl Drop for TotpCode {
    fn drop(&mut self) {
        self.code.zeroize();
    }
}

impl ZeroizeOnDrop for TotpCode {}

impl fmt::Debug for TotpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCode")
            .field("code", &"[REDACTED]")
            .field("period", &self.period)
            .field("remaining_secs", &self.remaining_secs)
            .finish()
    }
}

/// Parses an `otpauth://` URI or the first entry in an `otpauth-migration://` URI.
pub fn parse_otpauth_uri(uri: &str) -> Result<OtpAuthSpec, CoreError> {
    let trimmed = uri.trim();
    if trimmed.starts_with("otpauth-migration://") {
        let mut entries = parse_otpauth_migration_uri(trimmed)?;
        return entries
            .drain(..)
            .next()
            .ok_or_else(|| CoreError::InvalidInput("otpauth-migration payload is empty".into()));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|err| CoreError::InvalidInput(format!("invalid otpauth URI: {err}")))?;
    if parsed.scheme() != "otpauth" {
        return Err(CoreError::InvalidInput(format!(
            "unsupported OTP URI scheme: {}",
            parsed.scheme()
        )));
    }

    let is_hotp = match parsed.host_str() {
        Some("totp") => false,
        Some("hotp") => true,
        other => {
            return Err(CoreError::InvalidInput(format!(
                "unsupported OTP type: {other:?}"
            )));
        }
    };

    let raw_label = url_percent_decode(parsed.path().trim_start_matches('/'))?;
    let (label_issuer, account_name) = match raw_label.split_once(':') {
        Some((iss, acct)) => (non_empty_opt(iss.trim()), non_empty_opt(acct.trim())),
        None => (None, non_empty_opt(raw_label.trim())),
    };

    let mut secret_str: Option<String> = None;
    let mut query_issuer: Option<String> = None;
    let mut algorithm = OtpAlgorithm::Sha1;
    let mut digits = 6u32;
    let mut period = 30u64;
    let mut counter: Option<u64> = None;

    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "secret" => secret_str = Some(v.into_owned()),
            "issuer" => query_issuer = non_empty_opt(v.trim()),
            "algorithm" => {
                algorithm = match v.to_ascii_uppercase().as_str() {
                    "SHA1" => OtpAlgorithm::Sha1,
                    "SHA256" => OtpAlgorithm::Sha256,
                    "SHA512" => OtpAlgorithm::Sha512,
                    other => {
                        return Err(CoreError::InvalidInput(format!(
                            "unsupported OTP algorithm: {other}"
                        )));
                    }
                };
            }
            "digits" => {
                digits = v
                    .parse::<u32>()
                    .map_err(|_| CoreError::InvalidInput("invalid OTP digits".into()))?;
                if !(5..=10).contains(&digits) {
                    return Err(CoreError::InvalidInput(
                        "OTP digits must be between 5 and 10".into(),
                    ));
                }
            }
            "period" => {
                period = v
                    .parse::<u64>()
                    .map_err(|_| CoreError::InvalidInput("invalid OTP period".into()))?;
                if period == 0 {
                    return Err(CoreError::InvalidInput("OTP period must be > 0".into()));
                }
            }
            "counter" => {
                counter = Some(
                    v.parse::<u64>()
                        .map_err(|_| CoreError::InvalidInput("invalid OTP counter".into()))?,
                );
            }
            _ => {}
        }
    }

    let secret_raw = secret_str
        .ok_or_else(|| CoreError::InvalidInput("otpauth URI missing secret parameter".into()))?;
    let secret = decode_base32_secret(&secret_raw)?;

    Ok(OtpAuthSpec {
        secret,
        issuer: query_issuer.or(label_issuer),
        account_name,
        algorithm,
        digits,
        period,
        is_hotp,
        counter,
    })
}

/// Parses all OTP accounts from a Google Authenticator `otpauth-migration://offline?data=...` URI.
pub fn parse_otpauth_migration_uri(uri: &str) -> Result<Vec<OtpAuthSpec>, CoreError> {
    let parsed = Url::parse(uri.trim())
        .map_err(|err| CoreError::InvalidInput(format!("invalid migration URI: {err}")))?;
    if parsed.scheme() != "otpauth-migration" {
        return Err(CoreError::InvalidInput(
            "URI scheme must be otpauth-migration".into(),
        ));
    }

    let data_b64 = parsed
        .query_pairs()
        .find(|(k, _)| k == "data")
        .map(|(_, v)| v.into_owned())
        .ok_or_else(|| CoreError::InvalidInput("migration URI missing data parameter".into()))?;

    let payload = decode_migration_base64(&data_b64)?;
    decode_migration_payload(&payload)
}

/// Computes an RFC 6238 TOTP code from a raw Base32 secret, `otpauth://`, or `otpauth-migration://` URI.
pub fn compute_totp(secret_or_uri: &str, unix_time: i64) -> Result<TotpCode, CoreError> {
    if unix_time < 0 {
        return Err(CoreError::InvalidInput(
            "unix_time must be non-negative".into(),
        ));
    }

    let trimmed = secret_or_uri.trim();
    let spec = if trimmed.starts_with("otpauth://") || trimmed.starts_with("otpauth-migration://") {
        parse_otpauth_uri(trimmed)?
    } else {
        OtpAuthSpec {
            secret: decode_base32_secret(trimmed)?,
            issuer: None,
            account_name: None,
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            is_hotp: false,
            counter: None,
        }
    };

    if spec.is_hotp {
        return Err(CoreError::InvalidInput(
            "HOTP URI cannot be evaluated as TOTP".into(),
        ));
    }

    let t = unix_time as u64;
    let counter = t / spec.period;
    let remaining_secs = spec.period - (t % spec.period);
    let code = compute_hotp(&spec.secret, counter, spec.algorithm, spec.digits)?;

    Ok(TotpCode {
        code,
        period: spec.period,
        remaining_secs,
    })
}

fn compute_hotp(
    secret: &[u8],
    counter: u64,
    algorithm: OtpAlgorithm,
    digits: u32,
) -> Result<String, CoreError> {
    let alg = match algorithm {
        OtpAlgorithm::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        OtpAlgorithm::Sha256 => hmac::HMAC_SHA256,
        OtpAlgorithm::Sha512 => hmac::HMAC_SHA512,
    };
    let key = hmac::Key::new(alg, secret);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let mac = tag.as_ref();

    let offset = (mac[mac.len() - 1] & 0x0f) as usize;
    if offset + 4 > mac.len() {
        return Err(CoreError::InvalidInput("truncated HMAC output".into()));
    }
    let binary = u32::from_be_bytes([
        mac[offset] & 0x7f,
        mac[offset + 1],
        mac[offset + 2],
        mac[offset + 3],
    ]);

    let modulus = 10u64.pow(digits);
    let value = (binary as u64) % modulus;
    Ok(format!("{value:0width$}", width = digits as usize))
}

fn decode_base32_secret(raw: &str) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let normalized = Zeroizing::new(
        raw.chars()
            .filter(|c| !c.is_whitespace() && *c != '=' && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect::<String>(),
    );
    if normalized.is_empty() {
        return Err(CoreError::InvalidInput(
            "OTP secret must not be empty".into(),
        ));
    }
    BASE32_NOPAD
        .decode(normalized.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| CoreError::InvalidInput("OTP secret is not valid Base32".into()))
}

fn decode_migration_base64(raw: &str) -> Result<Vec<u8>, CoreError> {
    let cleaned: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD
        .decode(&cleaned)
        .or_else(|_| STANDARD_NO_PAD.decode(&cleaned))
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&cleaned))
        .map_err(|_| CoreError::InvalidInput("invalid base64 in otpauth-migration data".into()))
}

fn decode_migration_payload(mut buf: &[u8]) -> Result<Vec<OtpAuthSpec>, CoreError> {
    let mut specs = Vec::new();
    while !buf.is_empty() {
        let tag = read_varint(&mut buf)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (1, 2) => {
                let entry_bytes = read_length_delimited(&mut buf)?;
                specs.push(decode_migration_entry(entry_bytes)?);
            }
            (_, 0) => {
                let _ = read_varint(&mut buf)?;
            }
            (_, 2) => {
                let _ = read_length_delimited(&mut buf)?;
            }
            (_, 1) => skip_fixed(&mut buf, 8)?,
            (_, 5) => skip_fixed(&mut buf, 4)?,
            _ => {
                return Err(CoreError::InvalidInput(
                    "unsupported wire type in otpauth-migration payload".into(),
                ));
            }
        }
    }
    Ok(specs)
}

fn decode_migration_entry(mut buf: &[u8]) -> Result<OtpAuthSpec, CoreError> {
    let mut secret: Option<Zeroizing<Vec<u8>>> = None;
    let mut name: Option<String> = None;
    let mut issuer: Option<String> = None;
    let mut algorithm = OtpAlgorithm::Sha1;
    let mut digits = 6u32;
    let mut is_hotp = false;
    let mut counter: Option<u64> = None;

    while !buf.is_empty() {
        let tag = read_varint(&mut buf)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (1, 2) => {
                secret = Some(Zeroizing::new(read_length_delimited(&mut buf)?.to_vec()));
            }
            (2, 2) => {
                let s = std::str::from_utf8(read_length_delimited(&mut buf)?).map_err(|_| {
                    CoreError::InvalidInput("invalid UTF-8 in migration name".into())
                })?;
                name = non_empty_opt(s);
            }
            (3, 2) => {
                let s = std::str::from_utf8(read_length_delimited(&mut buf)?).map_err(|_| {
                    CoreError::InvalidInput("invalid UTF-8 in migration issuer".into())
                })?;
                issuer = non_empty_opt(s);
            }
            (4, 0) => {
                algorithm = match read_varint(&mut buf)? {
                    0 | 1 => OtpAlgorithm::Sha1,
                    2 => OtpAlgorithm::Sha256,
                    3 => OtpAlgorithm::Sha512,
                    other => {
                        return Err(CoreError::InvalidInput(format!(
                            "unsupported migration OTP algorithm: {other}"
                        )));
                    }
                };
            }
            (5, 0) => {
                digits = match read_varint(&mut buf)? {
                    0 | 1 => 6,
                    2 => 8,
                    other => {
                        return Err(CoreError::InvalidInput(format!(
                            "unsupported migration OTP digits enum: {other}"
                        )));
                    }
                };
            }
            (6, 0) => {
                is_hotp = match read_varint(&mut buf)? {
                    1 => true,
                    0 | 2 => false,
                    other => {
                        return Err(CoreError::InvalidInput(format!(
                            "unsupported migration OTP type enum: {other}"
                        )));
                    }
                };
            }
            (7, 0) => counter = Some(read_varint(&mut buf)?),
            (_, 0) => {
                let _ = read_varint(&mut buf)?;
            }
            (_, 2) => {
                let _ = read_length_delimited(&mut buf)?;
            }
            (_, 1) => skip_fixed(&mut buf, 8)?,
            (_, 5) => skip_fixed(&mut buf, 4)?,
            _ => {
                return Err(CoreError::InvalidInput(
                    "unsupported wire type in otpauth-migration entry".into(),
                ));
            }
        }
    }

    let secret = secret
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CoreError::InvalidInput("migration entry missing secret".into()))?;

    Ok(OtpAuthSpec {
        secret,
        issuer,
        account_name: name,
        algorithm,
        digits,
        period: 30,
        is_hotp,
        counter,
    })
}

fn read_varint(buf: &mut &[u8]) -> Result<u64, CoreError> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let (&byte, rest) = buf
            .split_first()
            .ok_or_else(|| CoreError::InvalidInput("truncated protobuf varint".into()))?;
        *buf = rest;
        if shift == 63 && byte > 1 {
            return Err(CoreError::InvalidInput("protobuf varint overflow".into()));
        }
        value |= ((byte & 0x7f) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift >= 64 {
            return Err(CoreError::InvalidInput("protobuf varint overflow".into()));
        }
    }
}

fn read_length_delimited<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8], CoreError> {
    let len = usize::try_from(read_varint(buf)?)
        .map_err(|_| CoreError::InvalidInput("truncated protobuf length-delimited field".into()))?;
    if len > buf.len() {
        return Err(CoreError::InvalidInput(
            "truncated protobuf length-delimited field".into(),
        ));
    }
    let (head, tail) = buf.split_at(len);
    *buf = tail;
    Ok(head)
}

fn skip_fixed(buf: &mut &[u8], n: usize) -> Result<(), CoreError> {
    if n > buf.len() {
        return Err(CoreError::InvalidInput(
            "truncated protobuf fixed field".into(),
        ));
    }
    *buf = &buf[n..];
    Ok(())
}

fn url_percent_decode(input: &str) -> Result<String, CoreError> {
    let mut bytes = Vec::with_capacity(input.len());
    let raw = input.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%' && i + 2 < raw.len() {
            let hex = std::str::from_utf8(&raw[i + 1..i + 3])
                .map_err(|_| CoreError::InvalidInput("invalid percent encoding".into()))?;
            let val = u8::from_str_radix(hex, 16)
                .map_err(|_| CoreError::InvalidInput("invalid percent encoding".into()))?;
            bytes.push(val);
            i += 3;
        } else {
            bytes.push(raw[i]);
            i += 1;
        }
    }
    String::from_utf8(bytes)
        .map_err(|_| CoreError::InvalidInput("otpauth label is not valid UTF-8".into()))
}

fn non_empty_opt(s: &str) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;

    #[test]
    fn test_read_length_delimited_rejects_oversized_varint() {
        // 0x1_0000_0000 (2^32) would silently truncate to 0 on 32-bit `as usize`.
        let encoded_u32_overflow: &[u8] = &[0x80, 0x80, 0x80, 0x80, 0x10];
        let mut cursor = encoded_u32_overflow;
        let err = read_length_delimited(&mut cursor).unwrap_err();
        assert_eq!(
            err,
            CoreError::InvalidInput("truncated protobuf length-delimited field".into())
        );

        // u64::MAX must also fail cleanly as a truncated length-delimited field.
        let encoded_u64_max: &[u8] = &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
        let mut cursor = encoded_u64_max;
        let err = read_length_delimited(&mut cursor).unwrap_err();
        assert_eq!(
            err,
            CoreError::InvalidInput("truncated protobuf length-delimited field".into())
        );

        // Normal length-delimited field still succeeds.
        let valid: &[u8] = &[0x03, b'a', b'b', b'c', b'z'];
        let mut cursor = valid;
        assert_eq!(read_length_delimited(&mut cursor).unwrap(), b"abc");
        assert_eq!(cursor, b"z");
    }

    #[test]
    fn test_migration_uri_rejects_oversized_length_varint() {
        // Field 1 (wire type 2 = 0x0a) with length varint = 2^32 (0x1_0000_0000).
        let payload = [0x0a, 0x80, 0x80, 0x80, 0x80, 0x10];
        let uri = format!(
            "otpauth-migration://offline?data={}",
            STANDARD.encode(payload)
        );
        let err = parse_otpauth_migration_uri(&uri).unwrap_err();
        assert_eq!(
            err,
            CoreError::InvalidInput("truncated protobuf length-delimited field".into())
        );
    }
}
