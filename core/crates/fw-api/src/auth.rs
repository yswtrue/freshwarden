use crate::config::BitwardenApiClient;
use crate::error::{map_reqwest_error, sanitize_error_body, ApiError, TwoFactorProvider};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

const DEFAULT_CLIENT_ID: &str = "desktop";
/// Bitwarden `DeviceType::LinuxDesktop`.
const DEFAULT_DEVICE_TYPE: &str = "8";

/// KDF parameters returned by `POST /identity/accounts/prelogin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreloginResponse {
    #[serde(rename = "kdf", alias = "Kdf")]
    pub kdf: u8,
    #[serde(rename = "kdfIterations", alias = "KdfIterations")]
    pub kdf_iterations: u32,
    #[serde(rename = "kdfMemory", alias = "KdfMemory", default)]
    pub kdf_memory: Option<u32>,
    #[serde(rename = "kdfParallelism", alias = "KdfParallelism", default)]
    pub kdf_parallelism: Option<u32>,
}

/// Two-factor verification payload submitted on retry of `/connect/token`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwoFactorSubmission {
    pub provider: TwoFactorProvider,
    pub token: String,
    pub remember: bool,
}

impl fmt::Debug for TwoFactorSubmission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TwoFactorSubmission")
            .field("provider", &self.provider)
            .field("token", &"[REDACTED]")
            .field("remember", &self.remember)
            .finish()
    }
}

impl Drop for TwoFactorSubmission {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// Tokens and encrypted key material returned by Bitwarden Identity `/connect/token`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthTokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_in_secs: u64,
    pub encrypted_key: Option<String>,
    pub private_key: Option<String>,
    pub kdf_json: Option<String>,
    /// Optional v2 decryption envelope metadata preserved even when `KdfIterations` is absent.
    #[serde(default)]
    pub v2_metadata_json: Option<String>,
}

impl fmt::Debug for AuthTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthTokens")
            .field("access_token", &"[REDACTED]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_in_secs", &self.expires_in_secs)
            .field("encrypted_key", &self.encrypted_key.is_some())
            .field("private_key", &self.private_key.is_some())
            .field("kdf_json", &self.kdf_json.is_some())
            .field("v2_metadata_json", &self.v2_metadata_json.is_some())
            .finish()
    }
}

impl Drop for AuthTokens {
    fn drop(&mut self) {
        self.access_token.zeroize();
        if let Some(ref mut rt) = self.refresh_token {
            rt.zeroize();
        }
        if let Some(ref mut ek) = self.encrypted_key {
            ek.zeroize();
        }
        if let Some(ref mut pk) = self.private_key {
            pk.zeroize();
        }
        if let Some(ref mut kdf) = self.kdf_json {
            kdf.zeroize();
        }
        if let Some(ref mut meta) = self.v2_metadata_json {
            meta.zeroize();
        }
    }
}

/// Request payload for `POST /api/accounts/password`.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeMasterPasswordRequest {
    pub master_password_hash: String,
    pub new_master_password_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub master_password_hint: Option<String>,
    pub key: String,
}

impl fmt::Debug for ChangeMasterPasswordRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangeMasterPasswordRequest")
            .field("master_password_hash", &"[REDACTED]")
            .field("new_master_password_hash", &"[REDACTED]")
            .field(
                "master_password_hint",
                &self.master_password_hint.as_ref().map(|_| "[REDACTED]"),
            )
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl Drop for ChangeMasterPasswordRequest {
    fn drop(&mut self) {
        self.master_password_hash.zeroize();
        self.new_master_password_hash.zeroize();
        if let Some(ref mut hint) = self.master_password_hint {
            hint.zeroize();
        }
        self.key.zeroize();
    }
}

impl BitwardenApiClient {
    /// Changes the authenticated user's master password via `POST /api/accounts/password`.
    pub async fn change_master_password(
        &self,
        access_token: &str,
        body: &ChangeMasterPasswordRequest,
    ) -> Result<(), ApiError> {
        let url = self.api_url_for(&["accounts", "password"])?;
        let req = self.http.post(url).bearer_auth(access_token).json(body);
        self.send_empty(req).await
    }

    /// Permanently deletes the authenticated user's account.
    ///
    /// Calls `POST /api/accounts/delete` first and falls back once to `DELETE /api/accounts`
    /// if the server returns HTTP 404 or 405.
    pub async fn delete_account(
        &self,
        access_token: &str,
        master_password_hash: &str,
        otp: Option<&str>,
    ) -> Result<(), ApiError> {
        let mut payload = serde_json::json!({
            "masterPasswordHash": master_password_hash,
        });
        if let Some(otp_val) = otp {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("otp".to_string(), Value::String(otp_val.to_string()));
            }
        }

        let post_url = self.api_url_for(&["accounts", "delete"])?;
        let post_req = self
            .http
            .post(post_url)
            .bearer_auth(access_token)
            .json(&payload);
        match self.send_empty(post_req).await {
            Ok(()) => Ok(()),
            Err(ApiError::HttpStatus(404 | 405, _)) => {
                let del_url = self.api_url_for(&["accounts"])?;
                let del_req = self
                    .http
                    .delete(del_url)
                    .bearer_auth(access_token)
                    .json(&payload);
                self.send_empty(del_req).await
            }
            Err(err) => Err(err),
        }
    }

    /// Fetches account KDF settings before password hashing.
    pub async fn prelogin(&self, email: &str) -> Result<PreloginResponse, ApiError> {
        let url = self.identity_url_for(&["accounts", "prelogin"])?;
        let req = self
            .http
            .post(url)
            .json(&serde_json::json!({ "email": email }));
        self.send_json(req).await
    }

    /// Authenticates using the master password hash, optionally supplying 2FA or new-device OTP.
    pub async fn login_password(
        &self,
        email: &str,
        password_hash: &str,
        two_factor: Option<TwoFactorSubmission>,
        new_device_otp: Option<&str>,
    ) -> Result<AuthTokens, ApiError> {
        let mut form: Vec<(&str, Zeroizing<String>)> = vec![
            ("grant_type", Zeroizing::new("password".to_string())),
            ("username", Zeroizing::new(email.to_string())),
            ("password", Zeroizing::new(password_hash.to_string())),
            ("scope", Zeroizing::new("api offline_access".to_string())),
            ("client_id", Zeroizing::new(DEFAULT_CLIENT_ID.to_string())),
            (
                "deviceType",
                Zeroizing::new(DEFAULT_DEVICE_TYPE.to_string()),
            ),
            ("deviceIdentifier", Zeroizing::new(self.device_id.clone())),
            ("deviceName", Zeroizing::new(self.device_name.clone())),
        ];

        if let Some(tf) = two_factor {
            form.push((
                "twoFactorProvider",
                Zeroizing::new((tf.provider as u8).to_string()),
            ));
            form.push(("twoFactorToken", Zeroizing::new(tf.token.clone())));
            form.push((
                "twoFactorRemember",
                Zeroizing::new(if tf.remember { "1" } else { "0" }.to_string()),
            ));
        }

        if let Some(otp) = new_device_otp {
            form.push(("newDeviceOtp", Zeroizing::new(otp.to_string())));
        }

        self.post_token_form(&form).await
    }

    /// Authenticates using personal API key credentials (`grant_type=client_credentials`).
    pub async fn login_api_key(
        &self,
        client_id: &str,
        client_secret: &str,
    ) -> Result<AuthTokens, ApiError> {
        let form: Vec<(&str, Zeroizing<String>)> = vec![
            (
                "grant_type",
                Zeroizing::new("client_credentials".to_string()),
            ),
            ("scope", Zeroizing::new("api".to_string())),
            ("client_id", Zeroizing::new(client_id.to_string())),
            ("client_secret", Zeroizing::new(client_secret.to_string())),
            (
                "deviceType",
                Zeroizing::new(DEFAULT_DEVICE_TYPE.to_string()),
            ),
            ("deviceIdentifier", Zeroizing::new(self.device_id.clone())),
            ("deviceName", Zeroizing::new(self.device_name.clone())),
        ];

        self.post_token_form(&form).await
    }

    /// Exchanges a refresh token for a fresh access token.
    pub async fn refresh_token(&self, refresh_token: &str) -> Result<AuthTokens, ApiError> {
        let form: Vec<(&str, Zeroizing<String>)> = vec![
            ("grant_type", Zeroizing::new("refresh_token".to_string())),
            ("refresh_token", Zeroizing::new(refresh_token.to_string())),
            ("client_id", Zeroizing::new(DEFAULT_CLIENT_ID.to_string())),
        ];

        self.post_token_form(&form).await
    }

    async fn post_token_form(
        &self,
        form: &[(&str, Zeroizing<String>)],
    ) -> Result<AuthTokens, ApiError> {
        let url = self.identity_url_for(&["connect", "token"])?;
        let path = url.path().to_string();
        let start = std::time::Instant::now();
        let grant = form
            .iter()
            .find(|(k, _)| *k == "grant_type")
            .map(|(_, v)| v.as_str())
            .unwrap_or("unknown");
        tracing::debug!(method = "POST", path = %path, grant_type = grant, "token request start");
        let form_refs: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let resp = self
            .http
            .post(url)
            .form(&form_refs)
            .send()
            .await
            .map_err(|err| {
                let err = err.without_url();
                tracing::warn!(
                    method = "POST",
                    path = %path,
                    grant_type = grant,
                    elapsed_ms = start.elapsed().as_millis() as u64,
                    error = %err,
                    "token request failed"
                );
                map_reqwest_error(err)
            })?;
        let status = resp.status();
        let body = Zeroizing::new(resp.text().await.map_err(map_reqwest_error)?);
        let elapsed_ms = start.elapsed().as_millis() as u64;

        if !status.is_success() {
            let mapped = parse_token_error(status.as_u16(), body.as_str());
            tracing::warn!(
                method = "POST",
                path = %path,
                grant_type = grant,
                status = status.as_u16(),
                elapsed_ms,
                challenge = ?std::mem::discriminant(&mapped),
                "token request returned non-success"
            );
            return Err(mapped);
        }

        tracing::debug!(
            method = "POST",
            path = %path,
            grant_type = grant,
            status = status.as_u16(),
            elapsed_ms,
            "token request ok"
        );
        parse_auth_tokens(body.as_str())
    }
}

fn parse_auth_tokens(body: &str) -> Result<AuthTokens, ApiError> {
    let val: Value = serde_json::from_str(body)
        .map_err(|err| ApiError::Decode(format!("invalid token JSON: {err}")))?;
    let obj = val
        .as_object()
        .ok_or_else(|| ApiError::Decode("token response must be a JSON object".to_string()))?;

    let access_token = obj
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::Decode("missing access_token in token response".to_string()))?
        .to_string();
    let refresh_token = obj
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let expires_in_secs = obj
        .get("expires_in")
        .and_then(Value::as_u64)
        .ok_or_else(|| ApiError::Decode("missing expires_in in token response".to_string()))?;

    let encrypted_key = get_str(obj, &["Key", "key"]);
    let private_key = get_str(obj, &["PrivateKey", "privateKey"]);

    // Preserve KDF and v2 decryption envelope metadata without dropping unknown nested fields.
    let mut kdf_map = Map::new();
    for key in [
        "Kdf",
        "kdf",
        "KdfIterations",
        "kdfIterations",
        "KdfMemory",
        "kdfMemory",
        "KdfParallelism",
        "kdfParallelism",
        "UserDecryptionOptions",
        "userDecryptionOptions",
        "MasterPasswordPolicy",
        "masterPasswordPolicy",
        "AccountKeys",
        "accountKeys",
    ] {
        if let Some(v) = obj.get(key) {
            kdf_map.insert(key.to_string(), v.clone());
        }
    }
    let has_kdf_params = kdf_map
        .get("KdfIterations")
        .or_else(|| kdf_map.get("kdfIterations"))
        .and_then(Value::as_u64)
        .is_some_and(|v| v > 0 && u32::try_from(v).is_ok());
    let has_v2_meta = [
        "UserDecryptionOptions",
        "userDecryptionOptions",
        "MasterPasswordPolicy",
        "masterPasswordPolicy",
        "AccountKeys",
        "accountKeys",
    ]
    .iter()
    .any(|k| kdf_map.get(*k).is_some_and(|v| !v.is_null()));
    let kdf_json = if !has_kdf_params {
        None
    } else {
        Some(
            serde_json::to_string(&kdf_map)
                .map_err(|err| ApiError::Decode(format!("failed to serialize kdf_json: {err}")))?,
        )
    };
    let v2_metadata_json = if !has_v2_meta {
        None
    } else if has_kdf_params {
        kdf_json.clone()
    } else {
        Some(serde_json::to_string(&kdf_map).map_err(|err| {
            ApiError::Decode(format!("failed to serialize v2_metadata_json: {err}"))
        })?)
    };

    Ok(AuthTokens {
        access_token,
        refresh_token,
        expires_in_secs,
        encrypted_key,
        private_key,
        kdf_json,
        v2_metadata_json,
    })
}

fn parse_token_error(status: u16, body: &str) -> ApiError {
    match status {
        401 => return ApiError::Unauthorized,
        403 => return ApiError::Forbidden,
        409 => return ApiError::RevisionConflict,
        _ => {}
    }

    if let Ok(val) = serde_json::from_str::<Value>(body) {
        if is_new_device_verification_error(&val) {
            return ApiError::NewDeviceVerificationRequired;
        }
        if let Some(providers) = parse_two_factor_challenge(&val) {
            return ApiError::TwoFactorRequired(providers);
        }
    }

    ApiError::HttpStatus(status, sanitize_error_body(body))
}

fn is_new_device_verification_error(val: &Value) -> bool {
    let candidates = [
        val.get("error").and_then(Value::as_str),
        val.get("error_description").and_then(Value::as_str),
        val.get("message").and_then(Value::as_str),
        val.get("ErrorModel")
            .and_then(|m| m.get("Message"))
            .and_then(Value::as_str),
        val.get("errorModel")
            .and_then(|m| m.get("message"))
            .and_then(Value::as_str),
    ];

    candidates.into_iter().flatten().any(|text| {
        let lower = text.to_ascii_lowercase();
        lower.contains("new device verification") || lower.contains("new_device_verification")
    })
}

fn parse_two_factor_challenge(val: &Value) -> Option<Vec<TwoFactorProvider>> {
    let mut providers = Vec::new();

    if let Some(arr) = val
        .get("TwoFactorProviders")
        .or_else(|| val.get("twoFactorProviders"))
        .and_then(Value::as_array)
    {
        for item in arr {
            let parsed = item
                .as_str()
                .and_then(TwoFactorProvider::parse_code)
                .or_else(|| {
                    item.as_u64()
                        .and_then(|n| u8::try_from(n).ok())
                        .and_then(TwoFactorProvider::from_u8)
                });
            if let Some(provider) = parsed {
                if !providers.contains(&provider) {
                    providers.push(provider);
                }
            }
        }
    }

    if providers.is_empty() {
        if let Some(map) = val
            .get("TwoFactorProviders2")
            .or_else(|| val.get("twoFactorProviders2"))
            .and_then(Value::as_object)
        {
            for key in map.keys() {
                if let Some(provider) = TwoFactorProvider::parse_code(key) {
                    if !providers.contains(&provider) {
                        providers.push(provider);
                    }
                }
            }
        }
    }

    if !providers.is_empty() {
        return Some(providers);
    }

    let desc_mentions_2fa = [
        val.get("error").and_then(Value::as_str),
        val.get("error_description").and_then(Value::as_str),
        val.get("ErrorModel")
            .and_then(|m| m.get("Message"))
            .and_then(Value::as_str),
    ]
    .into_iter()
    .flatten()
    .any(|text| {
        let lower = text.to_ascii_lowercase();
        lower.contains("two factor required")
            || lower.contains("two_factor")
            || lower.contains("twofactor")
    });

    desc_mentions_2fa.then_some(providers)
}

fn get_str(obj: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| obj.get(*key).and_then(Value::as_str))
        .map(ToOwned::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_auth_tokens_requires_positive_integer_kdf_iterations() {
        let with_null = r#"{"access_token":"tok","expires_in":3600,"KdfIterations":null}"#;
        assert_eq!(parse_auth_tokens(with_null).unwrap().kdf_json, None);

        let with_zero = r#"{"access_token":"tok","expires_in":3600,"KdfIterations":0}"#;
        assert_eq!(parse_auth_tokens(with_zero).unwrap().kdf_json, None);

        let with_overflow =
            r#"{"access_token":"tok","expires_in":3600,"KdfIterations":4294967296}"#;
        assert_eq!(parse_auth_tokens(with_overflow).unwrap().kdf_json, None);

        let with_string = r#"{"access_token":"tok","expires_in":3600,"KdfIterations":"600000"}"#;
        assert_eq!(parse_auth_tokens(with_string).unwrap().kdf_json, None);

        let valid = r#"{"access_token":"tok","expires_in":3600,"Kdf":0,"KdfIterations":600000}"#;
        assert!(parse_auth_tokens(valid).unwrap().kdf_json.is_some());
    }

    #[test]
    fn test_parse_auth_tokens_preserves_v2_metadata_without_kdf_iterations() {
        let body = r#"{"access_token":"tok","expires_in":3600,"UserDecryptionOptions":{"hasMasterPassword":true}}"#;
        let parsed = parse_auth_tokens(body).expect("parse token");
        assert_eq!(parsed.kdf_json, None);
        let v2_meta = parsed
            .v2_metadata_json
            .as_deref()
            .expect("v2 meta retained");
        assert!(v2_meta.contains("UserDecryptionOptions"));
    }
}
