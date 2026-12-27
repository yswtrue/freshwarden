use std::collections::HashMap;
use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use fw_api::{
    ApiError, BitwardenApiClient, ChangeMasterPasswordRequest, PreloginResponse, RawCipherJson,
    ServerEndpoints, SyncResponse, TwoFactorSubmission,
};
use fw_crypto::{
    classify_symmetric_key, detect_profile, generate_xaes256_gcm_key, wrap_user_key_v2,
    ContainerKey, CryptoEngine, CryptoError, DecryptContext, EncryptContext, EncryptedBlob,
    EncryptionProfile, KdfConfig, MasterKey, OrgKey, SigningKeyHandle, UserKey, VerifyingKeyHandle,
};
use fw_storage::{AccountId, SecretStore, StoredAccountProfile, SyncSnapshot, VaultStore};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::clock::Clock;
use crate::crud;
use crate::error::{map_write_api_error, CoreError};
use crate::export::{self, ExportFormat};
use crate::generator::{self, PassphraseGenOptions, PasswordGenOptions, UsernameGenOptions};
use crate::lock_policy::LockPolicy;
use crate::models::{
    BiometricStatus, CipherType, CollectionSummary, Fido2Credential, FolderItem, LoginData,
    LoginUri, NewVaultItem, OrganizationSummary, VaultItem, VaultItemData, VaultItemSummary,
};
use crate::passkey::{
    self, PasskeyAssertionRequest, PasskeyAssertionResponse, PasskeyCreateCandidate,
    PasskeyCreateContext, PasskeyCreateRequest, PasskeyCreateResponse, PasskeySummary,
};
use crate::totp::{self, OtpAuthSpec, TotpCode};
use crate::uri_match;

const SECRET_ACCESS_TOKEN: &str = "access_token";
const SECRET_REFRESH_TOKEN: &str = "refresh_token";
const SECRET_SIGNING_KEY: &str = "signing_key";
const SECRET_VERIFYING_KEY: &str = "verifying_key";
const SECRET_BIOMETRIC_ENABLED: &str = "biometric_enabled";
const SECRET_BIOMETRIC_USER_KEY: &str = "biometric_user_key";
const SECRET_BIOMETRIC_WRAP_KEY: &str = "biometric_wrap_key";

pub(crate) struct OnlineTokenSnapshot {
    pub(crate) account_id: AccountId,
    pub(crate) access_token: Zeroizing<String>,
    pub(crate) refresh_token: Option<Zeroizing<String>>,
}

struct RefreshedSessionKeys {
    private_key: Option<Zeroizing<Vec<u8>>>,
    verifying_key: Option<VerifyingKeyHandle>,
}

/// Executes an authenticated API call on `VaultCore`, retrying once on HTTP 401 after
/// refreshing and persisting rotated tokens, and re-checking idle timeout after each await.
macro_rules! api_call_with_refresh {
    ($core:expr, |$token:ident| $call:expr) => {{
        let snapshot = $core.snapshot_online_tokens()?;
        let first_res = {
            let $token = snapshot.access_token.as_str();
            $call.await
        };
        match first_res {
            Ok(val) => {
                if $core.check_idle_timeout() {
                    return Err(CoreError::Locked);
                }
                Ok(val)
            }
            Err(fw_api::ApiError::Unauthorized) => {
                let new_token = $core
                    .refresh_session_token_after_401(&snapshot.account_id, snapshot.refresh_token)
                    .await?;
                let retry_res = {
                    let $token = new_token.as_str();
                    $call.await
                };
                if $core.check_idle_timeout() {
                    return Err(CoreError::Locked);
                }
                retry_res.map_err(crate::error::map_write_api_error)
            }
            Err(err) => {
                if $core.check_idle_timeout() {
                    return Err(CoreError::Locked);
                }
                Err(crate::error::map_write_api_error(err))
            }
        }
    }};
}
pub(crate) use api_call_with_refresh;

pub(crate) struct UnlockedSession {
    pub(crate) account_id: AccountId,
    pub(crate) user_key: UserKey,
    pub(crate) user_profile: EncryptionProfile,
    pub(crate) private_key: Option<Zeroizing<Vec<u8>>>,
    pub(crate) signing_key: Option<SigningKeyHandle>,
    pub(crate) verifying_key: Option<VerifyingKeyHandle>,
    pub(crate) org_keys: HashMap<String, OrgKey>,
    pub(crate) org_profiles: HashMap<String, EncryptionProfile>,
    pub(crate) org_verifying_keys: HashMap<String, VerifyingKeyHandle>,
    pub(crate) organizations: HashMap<String, OrganizationSummary>,
    pub(crate) collections: HashMap<String, CollectionSummary>,
    pub(crate) folders: HashMap<String, FolderItem>,
    pub(crate) access_token: Option<Zeroizing<String>>,
    pub(crate) refresh_token: Option<Zeroizing<String>>,
    pub(crate) online: bool,
    pub(crate) raw_ciphers: HashMap<String, RawCipherJson>,
    pub(crate) items: HashMap<String, VaultItem>,
    pub(crate) item_usage: HashMap<String, i64>,
    pub(crate) ephemeral_passkeys: Vec<Fido2Credential>,
}

impl Drop for UnlockedSession {
    fn drop(&mut self) {
        for item in self.items.values_mut() {
            item.zeroize();
        }
        self.items.clear();
        self.item_usage.clear();
        self.ephemeral_passkeys.zeroize();
        self.ephemeral_passkeys.clear();
    }
}

/// Orders URI-matching summaries by most recently used first, then favorites, name, and ID.
pub(crate) fn compare_match_summaries(
    a: &VaultItemSummary,
    b: &VaultItemSummary,
) -> std::cmp::Ordering {
    b.last_used_utc
        .cmp(&a.last_used_utc)
        .then_with(|| b.favorite.cmp(&a.favorite))
        .then_with(|| a.name.cmp(&b.name))
        .then_with(|| a.id.cmp(&b.id))
}

/// Primary FreshWarden domain orchestrator managing session state, locking, sync, CRUD,
/// URI matching, TOTP, password generation, and passkeys.
pub struct VaultCore {
    pub(crate) crypto: Arc<dyn CryptoEngine>,
    pub(crate) store: VaultStore,
    pub(crate) secrets: Arc<dyn SecretStore>,
    pub(crate) api: BitwardenApiClient,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) lock_policy: LockPolicy,
    pub(crate) session: Option<UnlockedSession>,
    last_account_id: Option<AccountId>,
    extra_equivalent_domains: Vec<Vec<String>>,
}

impl VaultCore {
    /// Constructs a new locked [`VaultCore`].
    pub fn new(
        crypto: Arc<dyn CryptoEngine>,
        store: VaultStore,
        secrets: Arc<dyn SecretStore>,
        api: BitwardenApiClient,
        clock: Arc<dyn Clock>,
        idle_timeout_secs: u64,
    ) -> Self {
        Self {
            crypto,
            store,
            secrets,
            api,
            clock,
            lock_policy: LockPolicy::new(idle_timeout_secs),
            session: None,
            last_account_id: None,
            extra_equivalent_domains: Vec::new(),
        }
    }

    /// Reconfigures the remote Bitwarden/Vaultwarden endpoints while preserving device metadata.
    ///
    /// An empty `server_url` preserves the currently configured endpoints (rather than
    /// resetting a self-hosted agent back to Bitwarden US Cloud), while still rejecting
    /// `custom_ca_pem` when the active endpoint is an official cloud region.
    ///
    /// Returns `Ok(true)` if switching endpoints locked a previously unlocked session (so callers
    /// can reset session-scoped counters and emit `AgentEvent::Locked` immediately before any
    /// network login call).
    pub fn configure_server(
        &mut self,
        server_url: &str,
        custom_ca_pem: Option<&str>,
    ) -> Result<bool, CoreError> {
        let trimmed = server_url.trim().trim_end_matches('/');
        let endpoints = if trimmed.is_empty() {
            let current = self.api.endpoints();
            if custom_ca_pem.is_some() {
                if current == &ServerEndpoints::official_us()
                    || current == &ServerEndpoints::official_eu()
                {
                    return Err(CoreError::InvalidInput(
                        "custom CA PEM is only supported for self-hosted server URLs".into(),
                    ));
                }
                let base_url = current
                    .api_url()
                    .strip_suffix("/api")
                    .unwrap_or(current.api_url());
                ServerEndpoints::self_hosted(base_url, custom_ca_pem.map(str::as_bytes))?
            } else {
                return Ok(false);
            }
        } else if trimmed.eq_ignore_ascii_case("https://vault.bitwarden.com")
            || trimmed.eq_ignore_ascii_case("https://bitwarden.com")
        {
            if custom_ca_pem.is_some() {
                return Err(CoreError::InvalidInput(
                    "custom CA PEM is only supported for self-hosted server URLs".into(),
                ));
            }
            ServerEndpoints::official_us()
        } else if trimmed.eq_ignore_ascii_case("https://vault.bitwarden.eu")
            || trimmed.eq_ignore_ascii_case("https://bitwarden.eu")
        {
            if custom_ca_pem.is_some() {
                return Err(CoreError::InvalidInput(
                    "custom CA PEM is only supported for self-hosted server URLs".into(),
                ));
            }
            ServerEndpoints::official_eu()
        } else {
            ServerEndpoints::self_hosted(trimmed, custom_ca_pem.map(str::as_bytes))?
        };

        let new_api = BitwardenApiClient::new(
            endpoints.clone(),
            self.api.device_id().to_string(),
            self.api.device_name().to_string(),
        )?;
        let locked_active = if self.api.endpoints() != &endpoints {
            let was_unlocked = self.is_unlocked();
            self.lock();
            self.last_account_id = None;
            was_unlocked
        } else {
            false
        };
        self.api = new_api;
        Ok(locked_active)
    }

    /// Returns the currently configured server endpoints.
    pub fn endpoints(&self) -> &ServerEndpoints {
        self.api.endpoints()
    }

    /// Configures additional user-defined equivalent domain groups for `BaseDomain` URI matching.
    pub fn set_equivalent_domains(&mut self, groups: Vec<Vec<String>>) {
        self.extra_equivalent_domains = groups;
    }

    /// Authenticates with email + master password, performs an initial ciphertext sync,
    /// stores tokens in `SecretStore`, and unlocks the session online.
    pub async fn login_password(
        &mut self,
        email: &str,
        master_password: &str,
        two_factor: Option<TwoFactorSubmission>,
        new_device_otp: Option<&str>,
    ) -> Result<AccountId, CoreError> {
        let has_2fa = two_factor.is_some();
        let has_new_device_otp = new_device_otp.is_some();
        tracing::info!(
            endpoint = %self.api.endpoints().api_url(),
            has_2fa,
            has_new_device_otp,
            "login_password started"
        );
        let prelogin = self.api.prelogin(email).await?;
        let kdf = kdf_from_prelogin(&prelogin)?;
        tracing::debug!(?kdf, "prelogin KDF parameters received");
        let master_key = self
            .crypto
            .derive_master_key(email, master_password, &kdf)?;
        let password_hash = self
            .crypto
            .hash_master_password(master_password, &master_key)?;
        let tokens = self
            .api
            .login_password(email, &password_hash, two_factor, new_device_otp)
            .await?;

        let sync_resp = self.api.sync(&tokens.access_token).await?;
        let kdf_json = select_valid_kdf_json(tokens.kdf_json.as_deref(), &kdf);
        let snapshot = self.build_sync_snapshot(
            &sync_resp,
            Some(email),
            Some(&kdf_json),
            tokens.encrypted_key.as_deref(),
            tokens.private_key.as_deref(),
        )?;
        let account_id = snapshot.profile.account_id.clone();

        self.store.replace_sync_snapshot(&snapshot)?;
        self.secrets.set_secret(
            &account_id,
            SECRET_ACCESS_TOKEN,
            tokens.access_token.as_bytes(),
        )?;
        if let Some(ref rt) = tokens.refresh_token {
            self.secrets
                .set_secret(&account_id, SECRET_REFRESH_TOKEN, rt.as_bytes())?;
        }

        let mut session = self.open_session_with_master_key(&snapshot.profile, &master_key)?;
        session.access_token = Some(Zeroizing::new(tokens.access_token.clone()));
        session.refresh_token = tokens.refresh_token.clone().map(Zeroizing::new);
        session.online = true;

        tracing::info!(
            account_id = %account_id.0,
            ciphers = snapshot.ciphers.len(),
            folders = snapshot.folders.len(),
            orgs = snapshot.organizations.len(),
            online = true,
            "login_password succeeded"
        );
        self.session = Some(session);
        self.last_account_id = Some(account_id.clone());
        self.lock_policy.touch(self.clock.as_ref());
        Ok(account_id)
    }

    /// Authenticates with a personal API key, syncs raw ciphertext into SQLite, and stores
    /// the access token in `SecretStore`. The vault remains locked until `unlock_with_password`.
    pub async fn login_api_key(
        &mut self,
        client_id: &str,
        client_secret: &str,
    ) -> Result<AccountId, CoreError> {
        let tokens = self.api.login_api_key(client_id, client_secret).await?;
        let sync_resp = self.api.sync(&tokens.access_token).await?;
        let resolved_kdf_json = match tokens
            .kdf_json
            .as_deref()
            .filter(|raw| parse_kdf_json(raw).is_ok())
        {
            Some(valid) => valid.to_string(),
            None => {
                let email = get_json_str(sync_resp.profile.as_object(), &["email", "Email"])
                    .ok_or_else(|| CoreError::InvalidInput("sync profile missing email".into()))?;
                let prelogin = self.api.prelogin(&email).await?;
                let kdf = kdf_from_prelogin(&prelogin)?;
                kdf_to_json(&kdf)
            }
        };
        let snapshot = self.build_sync_snapshot(
            &sync_resp,
            None,
            Some(&resolved_kdf_json),
            tokens.encrypted_key.as_deref(),
            tokens.private_key.as_deref(),
        )?;
        let account_id = snapshot.profile.account_id.clone();

        self.store.replace_sync_snapshot(&snapshot)?;
        self.secrets.set_secret(
            &account_id,
            SECRET_ACCESS_TOKEN,
            tokens.access_token.as_bytes(),
        )?;
        if let Some(ref rt) = tokens.refresh_token {
            self.secrets
                .set_secret(&account_id, SECRET_REFRESH_TOKEN, rt.as_bytes())?;
        }

        self.lock();
        self.last_account_id = Some(account_id.clone());
        Ok(account_id)
    }

    /// Clears stored auth tokens and biometric unlock material, then locks the vault.
    ///
    /// Works identically in both unlocked and locked states (including after API key login
    /// or daemon restart).
    pub fn logout(&mut self) {
        let targets: Vec<AccountId> = if let Some(ref session) = self.session {
            vec![session.account_id.clone()]
        } else if let Some(ref id) = self.last_account_id {
            vec![id.clone()]
        } else {
            self.store.list_account_ids().unwrap_or_default()
        };

        tracing::info!(accounts = targets.len(), "logout requested");
        for account_id in targets {
            let _ = self.secrets.delete_secret(&account_id, SECRET_ACCESS_TOKEN);
            let _ = self
                .secrets
                .delete_secret(&account_id, SECRET_REFRESH_TOKEN);
            let _ = self
                .secrets
                .delete_secret(&account_id, SECRET_BIOMETRIC_ENABLED);
            let _ = self
                .secrets
                .delete_secret(&account_id, SECRET_BIOMETRIC_USER_KEY);
            let _ = self
                .secrets
                .delete_secret(&account_id, SECRET_BIOMETRIC_WRAP_KEY);
            let _ = self.store.delete_account(&account_id);
        }
        self.last_account_id = None;
        self.lock();
    }

    /// Returns `(account_id, email, base_server_url)` for the active or sole local account.
    pub fn active_account_profile_summary(&self) -> Option<(String, String, String)> {
        let account_id = self.active_account_id()?;
        let profile = self.store.get_account_profile(&account_id).ok()??;
        let base_url = base_url_from_api_url(&profile.server_url);
        Some((profile.account_id.0, profile.email, base_url))
    }

    /// Unlocks an account purely offline from `VaultStore` in read-only mode.
    ///
    /// Mutations return [`CoreError::NetworkRequired`] until an online session is established.
    pub fn unlock_with_password(
        &mut self,
        account_id: &AccountId,
        master_password: &str,
    ) -> Result<(), CoreError> {
        let profile = self
            .store
            .get_account_profile(account_id)?
            .ok_or(CoreError::NotFound)?;
        let kdf = parse_kdf_json(&profile.kdf_json)?;
        let master_key = self
            .crypto
            .derive_master_key(&profile.email, master_password, &kdf)?;

        let session = self.open_session_with_master_key(&profile, &master_key)?;
        tracing::info!(
            account_id = %account_id.0,
            online = false,
            "unlocked account from local mirror"
        );
        self.session = Some(session);
        self.last_account_id = Some(account_id.clone());
        self.lock_policy.touch(self.clock.as_ref());
        Ok(())
    }

    /// Unlocks with master password and attempts to restore an online session automatically.
    ///
    /// Falls back cleanly to offline read-only mode when the server is unreachable, tokens are
    /// revoked with 2FA/new-device verification required, or keyring tokens are unavailable.
    pub async fn unlock_with_password_and_reconnect(
        &mut self,
        account_id: &AccountId,
        master_password: &str,
    ) -> Result<(), CoreError> {
        self.unlock_with_password(account_id, master_password)?;
        if self.try_reconnect_online().await {
            return Ok(());
        }

        // If stored tokens were missing or rejected (not a network outage), try a silent login
        // using the verified master password. Keep the offline read-only session on any failure.
        let profile = match self.store.get_account_profile(account_id) {
            Ok(Some(p)) => p,
            _ => return Ok(()),
        };
        if !self.ensure_api_for_profile(&profile) {
            return Ok(());
        }
        let email = profile.email.clone();
        tracing::debug!(
            account_id = %account_id.0,
            endpoint = %self.api.endpoints().api_url(),
            "attempting silent online re-authentication on unlock"
        );
        let kdf = match parse_kdf_json(&profile.kdf_json) {
            Ok(k) => k,
            Err(_) => return Ok(()),
        };
        let master_key = match self.crypto.derive_master_key(&email, master_password, &kdf) {
            Ok(mk) => mk,
            Err(_) => return Ok(()),
        };
        let password_hash = match self
            .crypto
            .hash_master_password(master_password, &master_key)
        {
            Ok(h) => h,
            Err(_) => return Ok(()),
        };
        let tokens = match self
            .api
            .login_password(&email, &password_hash, None, None)
            .await
        {
            Ok(t) => t,
            Err(err) => {
                tracing::warn!(
                    account_id = %account_id.0,
                    error = %err,
                    "silent re-authentication on unlock fell back to offline mode"
                );
                return Ok(());
            }
        };
        if self.check_idle_timeout() {
            return Ok(());
        }

        let sync_resp = match self.api.sync(&tokens.access_token).await {
            Ok(s) => s,
            Err(err) => {
                tracing::warn!(
                    account_id = %account_id.0,
                    error = %err,
                    "post-reauth sync failed; staying offline"
                );
                return Ok(());
            }
        };
        if self.check_idle_timeout() {
            return Ok(());
        }

        let kdf_json = select_valid_kdf_json(tokens.kdf_json.as_deref(), &kdf);
        let snapshot = match self.build_sync_snapshot(
            &sync_resp,
            Some(&email),
            Some(&kdf_json),
            tokens.encrypted_key.as_deref(),
            tokens.private_key.as_deref(),
        ) {
            Ok(snap) => snap,
            Err(err) => {
                tracing::warn!(error = %err, "failed to build sync snapshot after re-auth");
                return Ok(());
            }
        };

        let explicit_incoming_hint = get_json_str(
            sync_resp.profile.as_object(),
            &["encryptionProfileHint", "EncryptionProfileHint"],
        );
        let staged = match self.stage_live_sync_snapshot(
            Some(&profile),
            &snapshot,
            explicit_incoming_hint.as_deref(),
        ) {
            Ok(st) => st,
            Err(err) => {
                tracing::warn!(error = %err, "failed to validate/decrypt snapshot after re-auth");
                return Ok(());
            }
        };

        let _ = self.store.replace_sync_snapshot(&snapshot);
        let refreshed_usage = self.store.list_cipher_usage(account_id).unwrap_or_default();
        let _ = self.secrets.set_secret(
            account_id,
            SECRET_ACCESS_TOKEN,
            tokens.access_token.as_bytes(),
        );
        if let Some(ref rt) = tokens.refresh_token {
            let _ = self
                .secrets
                .set_secret(account_id, SECRET_REFRESH_TOKEN, rt.as_bytes());
        }

        if let Some(session) = self.session.as_mut() {
            staged.apply_to(session);
            session.item_usage = refreshed_usage;
            session.access_token = Some(Zeroizing::new(tokens.access_token.clone()));
            session.refresh_token = tokens.refresh_token.clone().map(Zeroizing::new);
            session.online = true;
            tracing::info!(
                account_id = %account_id.0,
                online = true,
                "unlock silently restored online session"
            );
        }
        self.lock_policy.touch(self.clock.as_ref());
        Ok(())
    }

    /// Unlocks with biometrics and attempts to restore an online session using stored tokens.
    pub async fn unlock_with_biometrics_and_reconnect(
        &mut self,
        account_id: &AccountId,
    ) -> Result<(), CoreError> {
        self.unlock_with_biometrics(account_id)?;
        let _ = self.try_reconnect_online().await;
        Ok(())
    }

    /// Attempts to upgrade an unlocked offline session to online using stored `SecretStore`
    /// access/refresh tokens against the account's persisted `server_url`.
    ///
    /// Returns `true` if the session is now online and freshly synced; leaves the session
    /// unlocked in offline read-only mode and returns `false` otherwise.
    pub async fn try_reconnect_online(&mut self) -> bool {
        if self.check_idle_timeout() {
            return false;
        }
        let account_id = match self.session.as_ref() {
            Some(s) => {
                if s.online && s.access_token.is_some() {
                    return true;
                }
                s.account_id.clone()
            }
            None => return false,
        };

        let profile = match self.store.get_account_profile(&account_id) {
            Ok(Some(p)) => p,
            _ => return false,
        };

        if !self.ensure_api_for_profile(&profile) {
            return false;
        }

        let access_token = self
            .secrets
            .get_secret(&account_id, SECRET_ACCESS_TOKEN)
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok())
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new);
        let refresh_token = self
            .secrets
            .get_secret(&account_id, SECRET_REFRESH_TOKEN)
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok())
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new);

        if access_token.is_none() && refresh_token.is_none() {
            tracing::debug!(
                account_id = %account_id.0,
                "no stored access/refresh token available for online reconnect"
            );
            return false;
        }

        let mut active_access = access_token;
        let mut active_refresh = refresh_token;

        let sync_resp = if let Some(ref at) = active_access {
            match self.api.sync(at.as_str()).await {
                Ok(resp) => Ok(resp),
                Err(ApiError::Unauthorized) => {
                    tracing::debug!(
                        account_id = %account_id.0,
                        "stored access token rejected (401); trying refresh token"
                    );
                    Err(ApiError::Unauthorized)
                }
                Err(err) => {
                    let _ = self.check_idle_timeout();
                    tracing::warn!(
                        account_id = %account_id.0,
                        error = %err,
                        "online reconnect sync failed; remaining offline"
                    );
                    return false;
                }
            }
        } else {
            Err(ApiError::Unauthorized)
        };
        if self.check_idle_timeout() {
            return false;
        }

        let sync_resp = match sync_resp {
            Ok(resp) => resp,
            Err(ApiError::Unauthorized) => {
                let Some(ref rt) = active_refresh else {
                    tracing::debug!(
                        account_id = %account_id.0,
                        "no refresh token available after 401; remaining offline"
                    );
                    return false;
                };
                let refreshed = match self.api.refresh_token(rt.as_str()).await {
                    Ok(toks) => toks,
                    Err(err) => {
                        let _ = self.check_idle_timeout();
                        tracing::warn!(
                            account_id = %account_id.0,
                            error = %err,
                            "refresh token failed during reconnect"
                        );
                        return false;
                    }
                };
                let new_at = Zeroizing::new(refreshed.access_token.clone());
                let new_rt = refreshed
                    .refresh_token
                    .clone()
                    .map(Zeroizing::new)
                    .or_else(|| active_refresh.clone());
                let _ =
                    self.secrets
                        .set_secret(&account_id, SECRET_ACCESS_TOKEN, new_at.as_bytes());
                if let Some(ref rt_new) = new_rt {
                    let _ = self.secrets.set_secret(
                        &account_id,
                        SECRET_REFRESH_TOKEN,
                        rt_new.as_bytes(),
                    );
                }
                if self.check_idle_timeout() {
                    return false;
                }
                let resp = match self.api.sync(new_at.as_str()).await {
                    Ok(r) => r,
                    Err(err) => {
                        let _ = self.check_idle_timeout();
                        tracing::warn!(
                            account_id = %account_id.0,
                            error = %err,
                            "sync failed after token refresh during reconnect"
                        );
                        return false;
                    }
                };
                if self.check_idle_timeout() {
                    return false;
                }
                active_access = Some(new_at);
                active_refresh = new_rt;
                resp
            }
            Err(_) => return false,
        };

        let snapshot = match self.build_sync_snapshot(
            &sync_resp,
            Some(profile.email.as_str()),
            Some(profile.kdf_json.as_str()),
            Some(profile.encrypted_profile_key.as_str()),
            profile.encrypted_private_key.as_deref(),
        ) {
            Ok(snap) => snap,
            Err(err) => {
                tracing::warn!(error = %err, "failed to build snapshot on reconnect");
                return false;
            }
        };

        let explicit_incoming_hint = get_json_str(
            sync_resp.profile.as_object(),
            &["encryptionProfileHint", "EncryptionProfileHint"],
        );
        let staged = match self.stage_live_sync_snapshot(
            Some(&profile),
            &snapshot,
            explicit_incoming_hint.as_deref(),
        ) {
            Ok(st) => st,
            Err(err) => {
                tracing::warn!(error = %err, "failed to validate/decrypt snapshot on reconnect");
                return false;
            }
        };

        let _ = self.store.replace_sync_snapshot(&snapshot);
        let refreshed_usage = self
            .store
            .list_cipher_usage(&account_id)
            .unwrap_or_default();
        if let Some(session) = self.session.as_mut() {
            staged.apply_to(session);
            session.item_usage = refreshed_usage;
            session.access_token = active_access;
            session.refresh_token = active_refresh;
            session.online = true;
            tracing::info!(
                account_id = %account_id.0,
                ciphers = snapshot.ciphers.len(),
                online = true,
                "reconnected unlocked session online"
            );
            true
        } else {
            false
        }
    }

    fn ensure_api_for_profile(&mut self, profile: &StoredAccountProfile) -> bool {
        let desired_api_url = profile.server_url.trim().trim_end_matches('/');
        if desired_api_url.is_empty() {
            return false;
        }
        if self.api.endpoints().api_url().trim_end_matches('/') == desired_api_url {
            return true;
        }

        let endpoints = if desired_api_url.eq_ignore_ascii_case("https://api.bitwarden.com") {
            ServerEndpoints::official_us()
        } else if desired_api_url.eq_ignore_ascii_case("https://api.bitwarden.eu") {
            ServerEndpoints::official_eu()
        } else {
            let base = base_url_from_api_url(desired_api_url);
            match ServerEndpoints::self_hosted(&base, None) {
                Ok(ep) => ep,
                Err(err) => {
                    tracing::warn!(
                        server_url = %desired_api_url,
                        error = %err,
                        "invalid stored server_url for reconnect"
                    );
                    return false;
                }
            }
        };

        match BitwardenApiClient::new(
            endpoints,
            self.api.device_id().to_string(),
            self.api.device_name().to_string(),
        ) {
            Ok(client) => {
                tracing::debug!(
                    api_url = %client.endpoints().api_url(),
                    "reconfigured API client from stored account profile"
                );
                self.api = client;
                true
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to build API client for stored profile");
                false
            }
        }
    }

    /// Returns whether `SecretStore` is reachable and biometric quick-unlock is opted in.
    ///
    /// `available` reflects `SecretStore` reachability only; desktop layers (`fw-frb` Task 3)
    /// must combine it with genuine platform `BiometricProvider` availability.
    pub fn biometric_status(&self) -> BiometricStatus {
        let Some(account_id) = self.active_account_id() else {
            let available = self
                .secrets
                .get_secret(
                    &AccountId("__biometric_probe__".to_string()),
                    SECRET_BIOMETRIC_ENABLED,
                )
                .is_ok();
            return BiometricStatus {
                available,
                enabled_by_user: false,
                account_id: None,
            };
        };

        let enabled = match self
            .secrets
            .get_secret(&account_id, SECRET_BIOMETRIC_ENABLED)
        {
            Ok(Some(flag)) => flag.as_slice() == b"1",
            Ok(None) => false,
            Err(_) => {
                return BiometricStatus {
                    available: false,
                    enabled_by_user: false,
                    account_id: Some(account_id.0),
                };
            }
        };
        let has_key = match self
            .secrets
            .get_secret(&account_id, SECRET_BIOMETRIC_USER_KEY)
        {
            Ok(val) => val.is_some(),
            Err(_) => {
                return BiometricStatus {
                    available: false,
                    enabled_by_user: false,
                    account_id: Some(account_id.0),
                };
            }
        };
        let has_wrap = match self
            .secrets
            .get_secret(&account_id, SECRET_BIOMETRIC_WRAP_KEY)
        {
            Ok(val) => val.is_some(),
            Err(_) => {
                return BiometricStatus {
                    available: false,
                    enabled_by_user: false,
                    account_id: Some(account_id.0),
                };
            }
        };

        BiometricStatus {
            available: true,
            enabled_by_user: enabled && has_key && has_wrap,
            account_id: Some(account_id.0),
        }
    }

    /// Enables or disables per-account biometric quick-unlock via `SecretStore`.
    ///
    /// Enabling requires an unlocked session and fails closed if `SecretStore` is unavailable.
    ///
    /// **Security contract:** Both the wrap key and the encrypted user-key envelope are stored in
    /// `SecretStore`. That envelope provides integrity, format, and profile-downgrade protection
    /// only — it is **not** a standalone OS biometric barrier. Desktop callers (`fw-frb` / Flutter
    /// shell) must gate [`Self::unlock_with_biometrics`] behind genuine platform biometric
    /// verification (`LocalAuthentication`, Windows Hello, or `fprintd`/Polkit) and must surface
    /// Linux `fprintd`/Polkit as software-gated.
    pub fn set_biometric_unlock(&mut self, enabled: bool) -> Result<BiometricStatus, CoreError> {
        if !enabled {
            let targets: Vec<AccountId> = if let Some(ref session) = self.session {
                vec![session.account_id.clone()]
            } else if let Some(ref id) = self.last_account_id {
                vec![id.clone()]
            } else {
                self.store.list_account_ids()?
            };
            for account_id in targets {
                self.secrets
                    .delete_secret(&account_id, SECRET_BIOMETRIC_ENABLED)?;
                self.secrets
                    .delete_secret(&account_id, SECRET_BIOMETRIC_USER_KEY)?;
                self.secrets
                    .delete_secret(&account_id, SECRET_BIOMETRIC_WRAP_KEY)?;
            }
            return Ok(self.biometric_status());
        }

        let (account_id, user_profile, user_key_bytes) = {
            let session = self.require_unlocked()?;
            (
                session.account_id.clone(),
                session.user_profile.clone(),
                Zeroizing::new(session.user_key.as_bytes().to_vec()),
            )
        };
        let profile_tag = match user_profile {
            EncryptionProfile::V1 => "v1",
            EncryptionProfile::V2 => "v2",
            EncryptionProfile::Unknown(ref tag) => {
                return Err(CoreError::Crypto(
                    CryptoError::UnsupportedEncryptionVersion(tag.clone()),
                ));
            }
        };

        let wrap_cipher_key = generate_xaes256_gcm_key();
        let wrap_user_key = UserKey::new(wrap_cipher_key.as_bytes().to_vec());
        let wrapped = self.crypto.encrypt_for_container(
            user_key_bytes.as_slice(),
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&wrap_user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )?;
        let envelope = Zeroizing::new(
            serde_json::json!({
                "v": 1,
                "profile": profile_tag,
                "blob": wrapped.0,
            })
            .to_string(),
        );

        let write_res = self
            .secrets
            .set_secret(
                &account_id,
                SECRET_BIOMETRIC_WRAP_KEY,
                wrap_user_key.as_bytes(),
            )
            .and_then(|()| {
                self.secrets
                    .set_secret(&account_id, SECRET_BIOMETRIC_USER_KEY, envelope.as_bytes())
            })
            .and_then(|()| {
                self.secrets
                    .set_secret(&account_id, SECRET_BIOMETRIC_ENABLED, b"1")
            });
        if let Err(err) = write_res {
            let _ = self
                .secrets
                .delete_secret(&account_id, SECRET_BIOMETRIC_ENABLED);
            let _ = self
                .secrets
                .delete_secret(&account_id, SECRET_BIOMETRIC_USER_KEY);
            let _ = self
                .secrets
                .delete_secret(&account_id, SECRET_BIOMETRIC_WRAP_KEY);
            return Err(CoreError::Storage(err));
        }

        Ok(BiometricStatus {
            available: true,
            enabled_by_user: true,
            account_id: Some(account_id.0),
        })
    }

    /// Unlocks an account offline in read-only mode using a user-opted-in `SecretStore` key.
    ///
    /// **Security contract:** Because the wrap key and encrypted user-key envelope are co-located
    /// in `SecretStore`, this envelope provides integrity, format, and profile-downgrade
    /// protection and is **not** a standalone OS biometric barrier. Desktop callers (`fw-frb` /
    /// Flutter shell) must gate invocation behind genuine platform biometric verification
    /// (`LocalAuthentication`, Windows Hello, or `fprintd`/Polkit) and must document Linux
    /// `fprintd`/Polkit as software-gated.
    pub fn unlock_with_biometrics(&mut self, account_id: &AccountId) -> Result<(), CoreError> {
        let enabled = self
            .secrets
            .get_secret(account_id, SECRET_BIOMETRIC_ENABLED)?;
        if enabled.as_deref() != Some(b"1") {
            return Err(CoreError::InvalidInput(
                "biometric unlock is not enabled for this account".into(),
            ));
        }

        let wrap_bytes = Zeroizing::new(
            self.secrets
                .get_secret(account_id, SECRET_BIOMETRIC_WRAP_KEY)?
                .ok_or_else(|| {
                    CoreError::InvalidInput(
                        "biometric wrap key is missing from secret store".into(),
                    )
                })?,
        );
        let env_bytes = Zeroizing::new(
            self.secrets
                .get_secret(account_id, SECRET_BIOMETRIC_USER_KEY)?
                .ok_or_else(|| {
                    CoreError::InvalidInput(
                        "biometric user key is missing from secret store".into(),
                    )
                })?,
        );

        let profile_row = self
            .store
            .get_account_profile(account_id)?
            .ok_or(CoreError::NotFound)?;
        let outer_profile = validate_outer_envelope_profile(
            &profile_row.encryption_profile_hint,
            &profile_row.encrypted_profile_key,
        )?;

        let val: Value = serde_json::from_slice(env_bytes.as_slice())
            .map_err(|_| CoreError::InvalidInput("invalid biometric key envelope".into()))?;
        let obj = val.as_object().ok_or_else(|| {
            CoreError::InvalidInput("biometric key envelope must be an object".into())
        })?;
        if obj.get("v").and_then(Value::as_u64) != Some(1) {
            return Err(CoreError::InvalidInput(
                "unsupported biometric key envelope version".into(),
            ));
        }
        let stored_profile_str = obj
            .get("profile")
            .and_then(Value::as_str)
            .ok_or_else(|| CoreError::InvalidInput("biometric envelope missing profile".into()))?;
        let stored_profile = parse_profile_hint(stored_profile_str).ok_or_else(|| {
            CoreError::InvalidInput("invalid profile in biometric envelope".into())
        })?;
        let blob_str = obj
            .get("blob")
            .and_then(Value::as_str)
            .ok_or_else(|| CoreError::InvalidInput("biometric envelope missing blob".into()))?;

        let wrap_key = UserKey::new(wrap_bytes.to_vec());
        let dec = self.crypto.decrypt_auto(
            &EncryptedBlob(blob_str.to_string()),
            &DecryptContext {
                container_key: ContainerKey::User(&wrap_key),
                cipher_key: None,
                verifying_key: None,
                require_signature_if_present: false,
            },
        )?;
        if matches!(dec.signature, fw_crypto::SignatureStatus::Invalid(_)) {
            return Err(CoreError::SignatureInvalid);
        }

        let user_key = UserKey::new(dec.plaintext.to_vec());
        let expected_profile = finalize_user_profile(
            &profile_row.encryption_profile_hint,
            &outer_profile,
            &user_key,
        )?;
        if stored_profile != expected_profile {
            return Err(CoreError::Crypto(CryptoError::DowngradeBlocked));
        }
        let session = self.open_session_with_user_key(&profile_row, user_key, expected_profile)?;
        self.session = Some(session);
        self.last_account_id = Some(account_id.clone());
        self.lock_policy.touch(self.clock.as_ref());
        Ok(())
    }

    /// Drops the unlocked session (zeroizing all in-memory key material) and clears idle timers.
    pub fn lock(&mut self) {
        self.session = None;
        self.lock_policy.clear();
    }

    /// Returns whether the vault currently holds an unlocked session.
    pub fn is_unlocked(&self) -> bool {
        self.session.is_some()
    }

    /// Returns whether the vault currently holds an unlocked online session with an access token.
    pub fn is_online(&self) -> bool {
        self.session
            .as_ref()
            .is_some_and(|session| session.online && session.access_token.is_some())
    }

    /// Returns the active or last-known account identifier, falling back to the sole stored
    /// account when locked (e.g., after an agent restart).
    pub fn active_account_id(&self) -> Option<AccountId> {
        self.session
            .as_ref()
            .map(|s| s.account_id.clone())
            .or_else(|| self.last_account_id.clone())
            .or_else(|| {
                self.store
                    .list_account_ids()
                    .ok()
                    .and_then(|mut ids| (ids.len() == 1).then(|| ids.pop()).flatten())
            })
    }

    /// Returns the configured idle timeout in seconds (`0` means auto-lock is disabled).
    pub fn idle_timeout_secs(&self) -> u64 {
        self.lock_policy.idle_timeout_secs()
    }

    /// Updates the idle timeout in seconds (`0` disables auto-lock).
    /// Checks for an already-expired idle timeout first so changing the timeout can never
    /// revive a session that has already expired.
    pub fn set_idle_timeout_secs(&mut self, idle_timeout_secs: u64) {
        let _ = self.check_idle_timeout();
        self.lock_policy.set_idle_timeout_secs(idle_timeout_secs);
        if self.session.is_some() {
            self.lock_policy.touch(self.clock.as_ref());
        }
    }

    /// Checks dual-clock idle expiration; locks immediately and returns `true` when expired.
    pub fn check_idle_timeout(&mut self) -> bool {
        if self.session.is_none() {
            return false;
        }
        if self.lock_policy.is_expired(self.clock.as_ref()) {
            self.lock();
            return true;
        }
        false
    }

    /// Refreshes the ciphertext mirror from `GET /api/sync` and reloads the unlocked session.
    ///
    /// If the session is unlocked in offline mode, attempts [`Self::try_reconnect_online`] first
    /// before failing closed with [`CoreError::NetworkRequired`].
    pub async fn sync(&mut self) -> Result<(), CoreError> {
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        if self
            .session
            .as_ref()
            .is_some_and(|s| !s.online || s.access_token.is_none())
            && self.try_reconnect_online().await
        {
            if self.check_idle_timeout() {
                return Err(CoreError::Locked);
            }
            self.lock_policy.touch(self.clock.as_ref());
            return Ok(());
        }
        let account_id = self.require_online_session()?.account_id.clone();

        let existing = self.store.get_account_profile(&account_id)?;
        let sync_resp = api_call_with_refresh!(self, |token| self.api.sync(token))?;

        let snapshot = self.build_sync_snapshot(
            &sync_resp,
            existing.as_ref().map(|p| p.email.as_str()),
            existing.as_ref().map(|p| p.kdf_json.as_str()),
            existing.as_ref().map(|p| p.encrypted_profile_key.as_str()),
            existing
                .as_ref()
                .and_then(|p| p.encrypted_private_key.as_deref()),
        )?;
        let explicit_incoming_hint = get_json_str(
            sync_resp.profile.as_object(),
            &["encryptionProfileHint", "EncryptionProfileHint"],
        );
        let staged = self.stage_live_sync_snapshot(
            existing.as_ref(),
            &snapshot,
            explicit_incoming_hint.as_deref(),
        )?;
        self.store.replace_sync_snapshot(&snapshot)?;
        let account_id = snapshot.profile.account_id.clone();
        let refreshed_usage = self.store.list_cipher_usage(&account_id)?;

        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        staged.apply_to(session);
        session.item_usage = refreshed_usage;
        self.lock_policy.touch(self.clock.as_ref());
        Ok(())
    }

    /// Records a local last-used timestamp (ms) for `id` without touching the remote server.
    ///
    /// Works both online and offline. Returns the persisted monotonic timestamp (ms).
    pub fn record_item_use(&mut self, id: &str, used_at_ms: Option<i64>) -> Result<i64, CoreError> {
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        let account_id = {
            let session = self.session.as_ref().ok_or(CoreError::Locked)?;
            if !session.items.contains_key(id) {
                return Err(CoreError::NotFound);
            }
            session.account_id.clone()
        };
        let ts = used_at_ms
            .filter(|&v| v > 0)
            .unwrap_or_else(|| self.clock.wall_now_ms());
        let persisted = self.store.record_cipher_use(&account_id, id, ts)?;
        if let Some(session) = self.session.as_mut() {
            session.item_usage.insert(id.to_string(), persisted);
        }
        self.lock_policy.touch(self.clock.as_ref());
        Ok(persisted)
    }

    /// Lists lightweight summaries for all decrypted items in the unlocked vault.
    pub fn list_items(&self) -> Result<Vec<VaultItemSummary>, CoreError> {
        let session = self.require_unlocked()?;
        let mut summaries: Vec<VaultItemSummary> = session
            .items
            .values()
            .map(|item| item.to_summary_with_usage(session.item_usage.get(&item.id).copied()))
            .collect();
        summaries.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(summaries)
    }

    /// Searches decrypted item names, usernames/subtitles, URIs, and notes (case-insensitive).
    pub fn search_items(&self, query: &str) -> Result<Vec<VaultItemSummary>, CoreError> {
        let session = self.require_unlocked()?;
        let needle = query.trim().to_ascii_lowercase();
        let mut matches: Vec<VaultItemSummary> = session
            .items
            .values()
            .filter(|item| {
                if needle.is_empty() {
                    return true;
                }
                if item.name.to_ascii_lowercase().contains(&needle) {
                    return true;
                }
                if item
                    .notes
                    .as_deref()
                    .is_some_and(|n| n.to_ascii_lowercase().contains(&needle))
                {
                    return true;
                }
                match &item.data {
                    VaultItemData::Login(login) => {
                        login
                            .username
                            .as_deref()
                            .is_some_and(|u| u.to_ascii_lowercase().contains(&needle))
                            || login
                                .uris
                                .iter()
                                .any(|u| u.uri.to_ascii_lowercase().contains(&needle))
                    }
                    VaultItemData::Card(card) => {
                        card.brand
                            .as_deref()
                            .is_some_and(|b| b.to_ascii_lowercase().contains(&needle))
                            || card
                                .cardholder_name
                                .as_deref()
                                .is_some_and(|c| c.to_ascii_lowercase().contains(&needle))
                    }
                    VaultItemData::Identity(id) => {
                        id.email
                            .as_deref()
                            .is_some_and(|e| e.to_ascii_lowercase().contains(&needle))
                            || id
                                .first_name
                                .as_deref()
                                .is_some_and(|f| f.to_ascii_lowercase().contains(&needle))
                            || id
                                .last_name
                                .as_deref()
                                .is_some_and(|l| l.to_ascii_lowercase().contains(&needle))
                    }
                    VaultItemData::SshKey(ssh) => ssh
                        .key_fingerprint
                        .as_deref()
                        .is_some_and(|fp| fp.to_ascii_lowercase().contains(&needle)),
                    VaultItemData::BankAccount(bank) => {
                        bank.bank_name
                            .as_deref()
                            .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                            || bank
                                .name_on_account
                                .as_deref()
                                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                            || bank
                                .account_type
                                .as_deref()
                                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                    }
                    VaultItemData::DriversLicense(dl) => {
                        dl.first_name
                            .as_deref()
                            .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                            || dl
                                .last_name
                                .as_deref()
                                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                            || dl
                                .issuing_state
                                .as_deref()
                                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                            || dl
                                .issuing_country
                                .as_deref()
                                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                    }
                    VaultItemData::Passport(passport) => {
                        passport
                            .given_name
                            .as_deref()
                            .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                            || passport
                                .surname
                                .as_deref()
                                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                            || passport
                                .nationality
                                .as_deref()
                                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                            || passport
                                .issuing_country
                                .as_deref()
                                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                    }
                    VaultItemData::SecureNote(_) => false,
                }
            })
            .map(|item| item.to_summary_with_usage(session.item_usage.get(&item.id).copied()))
            .collect();
        matches.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(matches)
    }

    /// Returns summaries for login items matching `url` under Bitwarden URI match rules,
    /// ranked by most recently used first, then favorites, then name and ID.
    pub fn match_uris(&self, url: &str) -> Result<Vec<VaultItemSummary>, CoreError> {
        let session = self.require_unlocked()?;
        let mut matches = Vec::new();
        for item in session.items.values() {
            if item.deleted_date.is_some() {
                continue;
            }
            if let VaultItemData::Login(login) = &item.data {
                if login.uris.iter().any(|u| {
                    uri_match::uris_match(url, &u.uri, u.match_type, &self.extra_equivalent_domains)
                }) {
                    matches.push(
                        item.to_summary_with_usage(session.item_usage.get(&item.id).copied()),
                    );
                }
            }
        }
        matches.sort_by(compare_match_summaries);
        Ok(matches)
    }

    /// Retrieves a single decrypted vault item by ID.
    pub fn get_item(&self, id: &str) -> Result<VaultItem, CoreError> {
        let session = self.require_unlocked()?;
        session.items.get(id).cloned().ok_or(CoreError::NotFound)
    }

    /// Computes an RFC 6238 TOTP code from a Base32 secret, `otpauth://`, or `otpauth-migration://` URI.
    pub fn compute_totp(&self, secret_or_uri: &str, unix_time: i64) -> Result<TotpCode, CoreError> {
        totp::compute_totp(secret_or_uri, unix_time)
    }

    /// Parses an `otpauth://` or `otpauth-migration://` URI.
    pub fn parse_otpauth_uri(&self, uri: &str) -> Result<OtpAuthSpec, CoreError> {
        totp::parse_otpauth_uri(uri)
    }

    /// Generates a random password matching `opts`.
    pub fn generate_password(&self, opts: &PasswordGenOptions) -> String {
        generator::generate_password(opts)
    }

    /// Generates a random Diceware-style passphrase matching `opts`.
    pub fn generate_passphrase(&self, opts: &PassphraseGenOptions) -> String {
        generator::generate_passphrase(opts)
    }

    /// Generates a username offline according to `opts`.
    pub fn generate_username(&self, opts: &UsernameGenOptions) -> String {
        generator::generate_username(opts)
    }

    /// Creates a new ES256 WebAuthn passkey in the unlocked session.
    ///
    /// Validates lock state, RP/origin binding, excluded credentials, and target item guards
    /// before prompting for UV.
    pub fn check_passkey_create_preconditions(
        &self,
        req: &PasskeyCreateRequest,
    ) -> Result<(), CoreError> {
        let session = self.require_unlocked()?;
        let rp_id = passkey::validate_rp_and_origin(&req.rp_id, &req.origin)?;
        if has_excluded_passkey(session, &rp_id, &req.exclude_credential_ids) {
            return Err(CoreError::CredentialExcluded);
        }
        if let Some(ref cipher_id) = req.cipher_id {
            check_passkey_target_item(session, cipher_id)?;
        }
        Ok(())
    }

    /// Validates preconditions for a persisted passkey creation (`create_new` or `attach_existing`)
    /// before prompting desktop approval. Returns the existing item's name when attaching.
    pub fn check_passkey_create_persist_preconditions(
        &self,
        req: &PasskeyCreateRequest,
        cipher_id: Option<&str>,
    ) -> Result<Option<String>, CoreError> {
        let session = self.require_unlocked()?;
        if !session.online || session.access_token.is_none() {
            return Err(CoreError::NetworkRequired);
        }
        let rp_id = passkey::validate_rp_and_origin(&req.rp_id, &req.origin)?;
        if has_excluded_passkey(session, &rp_id, &req.exclude_credential_ids) {
            return Err(CoreError::CredentialExcluded);
        }
        if let Some(cid) = cipher_id {
            check_passkey_target_item(session, cid)?;
            let name = session
                .items
                .get(cid)
                .map(|i| i.name.clone())
                .ok_or(CoreError::NotFound)?;
            Ok(Some(name))
        } else {
            Ok(None)
        }
    }

    /// Lists non-secret metadata for passkeys matching `rp_id`, `origin`, and optional
    /// `allow_credential_ids` (fails closed on invalid signatures of matching items).
    pub fn list_matching_passkeys(
        &self,
        rp_id: &str,
        origin: &str,
        allow_credential_ids: &[String],
    ) -> Result<Vec<PasskeySummary>, CoreError> {
        let session = self.require_unlocked()?;
        let normalized_rp = passkey::validate_rp_and_origin(rp_id, origin)?;
        let mut persisted = Vec::new();
        for item in session.items.values() {
            if item.deleted_date.is_some() {
                continue;
            }
            if let VaultItemData::Login(login) = &item.data {
                for cred in &login.fido2_credentials {
                    let allow_match = allow_credential_ids.is_empty()
                        || allow_credential_ids.iter().any(|allowed| {
                            passkey::credential_ids_match(allowed, &cred.credential_id)
                        });
                    if allow_match && cred.rp_id.eq_ignore_ascii_case(&normalized_rp) {
                        if matches!(item.signature, fw_crypto::SignatureStatus::Invalid(_)) {
                            return Err(CoreError::SignatureInvalid);
                        }
                        persisted.push(PasskeySummary {
                            credential_id: passkey::credential_id_to_base64url(&cred.credential_id),
                            rp_id: cred.rp_id.clone(),
                            rp_name: cred.rp_name.clone(),
                            user_name: cred.user_name.clone(),
                            user_display_name: cred.user_display_name.clone(),
                            item_id: Some(item.id.clone()),
                            item_name: Some(item.name.clone()),
                            creation_date: cred.creation_date.clone(),
                        });
                    }
                }
            }
        }
        persisted.sort_by(|a, b| {
            b.creation_date
                .cmp(&a.creation_date)
                .then_with(|| a.item_name.cmp(&b.item_name))
                .then_with(|| a.credential_id.cmp(&b.credential_id))
        });

        let mut ephemeral = Vec::new();
        for cred in &session.ephemeral_passkeys {
            let allow_match = allow_credential_ids.is_empty()
                || allow_credential_ids
                    .iter()
                    .any(|allowed| passkey::credential_ids_match(allowed, &cred.credential_id));
            if allow_match && cred.rp_id.eq_ignore_ascii_case(&normalized_rp) {
                ephemeral.push(PasskeySummary {
                    credential_id: passkey::credential_id_to_base64url(&cred.credential_id),
                    rp_id: cred.rp_id.clone(),
                    rp_name: cred.rp_name.clone(),
                    user_name: cred.user_name.clone(),
                    user_display_name: cred.user_display_name.clone(),
                    item_id: None,
                    item_name: None,
                    creation_date: cred.creation_date.clone(),
                });
            }
        }
        ephemeral.sort_by(|a, b| {
            b.creation_date
                .cmp(&a.creation_date)
                .then_with(|| a.credential_id.cmp(&b.credential_id))
        });

        persisted.extend(ephemeral);
        Ok(persisted)
    }

    /// Computes authoritative pre-creation context (online status, `excludeCredentials` conflict,
    /// and URI-matched Login items with writeability flags) for browser Passkey registration.
    pub fn passkey_create_context(
        &self,
        rp_id: &str,
        origin: &str,
        exclude_credential_ids: &[String],
    ) -> Result<PasskeyCreateContext, CoreError> {
        let session = self.require_unlocked()?;
        let normalized_rp = passkey::validate_rp_and_origin(rp_id, origin)?;
        let online = session.online && session.access_token.is_some();
        let excluded_match = has_excluded_passkey(session, &normalized_rp, exclude_credential_ids);
        let summaries = self.match_uris(origin)?;
        let mut candidates = Vec::new();
        for summary in summaries {
            if summary.cipher_type != CipherType::Login {
                continue;
            }
            let (writable, reason) = match check_passkey_target_item(session, &summary.id) {
                Ok(()) => (true, None),
                Err(CoreError::ReadOnlyCollection) => (false, Some("read_only".to_string())),
                Err(CoreError::SignatureInvalid) => (false, Some("signature_invalid".to_string())),
                Err(CoreError::DowngradeConfirmationRequired { .. }) => {
                    (false, Some("downgrade_confirmation_required".to_string()))
                }
                Err(CoreError::Crypto(_)) => (false, Some("unsupported_encryption".to_string())),
                Err(_) => (false, Some("unavailable".to_string())),
            };
            candidates.push(PasskeyCreateCandidate {
                id: summary.id,
                name: summary.name,
                username: summary.subtitle,
                writable,
                reason,
            });
        }
        Ok(PasskeyCreateContext {
            online,
            excluded_match,
            candidates,
        })
    }

    /// Verifies `master_password` against the active unlocked session without mutating state.
    pub fn verify_master_password(&self, master_password: &str) -> Result<(), CoreError> {
        self.verify_master_password_for_active_session(master_password)
            .map(|_| ())
    }

    /// Atomically generates a passkey and persists it inside a newly created Login item.
    /// Returns the WebAuthn attestation response only after server + SQLite persistence succeed.
    pub async fn passkey_create_and_persist_new(
        &mut self,
        req: PasskeyCreateRequest,
        item_name: Option<String>,
    ) -> Result<(PasskeyCreateResponse, VaultItem), CoreError> {
        self.check_passkey_create_persist_preconditions(&req, None)?;
        let response = passkey::create_passkey(&req)?;
        let name = item_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if !req.rp_name.trim().is_empty() {
                    req.rp_name.trim().to_string()
                } else {
                    req.rp_id.trim().to_string()
                }
            });
        let new_item = NewVaultItem {
            name,
            notes: None,
            folder_id: None,
            organization_id: None,
            collection_ids: Vec::new(),
            favorite: false,
            reprompt: 0,
            fields: Vec::new(),
            data: VaultItemData::Login(LoginData {
                username: (!req.user_name.is_empty()).then(|| req.user_name.clone()),
                password: None,
                totp: None,
                uris: vec![LoginUri {
                    uri: req.origin.clone(),
                    match_type: None,
                }],
                fido2_credentials: vec![response.credential.clone()],
            }),
        };
        let created = self.create_item(new_item).await?;
        Ok((response, created))
    }

    /// Atomically generates a passkey and attaches it to an existing writable Login item.
    /// Never mutates `session.items` unless `update_item` succeeds.
    pub async fn passkey_create_and_attach(
        &mut self,
        req: PasskeyCreateRequest,
        cipher_id: &str,
    ) -> Result<(PasskeyCreateResponse, VaultItem), CoreError> {
        self.check_passkey_create_persist_preconditions(&req, Some(cipher_id))?;
        let response = passkey::create_passkey(&req)?;
        let mut patched = {
            let session = self.require_unlocked()?;
            session
                .items
                .get(cipher_id)
                .cloned()
                .ok_or(CoreError::NotFound)?
        };
        match &mut patched.data {
            VaultItemData::Login(login) => {
                login.fido2_credentials.push(response.credential.clone());
            }
            _ => {
                return Err(CoreError::InvalidInput(
                    "passkeys can only attach to Login items".into(),
                ));
            }
        }
        let updated = self.update_item(cipher_id, patched).await?;
        Ok((response, updated))
    }

    /// Validates lock state, RP/origin binding, and matching credential existence before UV prompt.
    pub fn check_passkey_assert_preconditions(
        &self,
        req: &PasskeyAssertionRequest,
    ) -> Result<(), CoreError> {
        let session = self.require_unlocked()?;
        passkey::validate_rp_and_origin(&req.rp_id, &req.origin)?;
        let _ = find_matching_passkey(session, req)?;
        Ok(())
    }

    /// Creates a WebAuthn ES256 passkey credential inside the unlocked session.
    ///
    /// When `cipher_id` is `None`, stores the passkey in `session.ephemeral_passkeys` (never
    /// polluting `list_items()`/`get_item()` or writing to SQLite; persist via `create_item` or
    /// `update_item`). When `cipher_id` is `Some`, verifies the item exists, has no invalid
    /// signature, belongs to writable collections, and is a Login item before generating key material.
    pub fn passkey_create(
        &mut self,
        req: PasskeyCreateRequest,
    ) -> Result<PasskeyCreateResponse, CoreError> {
        {
            let session = self.require_unlocked_mut()?;
            let rp_id = passkey::validate_rp_and_origin(&req.rp_id, &req.origin)?;
            if has_excluded_passkey(session, &rp_id, &req.exclude_credential_ids) {
                return Err(CoreError::CredentialExcluded);
            }
            if let Some(ref cipher_id) = req.cipher_id {
                check_passkey_target_item(session, cipher_id)?;
            }
        }

        let response = passkey::create_passkey(&req)?;
        let session = self.require_unlocked_mut()?;

        if let Some(ref cipher_id) = req.cipher_id {
            let item = session
                .items
                .get_mut(cipher_id)
                .ok_or(CoreError::NotFound)?;
            match &mut item.data {
                VaultItemData::Login(login) => {
                    login.fido2_credentials.push(response.credential.clone());
                }
                _ => {
                    return Err(CoreError::InvalidInput(
                        "passkeys can only attach to Login items".into(),
                    ));
                }
            }
        } else {
            session.ephemeral_passkeys.push(response.credential.clone());
        }

        self.lock_policy.touch(self.clock.as_ref());
        Ok(response)
    }

    /// Signs a WebAuthn ES256 assertion using a matching passkey in the unlocked session.
    pub fn passkey_get_assertion(
        &mut self,
        req: PasskeyAssertionRequest,
    ) -> Result<PasskeyAssertionResponse, CoreError> {
        let (response, _) = self.passkey_get_assertion_with_usage(req)?;
        Ok(response)
    }

    /// Signs a WebAuthn ES256 assertion and returns any matched vault cipher ID plus its
    /// recorded local last-used timestamp (ms) so agents can broadcast `ItemUsed`.
    pub fn passkey_get_assertion_with_usage(
        &mut self,
        req: PasskeyAssertionRequest,
    ) -> Result<(PasskeyAssertionResponse, Option<(String, i64)>), CoreError> {
        let (response, used_item_id) = {
            let session = self.require_unlocked()?;
            let (cred, item) = find_matching_passkey(session, &req)?;
            let resp = passkey::sign_assertion(cred, &req)?;
            (resp, item.map(|v| v.id.clone()))
        };
        let used = used_item_id.and_then(|cipher_id| {
            self.record_item_use(&cipher_id, None)
                .ok()
                .map(|ts| (cipher_id, ts))
        });
        Ok((response, used))
    }

    /// Exports the unlocked vault after re-verifying the user's master password locally.
    ///
    /// Works both online and offline. When `format` is [`ExportFormat::EncryptedJson`],
    /// `export_password` must be non-empty.
    pub fn export_vault(
        &mut self,
        master_password: &str,
        format: ExportFormat,
        export_password: Option<&str>,
    ) -> Result<Zeroizing<String>, CoreError> {
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        let _verified = self.verify_master_password_for_active_session(master_password)?;
        let session = self.require_unlocked()?;

        let mut folders: Vec<FolderItem> = session.folders.values().cloned().collect();
        folders.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));

        let mut items: Vec<VaultItem> = session
            .items
            .values()
            .filter(|i| {
                if i.deleted_date.is_some() || i.organization_id.is_some() {
                    return false;
                }
                let in_hidden_collection = i.collection_ids.iter().any(|col_id| {
                    session
                        .collections
                        .get(col_id)
                        .is_some_and(|col| col.hide_passwords)
                });
                !in_hidden_collection
            })
            .cloned()
            .collect();
        items.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));

        let exported = export::render_export(&folders, &items, format, export_password)?;
        self.lock_policy.touch(self.clock.as_ref());
        Ok(exported)
    }

    /// Changes the authenticated account's master password on the server and re-wraps the
    /// existing `UserKey` locally while preserving its exact outer envelope and inner key profile.
    ///
    /// Requires an unlocked online session; fails closed with [`CoreError::NetworkRequired`] when
    /// offline. On success, clears stored auth/biometric secrets and locks the session so the user
    /// re-authenticates with the rotated credentials.
    pub async fn change_master_password(
        &mut self,
        current_password: &str,
        new_password: &str,
        new_hint: Option<&str>,
    ) -> Result<(), CoreError> {
        if new_password.is_empty() {
            return Err(CoreError::InvalidInput(
                "new master password must not be empty".into(),
            ));
        }
        let (account_id, access_token, refresh_token, user_key_bytes, signing_key_bytes) = {
            let session = self.require_online_session()?;
            (
                session.account_id.clone(),
                session
                    .access_token
                    .as_ref()
                    .ok_or(CoreError::NetworkRequired)?
                    .clone(),
                session.refresh_token.clone(),
                Zeroizing::new(session.user_key.as_bytes().to_vec()),
                session
                    .signing_key
                    .as_ref()
                    .map(|sk| Zeroizing::new(sk.as_bytes().to_vec())),
            )
        };

        let (mut profile, kdf, old_mk) =
            self.verify_master_password_for_active_session(current_password)?;
        let old_hash = Zeroizing::new(
            self.crypto
                .hash_master_password(current_password, &old_mk)?,
        );
        let new_mk = self
            .crypto
            .derive_master_key(&profile.email, new_password, &kdf)?;
        let new_hash = Zeroizing::new(self.crypto.hash_master_password(new_password, &new_mk)?);

        let user_key = UserKey::new(user_key_bytes.to_vec());
        let new_wrapped_key = if profile.encrypted_profile_key.starts_with("7.") {
            let sk = signing_key_bytes
                .as_deref()
                .map(|b| SigningKeyHandle::new(b.to_vec()));
            wrap_user_key_v2(&new_mk, &user_key, sk.as_ref())?
        } else {
            self.crypto.wrap_user_key(&new_mk, &user_key)?
        };

        let req = ChangeMasterPasswordRequest {
            master_password_hash: old_hash.as_str().to_string(),
            new_master_password_hash: new_hash.as_str().to_string(),
            master_password_hint: new_hint.map(ToOwned::to_owned),
            key: new_wrapped_key.0.clone(),
        };

        let mut token_to_use = access_token;
        let res = self
            .api
            .change_master_password(token_to_use.as_str(), &req)
            .await;
        match res {
            Ok(()) => {}
            Err(ApiError::Unauthorized) => {
                if let Some(ref rt) = refresh_token {
                    let refreshed = self
                        .api
                        .refresh_token(rt.as_str())
                        .await
                        .map_err(map_write_api_error)?;
                    token_to_use = Zeroizing::new(refreshed.access_token.clone());
                    self.api
                        .change_master_password(token_to_use.as_str(), &req)
                        .await
                        .map_err(map_write_api_error)?;
                } else {
                    return Err(map_write_api_error(ApiError::Unauthorized));
                }
            }
            Err(err) => return Err(map_write_api_error(err)),
        }

        profile.encrypted_profile_key = new_wrapped_key.0;
        self.store.upsert_account_profile(&profile)?;
        for key in [
            SECRET_ACCESS_TOKEN,
            SECRET_REFRESH_TOKEN,
            SECRET_BIOMETRIC_ENABLED,
            SECRET_BIOMETRIC_USER_KEY,
            SECRET_BIOMETRIC_WRAP_KEY,
        ] {
            let _ = self.secrets.delete_secret(&account_id, key);
        }
        self.last_account_id = Some(account_id);
        self.lock();
        Ok(())
    }

    /// Permanently deletes the authenticated account on the server after re-verifying the master
    /// password locally, then purges all local `SecretStore` and SQLite rows for that account.
    ///
    /// Requires an unlocked online session; fails closed with [`CoreError::NetworkRequired`] when
    /// offline.
    pub async fn delete_account(&mut self, master_password: &str) -> Result<(), CoreError> {
        let (account_id, access_token, refresh_token) = {
            let session = self.require_online_session()?;
            (
                session.account_id.clone(),
                session
                    .access_token
                    .as_ref()
                    .ok_or(CoreError::NetworkRequired)?
                    .clone(),
                session.refresh_token.clone(),
            )
        };

        let (_profile, _kdf, mk) =
            self.verify_master_password_for_active_session(master_password)?;
        let hash = Zeroizing::new(self.crypto.hash_master_password(master_password, &mk)?);

        let mut token_to_use = access_token;
        let res = self
            .api
            .delete_account(token_to_use.as_str(), hash.as_str(), None)
            .await;
        match res {
            Ok(()) => {}
            Err(ApiError::Unauthorized) => {
                if let Some(ref rt) = refresh_token {
                    let refreshed = self
                        .api
                        .refresh_token(rt.as_str())
                        .await
                        .map_err(map_write_api_error)?;
                    token_to_use = Zeroizing::new(refreshed.access_token.clone());
                    self.api
                        .delete_account(token_to_use.as_str(), hash.as_str(), None)
                        .await
                        .map_err(map_write_api_error)?;
                } else {
                    return Err(map_write_api_error(ApiError::Unauthorized));
                }
            }
            Err(err) => return Err(map_write_api_error(err)),
        }

        for key in [
            SECRET_ACCESS_TOKEN,
            SECRET_REFRESH_TOKEN,
            SECRET_SIGNING_KEY,
            SECRET_VERIFYING_KEY,
            SECRET_BIOMETRIC_ENABLED,
            SECRET_BIOMETRIC_USER_KEY,
            SECRET_BIOMETRIC_WRAP_KEY,
        ] {
            let _ = self.secrets.delete_secret(&account_id, key);
        }
        self.store.delete_account(&account_id)?;
        self.last_account_id = None;
        self.lock();
        Ok(())
    }

    fn verify_master_password_for_active_session(
        &self,
        master_password: &str,
    ) -> Result<(StoredAccountProfile, KdfConfig, MasterKey), CoreError> {
        let session = self.require_unlocked()?;
        let profile = self
            .store
            .get_account_profile(&session.account_id)?
            .ok_or(CoreError::NotFound)?;
        let kdf = parse_kdf_json(&profile.kdf_json)?;
        let master_key = self
            .crypto
            .derive_master_key(&profile.email, master_password, &kdf)?;

        let unwrapped = if profile.encrypted_profile_key.starts_with("7.") {
            let verifying_key = load_verifying_key(
                self.secrets.as_ref(),
                &profile.account_id,
                profile.user_decryption_options_json.as_deref(),
            )?;
            let (uk, sig_status) = self.crypto.unwrap_user_key_v2(
                &master_key,
                &EncryptedBlob(profile.encrypted_profile_key.clone()),
                verifying_key.as_ref(),
            )?;
            if matches!(sig_status, fw_crypto::SignatureStatus::Invalid(_)) {
                return Err(CoreError::SignatureInvalid);
            }
            uk
        } else {
            self.crypto.unwrap_user_key(
                &master_key,
                &EncryptedBlob(profile.encrypted_profile_key.clone()),
            )?
        };

        if unwrapped.as_bytes() != session.user_key.as_bytes() {
            return Err(CoreError::Crypto(CryptoError::DecryptionFailed));
        }

        Ok((profile, kdf, master_key))
    }

    pub(crate) fn require_unlocked(&self) -> Result<&UnlockedSession, CoreError> {
        let session = self.session.as_ref().ok_or(CoreError::Locked)?;
        if self.lock_policy.is_expired(self.clock.as_ref()) {
            return Err(CoreError::Locked);
        }
        Ok(session)
    }

    pub(crate) fn require_unlocked_mut(&mut self) -> Result<&mut UnlockedSession, CoreError> {
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        self.session.as_mut().ok_or(CoreError::Locked)
    }

    pub(crate) fn require_online_session(&mut self) -> Result<&UnlockedSession, CoreError> {
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        let session = self.session.as_ref().ok_or(CoreError::Locked)?;
        if !session.online || session.access_token.is_none() {
            return Err(CoreError::NetworkRequired);
        }
        Ok(session)
    }

    pub(crate) fn snapshot_online_tokens(&mut self) -> Result<OnlineTokenSnapshot, CoreError> {
        let session = self.require_online_session()?;
        Ok(OnlineTokenSnapshot {
            account_id: session.account_id.clone(),
            access_token: session
                .access_token
                .as_ref()
                .ok_or(CoreError::NetworkRequired)?
                .clone(),
            refresh_token: session.refresh_token.clone(),
        })
    }

    pub(crate) async fn refresh_session_token_after_401(
        &mut self,
        account_id: &AccountId,
        refresh_token: Option<Zeroizing<String>>,
    ) -> Result<Zeroizing<String>, CoreError> {
        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        let Some(rt) = refresh_token else {
            return Err(map_write_api_error(ApiError::Unauthorized));
        };
        let refreshed = self
            .api
            .refresh_token(rt.as_str())
            .await
            .map_err(map_write_api_error)?;
        let new_at = Zeroizing::new(refreshed.access_token.clone());
        let new_rt = refreshed
            .refresh_token
            .clone()
            .map(Zeroizing::new)
            .or(Some(rt));

        // Persist rotated tokens immediately so single-use refresh tokens are not lost even if
        // idle timeout fires while awaiting the refresh HTTP call.
        let _ = self
            .secrets
            .set_secret(account_id, SECRET_ACCESS_TOKEN, new_at.as_bytes());
        if let Some(ref rt_new) = new_rt {
            let _ = self
                .secrets
                .set_secret(account_id, SECRET_REFRESH_TOKEN, rt_new.as_bytes());
        }

        if self.check_idle_timeout() {
            return Err(CoreError::Locked);
        }
        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        if session.account_id != *account_id {
            return Err(CoreError::Locked);
        }
        session.access_token = Some(new_at.clone());
        session.refresh_token = new_rt;
        Ok(new_at)
    }

    fn stage_live_sync_snapshot(
        &self,
        existing: Option<&StoredAccountProfile>,
        snapshot: &SyncSnapshot,
        explicit_incoming_hint: Option<&str>,
    ) -> Result<StagedVaultState, CoreError> {
        let session = self.session.as_ref().ok_or(CoreError::Locked)?;

        // Reject V2 -> V1 profile-hint downgrades fail-closed before touching SQLite.
        // Note: a V2 COSE UserKey legitimately lives inside a `2.` V1 outer envelope on official
        // Bitwarden Cloud when `/api/sync` omits `encryptionProfileHint`, so only treat it as a
        // downgrade when the stored hint/outer key was already V2 or the server explicitly sends
        // a V1 hint for a V2 session.
        let existing_hint = existing.and_then(|p| parse_profile_hint(&p.encryption_profile_hint));
        let existing_outer = existing.map(|p| detect_profile(&p.encrypted_profile_key));
        let incoming_hint = parse_profile_hint(&snapshot.profile.encryption_profile_hint);
        let explicit_hint = explicit_incoming_hint.and_then(parse_profile_hint);
        let incoming_outer = detect_profile(&snapshot.profile.encrypted_profile_key);
        if (existing_hint == Some(EncryptionProfile::V2)
            && incoming_hint == Some(EncryptionProfile::V1))
            || (existing_outer == Some(EncryptionProfile::V2)
                && incoming_outer == EncryptionProfile::V1)
            || (session.user_profile == EncryptionProfile::V2
                && explicit_hint == Some(EncryptionProfile::V1))
        {
            return Err(CoreError::Crypto(CryptoError::DowngradeBlocked));
        }

        let outer_profile = validate_outer_envelope_profile(
            &snapshot.profile.encryption_profile_hint,
            &snapshot.profile.encrypted_profile_key,
        )?;
        let _ = finalize_user_profile(
            &snapshot.profile.encryption_profile_hint,
            &outer_profile,
            &session.user_key,
        )?;

        // Decrypt and refresh verifying_key + private_key from the incoming snapshot profile
        // into staging before unwrapping organizations, collections, folders, and ciphers.
        let verifying_key = load_verifying_key(
            self.secrets.as_ref(),
            &snapshot.profile.account_id,
            snapshot.profile.user_decryption_options_json.as_deref(),
        )?;
        let private_key = if let Some(ref enc_priv) = snapshot.profile.encrypted_private_key {
            let dec = self.crypto.decrypt_auto(
                &EncryptedBlob(enc_priv.clone()),
                &DecryptContext {
                    container_key: ContainerKey::User(&session.user_key),
                    cipher_key: None,
                    verifying_key: verifying_key.as_ref(),
                    require_signature_if_present: false,
                },
            )?;
            if matches!(dec.signature, fw_crypto::SignatureStatus::Invalid(_)) {
                return Err(CoreError::SignatureInvalid);
            }
            Some(dec.plaintext)
        } else {
            None
        };

        let staging_session = UnlockedSession {
            account_id: session.account_id.clone(),
            user_key: UserKey::new(session.user_key.as_bytes().to_vec()),
            user_profile: session.user_profile.clone(),
            private_key: private_key.clone(),
            signing_key: None,
            verifying_key: verifying_key.clone(),
            org_keys: HashMap::new(),
            org_profiles: HashMap::new(),
            org_verifying_keys: HashMap::new(),
            organizations: HashMap::new(),
            collections: HashMap::new(),
            folders: HashMap::new(),
            access_token: None,
            refresh_token: None,
            online: session.online,
            raw_ciphers: HashMap::new(),
            items: HashMap::new(),
            item_usage: HashMap::new(),
            ephemeral_passkeys: Vec::new(),
        };

        let mut staged = build_session_from_snapshot(
            self.crypto.as_ref(),
            &staging_session,
            snapshot.organizations.iter().map(|(_, v)| v.as_str()),
            snapshot.collections.iter().map(|(_, v)| v.as_str()),
            snapshot.folders.iter().map(|(_, v)| v.as_str()),
            snapshot.ciphers.iter().map(|(_, v)| v.as_str()),
        )?;
        staged.refreshed_keys = Some(RefreshedSessionKeys {
            private_key,
            verifying_key,
        });
        Ok(staged)
    }

    fn open_session_with_master_key(
        &self,
        profile: &StoredAccountProfile,
        master_key: &MasterKey,
    ) -> Result<UnlockedSession, CoreError> {
        let verifying_key = load_verifying_key(
            self.secrets.as_ref(),
            &profile.account_id,
            profile.user_decryption_options_json.as_deref(),
        )?;

        let outer_profile = validate_outer_envelope_profile(
            &profile.encryption_profile_hint,
            &profile.encrypted_profile_key,
        )?;
        let user_key = match outer_profile {
            EncryptionProfile::V2 => {
                let (key, sig_status) = self.crypto.unwrap_user_key_v2(
                    master_key,
                    &EncryptedBlob(profile.encrypted_profile_key.clone()),
                    verifying_key.as_ref(),
                )?;
                if matches!(sig_status, fw_crypto::SignatureStatus::Invalid(_)) {
                    return Err(CoreError::SignatureInvalid);
                }
                key
            }
            EncryptionProfile::V1 => self.crypto.unwrap_user_key(
                master_key,
                &EncryptedBlob(profile.encrypted_profile_key.clone()),
            )?,
            EncryptionProfile::Unknown(ref tag) => {
                return Err(CoreError::Crypto(
                    CryptoError::UnsupportedEncryptionVersion(tag.clone()),
                ));
            }
        };
        let user_profile =
            finalize_user_profile(&profile.encryption_profile_hint, &outer_profile, &user_key)?;

        self.open_session_with_user_key(profile, user_key, user_profile)
    }

    fn open_session_with_user_key(
        &self,
        profile: &StoredAccountProfile,
        user_key: UserKey,
        user_profile: EncryptionProfile,
    ) -> Result<UnlockedSession, CoreError> {
        let signing_key = load_signing_key(self.secrets.as_ref(), &profile.account_id)?;
        let verifying_key = load_verifying_key(
            self.secrets.as_ref(),
            &profile.account_id,
            profile.user_decryption_options_json.as_deref(),
        )?;

        let private_key = if let Some(ref enc_priv) = profile.encrypted_private_key {
            let dec = self.crypto.decrypt_auto(
                &EncryptedBlob(enc_priv.clone()),
                &DecryptContext {
                    container_key: ContainerKey::User(&user_key),
                    cipher_key: None,
                    verifying_key: verifying_key.as_ref(),
                    require_signature_if_present: false,
                },
            )?;
            if matches!(dec.signature, fw_crypto::SignatureStatus::Invalid(_)) {
                return Err(CoreError::SignatureInvalid);
            }
            Some(dec.plaintext)
        } else {
            None
        };

        let mut session = UnlockedSession {
            account_id: profile.account_id.clone(),
            user_key,
            user_profile,
            private_key,
            signing_key,
            verifying_key,
            org_keys: HashMap::new(),
            org_profiles: HashMap::new(),
            org_verifying_keys: HashMap::new(),
            organizations: HashMap::new(),
            collections: HashMap::new(),
            folders: HashMap::new(),
            access_token: None,
            refresh_token: None,
            online: false,
            raw_ciphers: HashMap::new(),
            items: HashMap::new(),
            item_usage: self.store.list_cipher_usage(&profile.account_id)?,
            ephemeral_passkeys: Vec::new(),
        };

        let raw_orgs = self.store.list_raw_organizations(&profile.account_id)?;
        let raw_cols = self.store.list_raw_collections(&profile.account_id)?;
        let raw_folders = self.store.list_raw_folders(&profile.account_id)?;
        let raw_ciphers = self.store.list_raw_ciphers(&profile.account_id)?;
        let staged = build_session_from_snapshot(
            self.crypto.as_ref(),
            &session,
            raw_orgs.iter().map(String::as_str),
            raw_cols.iter().map(String::as_str),
            raw_folders.iter().map(String::as_str),
            raw_ciphers.iter().map(String::as_str),
        )?;
        staged.apply_to(&mut session);
        Ok(session)
    }

    fn build_sync_snapshot(
        &self,
        sync: &SyncResponse,
        fallback_email: Option<&str>,
        fallback_kdf_json: Option<&str>,
        fallback_encrypted_key: Option<&str>,
        fallback_private_key: Option<&str>,
    ) -> Result<SyncSnapshot, CoreError> {
        let profile_obj = sync.profile.as_object();
        let email = get_json_str(profile_obj, &["email", "Email"])
            .or_else(|| fallback_email.map(ToOwned::to_owned))
            .ok_or_else(|| CoreError::InvalidInput("sync profile missing email".into()))?;
        let raw_id = get_json_str(profile_obj, &["id", "Id"])
            .unwrap_or_else(|| format!("{}:{email}", self.api.endpoints().api_url()));
        let encrypted_profile_key = get_json_str(profile_obj, &["key", "Key"])
            .or_else(|| fallback_encrypted_key.map(ToOwned::to_owned))
            .ok_or_else(|| CoreError::InvalidInput("sync profile missing encrypted key".into()))?;
        let encrypted_private_key = get_json_str(profile_obj, &["privateKey", "PrivateKey"])
            .or_else(|| fallback_private_key.map(ToOwned::to_owned));
        let kdf_json = fallback_kdf_json
            .filter(|raw| parse_kdf_json(raw).is_ok())
            .map(ToOwned::to_owned)
            .ok_or_else(|| {
                CoreError::InvalidInput("sync profile missing valid KDF parameters".into())
            })?;

        let user_decryption_options_json = profile_obj
            .and_then(|o| {
                o.get("userDecryptionOptions")
                    .or_else(|| o.get("UserDecryptionOptions"))
            })
            .map(|v| v.to_string());
        let account_revision = get_json_str(profile_obj, &["revisionDate", "RevisionDate"]);

        let encryption_profile_hint = get_json_str(
            profile_obj,
            &["encryptionProfileHint", "EncryptionProfileHint"],
        )
        .unwrap_or_else(|| {
            let outer_key_profile = detect_profile(&encrypted_profile_key);
            if outer_key_profile == EncryptionProfile::V2
                || encrypted_private_key.as_deref().map(detect_profile)
                    == Some(EncryptionProfile::V2)
            {
                "v2".to_string()
            } else {
                match outer_key_profile {
                    EncryptionProfile::V2 => "v2".to_string(),
                    EncryptionProfile::V1 => "v1".to_string(),
                    EncryptionProfile::Unknown(tag) => tag,
                }
            }
        });

        let ciphers = sync
            .ciphers
            .iter()
            .filter_map(|c| {
                let id = c.id.clone()?;
                let raw_json = serde_json::to_string(c).ok()?;
                Some((id, raw_json))
            })
            .collect();

        let folders = index_json_objects(&sync.folders, &["id", "Id"]);
        let collections = index_json_objects(&sync.collections, &["id", "Id"]);
        let profile_orgs = profile_obj
            .and_then(|o| o.get("organizations").or_else(|| o.get("Organizations")))
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut seen_org_ids = std::collections::HashSet::new();
        let mut organizations = Vec::new();
        for org in sync.organizations.iter().chain(profile_orgs.iter()) {
            if let Some(id) = get_json_str(org.as_object(), &["id", "Id"]) {
                if seen_org_ids.insert(id.clone()) {
                    organizations.push((id, org.to_string()));
                }
            }
        }

        Ok(SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: AccountId(raw_id),
                server_url: self.api.endpoints().api_url().to_string(),
                identity_url: self.api.endpoints().identity_url().to_string(),
                email,
                kdf_json,
                encrypted_profile_key,
                encrypted_private_key,
                user_decryption_options_json,
                account_revision,
                encryption_profile_hint,
                last_sync_utc: Some(self.clock.wall_now()),
            },
            ciphers,
            folders,
            collections,
            organizations,
        })
    }
}

pub(crate) struct StagedVaultState {
    refreshed_keys: Option<RefreshedSessionKeys>,
    org_keys: HashMap<String, OrgKey>,
    org_profiles: HashMap<String, EncryptionProfile>,
    org_verifying_keys: HashMap<String, VerifyingKeyHandle>,
    organizations: HashMap<String, OrganizationSummary>,
    collections: HashMap<String, CollectionSummary>,
    folders: HashMap<String, FolderItem>,
    raw_ciphers: HashMap<String, RawCipherJson>,
    items: HashMap<String, VaultItem>,
}

impl Drop for StagedVaultState {
    fn drop(&mut self) {
        for item in self.items.values_mut() {
            item.zeroize();
        }
        self.items.clear();
    }
}

impl StagedVaultState {
    pub(crate) fn apply_to(mut self, session: &mut UnlockedSession) {
        if let Some(keys) = self.refreshed_keys.take() {
            session.private_key = keys.private_key;
            session.verifying_key = keys.verifying_key;
        }
        session.org_keys = std::mem::take(&mut self.org_keys);
        session.org_profiles = std::mem::take(&mut self.org_profiles);
        session.org_verifying_keys = std::mem::take(&mut self.org_verifying_keys);
        session.organizations = std::mem::take(&mut self.organizations);
        session.collections = std::mem::take(&mut self.collections);
        session.folders = std::mem::take(&mut self.folders);
        session.raw_ciphers = std::mem::take(&mut self.raw_ciphers);
        let mut old_items = std::mem::replace(&mut session.items, std::mem::take(&mut self.items));
        for item in old_items.values_mut() {
            item.zeroize();
        }
    }
}

pub(crate) fn build_session_from_snapshot<'a>(
    crypto: &dyn CryptoEngine,
    session: &UnlockedSession,
    raw_organizations: impl IntoIterator<Item = &'a str>,
    raw_collections: impl IntoIterator<Item = &'a str>,
    raw_folders: impl IntoIterator<Item = &'a str>,
    raw_ciphers: impl IntoIterator<Item = &'a str>,
) -> Result<StagedVaultState, CoreError> {
    let mut new_org_keys = HashMap::new();
    let mut new_org_profiles = HashMap::new();
    let mut new_org_verifying_keys = HashMap::new();
    let mut new_organizations = HashMap::new();
    let mut new_collections = HashMap::new();
    let mut new_folders = HashMap::new();
    let mut new_raw_ciphers = HashMap::new();
    let mut new_items = HashMap::new();

    for raw_org in raw_organizations {
        let val: Value = serde_json::from_str(raw_org).map_err(|err| {
            CoreError::InvalidInput(format!("corrupt stored organization JSON: {err}"))
        })?;
        let obj = val.as_object();
        let org_id = get_json_str(obj, &["id", "Id"])
            .ok_or_else(|| CoreError::InvalidInput("organization missing id".into()))?;
        let org_name = get_json_str(obj, &["name", "Name"]).unwrap_or_default();
        let org_enabled = obj
            .and_then(|o| o.get("enabled").or_else(|| o.get("Enabled")))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        if let Some(vk_val) =
            obj.and_then(|o| o.get("verifyingKey").or_else(|| o.get("VerifyingKey")))
        {
            if !vk_val.is_null() {
                let vk_b64 = vk_val.as_str().ok_or_else(|| {
                    CoreError::InvalidInput("organization verifyingKey must be a string".into())
                })?;
                let bytes = STANDARD.decode(vk_b64).map_err(|_| {
                    CoreError::InvalidInput("invalid organization verifyingKey base64".into())
                })?;
                new_org_verifying_keys.insert(org_id.clone(), VerifyingKeyHandle::new(bytes));
            }
        }
        let Some(enc_org_key) = get_json_str(obj, &["key", "Key"]) else {
            new_organizations.insert(
                org_id.clone(),
                OrganizationSummary {
                    id: org_id,
                    name: org_name,
                    profile: EncryptionProfile::Unknown("missing-key".to_string()),
                    enabled: org_enabled,
                },
            );
            continue;
        };
        let detected = detect_profile(&enc_org_key);
        if let Some(explicit_profile) =
            get_json_str(obj, &["encryptionProfile", "encryption_profile"])
                .and_then(|s| parse_profile_hint(&s))
        {
            if explicit_profile != detected {
                if explicit_profile == EncryptionProfile::V2 && detected == EncryptionProfile::V1 {
                    return Err(CoreError::Crypto(CryptoError::DowngradeBlocked));
                }
                return Err(CoreError::Crypto(CryptoError::UnsupportedEncryptionVersion(
                    format!("org profile hint mismatch: hint={explicit_profile:?}, detected={detected:?}"),
                )));
            }
        }
        let org_vk = new_org_verifying_keys
            .get(&org_id)
            .or(session.verifying_key.as_ref());

        let blob = EncryptedBlob(enc_org_key);
        let org_key = match detected {
            EncryptionProfile::V1 => {
                let priv_bytes = session
                    .private_key
                    .as_ref()
                    .map(|p| p.as_slice())
                    .ok_or(CoreError::Crypto(CryptoError::InvalidKey))?;
                crypto.unwrap_org_key_rsa(priv_bytes, &blob)?
            }
            EncryptionProfile::V2 => {
                let priv_bytes = session
                    .private_key
                    .as_ref()
                    .map(|p| p.as_slice())
                    .unwrap_or(&[]);
                let (key, sig_status) =
                    crypto.unwrap_org_key_v2(&session.user_key, priv_bytes, &blob, org_vk)?;
                if matches!(sig_status, fw_crypto::SignatureStatus::Invalid(_)) {
                    return Err(CoreError::SignatureInvalid);
                }
                key
            }
            EncryptionProfile::Unknown(ref tag) => {
                new_org_profiles.insert(org_id.clone(), EncryptionProfile::Unknown(tag.clone()));
                new_organizations.insert(
                    org_id.clone(),
                    OrganizationSummary {
                        id: org_id,
                        name: org_name,
                        profile: EncryptionProfile::Unknown(tag.clone()),
                        enabled: org_enabled,
                    },
                );
                continue;
            }
        };

        new_org_keys.insert(org_id.clone(), org_key);
        new_org_profiles.insert(org_id.clone(), detected.clone());
        new_organizations.insert(
            org_id.clone(),
            OrganizationSummary {
                id: org_id,
                name: org_name,
                profile: detected,
                enabled: org_enabled,
            },
        );
    }

    for raw_col in raw_collections {
        let val: Value = serde_json::from_str(raw_col).map_err(|err| {
            CoreError::InvalidInput(format!("corrupt stored collection JSON: {err}"))
        })?;
        let obj = val.as_object();
        let col_id = get_json_str(obj, &["id", "Id"])
            .ok_or_else(|| CoreError::InvalidInput("collection missing id".into()))?;
        let organization_id =
            get_json_str(obj, &["organizationId", "OrganizationId"]).unwrap_or_default();
        let read_only = match obj.and_then(|o| o.get("readOnly").or_else(|| o.get("ReadOnly"))) {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(CoreError::InvalidInput(
                    "collection readOnly flag must be a boolean".into(),
                ));
            }
        };
        let hide_passwords = obj
            .and_then(|o| o.get("hidePasswords").or_else(|| o.get("HidePasswords")))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let manage = obj
            .and_then(|o| o.get("manage").or_else(|| o.get("Manage")))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let name = match get_json_str(obj, &["name", "Name"]) {
            None => String::new(),
            Some(raw_name) => match new_org_keys.get(&organization_id) {
                Some(org_key) => match detect_profile(&raw_name) {
                    EncryptionProfile::V1 | EncryptionProfile::V2 => {
                        let vk = new_org_verifying_keys
                            .get(&organization_id)
                            .or(session.verifying_key.as_ref());
                        let dec = crypto.decrypt_auto(
                            &EncryptedBlob(raw_name),
                            &DecryptContext {
                                container_key: ContainerKey::Org(org_key),
                                cipher_key: None,
                                verifying_key: vk,
                                require_signature_if_present: false,
                            },
                        )?;
                        if matches!(dec.signature, fw_crypto::SignatureStatus::Invalid(_)) {
                            return Err(CoreError::SignatureInvalid);
                        }
                        String::from_utf8(dec.plaintext.to_vec()).map_err(|_| {
                            CoreError::InvalidInput("collection name is not valid UTF-8".into())
                        })?
                    }
                    EncryptionProfile::Unknown(_) => raw_name,
                },
                None => raw_name,
            },
        };
        new_collections.insert(
            col_id.clone(),
            CollectionSummary {
                id: col_id,
                organization_id,
                name,
                read_only,
                hide_passwords,
                manage,
            },
        );
    }

    for raw_folder in raw_folders {
        let val: Value = serde_json::from_str(raw_folder)
            .map_err(|err| CoreError::InvalidInput(format!("corrupt stored folder JSON: {err}")))?;
        let folder = crud::decrypt_folder_value(
            crypto,
            &session.user_key,
            session.verifying_key.as_ref(),
            &val,
        )?;
        new_folders.insert(folder.id.clone(), folder);
    }

    let mut staging = UnlockedSession {
        account_id: session.account_id.clone(),
        user_key: UserKey::new(session.user_key.as_bytes().to_vec()),
        user_profile: session.user_profile.clone(),
        private_key: None,
        signing_key: None,
        verifying_key: session.verifying_key.clone(),
        org_keys: new_org_keys,
        org_profiles: new_org_profiles,
        org_verifying_keys: new_org_verifying_keys,
        organizations: new_organizations,
        collections: new_collections,
        folders: new_folders,
        access_token: None,
        refresh_token: None,
        online: session.online,
        raw_ciphers: HashMap::new(),
        items: HashMap::new(),
        item_usage: HashMap::new(),
        ephemeral_passkeys: Vec::new(),
    };

    for raw_str in raw_ciphers {
        let raw_cipher: RawCipherJson = serde_json::from_str(raw_str)
            .map_err(|err| CoreError::InvalidInput(format!("corrupt stored cipher JSON: {err}")))?;
        let item = crud::decrypt_cipher(crypto, &staging, &raw_cipher)?;
        let id = item.id.clone();
        new_raw_ciphers.insert(id.clone(), raw_cipher);
        new_items.insert(id, item);
    }

    let org_keys = std::mem::take(&mut staging.org_keys);
    let org_profiles = std::mem::take(&mut staging.org_profiles);
    let org_verifying_keys = std::mem::take(&mut staging.org_verifying_keys);
    let organizations = std::mem::take(&mut staging.organizations);
    let collections = std::mem::take(&mut staging.collections);
    let folders = std::mem::take(&mut staging.folders);
    // Clear staging's temporary key copy explicitly on drop (already ZeroizeOnDrop).
    drop(staging);

    Ok(StagedVaultState {
        refreshed_keys: None,
        org_keys,
        org_profiles,
        org_verifying_keys,
        organizations,
        collections,
        folders,
        raw_ciphers: new_raw_ciphers,
        items: new_items,
    })
}

pub(crate) fn validate_outer_envelope_profile(
    hint: &str,
    encrypted_key: &str,
) -> Result<EncryptionProfile, CoreError> {
    let detected = detect_profile(encrypted_key);
    if let EncryptionProfile::Unknown(tag) = &detected {
        return Err(CoreError::Crypto(
            CryptoError::UnsupportedEncryptionVersion(tag.clone()),
        ));
    }
    if parse_profile_hint(hint) == Some(EncryptionProfile::V1) && detected == EncryptionProfile::V2
    {
        return Err(CoreError::Crypto(
            CryptoError::UnsupportedEncryptionVersion(format!(
                "profile hint mismatch: hint={:?}, detected={detected:?}",
                EncryptionProfile::V1
            )),
        ));
    }
    Ok(detected)
}

pub(crate) fn finalize_user_profile(
    hint: &str,
    outer_profile: &EncryptionProfile,
    user_key: &UserKey,
) -> Result<EncryptionProfile, CoreError> {
    let actual = classify_symmetric_key(user_key.as_bytes());
    if matches!(actual, EncryptionProfile::Unknown(_)) {
        return Err(CoreError::Crypto(CryptoError::InvalidKey));
    }
    if actual == EncryptionProfile::V1
        && (parse_profile_hint(hint) == Some(EncryptionProfile::V2)
            || *outer_profile == EncryptionProfile::V2)
    {
        return Err(CoreError::Crypto(CryptoError::DowngradeBlocked));
    }
    Ok(actual)
}

fn parse_profile_hint(hint: &str) -> Option<EncryptionProfile> {
    match hint.trim().to_ascii_lowercase().as_str() {
        "v1" => Some(EncryptionProfile::V1),
        "v2" => Some(EncryptionProfile::V2),
        _ => None,
    }
}

fn load_signing_key(
    secrets: &dyn SecretStore,
    account_id: &AccountId,
) -> Result<Option<SigningKeyHandle>, CoreError> {
    Ok(secrets
        .get_secret(account_id, SECRET_SIGNING_KEY)?
        .map(SigningKeyHandle::new))
}

pub(crate) fn load_verifying_key_from_options(
    user_decryption_options_json: Option<&str>,
) -> Result<Option<VerifyingKeyHandle>, CoreError> {
    if let Some(raw_opts) = user_decryption_options_json {
        if let Ok(val) = serde_json::from_str::<Value>(raw_opts) {
            if let Some(vk_b64) = get_json_str(val.as_object(), &["verifyingKey", "VerifyingKey"]) {
                let bytes = STANDARD.decode(vk_b64).map_err(|_| {
                    CoreError::InvalidInput("invalid verifyingKey base64 in profile".into())
                })?;
                return Ok(Some(VerifyingKeyHandle::new(bytes)));
            }
        }
    }
    Ok(None)
}

fn load_verifying_key(
    secrets: &dyn SecretStore,
    account_id: &AccountId,
    user_decryption_options_json: Option<&str>,
) -> Result<Option<VerifyingKeyHandle>, CoreError> {
    if let Some(bytes) = secrets.get_secret(account_id, SECRET_VERIFYING_KEY)? {
        return Ok(Some(VerifyingKeyHandle::new(bytes)));
    }
    load_verifying_key_from_options(user_decryption_options_json)
}

fn kdf_from_prelogin(prelogin: &PreloginResponse) -> Result<KdfConfig, CoreError> {
    match prelogin.kdf {
        0 => Ok(KdfConfig::Pbkdf2Sha256 {
            iterations: prelogin.kdf_iterations,
        }),
        1 => Ok(KdfConfig::Argon2id {
            iterations: prelogin.kdf_iterations,
            memory_mb: prelogin
                .kdf_memory
                .ok_or_else(|| CoreError::InvalidInput("Argon2id missing kdfMemory".into()))?,
            parallelism: prelogin
                .kdf_parallelism
                .ok_or_else(|| CoreError::InvalidInput("Argon2id missing kdfParallelism".into()))?,
        }),
        other => Err(CoreError::InvalidInput(format!(
            "unsupported KDF type: {other}"
        ))),
    }
}

fn kdf_to_json(kdf: &KdfConfig) -> String {
    match kdf {
        KdfConfig::Pbkdf2Sha256 { iterations } => serde_json::json!({
            "kdf": 0,
            "kdfIterations": iterations
        })
        .to_string(),
        KdfConfig::Argon2id {
            iterations,
            memory_mb,
            parallelism,
        } => serde_json::json!({
            "kdf": 1,
            "kdfIterations": iterations,
            "kdfMemory": memory_mb,
            "kdfParallelism": parallelism
        })
        .to_string(),
    }
}

fn select_valid_kdf_json(candidate: Option<&str>, fallback: &KdfConfig) -> String {
    match candidate {
        Some(raw) if parse_kdf_json(raw).is_ok() => raw.to_string(),
        _ => kdf_to_json(fallback),
    }
}

fn parse_kdf_json(raw: &str) -> Result<KdfConfig, CoreError> {
    let val: Value = serde_json::from_str(raw)
        .map_err(|err| CoreError::InvalidInput(format!("invalid kdf_json: {err}")))?;
    let obj = val.as_object();
    let kdf_type = match obj.and_then(|o| o.get("kdf").or_else(|| o.get("Kdf"))) {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_u64()
            .ok_or_else(|| CoreError::InvalidInput("kdf_json has invalid kdf type".into()))?,
    };
    let iterations = obj
        .and_then(|o| o.get("kdfIterations").or_else(|| o.get("KdfIterations")))
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
        .ok_or_else(|| CoreError::InvalidInput("kdf_json missing kdfIterations".into()))?
        as u32;

    match kdf_type {
        0 => Ok(KdfConfig::Pbkdf2Sha256 { iterations }),
        1 => {
            let memory_mb = obj
                .and_then(|o| o.get("kdfMemory").or_else(|| o.get("KdfMemory")))
                .and_then(Value::as_u64)
                .filter(|&v| v > 0)
                .ok_or_else(|| CoreError::InvalidInput("kdf_json missing kdfMemory".into()))?
                as u32;
            let parallelism = obj
                .and_then(|o| o.get("kdfParallelism").or_else(|| o.get("KdfParallelism")))
                .and_then(Value::as_u64)
                .filter(|&v| v > 0)
                .ok_or_else(|| CoreError::InvalidInput("kdf_json missing kdfParallelism".into()))?
                as u32;
            Ok(KdfConfig::Argon2id {
                iterations,
                memory_mb,
                parallelism,
            })
        }
        other => Err(CoreError::InvalidInput(format!(
            "unsupported KDF type in kdf_json: {other}"
        ))),
    }
}

fn get_json_str(obj: Option<&serde_json::Map<String, Value>>, keys: &[&str]) -> Option<String> {
    let map = obj?;
    keys.iter()
        .find_map(|k| map.get(*k).and_then(Value::as_str))
        .map(ToOwned::to_owned)
}

fn index_json_objects(items: &[Value], id_keys: &[&str]) -> Vec<(String, String)> {
    items
        .iter()
        .filter_map(|item| {
            let id = get_json_str(item.as_object(), id_keys)?;
            Some((id, item.to_string()))
        })
        .collect()
}

fn check_passkey_target_item(session: &UnlockedSession, cipher_id: &str) -> Result<(), CoreError> {
    let item = session.items.get(cipher_id).ok_or(CoreError::NotFound)?;
    if matches!(item.signature, fw_crypto::SignatureStatus::Invalid(_)) {
        return Err(CoreError::SignatureInvalid);
    }
    crud::check_item_writable_for_update(session, cipher_id)?;
    if !matches!(item.data, VaultItemData::Login(_)) {
        return Err(CoreError::InvalidInput(
            "passkeys can only attach to Login items".into(),
        ));
    }
    Ok(())
}

fn has_excluded_passkey(
    session: &UnlockedSession,
    rp_id: &str,
    exclude_credential_ids: &[String],
) -> bool {
    if exclude_credential_ids.is_empty() {
        return false;
    }
    for item in session.items.values() {
        if item.deleted_date.is_some() {
            continue;
        }
        if let VaultItemData::Login(login) = &item.data {
            if login.fido2_credentials.iter().any(|cred| {
                cred.rp_id.eq_ignore_ascii_case(rp_id)
                    && exclude_credential_ids.iter().any(|excluded| {
                        passkey::credential_ids_match(excluded, &cred.credential_id)
                    })
            }) {
                return true;
            }
        }
    }
    session.ephemeral_passkeys.iter().any(|cred| {
        cred.rp_id.eq_ignore_ascii_case(rp_id)
            && exclude_credential_ids
                .iter()
                .any(|excluded| passkey::credential_ids_match(excluded, &cred.credential_id))
    })
}

pub(crate) fn find_matching_passkey<'a>(
    session: &'a UnlockedSession,
    req: &PasskeyAssertionRequest,
) -> Result<(&'a Fido2Credential, Option<&'a VaultItem>), CoreError> {
    if req.credential_id.is_some() {
        return find_matching_passkey_by_rp(session, &req.rp_id, req.credential_id.as_deref());
    }
    if !req.allow_credential_ids.is_empty() {
        for item in session.items.values() {
            if item.deleted_date.is_some() {
                continue;
            }
            if let VaultItemData::Login(login) = &item.data {
                for cred in &login.fido2_credentials {
                    if cred.rp_id.eq_ignore_ascii_case(&req.rp_id)
                        && req.allow_credential_ids.iter().any(|allowed| {
                            passkey::credential_ids_match(allowed, &cred.credential_id)
                        })
                    {
                        if matches!(item.signature, fw_crypto::SignatureStatus::Invalid(_)) {
                            return Err(CoreError::SignatureInvalid);
                        }
                        return Ok((cred, Some(item)));
                    }
                }
            }
        }
        for cred in &session.ephemeral_passkeys {
            if cred.rp_id.eq_ignore_ascii_case(&req.rp_id)
                && req
                    .allow_credential_ids
                    .iter()
                    .any(|allowed| passkey::credential_ids_match(allowed, &cred.credential_id))
            {
                return Ok((cred, None));
            }
        }
        return Err(CoreError::NotFound);
    }
    find_matching_passkey_by_rp(session, &req.rp_id, None)
}

pub(crate) fn find_matching_passkey_by_rp<'a>(
    session: &'a UnlockedSession,
    rp_id: &str,
    credential_id: Option<&str>,
) -> Result<(&'a Fido2Credential, Option<&'a VaultItem>), CoreError> {
    for item in session.items.values() {
        if item.deleted_date.is_some() {
            continue;
        }
        if let VaultItemData::Login(login) = &item.data {
            for cred in &login.fido2_credentials {
                let id_matches = credential_id.is_none_or(|wanted| {
                    passkey::credential_ids_match(wanted, &cred.credential_id)
                });
                if id_matches && cred.rp_id.eq_ignore_ascii_case(rp_id) {
                    if matches!(item.signature, fw_crypto::SignatureStatus::Invalid(_)) {
                        return Err(CoreError::SignatureInvalid);
                    }
                    return Ok((cred, Some(item)));
                }
            }
        }
    }
    for cred in &session.ephemeral_passkeys {
        let id_matches = credential_id
            .is_none_or(|wanted| passkey::credential_ids_match(wanted, &cred.credential_id));
        if id_matches && cred.rp_id.eq_ignore_ascii_case(rp_id) {
            return Ok((cred, None));
        }
    }
    Err(CoreError::NotFound)
}

fn base_url_from_api_url(api_url: &str) -> String {
    let trimmed = api_url.trim().trim_end_matches('/');
    if trimmed.eq_ignore_ascii_case("https://api.bitwarden.com") {
        "https://vault.bitwarden.com".to_string()
    } else if trimmed.eq_ignore_ascii_case("https://api.bitwarden.eu") {
        "https://vault.bitwarden.eu".to_string()
    } else {
        trimmed.strip_suffix("/api").unwrap_or(trimmed).to_string()
    }
}
