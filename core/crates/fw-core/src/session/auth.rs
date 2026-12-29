use fw_api::{
    ApiError, BitwardenApiClient, ChangeMasterPasswordRequest, PreloginResponse, ServerEndpoints,
    TwoFactorSubmission,
};
use fw_crypto::{
    classify_symmetric_key, detect_profile, wrap_user_key_v2, CryptoError, EncryptedBlob,
    EncryptionProfile, KdfConfig, MasterKey, SigningKeyHandle, UserKey,
};
use fw_storage::{AccountId, StoredAccountProfile};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::api_call_with_refresh;
use super::state::{
    base_url_from_api_url, load_verifying_key, SECRET_ACCESS_TOKEN, SECRET_REFRESH_TOKEN,
};
use super::sync::{
    check_profile_downgrade, get_json_str, inherit_v2_profile_hint, parse_profile_hint,
    promote_profile_hint, validate_outer_envelope_profile,
};
use super::VaultCore;
use crate::error::{map_write_api_error, CoreError};

impl VaultCore {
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
        let password_hash = Zeroizing::new(
            self.crypto
                .hash_master_password(master_password, &master_key)?,
        );
        let mut tokens = self
            .api
            .login_password(email, password_hash.as_str(), two_factor, new_device_otp)
            .await?;

        let sync_resp = self.api.sync(&tokens.access_token).await?;
        let kdf_json = select_valid_kdf_json(tokens.kdf_json.as_deref(), &kdf);
        let mut snapshot = self.build_sync_snapshot(
            &sync_resp,
            Some(email),
            Some(&kdf_json),
            tokens.encrypted_key.as_deref(),
            tokens.private_key.as_deref(),
        )?;
        if snapshot.profile.user_decryption_options_json.is_none() {
            snapshot.profile.user_decryption_options_json =
                super::sync::extract_user_decryption_options(
                    tokens
                        .v2_metadata_json
                        .as_deref()
                        .or(tokens.kdf_json.as_deref()),
                );
        }
        let account_id = snapshot.profile.account_id.clone();

        let existing = self.store.get_account_profile(&account_id)?;
        let explicit_incoming_hint = get_json_str(
            sync_resp.profile.as_object(),
            &["encryptionProfileHint", "EncryptionProfileHint"],
        );
        let existing_unwrapped_profile = existing.as_ref().and_then(|p| {
            let outer = detect_profile(&p.encrypted_profile_key);
            let uk = match outer {
                EncryptionProfile::V1 => self
                    .crypto
                    .unwrap_user_key(&master_key, &EncryptedBlob(p.encrypted_profile_key.clone()))
                    .ok()?,
                EncryptionProfile::V2 => {
                    let vk = load_verifying_key(
                        self.secrets.as_ref(),
                        &p.account_id,
                        p.user_decryption_options_json.as_deref(),
                    )
                    .ok()
                    .flatten();
                    self.crypto
                        .unwrap_user_key_v2(
                            &master_key,
                            &EncryptedBlob(p.encrypted_profile_key.clone()),
                            vk.as_ref(),
                        )
                        .ok()?
                        .0
                }
                EncryptionProfile::Unknown(_) => return None,
            };
            Some(classify_symmetric_key(uk.as_bytes()))
        });
        inherit_v2_profile_hint(
            &mut snapshot.profile,
            existing.as_ref(),
            explicit_incoming_hint.as_deref(),
            existing_unwrapped_profile.as_ref(),
        );
        check_profile_downgrade(
            existing.as_ref(),
            &snapshot.profile,
            explicit_incoming_hint.as_deref(),
            existing_unwrapped_profile.as_ref(),
        )?;

        let mut session =
            self.stage_session_from_snapshot_with_master_key(&snapshot, &master_key)?;
        let existing_was_v2 = existing.as_ref().is_some_and(|p| {
            parse_profile_hint(&p.encryption_profile_hint) == Some(EncryptionProfile::V2)
                || detect_profile(&p.encrypted_profile_key) == EncryptionProfile::V2
        }) || existing_unwrapped_profile == Some(EncryptionProfile::V2);
        if existing_was_v2 && session.user_profile == EncryptionProfile::V1 {
            return Err(CoreError::Crypto(CryptoError::DowngradeBlocked));
        }
        if existing.is_some() {
            check_stored_orgs_downgrade(
                &self.store,
                &account_id,
                &snapshot.organizations,
                Some(&session.org_profiles),
            )?;
        }
        promote_profile_hint(&mut snapshot.profile, &session.user_profile);

        self.store.replace_sync_snapshot(&snapshot)?;
        session.item_usage = self.store.list_cipher_usage(&account_id)?;
        self.persist_tokens(
            &account_id,
            &tokens.access_token,
            tokens.refresh_token.as_deref(),
        )?;

        session.access_token = Some(Zeroizing::new(std::mem::take(&mut tokens.access_token)));
        session.refresh_token = tokens.refresh_token.take().map(Zeroizing::new);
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
        let mut snapshot = self.build_sync_snapshot(
            &sync_resp,
            None,
            Some(&resolved_kdf_json),
            tokens.encrypted_key.as_deref(),
            tokens.private_key.as_deref(),
        )?;
        if snapshot.profile.user_decryption_options_json.is_none() {
            snapshot.profile.user_decryption_options_json =
                super::sync::extract_user_decryption_options(
                    tokens
                        .v2_metadata_json
                        .as_deref()
                        .or(tokens.kdf_json.as_deref()),
                );
        }
        let account_id = snapshot.profile.account_id.clone();

        let existing = self.store.get_account_profile(&account_id)?;
        let explicit_incoming_hint = get_json_str(
            sync_resp.profile.as_object(),
            &["encryptionProfileHint", "EncryptionProfileHint"],
        );
        inherit_v2_profile_hint(
            &mut snapshot.profile,
            existing.as_ref(),
            explicit_incoming_hint.as_deref(),
            None,
        );
        check_profile_downgrade(
            existing.as_ref(),
            &snapshot.profile,
            explicit_incoming_hint.as_deref(),
            None,
        )?;
        validate_outer_envelope_profile(
            &snapshot.profile.encryption_profile_hint,
            &snapshot.profile.encrypted_profile_key,
        )?;
        if existing.is_some() {
            check_stored_orgs_downgrade(&self.store, &account_id, &snapshot.organizations, None)?;
        }

        self.store.replace_sync_snapshot(&snapshot)?;
        self.persist_tokens(
            &account_id,
            &tokens.access_token,
            tokens.refresh_token.as_deref(),
        )?;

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
            self.clear_account_secrets(&account_id, false);
            if let Err(err) = self.store.delete_account(&account_id) {
                tracing::warn!(
                    account_id = %account_id.0,
                    error = %err,
                    "failed to delete account from local mirror during logout"
                );
            }
        }
        self.last_account_id = None;
        self.lock();
    }

    /// Unlocks an account purely offline from `VaultStore` in read-only mode.
    ///
    /// Mutations return [`CoreError::NetworkRequired`] until an online session is established.
    pub fn unlock_with_password(
        &mut self,
        account_id: &AccountId,
        master_password: &str,
    ) -> Result<(), CoreError> {
        let _ = self.unlock_with_password_inner(account_id, master_password)?;
        Ok(())
    }

    fn unlock_with_password_inner(
        &mut self,
        account_id: &AccountId,
        master_password: &str,
    ) -> Result<(StoredAccountProfile, KdfConfig, MasterKey), CoreError> {
        let mut profile = self
            .store
            .get_account_profile(account_id)?
            .ok_or(CoreError::NotFound)?;
        let kdf = parse_kdf_json(&profile.kdf_json)?;
        let master_key = self
            .crypto
            .derive_master_key(&profile.email, master_password, &kdf)?;

        let session = self.open_session_with_master_key(&profile, &master_key)?;
        let prev_hint = profile.encryption_profile_hint.clone();
        promote_profile_hint(&mut profile, &session.user_profile);
        if profile.encryption_profile_hint != prev_hint {
            self.store.upsert_account_profile(&profile)?;
        }
        tracing::info!(
            account_id = %account_id.0,
            online = false,
            "unlocked account from local mirror"
        );
        self.session = Some(session);
        self.last_account_id = Some(account_id.clone());
        self.lock_policy.touch(self.clock.as_ref());
        Ok((profile, kdf, master_key))
    }

    /// Unlocks with master password and attempts to restore an online session automatically.
    ///
    /// Reuses the already-derived [`MasterKey`] if silent re-authentication is needed, avoiding
    /// a redundant KDF pass. Falls back cleanly to offline read-only mode when the server is
    /// unreachable, tokens are revoked with 2FA/new-device verification required, or keyring
    /// tokens are unavailable.
    pub async fn unlock_with_password_and_reconnect(
        &mut self,
        account_id: &AccountId,
        master_password: &str,
    ) -> Result<(), CoreError> {
        let (profile, kdf, master_key) =
            self.unlock_with_password_inner(account_id, master_password)?;
        if self.try_reconnect_online().await {
            return Ok(());
        }
        if !self.is_unlocked() {
            return Ok(());
        }

        // If stored tokens were missing or rejected (not a network outage), try a silent login
        // using the verified master password and already-derived master key. Keep the offline
        // read-only session on any failure.
        if !self.ensure_api_for_profile(&profile) {
            return Ok(());
        }
        let email = profile.email.clone();
        tracing::debug!(
            account_id = %account_id.0,
            endpoint = %self.api.endpoints().api_url(),
            "attempting silent online re-authentication on unlock"
        );
        let password_hash = match self
            .crypto
            .hash_master_password(master_password, &master_key)
        {
            Ok(h) => Zeroizing::new(h),
            Err(_) => return Ok(()),
        };
        let mut tokens = match self
            .api
            .login_password(&email, password_hash.as_str(), None, None)
            .await
        {
            Ok(t) => t,
            Err(err) => {
                let _ = self.check_idle_timeout();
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
                let _ = self.check_idle_timeout();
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
        let mut snapshot = match self.build_sync_snapshot(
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
        if snapshot.profile.user_decryption_options_json.is_none() {
            snapshot.profile.user_decryption_options_json =
                super::sync::extract_user_decryption_options(
                    tokens
                        .v2_metadata_json
                        .as_deref()
                        .or(tokens.kdf_json.as_deref()),
                );
        }

        let explicit_incoming_hint = get_json_str(
            sync_resp.profile.as_object(),
            &["encryptionProfileHint", "EncryptionProfileHint"],
        );
        let staged = match self.stage_live_sync_snapshot(
            Some(&profile),
            &mut snapshot,
            explicit_incoming_hint.as_deref(),
        ) {
            Ok(st) => st,
            Err(err) => {
                tracing::warn!(error = %err, "failed to validate/decrypt snapshot after re-auth");
                return Ok(());
            }
        };

        if let Err(err) = self.store.replace_sync_snapshot(&snapshot) {
            tracing::warn!(
                account_id = %account_id.0,
                error = %err,
                "failed to persist sync snapshot after re-auth; staying offline"
            );
            return Ok(());
        }
        let refreshed_usage = self.store.list_cipher_usage(account_id).unwrap_or_default();
        if let Err(err) = self.persist_tokens(
            account_id,
            &tokens.access_token,
            tokens.refresh_token.as_deref(),
        ) {
            tracing::warn!(
                account_id = %account_id.0,
                error = %err,
                "failed to persist refreshed tokens after re-auth"
            );
        }

        if let Some(session) = self.session.as_mut() {
            staged.apply_to(session);
            session.item_usage = refreshed_usage;
            session.access_token = Some(Zeroizing::new(std::mem::take(&mut tokens.access_token)));
            session.refresh_token = tokens.refresh_token.take().map(Zeroizing::new);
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
            .and_then(|mut b| {
                if b.is_empty() || std::str::from_utf8(b.as_slice()).is_err() {
                    return None;
                }
                String::from_utf8(std::mem::take(&mut *b))
                    .ok()
                    .map(Zeroizing::new)
            });
        let refresh_token = self
            .secrets
            .get_secret(&account_id, SECRET_REFRESH_TOKEN)
            .ok()
            .flatten()
            .and_then(|mut b| {
                if b.is_empty() || std::str::from_utf8(b.as_slice()).is_err() {
                    return None;
                }
                String::from_utf8(std::mem::take(&mut *b))
                    .ok()
                    .map(Zeroizing::new)
            });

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
                let mut refreshed = match self.api.refresh_token(rt.as_str()).await {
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
                let new_at = Zeroizing::new(std::mem::take(&mut refreshed.access_token));
                let new_rt = refreshed
                    .refresh_token
                    .take()
                    .map(Zeroizing::new)
                    .or_else(|| active_refresh.clone());
                if let Err(err) = self.persist_tokens(
                    &account_id,
                    new_at.as_str(),
                    new_rt.as_ref().map(|z| z.as_str()),
                ) {
                    tracing::warn!(
                        account_id = %account_id.0,
                        error = %err,
                        "failed to persist rotated tokens during reconnect"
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

        let mut snapshot = match self.build_sync_snapshot(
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
            &mut snapshot,
            explicit_incoming_hint.as_deref(),
        ) {
            Ok(st) => st,
            Err(err) => {
                tracing::warn!(error = %err, "failed to validate/decrypt snapshot on reconnect");
                return false;
            }
        };

        if let Err(err) = self.store.replace_sync_snapshot(&snapshot) {
            tracing::warn!(
                account_id = %account_id.0,
                error = %err,
                "failed to persist sync snapshot on reconnect; staying offline"
            );
            return false;
        }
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
            let preserved_ca = match (
                url::Url::parse(self.api.endpoints().api_url()),
                url::Url::parse(desired_api_url),
            ) {
                (Ok(cur), Ok(des))
                    if cur.scheme() == des.scheme()
                        && cur.host_str() == des.host_str()
                        && cur.port_or_known_default() == des.port_or_known_default() =>
                {
                    self.api.endpoints().custom_ca_pem()
                }
                _ => None,
            };
            match ServerEndpoints::self_hosted(&base, preserved_ca) {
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

    /// Verifies `master_password` against the active unlocked session without mutating state.
    pub fn verify_master_password(&self, master_password: &str) -> Result<(), CoreError> {
        self.verify_master_password_for_active_session(master_password)
            .map(|_| ())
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
        let (account_id, user_key_bytes, signing_key_bytes) = {
            let session = self.require_online_session()?;
            (
                session.account_id.clone(),
                Zeroizing::new(session.user_key.as_bytes().to_vec()),
                session
                    .signing_key
                    .as_ref()
                    .map(|sk| Zeroizing::new(sk.as_bytes().to_vec())),
            )
        };

        let (mut profile, kdf, old_mk) =
            self.verify_master_password_for_active_session(current_password)?;
        self.lock_policy.touch(self.clock.as_ref());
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
        self.lock_policy.touch(self.clock.as_ref());

        let req = ChangeMasterPasswordRequest {
            master_password_hash: old_hash.as_str().to_string(),
            new_master_password_hash: new_hash.as_str().to_string(),
            master_password_hint: new_hint.map(ToOwned::to_owned),
            key: new_wrapped_key.0.clone(),
        };

        api_call_with_refresh!(commit_on_ok, self, |token| {
            self.api.change_master_password(token, &req)
        })?;

        profile.encrypted_profile_key = new_wrapped_key.0;
        let rekey_res = self.store.upsert_account_profile(&profile);
        self.clear_account_secrets(&account_id, false);
        self.last_account_id = Some(account_id);
        self.lock();
        rekey_res?;
        Ok(())
    }

    /// Permanently deletes the authenticated account on the server after re-verifying the master
    /// password locally, then purges all local `SecretStore` and SQLite rows for that account.
    ///
    /// Requires an unlocked online session; fails closed with [`CoreError::NetworkRequired`] when
    /// offline.
    pub async fn delete_account(&mut self, master_password: &str) -> Result<(), CoreError> {
        let account_id = self.require_online_session()?.account_id.clone();

        let (_profile, _kdf, mk) =
            self.verify_master_password_for_active_session(master_password)?;
        self.lock_policy.touch(self.clock.as_ref());
        let hash = Zeroizing::new(self.crypto.hash_master_password(master_password, &mk)?);

        api_call_with_refresh!(commit_on_ok, self, |token| {
            self.api.delete_account(token, hash.as_str(), None)
        })?;

        self.clear_account_secrets(&account_id, true);
        let delete_res = self.store.delete_account(&account_id);
        self.last_account_id = None;
        self.lock();
        delete_res?;
        Ok(())
    }

    pub(super) fn verify_master_password_for_active_session(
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
        let mut refreshed = self
            .api
            .refresh_token(rt.as_str())
            .await
            .map_err(map_write_api_error)?;
        let new_at = Zeroizing::new(std::mem::take(&mut refreshed.access_token));
        let new_rt = refreshed
            .refresh_token
            .take()
            .map(Zeroizing::new)
            .or(Some(rt));

        // Persist rotated tokens immediately so single-use refresh tokens are not lost even if
        // idle timeout fires while awaiting the refresh HTTP call.
        if let Err(err) = self.persist_tokens(
            account_id,
            new_at.as_str(),
            new_rt.as_ref().map(|z| z.as_str()),
        ) {
            tracing::warn!(
                account_id = %account_id.0,
                error = %err,
                "failed to persist rotated tokens after HTTP 401 refresh"
            );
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
}

fn check_stored_orgs_downgrade(
    store: &fw_storage::VaultStore,
    account_id: &AccountId,
    incoming_orgs: &[(String, String)],
    staged_org_profiles: Option<&std::collections::HashMap<String, EncryptionProfile>>,
) -> Result<(), CoreError> {
    let old_orgs = store.list_raw_organizations(account_id)?;
    let incoming_map: Option<std::collections::HashMap<&str, &str>> =
        staged_org_profiles.is_none().then(|| {
            incoming_orgs
                .iter()
                .map(|(id, raw)| (id.as_str(), raw.as_str()))
                .collect()
        });
    for raw_org in old_orgs {
        let Ok(val) = serde_json::from_str::<Value>(&raw_org) else {
            continue;
        };
        let obj = val.as_object();
        let Some(org_id) = get_json_str(obj, &["id", "Id"]) else {
            continue;
        };
        let old_hint = get_json_str(obj, &["encryptionProfile", "encryption_profile"])
            .and_then(|h| parse_profile_hint(&h));
        let old_key_profile = get_json_str(obj, &["key", "Key"]).map(|k| detect_profile(&k));
        let old_was_v2 = old_hint == Some(EncryptionProfile::V2)
            || old_key_profile == Some(EncryptionProfile::V2);
        if !old_was_v2 {
            continue;
        }
        if let Some(profiles) = staged_org_profiles {
            if profiles.get(&org_id) == Some(&EncryptionProfile::V1) {
                return Err(CoreError::Crypto(CryptoError::DowngradeBlocked));
            }
        } else if let Some(raw_incoming) = incoming_map
            .as_ref()
            .and_then(|m| m.get(org_id.as_str()).copied())
        {
            if let Ok(in_val) = serde_json::from_str::<Value>(raw_incoming) {
                let in_obj = in_val.as_object();
                let in_hint = get_json_str(in_obj, &["encryptionProfile", "encryption_profile"])
                    .and_then(|h| parse_profile_hint(&h));
                let in_key_profile =
                    get_json_str(in_obj, &["key", "Key"]).map(|k| detect_profile(&k));
                if in_hint == Some(EncryptionProfile::V1)
                    || in_key_profile == Some(EncryptionProfile::V1)
                {
                    return Err(CoreError::Crypto(CryptoError::DowngradeBlocked));
                }
            }
        }
    }
    Ok(())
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

fn parse_positive_u32(
    obj: Option<&Map<String, Value>>,
    keys: &[&str],
    field_name: &str,
) -> Result<u32, CoreError> {
    let raw = obj
        .and_then(|o| keys.iter().find_map(|k| o.get(*k)))
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
        .ok_or_else(|| CoreError::InvalidInput(format!("kdf_json missing {field_name}")))?;
    u32::try_from(raw)
        .map_err(|_| CoreError::InvalidInput(format!("kdf_json {field_name} out of u32 range")))
}

pub(super) fn parse_kdf_json(raw: &str) -> Result<KdfConfig, CoreError> {
    let val: Value = serde_json::from_str(raw)
        .map_err(|err| CoreError::InvalidInput(format!("invalid kdf_json: {err}")))?;
    let obj = val.as_object();
    let kdf_type = match obj.and_then(|o| o.get("kdf").or_else(|| o.get("Kdf"))) {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_u64()
            .ok_or_else(|| CoreError::InvalidInput("kdf_json has invalid kdf type".into()))?,
    };
    let iterations = parse_positive_u32(obj, &["kdfIterations", "KdfIterations"], "kdfIterations")?;

    match kdf_type {
        0 => Ok(KdfConfig::Pbkdf2Sha256 { iterations }),
        1 => {
            let memory_mb = parse_positive_u32(obj, &["kdfMemory", "KdfMemory"], "kdfMemory")?;
            let parallelism =
                parse_positive_u32(obj, &["kdfParallelism", "KdfParallelism"], "kdfParallelism")?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_kdf_json_rejects_u32_overflow() {
        let overflow_iter = r#"{"kdf":0,"kdfIterations":4294967296}"#;
        assert!(matches!(
            parse_kdf_json(overflow_iter),
            Err(CoreError::InvalidInput(_))
        ));

        let overflow_mem =
            r#"{"kdf":1,"kdfIterations":3,"kdfMemory":4294967296,"kdfParallelism":4}"#;
        assert!(matches!(
            parse_kdf_json(overflow_mem),
            Err(CoreError::InvalidInput(_))
        ));

        let overflow_par =
            r#"{"kdf":1,"kdfIterations":3,"kdfMemory":64,"kdfParallelism":4294967296}"#;
        assert!(matches!(
            parse_kdf_json(overflow_par),
            Err(CoreError::InvalidInput(_))
        ));

        let valid = r#"{"kdf":1,"kdfIterations":3,"kdfMemory":64,"kdfParallelism":4}"#;
        assert_eq!(
            parse_kdf_json(valid).unwrap(),
            KdfConfig::Argon2id {
                iterations: 3,
                memory_mb: 64,
                parallelism: 4,
            }
        );
    }

    #[test]
    fn test_check_stored_orgs_downgrade_covers_api_key_and_password_paths() {
        use fw_storage::{SyncSnapshot, VaultStore};
        use std::path::Path;

        let mut store = VaultStore::open(Path::new(":memory:")).expect("open memory store");
        let account_id = AccountId("acct-org-dg".to_string());
        store
            .replace_sync_snapshot(&SyncSnapshot {
                profile: StoredAccountProfile {
                    account_id: account_id.clone(),
                    server_url: "https://vault.example.test/api".to_string(),
                    identity_url: "https://vault.example.test/identity".to_string(),
                    email: "alice@example.test".to_string(),
                    kdf_json: r#"{"kdf":0,"kdfIterations":600000}"#.to_string(),
                    encrypted_profile_key: "2.k".to_string(),
                    encrypted_private_key: None,
                    user_decryption_options_json: None,
                    account_revision: None,
                    encryption_profile_hint: "v2".to_string(),
                    last_sync_utc: Some(1_700_000_000),
                },
                ciphers: vec![],
                folders: vec![],
                collections: vec![],
                organizations: vec![(
                    "org-v2".to_string(),
                    r#"{"id":"org-v2","encryptionProfile":"v2","key":"7.abcdef"}"#.to_string(),
                )],
            })
            .expect("seed v2 org");

        // login_api_key path (staged_org_profiles == None): explicit v1 hint or 3./4. key must fail.
        let err_api_key = check_stored_orgs_downgrade(
            &store,
            &account_id,
            &[(
                "org-v2".to_string(),
                r#"{"id":"org-v2","encryptionProfile":"v1","key":"3.legacy"}"#.to_string(),
            )],
            None,
        )
        .expect_err("api key org downgrade must be blocked");
        assert_eq!(
            err_api_key,
            CoreError::Crypto(CryptoError::DowngradeBlocked)
        );

        // login_api_key path: staying V2 is allowed.
        check_stored_orgs_downgrade(
            &store,
            &account_id,
            &[(
                "org-v2".to_string(),
                r#"{"id":"org-v2","encryptionProfile":"v2","key":"7.abcdef"}"#.to_string(),
            )],
            None,
        )
        .expect("v2 org staying v2 must succeed");

        // login_password path (staged_org_profiles == Some): downgraded staged profile must fail.
        let mut staged = std::collections::HashMap::new();
        staged.insert("org-v2".to_string(), EncryptionProfile::V1);
        let err_pw = check_stored_orgs_downgrade(&store, &account_id, &[], Some(&staged))
            .expect_err("password login org downgrade must be blocked");
        assert_eq!(err_pw, CoreError::Crypto(CryptoError::DowngradeBlocked));
    }
}
