//! Session lifecycle, authentication, biometrics, sync, queries, and passkey orchestration.

mod auth;
mod biometrics;
mod passkeys;
mod query;
mod state;
mod sync;

use std::sync::Arc;

use fw_api::{BitwardenApiClient, ServerEndpoints};
use fw_crypto::CryptoEngine;
use fw_storage::{AccountId, SecretStore, VaultStore};

use crate::clock::Clock;
use crate::error::CoreError;
use crate::lock_policy::LockPolicy;
use crate::models::{AccountMetadata, VaultActivityState};

pub(crate) use passkeys::{find_matching_passkey, find_matching_passkey_by_rp};
pub(crate) use query::compare_match_summaries;
pub(crate) use state::{
    decrypt_private_key, decrypt_strict, load_verifying_key_from_options, UnlockedSession,
    VaultKeyContext,
};
pub(crate) use sync::{
    build_session_from_snapshot, finalize_user_profile, validate_outer_envelope_profile,
};

/// Executes an authenticated API call on `VaultCore`, retrying once on HTTP 401 after
/// refreshing and persisting rotated tokens, and re-checking idle timeout after each await.
///
/// The `commit_on_ok` variant omits the post-`Ok` idle-timeout abort for terminal account
/// mutations (`change_master_password`, `delete_account`) that must always finish local
/// SQLite rekey/purge, `SecretStore` wipe, and `self.lock()` after the server returns `Ok(())`.
macro_rules! api_call_with_refresh {
    (commit_on_ok, $core:expr, |$token:ident| $call:expr) => {{
        let snapshot = $core.snapshot_online_tokens()?;
        let first_res = {
            let $token = snapshot.access_token.as_str();
            $call.await
        };
        match first_res {
            Ok(val) => Ok(val),
            Err(fw_api::ApiError::Unauthorized) => {
                let new_token = $core
                    .refresh_session_token_after_401(&snapshot.account_id, snapshot.refresh_token)
                    .await?;
                let retry_res = {
                    let $token = new_token.as_str();
                    $call.await
                };
                match retry_res {
                    Ok(val) => Ok(val),
                    Err(err) => {
                        if $core.check_idle_timeout() {
                            return Err(CoreError::Locked);
                        }
                        Err(crate::error::map_write_api_error(err))
                    }
                }
            }
            Err(err) => {
                if $core.check_idle_timeout() {
                    return Err(CoreError::Locked);
                }
                Err(crate::error::map_write_api_error(err))
            }
        }
    }};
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
    pub(super) last_account_id: Option<AccountId>,
    pub(super) extra_equivalent_domains: Vec<Vec<String>>,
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

    /// Returns non-secret metadata for the active or sole local account directly from
    /// the already-open `VaultStore` without opening a second SQLite handle or decrypting items.
    pub fn active_account_metadata(&self) -> Option<AccountMetadata> {
        let account_id = self.active_account_id()?;
        let profile = self.store.get_account_profile(&account_id).ok()??;
        Some(AccountMetadata {
            account_id: profile.account_id.0,
            email: profile.email,
            server_url: state::base_url_from_api_url(&profile.server_url),
            encryption_profile_hint: profile.encryption_profile_hint,
            last_sync_utc: profile.last_sync_utc,
        })
    }

    /// Returns `(account_id, email, base_server_url)` for the active or sole local account.
    pub fn active_account_profile_summary(&self) -> Option<(String, String, String)> {
        let meta = self.active_account_metadata()?;
        Some((meta.account_id, meta.email, meta.server_url))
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

    /// Returns a snapshot of unlock state, idle timeout, and dual-clock activity timestamps
    /// so background watchers (such as `fw-agent`) stay synchronized with `LockPolicy`.
    pub fn activity_state(&self) -> VaultActivityState {
        VaultActivityState {
            unlocked: self.session.is_some(),
            idle_timeout_secs: self.lock_policy.idle_timeout_secs(),
            last_monotonic: self.lock_policy.last_monotonic(),
            last_wall: self.lock_policy.last_wall(),
        }
    }
}
