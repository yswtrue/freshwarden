use std::collections::HashMap;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use fw_api::RawCipherJson;
use fw_crypto::{
    ContainerKey, CryptoEngine, DecryptContext, DecryptedPayload, EncryptedBlob, EncryptionProfile,
    OrgKey, SignatureStatus, SigningKeyHandle, UserKey, VerifyingKeyHandle,
};
use fw_storage::{AccountId, SecretStore};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use super::sync::get_json_str;
use super::VaultCore;
use crate::error::CoreError;
use crate::models::{
    CollectionSummary, Fido2Credential, FolderItem, OrganizationSummary, VaultItem,
};

pub(super) const SECRET_ACCESS_TOKEN: &str = "access_token";
pub(super) const SECRET_REFRESH_TOKEN: &str = "refresh_token";
pub(super) const SECRET_SIGNING_KEY: &str = "signing_key";
pub(super) const SECRET_VERIFYING_KEY: &str = "verifying_key";
pub(super) const SECRET_BIOMETRIC_ENABLED: &str = "biometric_enabled";
pub(super) const SECRET_BIOMETRIC_USER_KEY: &str = "biometric_user_key";
pub(super) const SECRET_BIOMETRIC_WRAP_KEY: &str = "biometric_wrap_key";

pub(crate) struct OnlineTokenSnapshot {
    pub(crate) account_id: AccountId,
    pub(crate) access_token: Zeroizing<String>,
    pub(crate) refresh_token: Option<Zeroizing<String>>,
}

pub(super) struct RefreshedSessionKeys {
    pub(super) private_key: Option<Zeroizing<Vec<u8>>>,
    pub(super) verifying_key: Option<VerifyingKeyHandle>,
}

/// Borrow-only cryptographic key context for decrypting ciphers and sync snapshots without
/// cloning `UserKey` or constructing temporary `UnlockedSession` copies.
pub(crate) struct VaultKeyContext<'a> {
    pub(crate) user_key: &'a UserKey,
    pub(crate) user_profile: &'a EncryptionProfile,
    pub(crate) verifying_key: Option<&'a VerifyingKeyHandle>,
    pub(crate) org_keys: &'a HashMap<String, OrgKey>,
    pub(crate) org_profiles: &'a HashMap<String, EncryptionProfile>,
    pub(crate) org_verifying_keys: &'a HashMap<String, VerifyingKeyHandle>,
}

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

impl UnlockedSession {
    pub(crate) fn key_context(&self) -> VaultKeyContext<'_> {
        VaultKeyContext {
            user_key: &self.user_key,
            user_profile: &self.user_profile,
            verifying_key: self.verifying_key.as_ref(),
            org_keys: &self.org_keys,
            org_profiles: &self.org_profiles,
            org_verifying_keys: &self.org_verifying_keys,
        }
    }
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

pub(crate) struct StagedVaultState {
    pub(super) refreshed_keys: Option<RefreshedSessionKeys>,
    pub(super) org_keys: HashMap<String, OrgKey>,
    pub(super) org_profiles: HashMap<String, EncryptionProfile>,
    pub(super) org_verifying_keys: HashMap<String, VerifyingKeyHandle>,
    pub(super) organizations: HashMap<String, OrganizationSummary>,
    pub(super) collections: HashMap<String, CollectionSummary>,
    pub(super) folders: HashMap<String, FolderItem>,
    pub(super) raw_ciphers: HashMap<String, RawCipherJson>,
    pub(super) items: HashMap<String, VaultItem>,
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

    /// Consumes staged read-only metadata and decrypted items while dropping all key material
    /// and raw ciphertext copies (used by [`crate::ReadOnlyVaultSession`]).
    #[allow(clippy::type_complexity)]
    pub(crate) fn into_readonly_parts(
        mut self,
    ) -> (
        HashMap<String, OrganizationSummary>,
        HashMap<String, CollectionSummary>,
        HashMap<String, FolderItem>,
        HashMap<String, VaultItem>,
    ) {
        let organizations = std::mem::take(&mut self.organizations);
        let collections = std::mem::take(&mut self.collections);
        let folders = std::mem::take(&mut self.folders);
        let items = std::mem::take(&mut self.items);
        (organizations, collections, folders, items)
    }
}

impl VaultCore {
    pub(super) fn persist_tokens(
        &self,
        account_id: &AccountId,
        access_token: &str,
        refresh_token: Option<&str>,
    ) -> Result<(), CoreError> {
        self.secrets
            .set_secret(account_id, SECRET_ACCESS_TOKEN, access_token.as_bytes())?;
        if let Some(rt) = refresh_token {
            self.secrets
                .set_secret(account_id, SECRET_REFRESH_TOKEN, rt.as_bytes())?;
        }
        Ok(())
    }

    pub(super) fn clear_account_secrets(&self, account_id: &AccountId, include_signing_keys: bool) {
        for key in [
            SECRET_ACCESS_TOKEN,
            SECRET_REFRESH_TOKEN,
            SECRET_BIOMETRIC_ENABLED,
            SECRET_BIOMETRIC_USER_KEY,
            SECRET_BIOMETRIC_WRAP_KEY,
        ] {
            if let Err(err) = self.secrets.delete_secret(account_id, key) {
                tracing::warn!(
                    account_id = %account_id.0,
                    key,
                    error = %err,
                    "failed to delete account secret from secret store"
                );
            }
        }
        if include_signing_keys {
            for key in [SECRET_SIGNING_KEY, SECRET_VERIFYING_KEY] {
                if let Err(err) = self.secrets.delete_secret(account_id, key) {
                    tracing::warn!(
                        account_id = %account_id.0,
                        key,
                        error = %err,
                        "failed to delete account signing key from secret store"
                    );
                }
            }
        }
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
}

/// Decrypts an encrypted blob and fails closed with [`CoreError::SignatureInvalid`] whenever a
/// detached signature is present and invalid.
pub(crate) fn decrypt_strict(
    crypto: &dyn CryptoEngine,
    blob: &EncryptedBlob,
    ctx: &DecryptContext<'_>,
) -> Result<DecryptedPayload, CoreError> {
    let dec = crypto.decrypt_auto(blob, ctx)?;
    if matches!(dec.signature, SignatureStatus::Invalid(_)) {
        return Err(CoreError::SignatureInvalid);
    }
    Ok(dec)
}

/// Decrypts the account's optional encrypted private key envelope under `user_key`, verifying
/// any detached signature strictly.
pub(crate) fn decrypt_private_key(
    crypto: &dyn CryptoEngine,
    user_key: &UserKey,
    verifying_key: Option<&VerifyingKeyHandle>,
    encrypted_private_key: Option<&str>,
) -> Result<Option<Zeroizing<Vec<u8>>>, CoreError> {
    let Some(enc_priv) = encrypted_private_key else {
        return Ok(None);
    };
    let dec = decrypt_strict(
        crypto,
        &EncryptedBlob(enc_priv.to_string()),
        &DecryptContext {
            container_key: ContainerKey::User(user_key),
            cipher_key: None,
            verifying_key,
            require_signature_if_present: false,
        },
    )?;
    Ok(Some(dec.plaintext))
}

pub(super) fn load_signing_key(
    secrets: &dyn SecretStore,
    account_id: &AccountId,
) -> Result<Option<SigningKeyHandle>, CoreError> {
    Ok(secrets
        .get_secret(account_id, SECRET_SIGNING_KEY)?
        .map(|mut bytes| SigningKeyHandle::new(std::mem::take(&mut *bytes))))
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

pub(super) fn load_verifying_key(
    secrets: &dyn SecretStore,
    account_id: &AccountId,
    user_decryption_options_json: Option<&str>,
) -> Result<Option<VerifyingKeyHandle>, CoreError> {
    if let Some(mut bytes) = secrets.get_secret(account_id, SECRET_VERIFYING_KEY)? {
        return Ok(Some(VerifyingKeyHandle::new(std::mem::take(&mut *bytes))));
    }
    load_verifying_key_from_options(user_decryption_options_json)
}

pub(super) fn base_url_from_api_url(api_url: &str) -> String {
    let trimmed = api_url.trim().trim_end_matches('/');
    if trimmed.eq_ignore_ascii_case("https://api.bitwarden.com") {
        "https://vault.bitwarden.com".to_string()
    } else if trimmed.eq_ignore_ascii_case("https://api.bitwarden.eu") {
        "https://vault.bitwarden.eu".to_string()
    } else {
        trimmed.strip_suffix("/api").unwrap_or(trimmed).to_string()
    }
}
