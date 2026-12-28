use fw_crypto::{
    generate_xaes256_gcm_key, ContainerKey, CryptoError, DecryptContext, EncryptContext,
    EncryptedBlob, EncryptionProfile, UserKey,
};
use fw_storage::AccountId;
use serde_json::Value;
use zeroize::Zeroizing;

use super::state::{
    decrypt_strict, SECRET_BIOMETRIC_ENABLED, SECRET_BIOMETRIC_USER_KEY, SECRET_BIOMETRIC_WRAP_KEY,
};
use super::sync::{
    finalize_user_profile, parse_profile_hint, promote_profile_hint,
    validate_outer_envelope_profile,
};
use super::VaultCore;
use crate::error::CoreError;
use crate::models::BiometricStatus;

impl VaultCore {
    /// Unlocks with biometrics and attempts to restore an online session using stored tokens.
    pub async fn unlock_with_biometrics_and_reconnect(
        &mut self,
        account_id: &AccountId,
    ) -> Result<(), CoreError> {
        self.unlock_with_biometrics(account_id)?;
        let _ = self.try_reconnect_online().await;
        Ok(())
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

        let mut profile_row = self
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
        let dec = decrypt_strict(
            self.crypto.as_ref(),
            &EncryptedBlob(blob_str.to_string()),
            &DecryptContext {
                container_key: ContainerKey::User(&wrap_key),
                cipher_key: None,
                verifying_key: None,
                require_signature_if_present: false,
            },
        )?;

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
        let prev_hint = profile_row.encryption_profile_hint.clone();
        promote_profile_hint(&mut profile_row, &session.user_profile);
        if profile_row.encryption_profile_hint != prev_hint {
            self.store.upsert_account_profile(&profile_row)?;
        }
        self.session = Some(session);
        self.last_account_id = Some(account_id.clone());
        self.lock_policy.touch(self.clock.as_ref());
        Ok(())
    }
}
