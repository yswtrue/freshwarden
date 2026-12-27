use fw_crypto::{
    detect_profile, ContainerKey, CryptoEngine, CryptoError, DecryptContext, EncryptContext,
    EncryptedBlob, EncryptionProfile, UserKey, VerifyingKeyHandle,
};
use fw_storage::AccountId;
use serde_json::Value;

use super::guards::require_online_ref;
use crate::error::CoreError;
use crate::models::{CollectionSummary, FolderItem, OrganizationSummary};
use crate::session::{api_call_with_refresh, decrypt_strict, VaultCore};

impl VaultCore {
    fn commit_saved_folder(
        &mut self,
        account_id: &AccountId,
        saved: Value,
    ) -> Result<FolderItem, CoreError> {
        let folder = {
            let session = self.session.as_ref().ok_or(CoreError::Locked)?;
            decrypt_folder_value(
                self.crypto.as_ref(),
                &session.user_key,
                session.verifying_key.as_ref(),
                &saved,
            )?
        };
        self.store
            .upsert_raw_folder(account_id, &folder.id, &saved.to_string())?;
        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        session.folders.insert(folder.id.clone(), folder.clone());
        self.lock_policy.touch(self.clock.as_ref());
        Ok(folder)
    }

    /// Lists decrypted folders in the unlocked session.
    pub fn list_folders(&self) -> Result<Vec<FolderItem>, CoreError> {
        let session = self.require_unlocked()?;
        let mut folders: Vec<FolderItem> = session.folders.values().cloned().collect();
        folders.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(folders)
    }

    /// Lists organization collections synced into the unlocked session.
    pub fn list_collections(&self) -> Result<Vec<CollectionSummary>, CoreError> {
        let session = self.require_unlocked()?;
        let mut cols: Vec<CollectionSummary> = session.collections.values().cloned().collect();
        cols.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(cols)
    }

    /// Lists organizations synced into the unlocked session.
    pub fn list_organizations(&self) -> Result<Vec<OrganizationSummary>, CoreError> {
        let session = self.require_unlocked()?;
        let mut orgs: Vec<OrganizationSummary> = session.organizations.values().cloned().collect();
        orgs.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(orgs)
    }

    /// Encrypts and creates a folder on the server and persists it in SQLite.
    pub async fn create_folder(&mut self, name: &str) -> Result<FolderItem, CoreError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidInput(
                "folder name cannot be empty".into(),
            ));
        }
        let (account_id, name_enc) = {
            if self.check_idle_timeout() {
                return Err(CoreError::Locked);
            }
            let session = require_online_ref(self.session.as_ref())?;
            if let EncryptionProfile::Unknown(tag) = &session.user_profile {
                return Err(CoreError::Crypto(
                    CryptoError::UnsupportedEncryptionVersion(tag.clone()),
                ));
            }
            let ctx = EncryptContext {
                container_profile: session.user_profile.clone(),
                container_key: ContainerKey::User(&session.user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            };
            let name_enc = self
                .crypto
                .encrypt_for_container(trimmed.as_bytes(), &ctx)?
                .0;
            (session.account_id.clone(), name_enc)
        };

        let saved = api_call_with_refresh!(self, |token| self.api.create_folder(token, &name_enc))?;
        self.commit_saved_folder(&account_id, saved)
    }

    /// Encrypts and renames an existing folder on the server and updates SQLite.
    pub async fn update_folder(&mut self, id: &str, name: &str) -> Result<FolderItem, CoreError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidInput(
                "folder name cannot be empty".into(),
            ));
        }
        let (account_id, name_enc) = {
            if self.check_idle_timeout() {
                return Err(CoreError::Locked);
            }
            let session = require_online_ref(self.session.as_ref())?;
            if !session.folders.contains_key(id) {
                return Err(CoreError::NotFound);
            }
            if let EncryptionProfile::Unknown(tag) = &session.user_profile {
                return Err(CoreError::Crypto(
                    CryptoError::UnsupportedEncryptionVersion(tag.clone()),
                ));
            }
            let ctx = EncryptContext {
                container_profile: session.user_profile.clone(),
                container_key: ContainerKey::User(&session.user_key),
                existing_item_profile: Some(session.user_profile.clone()),
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            };
            let name_enc = self
                .crypto
                .encrypt_for_container(trimmed.as_bytes(), &ctx)?
                .0;
            (session.account_id.clone(), name_enc)
        };

        let saved =
            api_call_with_refresh!(self, |token| self.api.update_folder(token, id, &name_enc))?;
        self.commit_saved_folder(&account_id, saved)
    }

    /// Deletes a folder on the server, atomically removes it and clears affected cipher
    /// `folder_id` fields in a single `IMMEDIATE` SQLite transaction, then updates in-memory state.
    pub async fn delete_folder(&mut self, id: &str) -> Result<(), CoreError> {
        let account_id = {
            if self.check_idle_timeout() {
                return Err(CoreError::Locked);
            }
            let session = require_online_ref(self.session.as_ref())?;
            if !session.folders.contains_key(id) {
                return Err(CoreError::NotFound);
            }
            session.account_id.clone()
        };

        api_call_with_refresh!(self, |token| self.api.delete_folder(token, id))?;

        // Prepare serialized updates from a read-only view before mutating in-memory session state.
        let updated_raws: Vec<(String, String)> = {
            let session = self.session.as_ref().ok_or(CoreError::Locked)?;
            let mut updates = Vec::new();
            for (cipher_id, raw) in &session.raw_ciphers {
                if raw.folder_id.as_deref() == Some(id) {
                    let mut cloned = raw.clone();
                    cloned.folder_id = None;
                    let raw_json = serde_json::to_string(&cloned).map_err(|err| {
                        CoreError::InvalidInput(format!("failed to serialize cipher: {err}"))
                    })?;
                    updates.push((cipher_id.clone(), raw_json));
                }
            }
            updates
        };

        self.store
            .delete_raw_folder_and_update_ciphers(&account_id, id, &updated_raws)?;

        let session = self.session.as_mut().ok_or(CoreError::Locked)?;
        session.folders.remove(id);
        for (cipher_id, _) in &updated_raws {
            if let Some(raw) = session.raw_ciphers.get_mut(cipher_id) {
                raw.folder_id = None;
            }
        }
        for item in session.items.values_mut() {
            if item.folder_id.as_deref() == Some(id) {
                item.folder_id = None;
            }
        }
        self.lock_policy.touch(self.clock.as_ref());
        Ok(())
    }
}

pub(crate) fn decrypt_folder_value(
    crypto: &dyn CryptoEngine,
    user_key: &UserKey,
    verifying_key: Option<&VerifyingKeyHandle>,
    val: &Value,
) -> Result<FolderItem, CoreError> {
    let obj = val
        .as_object()
        .ok_or_else(|| CoreError::InvalidInput("folder JSON must be an object".into()))?;
    let id = obj
        .get("id")
        .or_else(|| obj.get("Id"))
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::InvalidInput("folder missing id".into()))?
        .to_string();
    let enc_name = obj
        .get("name")
        .or_else(|| obj.get("Name"))
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::InvalidInput("folder missing name".into()))?;
    let profile = detect_profile(enc_name);
    if let EncryptionProfile::Unknown(tag) = profile {
        return Err(CoreError::Crypto(
            CryptoError::UnsupportedEncryptionVersion(tag),
        ));
    }
    let dec = decrypt_strict(
        crypto,
        &EncryptedBlob(enc_name.to_string()),
        &DecryptContext {
            container_key: ContainerKey::User(user_key),
            cipher_key: None,
            verifying_key,
            require_signature_if_present: false,
        },
    )?;
    let name = String::from_utf8(dec.plaintext.to_vec())
        .map_err(|_| CoreError::InvalidInput("folder name is not valid UTF-8".into()))?;
    let revision_date = obj
        .get("revisionDate")
        .or_else(|| obj.get("RevisionDate"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    Ok(FolderItem {
        id,
        name,
        revision_date,
    })
}
