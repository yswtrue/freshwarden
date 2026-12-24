use crate::error::StorageError;
use crate::models::AccountId;
use std::collections::HashMap;
use std::sync::RwLock;
use zeroize::Zeroizing;

/// `AccountId`-scoped secret storage abstraction (e.g., OS keychain or ephemeral memory).
pub trait SecretStore: Send + Sync {
    fn set_secret(
        &self,
        account_id: &AccountId,
        key: &str,
        value: &[u8],
    ) -> Result<(), StorageError>;

    fn get_secret(
        &self,
        account_id: &AccountId,
        key: &str,
    ) -> Result<Option<Vec<u8>>, StorageError>;

    fn delete_secret(&self, account_id: &AccountId, key: &str) -> Result<(), StorageError>;
}

type SecretMap = HashMap<(AccountId, String), Zeroizing<Vec<u8>>>;

/// Process-local in-memory secret store with zeroization on overwrite, deletion, and drop.
#[derive(Debug, Default)]
pub struct InMemorySecretStore {
    entries: RwLock<SecretMap>,
}

impl InMemorySecretStore {
    /// Creates an empty in-memory secret store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for InMemorySecretStore {
    fn set_secret(
        &self,
        account_id: &AccountId,
        key: &str,
        value: &[u8],
    ) -> Result<(), StorageError> {
        let mut guard = self.entries.write().map_err(|_| {
            StorageError::SecretStore("in-memory secret store lock poisoned".into())
        })?;
        guard.insert(
            (account_id.clone(), key.to_string()),
            Zeroizing::new(value.to_vec()),
        );
        Ok(())
    }

    fn get_secret(
        &self,
        account_id: &AccountId,
        key: &str,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let guard = self.entries.read().map_err(|_| {
            StorageError::SecretStore("in-memory secret store lock poisoned".into())
        })?;
        Ok(guard
            .get(&(account_id.clone(), key.to_string()))
            .map(|v| v.as_slice().to_vec()))
    }

    fn delete_secret(&self, account_id: &AccountId, key: &str) -> Result<(), StorageError> {
        let mut guard = self.entries.write().map_err(|_| {
            StorageError::SecretStore("in-memory secret store lock poisoned".into())
        })?;
        guard.remove(&(account_id.clone(), key.to_string()));
        Ok(())
    }
}

/// Desktop OS keychain adapter backed by `keyring`.
///
/// When no OS keychain backend is available (such as headless CI or containers without
/// a Secret Service daemon), operations return `StorageError::SecretStore` clearly.
#[derive(Debug, Clone)]
pub struct OsSecretStore {
    service: String,
}

impl OsSecretStore {
    /// Creates an OS keychain adapter scoped under the given service name.
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    fn entry_for(&self, account_id: &AccountId, key: &str) -> Result<keyring::Entry, StorageError> {
        let scoped_user = scoped_keychain_user(account_id, key);
        keyring::Entry::new(&self.service, &scoped_user)
            .map_err(|err| StorageError::SecretStore(format!("OS keychain unavailable: {err}")))
    }
}

impl Default for OsSecretStore {
    fn default() -> Self {
        Self::new("freshwarden")
    }
}

impl SecretStore for OsSecretStore {
    fn set_secret(
        &self,
        account_id: &AccountId,
        key: &str,
        value: &[u8],
    ) -> Result<(), StorageError> {
        let entry = self.entry_for(account_id, key)?;
        entry.set_secret(value).map_err(map_keyring_error)
    }

    fn get_secret(
        &self,
        account_id: &AccountId,
        key: &str,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let entry = self.entry_for(account_id, key)?;
        match entry.get_secret() {
            Ok(bytes) => Ok(Some(bytes)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(map_keyring_error(err)),
        }
    }

    fn delete_secret(&self, account_id: &AccountId, key: &str) -> Result<(), StorageError> {
        let entry = self.entry_for(account_id, key)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(map_keyring_error(err)),
        }
    }
}

fn scoped_keychain_user(account_id: &AccountId, key: &str) -> String {
    format!("{}:{}:{}", account_id.0.len(), account_id.0, key)
}

fn map_keyring_error(err: keyring::Error) -> StorageError {
    StorageError::SecretStore(format!("OS keychain error: {err}"))
}
