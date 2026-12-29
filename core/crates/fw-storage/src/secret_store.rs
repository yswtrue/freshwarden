use crate::error::StorageError;
use crate::models::AccountId;
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};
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
    ) -> Result<Option<Zeroizing<Vec<u8>>>, StorageError>;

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
    ) -> Result<Option<Zeroizing<Vec<u8>>>, StorageError> {
        let guard = self.entries.read().map_err(|_| {
            StorageError::SecretStore("in-memory secret store lock poisoned".into())
        })?;
        Ok(guard
            .get(&(account_id.clone(), key.to_string()))
            .map(|v| Zeroizing::new(v.as_slice().to_vec())))
    }

    fn delete_secret(&self, account_id: &AccountId, key: &str) -> Result<(), StorageError> {
        let mut guard = self.entries.write().map_err(|_| {
            StorageError::SecretStore("in-memory secret store lock poisoned".into())
        })?;
        guard.remove(&(account_id.clone(), key.to_string()));
        Ok(())
    }
}

/// Host callback type for retrieving a secret scoped by [`AccountId`] and key.
pub type SecretGetFn =
    Arc<dyn Fn(&AccountId, &str) -> Result<Option<Vec<u8>>, StorageError> + Send + Sync>;

/// Host callback type for storing a secret scoped by [`AccountId`] and key.
pub type SecretSetFn =
    Arc<dyn Fn(&AccountId, &str, &[u8]) -> Result<(), StorageError> + Send + Sync>;

/// Host callback type for deleting a secret scoped by [`AccountId`] and key.
pub type SecretDeleteFn = Arc<dyn Fn(&AccountId, &str) -> Result<(), StorageError> + Send + Sync>;

/// Mobile/host [`SecretStore`] backed by `Send + Sync` callbacks (e.g., Android Keystore
/// or iOS Keychain bridges).
///
/// Wraps returned secret buffers in [`Zeroizing`] inside [`Self::get_secret`] without
/// copying the backing allocation.
#[derive(Clone)]
pub struct CallbackSecretStore {
    get: SecretGetFn,
    set: SecretSetFn,
    delete: SecretDeleteFn,
}

impl fmt::Debug for CallbackSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallbackSecretStore")
            .field("get", &"<callback>")
            .field("set", &"<callback>")
            .field("delete", &"<callback>")
            .finish()
    }
}

impl CallbackSecretStore {
    /// Creates a callback-backed secret store delegating `get`, `set`, and `delete` to the host.
    pub fn new<G, S, D>(get: G, set: S, delete: D) -> Self
    where
        G: Fn(&AccountId, &str) -> Result<Option<Vec<u8>>, StorageError> + Send + Sync + 'static,
        S: Fn(&AccountId, &str, &[u8]) -> Result<(), StorageError> + Send + Sync + 'static,
        D: Fn(&AccountId, &str) -> Result<(), StorageError> + Send + Sync + 'static,
    {
        Self {
            get: Arc::new(get),
            set: Arc::new(set),
            delete: Arc::new(delete),
        }
    }
}

impl SecretStore for CallbackSecretStore {
    fn set_secret(
        &self,
        account_id: &AccountId,
        key: &str,
        value: &[u8],
    ) -> Result<(), StorageError> {
        (self.set)(account_id, key, value)
    }

    fn get_secret(
        &self,
        account_id: &AccountId,
        key: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, StorageError> {
        (self.get)(account_id, key).map(|opt| opt.map(Zeroizing::new))
    }

    fn delete_secret(&self, account_id: &AccountId, key: &str) -> Result<(), StorageError> {
        (self.delete)(account_id, key)
    }
}

/// Desktop OS keychain adapter backed by `keyring`.
///
/// When no OS keychain backend is available (such as headless CI or containers without
/// a Secret Service daemon), operations return `StorageError::SecretStore` clearly.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(Debug, Clone)]
pub struct OsSecretStore {
    service: String,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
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

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl Default for OsSecretStore {
    fn default() -> Self {
        Self::new("freshwarden")
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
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
    ) -> Result<Option<Zeroizing<Vec<u8>>>, StorageError> {
        let entry = self.entry_for(account_id, key)?;
        match entry.get_secret() {
            Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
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

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn scoped_keychain_user(account_id: &AccountId, key: &str) -> String {
    format!("{}:{}:{}", account_id.0.len(), account_id.0, key)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn map_keyring_error(err: keyring::Error) -> StorageError {
    StorageError::SecretStore(format!("OS keychain error: {err}"))
}
