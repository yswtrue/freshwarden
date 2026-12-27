//! `AccountId`-partitioned WAL SQLite mirror and `SecretStore` trait for FreshWarden.

mod atomic_file;
mod db;
mod error;
mod migrations;
mod models;
mod secret_store;

pub use atomic_file::write_atomic_0600;
pub use db::VaultStore;
pub use error::StorageError;
pub use models::{AccountId, StoredAccountProfile, SyncSnapshot};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use secret_store::OsSecretStore;
pub use secret_store::{CallbackSecretStore, InMemorySecretStore, SecretStore};
