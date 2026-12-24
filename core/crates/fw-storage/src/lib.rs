//! `AccountId`-partitioned WAL SQLite mirror and `SecretStore` trait for FreshWarden.

mod db;
mod error;
mod migrations;
mod models;
mod secret_store;

pub use db::VaultStore;
pub use error::StorageError;
pub use models::{AccountId, StoredAccountProfile, SyncSnapshot};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use secret_store::OsSecretStore;
pub use secret_store::{CallbackSecretStore, InMemorySecretStore, SecretStore};
