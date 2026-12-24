//! `AccountId`-partitioned WAL SQLite mirror and `SecretStore` trait for FreshWarden.

mod db;
mod error;
mod migrations;
mod models;
mod secret_store;

pub use db::VaultStore;
pub use error::StorageError;
pub use models::{AccountId, StoredAccountProfile, SyncSnapshot};
pub use secret_store::{InMemorySecretStore, OsSecretStore, SecretStore};
