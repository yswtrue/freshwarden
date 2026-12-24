/// Stable per-account partition key isolating stored vault data and secrets.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountId(pub String);

/// Non-secret account metadata and encrypted key envelopes persisted locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAccountProfile {
    pub account_id: AccountId,
    pub server_url: String,
    pub identity_url: String,
    pub email: String,
    pub kdf_json: String,
    pub encrypted_profile_key: String,
    pub encrypted_private_key: Option<String>,
    pub user_decryption_options_json: Option<String>,
    pub account_revision: Option<String>,
    pub encryption_profile_hint: String,
    pub last_sync_utc: Option<i64>,
}

/// Atomic full-sync mirror snapshot for a single account.
///
/// All item payloads are raw ciphertext JSON strings as received from the server
/// or encrypted locally; plaintext secrets must never appear here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncSnapshot {
    pub profile: StoredAccountProfile,
    pub ciphers: Vec<(String, String)>,
    pub folders: Vec<(String, String)>,
    pub collections: Vec<(String, String)>,
    pub organizations: Vec<(String, String)>,
}
