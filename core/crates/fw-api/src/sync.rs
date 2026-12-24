use crate::ciphers::{deserialize_null_default, RawCipherJson};
use crate::config::BitwardenApiClient;
use crate::error::ApiError;
use serde::{Deserialize, Serialize};

/// Full vault sync payload returned by `GET /api/sync`.
///
/// `profile`, `folders`, `collections`, and `organizations` remain raw JSON values so v2
/// `userDecryptionOptions`, key envelopes, and organization key metadata pass through intact.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SyncResponse {
    #[serde(alias = "Profile", default)]
    pub profile: serde_json::Value,
    #[serde(
        alias = "Ciphers",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub ciphers: Vec<RawCipherJson>,
    #[serde(
        alias = "Folders",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub folders: Vec<serde_json::Value>,
    #[serde(
        alias = "Collections",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub collections: Vec<serde_json::Value>,
    #[serde(
        alias = "Organizations",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub organizations: Vec<serde_json::Value>,
}

impl BitwardenApiClient {
    /// Downloads the full vault snapshot from `GET /api/sync`.
    pub async fn sync(&self, access_token: &str) -> Result<SyncResponse, ApiError> {
        let url = self.api_url_for(&["sync"])?;
        let req = self.http.get(url).bearer_auth(access_token);
        self.send_json(req).await
    }
}
