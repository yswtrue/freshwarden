use crate::config::BitwardenApiClient;
use crate::error::ApiError;
use serde::{Deserialize, Deserializer, Serialize};

pub(crate) fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Option::unwrap_or_default)
}

/// Lossless cipher wire representation that preserves all unknown and future server fields.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RawCipherJson {
    #[serde(alias = "Id", default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(
        rename = "organizationId",
        alias = "OrganizationId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub organization_id: Option<String>,
    #[serde(
        rename = "folderId",
        alias = "FolderId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub folder_id: Option<String>,
    #[serde(rename = "type", alias = "Type")]
    pub cipher_type: u8,
    #[serde(alias = "Name", default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(alias = "Key", default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(
        rename = "revisionDate",
        alias = "RevisionDate",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub revision_date: Option<String>,
    #[serde(
        rename = "deletedDate",
        alias = "DeletedDate",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub deleted_date: Option<String>,
    #[serde(
        alias = "Favorite",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub favorite: bool,
    #[serde(alias = "Reprompt", default, skip_serializing_if = "Option::is_none")]
    pub reprompt: Option<u8>,
    #[serde(
        rename = "collectionIds",
        alias = "CollectionIds",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    pub collection_ids: Vec<String>,
    /// Preserves all unmodeled fields (including v2 key envelopes, server signatures, etc.).
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

impl BitwardenApiClient {
    /// Creates a new personal cipher via `POST /api/ciphers`.
    pub async fn create_cipher(
        &self,
        access_token: &str,
        body: &RawCipherJson,
    ) -> Result<RawCipherJson, ApiError> {
        let url = self.api_url_for(&["ciphers"])?;
        let req = self.http.post(url).bearer_auth(access_token).json(body);
        self.send_json(req).await
    }

    /// Creates a new organization cipher with collection assignments via `POST /api/ciphers/create`.
    pub async fn create_org_cipher(
        &self,
        access_token: &str,
        cipher: &RawCipherJson,
        collection_ids: &[String],
    ) -> Result<RawCipherJson, ApiError> {
        let url = self.api_url_for(&["ciphers", "create"])?;
        let payload = serde_json::json!({
            "cipher": cipher,
            "collectionIds": collection_ids,
        });
        let req = self.http.post(url).bearer_auth(access_token).json(&payload);
        self.send_json(req).await
    }

    /// Updates an existing cipher via `PUT /api/ciphers/{id}`.
    ///
    /// HTTP `409` maps to [`ApiError::RevisionConflict`].
    pub async fn update_cipher(
        &self,
        access_token: &str,
        id: &str,
        body: &RawCipherJson,
    ) -> Result<RawCipherJson, ApiError> {
        let url = self.api_url_for(&["ciphers", id])?;
        let req = self.http.put(url).bearer_auth(access_token).json(body);
        self.send_json(req).await
    }

    /// Moves a cipher to trash via `PUT /api/ciphers/{id}/delete`.
    pub async fn soft_delete_cipher(&self, access_token: &str, id: &str) -> Result<(), ApiError> {
        let url = self.api_url_for(&["ciphers", id, "delete"])?;
        let req = self.http.put(url).bearer_auth(access_token);
        self.send_empty(req).await
    }

    /// Restores a trashed cipher via `PUT /api/ciphers/{id}/restore`.
    pub async fn restore_cipher(
        &self,
        access_token: &str,
        id: &str,
    ) -> Result<RawCipherJson, ApiError> {
        let url = self.api_url_for(&["ciphers", id, "restore"])?;
        let req = self.http.put(url).bearer_auth(access_token);
        self.send_json(req).await
    }

    /// Permanently deletes a cipher via `DELETE /api/ciphers/{id}`.
    pub async fn delete_cipher_permanent(
        &self,
        access_token: &str,
        id: &str,
    ) -> Result<(), ApiError> {
        let url = self.api_url_for(&["ciphers", id])?;
        let req = self.http.delete(url).bearer_auth(access_token);
        self.send_empty(req).await
    }
}
