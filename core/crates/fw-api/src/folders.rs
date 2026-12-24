use crate::config::BitwardenApiClient;
use crate::error::ApiError;
use serde_json::json;

impl BitwardenApiClient {
    /// Creates an encrypted folder via `POST /api/folders`.
    pub async fn create_folder(
        &self,
        access_token: &str,
        name_enc: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let url = self.api_url_for(&["folders"])?;
        let req = self
            .http
            .post(url)
            .bearer_auth(access_token)
            .json(&json!({ "name": name_enc }));
        self.send_json(req).await
    }

    /// Renames an encrypted folder via `PUT /api/folders/{id}`.
    pub async fn update_folder(
        &self,
        access_token: &str,
        id: &str,
        name_enc: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let url = self.api_url_for(&["folders", id])?;
        let req = self
            .http
            .put(url)
            .bearer_auth(access_token)
            .json(&json!({ "name": name_enc }));
        self.send_json(req).await
    }

    /// Deletes a folder via `DELETE /api/folders/{id}`.
    pub async fn delete_folder(&self, access_token: &str, id: &str) -> Result<(), ApiError> {
        let url = self.api_url_for(&["folders", id])?;
        let req = self.http.delete(url).bearer_auth(access_token);
        self.send_empty(req).await
    }
}
