use crate::ciphers::RawCipherJson;
use crate::config::BitwardenApiClient;
use crate::error::{map_reqwest_error, map_status_error, sanitize_error_body, ApiError};
use bytes::Bytes;
use reqwest::multipart::{Form, Part};
use serde::Deserialize;
use serde_json::json;

const FILE_UPLOAD_DIRECT: u8 = 0;
const FILE_UPLOAD_AZURE_BLOB: u8 = 1;

#[derive(Debug, Deserialize)]
struct AttachmentUploadResponse {
    #[serde(alias = "Url")]
    url: String,
    #[serde(rename = "fileUploadType", alias = "FileUploadType", default)]
    file_upload_type: u8,
    #[serde(rename = "cipherResponse", alias = "CipherResponse", default)]
    cipher_response: Option<RawCipherJson>,
}

#[derive(Debug, Deserialize)]
struct AttachmentDownloadMetadata {
    #[serde(alias = "Url")]
    url: String,
}

impl BitwardenApiClient {
    /// Uploads an encrypted attachment using Bitwarden's v2 attachment upload protocol.
    ///
    /// Supports both direct multipart uploads (Vaultwarden / self-hosted, `fileUploadType = 0`)
    /// and presigned Azure Blob uploads (official cloud, `fileUploadType = 1`).
    pub async fn upload_attachment(
        &self,
        access_token: &str,
        cipher_id: &str,
        file_name_enc: &str,
        key_enc: &str,
        encrypted_bytes: impl Into<Bytes>,
    ) -> Result<RawCipherJson, ApiError> {
        let encrypted_bytes: Bytes = encrypted_bytes.into();
        let file_size = encrypted_bytes.len();
        let init_url = self.api_url_for(&["ciphers", cipher_id, "attachment", "v2"])?;
        let init_body = json!({
            "fileName": file_name_enc,
            "key": key_enc,
            "fileSize": file_size,
        });

        let init: AttachmentUploadResponse = self
            .send_json(
                self.http
                    .post(init_url)
                    .bearer_auth(access_token)
                    .json(&init_body),
            )
            .await?;

        let target_url = self.resolve_api_relative(&init.url)?;

        match init.file_upload_type {
            FILE_UPLOAD_DIRECT => {
                let part = Part::stream_with_length(encrypted_bytes, file_size as u64)
                    .file_name(file_name_enc.to_string());
                let form = Form::new().part("data", part);
                let same_origin = self.is_same_origin_as_api(&target_url);
                if same_origin {
                    let req = self
                        .http
                        .post(target_url)
                        .bearer_auth(access_token)
                        .multipart(form);
                    self.send_empty(req).await?;
                } else {
                    let req = self.external_http.post(target_url).multipart(form);
                    self.send_empty_external(req).await?;
                }
            }
            FILE_UPLOAD_AZURE_BLOB => {
                // Never forward the vault bearer token to presigned cloud storage URLs.
                let req = self
                    .external_http
                    .put(target_url)
                    .header("x-ms-blob-type", "BlockBlob")
                    .body(encrypted_bytes);
                self.send_empty_external(req).await?;
            }
            other => {
                return Err(ApiError::Decode(format!(
                    "unsupported attachment fileUploadType: {other}"
                )));
            }
        }

        if let Some(cipher) = init.cipher_response {
            return Ok(cipher);
        }

        let cipher_url = self.api_url_for(&["ciphers", cipher_id])?;
        self.send_json(self.http.get(cipher_url).bearer_auth(access_token))
            .await
    }

    /// Downloads encrypted attachment bytes without leaking bearer tokens to external storage URLs.
    pub async fn download_attachment(
        &self,
        access_token: &str,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<Vec<u8>, ApiError> {
        let meta_url = self.api_url_for(&["ciphers", cipher_id, "attachment", attachment_id])?;
        let meta: AttachmentDownloadMetadata = self
            .send_json(self.http.get(meta_url).bearer_auth(access_token))
            .await?;

        let download_url = self.resolve_api_relative(&meta.url)?;
        let same_origin = self.is_same_origin_as_api(&download_url);
        let req = if same_origin {
            self.http.get(download_url).bearer_auth(access_token)
        } else {
            self.external_http.get(download_url)
        };

        let resp = req.send().await.map_err(map_reqwest_error)?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            if !same_origin && status.as_u16() == 401 {
                return Err(ApiError::HttpStatus(401, sanitize_error_body(&body)));
            }
            return Err(map_status_error(status.as_u16(), &body));
        }

        resp.bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(map_reqwest_error)
    }
}
