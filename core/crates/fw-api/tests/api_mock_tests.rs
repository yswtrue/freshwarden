use fw_api::{
    ApiError, BitwardenApiClient, ChangeMasterPasswordRequest, NotificationStream, RawCipherJson,
    ServerEndpoints, TwoFactorProvider, TwoFactorSubmission,
};
use serde_json::json;
use wiremock::matchers::{
    body_json, body_string_contains, header, header_exists, method, path, query_param,
};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn make_client(base_url: &str) -> BitwardenApiClient {
    let endpoints =
        ServerEndpoints::self_hosted(base_url, None).expect("self_hosted endpoints should build");
    BitwardenApiClient::new(
        endpoints,
        "device-id-001".to_string(),
        "FreshWarden Test".to_string(),
    )
    .expect("client should build")
}

#[tokio::test]
async fn test_prelogin_and_password_login_success() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .and(body_string_contains("alice@example.com"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 1,
            "kdfIterations": 3,
            "kdfMemory": 64,
            "kdfParallelism": 4
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("grant_type=password"))
        .and(body_string_contains("username=alice%40example.com"))
        .and(body_string_contains("password=hashed-master-pw"))
        .and(body_string_contains("deviceIdentifier=device-id-001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "access-abc",
            "refresh_token": "refresh-xyz",
            "expires_in": 3600,
            "token_type": "Bearer",
            "Key": "2.user-key-enc",
            "PrivateKey": "2.private-key-enc",
            "Kdf": 1,
            "KdfIterations": 3,
            "KdfMemory": 64,
            "KdfParallelism": 4,
            "UserDecryptionOptions": {
                "hasMasterPassword": true,
                "keyConnectorOption": null
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = make_client(&server.uri());
    let prelogin = client
        .prelogin("alice@example.com")
        .await
        .expect("prelogin should succeed");
    assert_eq!(prelogin.kdf, 1);
    assert_eq!(prelogin.kdf_iterations, 3);
    assert_eq!(prelogin.kdf_memory, Some(64));
    assert_eq!(prelogin.kdf_parallelism, Some(4));

    let tokens = client
        .login_password("alice@example.com", "hashed-master-pw", None, None)
        .await
        .expect("password login should succeed");
    assert_eq!(tokens.access_token, "access-abc");
    assert_eq!(tokens.refresh_token.as_deref(), Some("refresh-xyz"));
    assert_eq!(tokens.expires_in_secs, 3600);
    assert_eq!(tokens.encrypted_key.as_deref(), Some("2.user-key-enc"));
    assert_eq!(tokens.private_key.as_deref(), Some("2.private-key-enc"));

    let kdf_val: serde_json::Value =
        serde_json::from_str(tokens.kdf_json.as_deref().expect("kdf_json should exist"))
            .expect("kdf_json must be valid JSON");
    assert_eq!(kdf_val["Kdf"], json!(1));
    assert_eq!(kdf_val["KdfMemory"], json!(64));
    assert_eq!(
        kdf_val["UserDecryptionOptions"]["hasMasterPassword"],
        json!(true)
    );
}

#[tokio::test]
async fn test_login_new_device_otp_required_and_retry() {
    let server = MockServer::start().await;

    // Mount the more specific OTP retry mock first because wiremock evaluates mocks FIFO.
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("grant_type=password"))
        .and(body_string_contains("newDeviceOtp=842913"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "access-after-otp",
            "refresh_token": "refresh-after-otp",
            "expires_in": 7200,
            "Key": "2.enc-key"
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("grant_type=password"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "new device verification required",
            "ErrorModel": {
                "Message": "New device verification required",
                "Object": "error"
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = make_client(&server.uri());

    let err = client
        .login_password("bob@example.com", "pw-hash", None, None)
        .await
        .expect_err("first attempt without OTP must fail");
    assert_eq!(err, ApiError::NewDeviceVerificationRequired);

    let tokens = client
        .login_password("bob@example.com", "pw-hash", None, Some("842913"))
        .await
        .expect("retry with OTP must succeed");
    assert_eq!(tokens.access_token, "access-after-otp");
    assert_eq!(tokens.expires_in_secs, 7200);
}

#[tokio::test]
async fn test_login_api_key_and_2fa_challenge() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("grant_type=client_credentials"))
        .and(body_string_contains("client_id=user.client-01"))
        .and(body_string_contains("client_secret=super-secret"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "api-key-access",
            "expires_in": 3600,
            "Key": "2.api-key-user-key",
            "PrivateKey": "2.api-key-priv"
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Mount specific 2FA retry mock before the general password mock (FIFO matching).
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("grant_type=password"))
        .and(body_string_contains("twoFactorProvider=0"))
        .and(body_string_contains("twoFactorToken=123456"))
        .and(body_string_contains("twoFactorRemember=1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "access-after-2fa",
            "expires_in": 3600
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("grant_type=password"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "Two factor required.",
            "TwoFactorProviders": ["0", "7"],
            "TwoFactorProviders2": {
                "0": null,
                "7": { "allow": [] }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = make_client(&server.uri());

    let api_tokens = client
        .login_api_key("user.client-01", "super-secret")
        .await
        .expect("API key login should succeed");
    assert_eq!(api_tokens.access_token, "api-key-access");
    assert_eq!(api_tokens.refresh_token, None);

    let err = client
        .login_password("carol@example.com", "pw-hash", None, None)
        .await
        .expect_err("login without 2FA must return TwoFactorRequired");
    assert_eq!(
        err,
        ApiError::TwoFactorRequired(vec![
            TwoFactorProvider::Authenticator,
            TwoFactorProvider::WebAuthn,
        ])
    );

    let tokens = client
        .login_password(
            "carol@example.com",
            "pw-hash",
            Some(TwoFactorSubmission {
                provider: TwoFactorProvider::Authenticator,
                token: "123456".to_string(),
                remember: true,
            }),
            None,
        )
        .await
        .expect("2FA retry should succeed");
    assert_eq!(tokens.access_token, "access-after-2fa");
}

#[tokio::test]
async fn test_update_cipher_409_maps_to_revision_conflict() {
    let server = MockServer::start().await;

    Mock::given(method("PUT"))
        .and(path("/api/ciphers/cipher-42"))
        .and(header("authorization", "Bearer tok-123"))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "message": "Revision date mismatch"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = make_client(&server.uri());
    let cipher = RawCipherJson {
        id: Some("cipher-42".to_string()),
        cipher_type: 1,
        name: Some("2.enc-name".to_string()),
        revision_date: Some("2026-12-24T00:00:00Z".to_string()),
        ..Default::default()
    };

    let err = client
        .update_cipher("tok-123", "cipher-42", &cipher)
        .await
        .expect_err("409 must map to RevisionConflict");
    assert_eq!(err, ApiError::RevisionConflict);
}

#[test]
fn test_raw_cipher_json_preserves_extra_fields() {
    let input = json!({
        "id": "c-1",
        "organizationId": null,
        "folderId": "f-1",
        "type": 1,
        "name": "2.cipher-name",
        "key": "2.cipher-key",
        "revisionDate": "2026-12-24T05:00:00Z",
        "deletedDate": null,
        "favorite": true,
        "reprompt": 0,
        "collectionIds": ["col-1"],
        "signature": "cose-signature-value",
        "futureCustomField": {
            "nested": [1, 2]
        }
    });

    let parsed: RawCipherJson =
        serde_json::from_value(input.clone()).expect("RawCipherJson should deserialize");
    assert_eq!(parsed.id.as_deref(), Some("c-1"));
    assert_eq!(parsed.folder_id.as_deref(), Some("f-1"));
    assert_eq!(parsed.cipher_type, 1);
    assert!(parsed.favorite);
    assert_eq!(parsed.collection_ids, vec!["col-1"]);
    assert_eq!(
        parsed.extra.get("futureCustomField"),
        Some(&json!({ "nested": [1, 2] }))
    );
    assert_eq!(
        parsed.extra.get("signature"),
        Some(&json!("cose-signature-value"))
    );

    let serialized = serde_json::to_value(&parsed).expect("RawCipherJson should serialize");
    assert_eq!(serialized["futureCustomField"], json!({ "nested": [1, 2] }));
    assert_eq!(serialized["signature"], json!("cose-signature-value"));
    assert_eq!(serialized["type"], json!(1));
    assert_eq!(serialized["folderId"], json!("f-1"));
    assert_eq!(serialized["collectionIds"], json!(["col-1"]));
}

#[tokio::test]
async fn test_realtime_falls_back_to_polling_when_ws_unavailable() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/notifications/hub/negotiate"))
        .and(query_param("negotiateVersion", "1"))
        .and(header("authorization", "Bearer tok-live"))
        .respond_with(ResponseTemplate::new(502).set_body_string("Bad Gateway"))
        .expect(1)
        .mount(&server)
        .await;

    let client = make_client(&server.uri());
    let stream = client
        .subscribe_notifications("tok-live")
        .await
        .expect("unavailable WS must fall back instead of hard failing");

    assert!(
        matches!(stream, NotificationStream::PollingFallback { .. }),
        "expected PollingFallback, got {stream:?}"
    );
}

#[tokio::test]
async fn test_http_401_and_403_error_mapping() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer expired"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("DELETE"))
        .and(path("/api/ciphers/c-forbidden"))
        .and(header("authorization", "Bearer limited"))
        .respond_with(ResponseTemplate::new(403))
        .expect(1)
        .mount(&server)
        .await;

    let client = make_client(&server.uri());

    assert_eq!(client.sync("expired").await, Err(ApiError::Unauthorized));
    assert_eq!(
        client
            .delete_cipher_permanent("limited", "c-forbidden")
            .await,
        Err(ApiError::Forbidden)
    );
}

#[tokio::test]
async fn test_cipher_crud_folder_crud_and_sync_passthrough() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer tok"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": "u-1",
                "userDecryptionOptions": { "envelope": { "v": 2 } }
            },
            "ciphers": [{
                "id": "c-1",
                "type": 1,
                "name": "2.n",
                "collectionIds": null,
                "unknownCipherField": "keep-me"
            }],
            "folders": [{ "id": "f-1", "name": "2.f", "folderExtra": true }],
            "collections": [{ "id": "col-1", "name": "2.c", "colExtra": 9 }],
            "organizations": [{ "id": "org-1", "key": "org-key-v2", "orgExtra": "ok" }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "c-new",
            "type": 1,
            "name": "2.created"
        })))
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/api/ciphers/c-new/delete"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/api/ciphers/c-new/restore"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "c-new",
            "type": 1,
            "name": "2.created",
            "deletedDate": null
        })))
        .mount(&server)
        .await;

    Mock::given(method("DELETE"))
        .and(path("/api/ciphers/c-new"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/folders"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "f-new",
            "name": "2.folder"
        })))
        .mount(&server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/api/folders/f-new"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "f-new",
            "name": "2.folder-updated"
        })))
        .mount(&server)
        .await;

    Mock::given(method("DELETE"))
        .and(path("/api/folders/f-new"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let client = make_client(&server.uri());

    let sync = client.sync("tok").await.expect("sync should succeed");
    assert_eq!(
        sync.profile["userDecryptionOptions"]["envelope"]["v"],
        json!(2)
    );
    assert_eq!(
        sync.ciphers[0].extra.get("unknownCipherField"),
        Some(&json!("keep-me"))
    );
    assert_eq!(sync.ciphers[0].collection_ids, Vec::<String>::new());
    assert_eq!(sync.folders[0]["folderExtra"], json!(true));
    assert_eq!(sync.collections[0]["colExtra"], json!(9));
    assert_eq!(sync.organizations[0]["orgExtra"], json!("ok"));

    let created = client
        .create_cipher(
            "tok",
            &RawCipherJson {
                cipher_type: 1,
                name: Some("2.created".to_string()),
                ..Default::default()
            },
        )
        .await
        .expect("create_cipher should succeed");
    assert_eq!(created.id.as_deref(), Some("c-new"));

    client
        .soft_delete_cipher("tok", "c-new")
        .await
        .expect("soft_delete_cipher should succeed");
    let restored = client
        .restore_cipher("tok", "c-new")
        .await
        .expect("restore_cipher should succeed");
    assert_eq!(restored.deleted_date, None);
    client
        .delete_cipher_permanent("tok", "c-new")
        .await
        .expect("delete_cipher_permanent should succeed");

    let folder = client
        .create_folder("tok", "2.folder")
        .await
        .expect("create_folder should succeed");
    assert_eq!(folder["id"], json!("f-new"));
    let updated_folder = client
        .update_folder("tok", "f-new", "2.folder-updated")
        .await
        .expect("update_folder should succeed");
    assert_eq!(updated_folder["name"], json!("2.folder-updated"));
    client
        .delete_folder("tok", "f-new")
        .await
        .expect("delete_folder should succeed");
}

#[tokio::test]
async fn test_attachment_upload_v2_and_download_without_leaking_bearer() {
    let api_server = MockServer::start().await;
    let blob_server = MockServer::start().await;

    let upload_url = format!("{}/api/ciphers/c-1/attachment/att-1", api_server.uri());
    let download_url = format!("{}/signed-blob/att-1?sig=ok", blob_server.uri());

    Mock::given(method("POST"))
        .and(path("/api/ciphers/c-1/attachment/v2"))
        .and(header("authorization", "Bearer tok-att"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "attachmentId": "att-1",
            "url": upload_url,
            "fileUploadType": 0,
            "cipherResponse": {
                "id": "c-1",
                "type": 1,
                "name": "2.with-att"
            }
        })))
        .expect(1)
        .mount(&api_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/ciphers/c-1/attachment/att-1"))
        .and(header("authorization", "Bearer tok-att"))
        .and(header_exists("content-type"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&api_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/ciphers/c-1/attachment/att-1"))
        .and(header("authorization", "Bearer tok-att"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "att-1",
            "url": download_url
        })))
        .expect(1)
        .mount(&api_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/signed-blob/att-1"))
        .and(query_param("sig", "ok"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"encrypted-blob".to_vec()))
        .expect(1)
        .mount(&blob_server)
        .await;

    let client = make_client(&api_server.uri());
    let updated = client
        .upload_attachment(
            "tok-att",
            "c-1",
            "2.file",
            "2.key",
            b"encrypted-blob".to_vec(),
        )
        .await
        .expect("upload_attachment should succeed");
    assert_eq!(updated.id.as_deref(), Some("c-1"));

    let downloaded = client
        .download_attachment("tok-att", "c-1", "att-1")
        .await
        .expect("download_attachment should succeed");
    assert_eq!(downloaded, b"encrypted-blob");

    let blob_reqs = blob_server
        .received_requests()
        .await
        .expect("blob requests should be recorded");
    assert_eq!(blob_reqs.len(), 1);
    assert!(
        blob_reqs[0].headers.get("authorization").is_none(),
        "bearer token must not be forwarded to external presigned download URL"
    );
}

#[tokio::test]
async fn test_refresh_token_success() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .and(body_string_contains("refresh_token=old-refresh"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "new-access",
            "refresh_token": "new-refresh",
            "expires_in": 3600
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = make_client(&server.uri());
    let tokens = client
        .refresh_token("old-refresh")
        .await
        .expect("refresh_token should succeed");
    assert_eq!(tokens.access_token, "new-access");
    assert_eq!(tokens.refresh_token.as_deref(), Some("new-refresh"));
}

#[test]
fn test_server_endpoints_official_and_self_hosted_ca_validation() {
    let us = ServerEndpoints::official_us();
    let eu = ServerEndpoints::official_eu();
    assert_ne!(us, eu);

    let err = ServerEndpoints::self_hosted("not-a-url", None)
        .expect_err("invalid base URL must be rejected");
    assert!(matches!(err, ApiError::Decode(_)));

    let err = ServerEndpoints::self_hosted("https://vault.example.test", Some(b"not-valid-pem"))
        .expect_err("invalid CA PEM must be rejected");
    assert!(matches!(err, ApiError::Decode(_)));
}

#[tokio::test]
async fn test_attachment_azure_blob_upload_does_not_leak_bearer() {
    let api_server = MockServer::start().await;
    let blob_server = MockServer::start().await;
    let upload_url = format!("{}/container/att-az?sv=2026&sig=ok", blob_server.uri());

    Mock::given(method("POST"))
        .and(path("/api/ciphers/c-az/attachment/v2"))
        .and(header("authorization", "Bearer tok-az"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "attachmentId": "att-az",
            "url": upload_url,
            "fileUploadType": 1,
            "cipherResponse": {
                "id": "c-az",
                "type": 1,
                "name": "2.az"
            }
        })))
        .expect(1)
        .mount(&api_server)
        .await;

    Mock::given(method("PUT"))
        .and(path("/container/att-az"))
        .and(header("x-ms-blob-type", "BlockBlob"))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&blob_server)
        .await;

    let client = make_client(&api_server.uri());
    let updated = client
        .upload_attachment("tok-az", "c-az", "2.file", "2.key", b"az-bytes".to_vec())
        .await
        .expect("azure blob upload should succeed");
    assert_eq!(updated.id.as_deref(), Some("c-az"));

    let blob_reqs = blob_server
        .received_requests()
        .await
        .expect("blob requests should be recorded");
    assert_eq!(blob_reqs.len(), 1);
    assert!(
        blob_reqs[0].headers.get("authorization").is_none(),
        "bearer token must not be forwarded to Azure Blob upload URL"
    );
}

#[tokio::test]
async fn test_two_factor_providers2_fallback_and_realtime_401() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "Two factor required.",
            "TwoFactorProviders2": {
                "1": { "Email": "u***@example.com" },
                "3": null
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/notifications/hub/negotiate"))
        .and(query_param("negotiateVersion", "1"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;

    let client = make_client(&server.uri());
    let err = client
        .login_password("dave@example.com", "pw", None, None)
        .await
        .expect_err("TwoFactorProviders2 must trigger TwoFactorRequired");
    assert_eq!(
        err,
        ApiError::TwoFactorRequired(vec![TwoFactorProvider::Email, TwoFactorProvider::YubiKey])
    );

    let ws_err = client
        .subscribe_notifications("expired-tok")
        .await
        .expect_err("401 on negotiate must surface Unauthorized");
    assert_eq!(ws_err, ApiError::Unauthorized);
}

#[tokio::test]
async fn test_realtime_falls_back_when_websockets_transport_not_advertised() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/notifications/hub/negotiate"))
        .and(query_param("negotiateVersion", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "connectionToken": "ct-1",
            "availableTransports": [
                { "transport": "LongPolling" }
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = make_client(&server.uri());
    let stream = client
        .subscribe_notifications("tok-lp")
        .await
        .expect("missing WebSockets transport must fall back cleanly");
    assert!(stream.is_polling_fallback());
}

#[tokio::test]
async fn test_default_bitwarden_client_headers_sent() {
    let server = MockServer::start().await;
    let ver_parts: Vec<&str> = fw_api::DEFAULT_BITWARDEN_CLIENT_VERSION
        .split('.')
        .collect();
    assert_eq!(ver_parts.len(), 3, "client version must be CalVer YYYY.M.P");
    assert!(
        ver_parts[0].parse::<u32>().unwrap() >= 2024,
        "client version year must be >= 2024"
    );
    assert!(
        !fw_api::PINNED_BITWARDEN_SDK_VERSION.is_empty(),
        "pinned SDK crate version must be non-empty"
    );
    assert_eq!(
        fw_api::PINNED_BITWARDEN_SDK_REV.len(),
        40,
        "pinned SDK rev must be a 40-char git SHA"
    );

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .and(header("Bitwarden-Client-Name", "desktop"))
        .and(header(
            "Bitwarden-Client-Version",
            fw_api::DEFAULT_BITWARDEN_CLIENT_VERSION,
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": 600000
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = make_client(&server.uri());
    let pre = client
        .prelogin("user@example.com")
        .await
        .expect("prelogin with client headers must succeed");
    assert_eq!(pre.kdf_iterations, 600_000);
}

#[tokio::test]
async fn test_attachment_upload_v2_resolves_root_slash_relative_to_api_url() {
    let api_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/ciphers/c-vw/attachment/v2"))
        .and(header("authorization", "Bearer tok-vw"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "attachmentId": "att-vw",
            "url": "/ciphers/c-vw/attachment/att-vw",
            "fileUploadType": 0,
            "cipherResponse": {
                "id": "c-vw",
                "type": 2,
                "name": "2.note|note"
            }
        })))
        .expect(1)
        .mount(&api_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/ciphers/c-vw/attachment/att-vw"))
        .and(header("authorization", "Bearer tok-vw"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&api_server)
        .await;

    let client = make_client(&api_server.uri());
    let updated = client
        .upload_attachment(
            "tok-vw",
            "c-vw",
            "2.file|file",
            "2.key|key",
            b"vw-bytes".to_vec(),
        )
        .await
        .expect("relative /ciphers/... upload URL should resolve under /api");
    assert_eq!(updated.id.as_deref(), Some("c-vw"));
}

#[tokio::test]
async fn test_change_master_password_and_delete_account_endpoints() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/accounts/password"))
        .and(header("authorization", "Bearer tok-pw"))
        .and(body_json(json!({
            "masterPasswordHash": "old-hash",
            "newMasterPasswordHash": "new-hash",
            "masterPasswordHint": "my hint",
            "key": "2.wrapped|key"
        })))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    let client = make_client(&server.uri());
    let req = ChangeMasterPasswordRequest {
        master_password_hash: "old-hash".to_string(),
        new_master_password_hash: "new-hash".to_string(),
        master_password_hint: Some("my hint".to_string()),
        key: "2.wrapped|key".to_string(),
    };
    let dbg = format!("{req:?}");
    assert!(!dbg.contains("old-hash"));
    assert!(!dbg.contains("new-hash"));
    assert!(!dbg.contains("my hint"));
    assert!(!dbg.contains("2.wrapped|key"));
    client
        .change_master_password("tok-pw", &req)
        .await
        .expect("change_master_password succeeds");

    // Primary POST /api/accounts/delete succeeds.
    Mock::given(method("POST"))
        .and(path("/api/accounts/delete"))
        .and(header("authorization", "Bearer tok-del"))
        .and(body_json(json!({
            "masterPasswordHash": "del-hash"
        })))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    client
        .delete_account("tok-del", "del-hash", None)
        .await
        .expect("delete_account via POST succeeds");

    // Fallback to DELETE /api/accounts when POST returns 404.
    let fallback_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/accounts/delete"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&fallback_server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/accounts"))
        .and(header("authorization", "Bearer tok-fb"))
        .and(body_json(json!({
            "masterPasswordHash": "fb-hash",
            "otp": "123456"
        })))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&fallback_server)
        .await;

    let fb_client = make_client(&fallback_server.uri());
    fb_client
        .delete_account("tok-fb", "fb-hash", Some("123456"))
        .await
        .expect("delete_account fallback to DELETE succeeds");
}

#[tokio::test]
async fn test_auth_tokens_drop_kdf_omission_and_signalr_pascal_case() {
    assert!(std::mem::needs_drop::<fw_api::AuthTokens>());
    assert!(std::mem::needs_drop::<TwoFactorSubmission>());

    let server = MockServer::start().await;
    // Token response carrying UserDecryptionOptions without KdfIterations must not fabricate kdf_json.
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-no-kdf",
            "expires_in": 3600,
            "UserDecryptionOptions": { "hasMasterPassword": true }
        })))
        .expect(1)
        .mount(&server)
        .await;

    // SignalR negotiate response with PascalCase `Transport`, `Url`, and `AccessToken` fields.
    Mock::given(method("POST"))
        .and(path("/notifications/hub/negotiate"))
        .and(query_param("negotiateVersion", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ConnectionToken": "conn-pascal",
            "AvailableTransports": [
                { "Transport": "WebSockets", "TransferFormats": ["Text"] }
            ],
            "Url": "http://127.0.0.1:1/hub",
            "AccessToken": "redirect-tok"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = make_client(&server.uri());
    let tokens = client
        .login_api_key("user.id", "secret")
        .await
        .expect("api key login");
    assert!(
        tokens.kdf_json.is_none(),
        "kdf_json must be None when KdfIterations is absent"
    );

    // PascalCase AvailableTransports/Url/AccessToken must parse (proceeding past transport check
    // into WebSocket connect attempt rather than failing transport advertisement).
    let stream = client
        .subscribe_notifications("tok-no-kdf")
        .await
        .expect("negotiate falls back gracefully when unreachable");
    match stream {
        NotificationStream::PollingFallback { reason, .. } => {
            assert!(
                !reason.contains("does not advertise WebSockets"),
                "PascalCase Transport should be recognized: {reason}"
            );
            assert!(
                reason.contains("WebSocket connection failed"),
                "PascalCase Url should be used as WebSocket target: {reason}"
            );
        }
        NotificationStream::WebSocket(_) => panic!("port 1 should not connect"),
    }
}
