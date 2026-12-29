#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use fw_agent::nm_scope::is_request_allowed;
use fw_agent::transport;
use fw_agent::{
    AgentClient, AgentConfig, AgentEvent, AgentFrame, AgentRequest, AgentResponse, AgentServer,
    EndpointKind, TwoFactorDto, AGENT_PROTOCOL_VERSION, MAX_FRAME_LEN,
};
use fw_api::{BitwardenApiClient, ServerEndpoints};
use fw_core::{MockClock, VaultCore};
use fw_crypto::{
    generate_xaes256_gcm_key, wrap_user_key_v2, ContainerKey, CryptoEngine, DefaultCryptoEngine,
    EncryptContext, EncryptionProfile, KdfConfig, UserKey,
};
use fw_storage::{
    AccountId, InMemorySecretStore, SecretStore, StoredAccountProfile, SyncSnapshot, VaultStore,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio::time::timeout;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zeroize::Zeroizing;

const TEST_EMAIL: &str = "agent-test@example.com";
const TEST_PASSWORD: &str = "Correct-Horse-Battery-Staple-42!";
const TEST_ACCOUNT_ID: &str = "acct-agent-1";
const TEST_CIPHER_ID: &str = "cipher-agent-1";
const TEST_KDF_ITERATIONS: u32 = 10_000;

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

struct TempEndpointDir {
    #[cfg(unix)]
    dir: PathBuf,
    #[cfg(windows)]
    pipe_prefix: String,
}

impl TempEndpointDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        #[cfg(unix)]
        {
            let dir = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp endpoint dir");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
            Self { dir }
        }
        #[cfg(windows)]
        {
            Self {
                pipe_prefix: format!(r"\\.\pipe\{prefix}-{}-{id}", std::process::id()),
            }
        }
    }

    fn primary(&self) -> PathBuf {
        #[cfg(unix)]
        {
            self.dir.join("agent.sock")
        }
        #[cfg(windows)]
        {
            PathBuf::from(format!("{}-primary", self.pipe_prefix))
        }
    }

    fn nm(&self) -> PathBuf {
        #[cfg(unix)]
        {
            self.dir.join("nm.sock")
        }
        #[cfg(windows)]
        {
            PathBuf::from(format!("{}-nm", self.pipe_prefix))
        }
    }
}

impl Drop for TempEndpointDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn seed_core(idle_timeout_secs: u64) -> (Arc<Mutex<VaultCore>>, Arc<MockClock>) {
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let master_key = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .expect("derive master key");
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_user_key = wrap_user_key_v2(&master_key, &user_key, None)
        .expect("wrap user key v2")
        .0;
    let enc = |pt: &str| {
        engine
            .encrypt_for_container(
                pt.as_bytes(),
                &EncryptContext {
                    container_profile: EncryptionProfile::V2,
                    container_key: ContainerKey::User(&user_key),
                    existing_item_profile: None,
                    cipher_key: None,
                    signing_key: None,
                    allow_explicit_org_v1_downgrade: false,
                },
            )
            .expect("encrypt v2")
            .0
    };

    let raw_cipher = json!({
        "id": TEST_CIPHER_ID,
        "type": 1,
        "name": enc("Example Agent"),
        "revisionDate": "2026-12-24T00:00:00.000Z",
        "favorite": false,
        "collectionIds": [],
        "login": {
            "username": enc("alice"),
            "password": enc("s3cr3t-password"),
            "totp": enc("JBSWY3DPEHPK3PXP"),
            "uris": [
                { "uri": enc("https://example.com/login"), "match": 0 }
            ]
        }
    });

    let mut store = VaultStore::open(Path::new(":memory:")).expect("open in-memory store");
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: AccountId(TEST_ACCOUNT_ID.to_string()),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: json!({
                    "kdf": 0,
                    "kdfIterations": TEST_KDF_ITERATIONS
                })
                .to_string(),
                encrypted_profile_key: enc_user_key,
                encrypted_private_key: None,
                user_decryption_options_json: None,
                account_revision: Some("2026-12-24T00:00:00.000Z".to_string()),
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: Some(1_700_000_000),
            },
            ciphers: vec![(TEST_CIPHER_ID.to_string(), raw_cipher.to_string())],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .expect("seed snapshot");

    let endpoints = ServerEndpoints::self_hosted("http://127.0.0.1:9", None).expect("endpoints");
    let api = BitwardenApiClient::new(
        endpoints,
        "dev-agent-1".to_string(),
        "FreshWarden".to_string(),
    )
    .expect("api client");
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let secrets = Arc::new(InMemorySecretStore::new());
    let core = VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        store,
        secrets,
        api,
        clock.clone(),
        idle_timeout_secs,
    );
    (Arc::new(Mutex::new(core)), clock)
}

async fn spawn_server(
    dir: &TempEndpointDir,
    idle_timeout_secs: u64,
    lock_check_interval_ms: u64,
) -> (
    Arc<AgentServer>,
    tokio::task::JoinHandle<()>,
    Arc<MockClock>,
) {
    let (core, clock) = seed_core(idle_timeout_secs);
    let server = Arc::new(
        AgentServer::bind(
            AgentConfig {
                primary_endpoint: dir.primary(),
                nm_endpoint: dir.nm(),
                lock_check_interval_ms,
            },
            core,
        )
        .expect("bind agent server"),
    );
    let handle = tokio::spawn({
        let server = server.clone();
        async move {
            server.run().await.expect("agent server run");
        }
    });
    (server, handle, clock)
}

#[tokio::test]
async fn test_agent_protocol_version_mismatch_rejected() {
    let dir = TempEndpointDir::new("fw-agent-ver");
    let (server, handle, _) = spawn_server(&dir, 300, 100).await;

    let mut stream = transport::connect(&dir.primary())
        .await
        .expect("connect raw ipc stream");
    let frame = AgentFrame {
        protocol_version: 99,
        request_id: 77,
        payload: AgentRequest::Status,
    };
    let payload = serde_json::to_vec(&frame).expect("serialize frame");
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await
        .expect("write header");
    stream.write_all(&payload).await.expect("write body");
    stream.flush().await.expect("flush");

    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await.expect("read header");
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.expect("read body");
    let resp: AgentFrame<AgentResponse> = serde_json::from_slice(&body).expect("decode response");

    assert_eq!(resp.protocol_version, AGENT_PROTOCOL_VERSION);
    assert_eq!(resp.request_id, 77);
    assert_eq!(
        resp.payload,
        AgentResponse::VersionMismatch {
            expected: AGENT_PROTOCOL_VERSION,
            got: 99,
        }
    );

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_agent_unlock_search_lock_and_event_stream() {
    let dir = TempEndpointDir::new("fw-agent-events");
    let (server, handle, _) = spawn_server(&dir, 300, 100).await;

    let sub_client = AgentClient::connect(&dir.primary())
        .await
        .expect("connect subscriber");
    let mut events = sub_client
        .subscribe_events()
        .await
        .expect("subscribe events");

    let mut client = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary client");

    let status = client.call(AgentRequest::Status).await.expect("status");
    match status {
        AgentResponse::Ok(v) => {
            assert_eq!(v["unlocked"], json!(false));
            assert_eq!(v["online"], json!(false));
            assert_eq!(v["account_id"], json!(TEST_ACCOUNT_ID));
        }
        other => panic!("unexpected status response: {other:?}"),
    }

    let locked_search = client
        .call(AgentRequest::Search {
            query: "agent".to_string(),
        })
        .await
        .expect("search while locked");
    assert!(matches!(
        locked_search,
        AgentResponse::Err { ref code, .. } if code == "LOCKED"
    ));

    let unlock = client
        .call(AgentRequest::Unlock {
            account_id: TEST_ACCOUNT_ID.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
        })
        .await
        .expect("unlock");
    match unlock {
        AgentResponse::Ok(v) => {
            assert_eq!(v["unlocked"], json!(true));
            assert_eq!(v["online"], json!(false));
            assert_eq!(v["account_id"], json!(TEST_ACCOUNT_ID));
        }
        other => panic!("unexpected unlock response: {other:?}"),
    }

    let ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("unlocked event timeout")
        .expect("unlocked event read")
        .expect("unlocked event some");
    assert_eq!(ev, AgentEvent::Unlocked);

    let search = client
        .call(AgentRequest::Search {
            query: "agent".to_string(),
        })
        .await
        .expect("search while unlocked");
    match search {
        AgentResponse::Ok(v) => {
            let items = v.as_array().expect("search returns array");
            assert_eq!(items.len(), 1);
            assert_eq!(items[0]["name"], json!("Example Agent"));
        }
        other => panic!("unexpected search response: {other:?}"),
    }

    let lock = client.call(AgentRequest::Lock).await.expect("lock");
    assert!(matches!(lock, AgentResponse::Ok(_)));

    let ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("locked event timeout")
        .expect("locked event read")
        .expect("locked event some");
    assert_eq!(ev, AgentEvent::Locked);

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_restricted_nm_endpoint_rejects_privileged_requests() {
    let dir = TempEndpointDir::new("fw-agent-nm");
    let (server, handle, _) = spawn_server(&dir, 300, 100).await;

    let primary_sub = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary sub");
    let mut primary_events = primary_sub
        .subscribe_events()
        .await
        .expect("primary subscribe");

    let nm_sub = AgentClient::connect(&dir.nm())
        .await
        .expect("connect nm sub");
    let mut nm_events = nm_sub.subscribe_events().await.expect("nm subscribe");

    let mut primary = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary");
    let unlock = primary
        .call(AgentRequest::Unlock {
            account_id: TEST_ACCOUNT_ID.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
        })
        .await
        .expect("unlock on primary");
    assert!(matches!(unlock, AgentResponse::Ok(_)));
    assert_eq!(
        timeout(Duration::from_secs(2), primary_events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        AgentEvent::Unlocked
    );
    assert_eq!(
        timeout(Duration::from_secs(2), nm_events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        AgentEvent::Unlocked
    );

    let mut nm = AgentClient::connect(&dir.nm()).await.expect("connect nm");

    let forbidden = vec![
        AgentRequest::ExportVault {
            master_password: Zeroizing::new(TEST_PASSWORD.to_string()),
            format: "json".to_string(),
            export_password: None,
        },
        AgentRequest::ChangeMasterPassword {
            current_password: Zeroizing::new(TEST_PASSWORD.to_string()),
            new_password: Zeroizing::new("new-password".to_string()),
            new_hint: None,
        },
        AgentRequest::DeleteAccount {
            master_password: Zeroizing::new(TEST_PASSWORD.to_string()),
        },
        AgentRequest::SetDebugMode { enabled: true },
        AgentRequest::GetDebugLogs { limit: Some(10) },
        AgentRequest::ClearDebugLogs,
        AgentRequest::Delete {
            id: TEST_CIPHER_ID.to_string(),
        },
        AgentRequest::Unlock {
            account_id: TEST_ACCOUNT_ID.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
        },
        AgentRequest::Lock,
        AgentRequest::Sync,
        AgentRequest::List,
        AgentRequest::Search {
            query: "a".to_string(),
        },
        AgentRequest::Get {
            id: TEST_CIPHER_ID.to_string(),
        },
        AgentRequest::Create { item: json!({}) },
        AgentRequest::Update {
            id: TEST_CIPHER_ID.to_string(),
            item: json!({}),
        },
        AgentRequest::MoveToOrg {
            id: TEST_CIPHER_ID.to_string(),
            org_id: "org-1".to_string(),
            collection_ids: vec![],
            confirm_v1_downgrade: true,
        },
        AgentRequest::Trash {
            id: TEST_CIPHER_ID.to_string(),
        },
        AgentRequest::Restore {
            id: TEST_CIPHER_ID.to_string(),
        },
    ];
    for req in forbidden {
        let resp = nm.call(req).await.expect("send forbidden req");
        assert!(
            matches!(resp, AgentResponse::Err { ref code, .. } if code == "FORBIDDEN_SCOPE"),
            "expected FORBIDDEN_SCOPE, got {resp:?}"
        );
    }

    // MatchUris allowed
    let matched = nm
        .call(AgentRequest::MatchUris {
            url: "https://example.com/login".to_string(),
        })
        .await
        .expect("nm match_uris");
    match matched {
        AgentResponse::Ok(v) => {
            let arr = v.as_array().expect("match_uris array");
            assert_eq!(arr.len(), 1);
            assert_eq!(arr[0]["id"], json!(TEST_CIPHER_ID));
        }
        other => panic!("unexpected match_uris response: {other:?}"),
    }

    // GetFillCredentials allowed only for URI-matched login items
    let fill_ok = nm
        .call(AgentRequest::GetFillCredentials {
            id: TEST_CIPHER_ID.to_string(),
            url: "https://example.com/login".to_string(),
        })
        .await
        .expect("nm get_fill_credentials matched");
    match fill_ok {
        AgentResponse::Ok(v) => {
            assert_eq!(v["id"], json!(TEST_CIPHER_ID));
            assert!(v["username"].is_string());
            assert!(v["password"].is_string());
            assert!(v.get("totp_code").is_some());
        }
        other => panic!("unexpected get_fill_credentials response: {other:?}"),
    }

    let fill_mismatch = nm
        .call(AgentRequest::GetFillCredentials {
            id: TEST_CIPHER_ID.to_string(),
            url: "https://evil.example/login".to_string(),
        })
        .await
        .expect("nm get_fill_credentials mismatch");
    assert!(
        matches!(fill_mismatch, AgentResponse::Err { ref code, .. } if code == "FORBIDDEN_SCOPE"),
        "expected FORBIDDEN_SCOPE for mismatched url, got {fill_mismatch:?}"
    );

    // CheckCredentialSave classifies unchanged / update / save without exposing stored passwords
    let check_unchanged = nm
        .call(AgentRequest::CheckCredentialSave {
            url: "https://example.com/login".to_string(),
            username: "  ALICE ".to_string(),
            password: zeroize::Zeroizing::new("s3cr3t-password".to_string()),
        })
        .await
        .expect("nm check_credential_save unchanged");
    match check_unchanged {
        AgentResponse::Ok(v) => {
            assert_eq!(v["action"], json!("unchanged"));
            assert_eq!(v["item_id"], json!(TEST_CIPHER_ID));
            assert!(v.get("password").is_none());
        }
        other => panic!("unexpected check_credential_save unchanged response: {other:?}"),
    }

    let check_update = nm
        .call(AgentRequest::CheckCredentialSave {
            url: "https://example.com/login".to_string(),
            username: "alice".to_string(),
            password: zeroize::Zeroizing::new("rotated-pw".to_string()),
        })
        .await
        .expect("nm check_credential_save update");
    match check_update {
        AgentResponse::Ok(v) => {
            assert_eq!(v["action"], json!("update"));
            assert_eq!(v["item_id"], json!(TEST_CIPHER_ID));
            assert!(v.get("password").is_none());
        }
        other => panic!("unexpected check_credential_save update response: {other:?}"),
    }

    let check_save = nm
        .call(AgentRequest::CheckCredentialSave {
            url: "https://example.com/login".to_string(),
            username: "new-user@example.com".to_string(),
            password: zeroize::Zeroizing::new("brand-new-pw".to_string()),
        })
        .await
        .expect("nm check_credential_save save");
    match check_save {
        AgentResponse::Ok(v) => {
            assert_eq!(v["action"], json!("save"));
            assert!(v["item_id"].is_null());
        }
        other => panic!("unexpected check_credential_save save response: {other:?}"),
    }

    // NM PasskeyCreate with cipher_id: Some(..) must be rejected with FORBIDDEN_SCOPE.
    let challenge = URL_SAFE_NO_PAD.encode(b"test-challenge-bytes");
    let existing_req = json!({
        "rp_id": "example.com",
        "rp_name": "Example",
        "user_id": URL_SAFE_NO_PAD.encode(b"user-1"),
        "user_name": "alice",
        "user_display_name": "Alice",
        "challenge": challenge,
        "origin": "https://example.com",
        "cipher_id": TEST_CIPHER_ID
    });
    assert!(!is_request_allowed(
        EndpointKind::RestrictedNativeMessaging,
        &AgentRequest::PasskeyCreate {
            req: existing_req.clone(),
        }
    ));
    let forbidden_create = nm
        .call(AgentRequest::PasskeyCreate { req: existing_req })
        .await
        .expect("nm passkey_create existing item");
    assert!(
        matches!(forbidden_create, AgentResponse::Err { ref code, .. } if code == "FORBIDDEN_SCOPE"),
        "expected FORBIDDEN_SCOPE for NM PasskeyCreate with cipher_id, got {forbidden_create:?}"
    );

    // Ephemeral PasskeyCreate (cipher_id: null) + PasskeyAssert allowed.
    let created = nm
        .call(AgentRequest::PasskeyCreate {
            req: json!({
                "rp_id": "example.com",
                "rp_name": "Example",
                "user_id": URL_SAFE_NO_PAD.encode(b"user-1"),
                "user_name": "alice",
                "user_display_name": "Alice",
                "challenge": challenge,
                "origin": "https://example.com",
                "cipher_id": null
            }),
        })
        .await
        .expect("nm passkey_create");
    let cred_id = match created {
        AgentResponse::Ok(v) => {
            assert!(
                v.get("key_value").is_none() && v.get("credential").is_none(),
                "passkey_create IPC response must not expose private key material"
            );
            v["credential_id"]
                .as_str()
                .expect("credential_id")
                .to_string()
        }
        other => panic!("unexpected passkey_create response: {other:?}"),
    };
    let asserted = nm
        .call(AgentRequest::PasskeyAssert {
            req: json!({
                "rp_id": "example.com",
                "challenge": URL_SAFE_NO_PAD.encode(b"assert-challenge"),
                "origin": "https://example.com",
                "credential_id": cred_id
            }),
        })
        .await
        .expect("nm passkey_assert");
    match asserted {
        AgentResponse::Ok(v) => {
            assert!(v["signature"].as_str().is_some_and(|s| !s.is_empty()));
        }
        other => panic!("unexpected passkey_assert response: {other:?}"),
    }

    // RequestDesktopEdit allowed; draft only delivered to PrimaryUser, never to NM subscriber
    let draft = json!({ "name": "Browser Saved Login", "password": "do-not-leak-to-nm" });
    let edit_resp = nm
        .call(AgentRequest::RequestDesktopEdit {
            draft: draft.clone(),
        })
        .await
        .expect("nm request_desktop_edit");
    assert!(matches!(edit_resp, AgentResponse::Ok(_)));

    // Earlier GetFillCredentials emitted ItemUsed on PrimaryUser only (never on NM).
    let item_used_ev = timeout(Duration::from_secs(2), primary_events.next())
        .await
        .expect("primary item used timeout")
        .unwrap()
        .unwrap();
    assert!(
        matches!(item_used_ev, AgentEvent::ItemUsed { ref id, .. } if id == "cipher-agent-1"),
        "expected ItemUsed for cipher-agent-1, got {item_used_ev:?}"
    );

    let primary_ev = timeout(Duration::from_secs(2), primary_events.next())
        .await
        .expect("primary desktop edit timeout")
        .unwrap()
        .unwrap();
    assert_eq!(primary_ev, AgentEvent::DesktopEditRequested { draft });

    // Lock emits Locked on both subscribers; NM must never have seen DesktopEditRequested
    let _ = primary.call(AgentRequest::Lock).await.expect("lock");
    let nm_ev = timeout(Duration::from_secs(2), nm_events.next())
        .await
        .expect("nm locked timeout")
        .unwrap()
        .unwrap();
    assert_eq!(nm_ev, AgentEvent::Locked);

    let fill_locked = nm
        .call(AgentRequest::GetFillCredentials {
            id: TEST_CIPHER_ID.to_string(),
            url: "https://example.com/login".to_string(),
        })
        .await
        .expect("nm get_fill_credentials while locked");
    assert!(
        matches!(fill_locked, AgentResponse::Err { ref code, .. } if code == "LOCKED"),
        "expected LOCKED for get_fill_credentials while locked, got {fill_locked:?}"
    );

    let check_locked = nm
        .call(AgentRequest::CheckCredentialSave {
            url: "https://example.com/login".to_string(),
            username: "alice@example.com".to_string(),
            password: zeroize::Zeroizing::new("secret-pw".to_string()),
        })
        .await
        .expect("nm check_credential_save while locked");
    assert!(
        matches!(check_locked, AgentResponse::Err { ref code, .. } if code == "LOCKED"),
        "expected LOCKED for check_credential_save while locked, got {check_locked:?}"
    );

    server.shutdown();
    handle.await.expect("server join");
}

#[cfg(unix)]
#[tokio::test]
async fn test_unix_socket_permissions_0600_and_peer_uid_verified() {
    let dir = TempEndpointDir::new("fw-agent-perms");
    // Deliberately relax directory mode to verify bind tightens it to 0700.
    fs::set_permissions(&dir.dir, fs::Permissions::from_mode(0o755)).expect("chmod 0755");

    let (server, handle, _) = spawn_server(&dir, 300, 100).await;

    let my_uid = unsafe { libc::geteuid() };
    let parent_meta = fs::symlink_metadata(&dir.dir).expect("parent stat");
    assert_eq!(parent_meta.uid(), my_uid);
    assert_eq!(
        parent_meta.mode() & 0o777,
        0o700,
        "parent dir must be tightened to 0700"
    );

    for sock in [dir.primary(), dir.nm()] {
        let meta = fs::symlink_metadata(&sock).expect("socket stat");
        assert_eq!(meta.uid(), my_uid);
        assert_eq!(
            meta.mode() & 0o777,
            0o600,
            "socket {} must have mode 0600",
            sock.display()
        );
    }

    let raw = tokio::net::UnixStream::connect(dir.primary())
        .await
        .expect("connect unix stream");
    let cred = raw.peer_cred().expect("SO_PEERCRED / getpeereid");
    assert_eq!(cred.uid(), my_uid);
    drop(raw);

    let mut client = AgentClient::connect(&dir.primary())
        .await
        .expect("client connect");
    let resp = client.call(AgentRequest::Status).await.expect("status");
    assert!(matches!(resp, AgentResponse::Ok(_)));

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_oversized_frame_rejected_before_allocation() {
    let dir = TempEndpointDir::new("fw-agent-oversize");
    let (server, handle, _) = spawn_server(&dir, 300, 100).await;

    let mut stream = transport::connect(&dir.primary())
        .await
        .expect("connect raw ipc stream");
    let oversized = (MAX_FRAME_LEN as u32) + 1;
    stream
        .write_all(&oversized.to_be_bytes())
        .await
        .expect("write oversized header");
    stream.flush().await.expect("flush");

    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await.expect("read header");
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.expect("read body");
    let resp: AgentFrame<AgentResponse> = serde_json::from_slice(&body).expect("decode response");
    assert!(matches!(
        resp.payload,
        AgentResponse::Err { ref code, .. } if code == "FRAME_TOO_LARGE"
    ));
    drop(stream);

    // Server must remain healthy after rejecting oversized header.
    let mut client = AgentClient::connect(&dir.primary())
        .await
        .expect("reconnect client");
    assert!(matches!(
        client.call(AgentRequest::Status).await.expect("status"),
        AgentResponse::Ok(_)
    ));

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_idle_timeout_watcher_broadcasts_locked_event() {
    let dir = TempEndpointDir::new("fw-agent-idle");
    let (server, handle, clock) = spawn_server(&dir, 60, 20).await;

    let sub = AgentClient::connect(&dir.primary())
        .await
        .expect("connect sub");
    let mut events = sub.subscribe_events().await.expect("subscribe");

    let mut client = AgentClient::connect(&dir.primary())
        .await
        .expect("connect client");
    assert!(matches!(
        client
            .call(AgentRequest::Unlock {
                account_id: TEST_ACCOUNT_ID.to_string(),
                password: Zeroizing::new(TEST_PASSWORD.to_string()),
            })
            .await
            .expect("unlock"),
        AgentResponse::Ok(_)
    ));
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        AgentEvent::Unlocked
    );

    clock.advance_wall(61);

    let ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("idle lock event timeout")
        .unwrap()
        .unwrap();
    assert_eq!(ev, AgentEvent::Locked);

    match client.call(AgentRequest::Status).await.expect("status") {
        AgentResponse::Ok(v) => assert_eq!(v["unlocked"], json!(false)),
        other => panic!("expected unlocked=false after idle lock, got {other:?}"),
    }

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_set_auto_lock_timeout_zero_disables_idle_lock_and_is_denied_on_nm() {
    let dir = TempEndpointDir::new("fw-agent-no-autolock");
    let (server, handle, clock) = spawn_server(&dir, 60, 20).await;

    let mut nm_client = AgentClient::connect(&dir.nm()).await.expect("connect nm");
    let nm_resp = nm_client
        .call(AgentRequest::SetAutoLockTimeout {
            idle_timeout_secs: 0,
        })
        .await
        .expect("nm set timeout");
    assert!(
        matches!(nm_resp, AgentResponse::Err { ref code, .. } if code == "FORBIDDEN_SCOPE"),
        "expected FORBIDDEN_SCOPE for SetAutoLockTimeout on NM, got {nm_resp:?}"
    );

    let mut client = AgentClient::connect(&dir.primary())
        .await
        .expect("connect client");
    assert!(matches!(
        client
            .call(AgentRequest::Unlock {
                account_id: TEST_ACCOUNT_ID.to_string(),
                password: Zeroizing::new(TEST_PASSWORD.to_string()),
            })
            .await
            .expect("unlock"),
        AgentResponse::Ok(_)
    ));

    match client
        .call(AgentRequest::SetAutoLockTimeout {
            idle_timeout_secs: 0,
        })
        .await
        .expect("set timeout 0")
    {
        AgentResponse::Ok(v) => assert_eq!(v["idle_timeout_secs"], json!(0)),
        other => panic!("expected Ok, got {other:?}"),
    }

    clock.advance_both(Duration::from_secs(86_400));
    tokio::time::sleep(Duration::from_millis(80)).await;

    match client.call(AgentRequest::Status).await.expect("status") {
        AgentResponse::Ok(v) => assert_eq!(v["unlocked"], json!(true)),
        other => panic!("expected unlocked=true when auto-lock disabled, got {other:?}"),
    }

    server.shutdown();
    handle.await.expect("server join");
}

#[test]
fn test_sensitive_ipc_types_redact_debug_output() {
    let unlock = AgentRequest::Unlock {
        account_id: TEST_ACCOUNT_ID.to_string(),
        password: Zeroizing::new("super-secret-master-password".to_string()),
    };
    assert!(!format!("{unlock:?}").contains("super-secret-master-password"));

    let totp = AgentRequest::Totp {
        secret_or_uri: Zeroizing::new("JBSWY3DPEHPK3PXP".to_string()),
    };
    assert!(!format!("{totp:?}").contains("JBSWY3DPEHPK3PXP"));

    let create = AgentRequest::Create {
        item: json!({ "password": "item-secret-value" }),
    };
    assert!(!format!("{create:?}").contains("item-secret-value"));

    let resp = AgentResponse::Ok(json!({ "password": "decrypted-secret-value" }));
    assert!(!format!("{resp:?}").contains("decrypted-secret-value"));

    let ev = AgentEvent::DesktopEditRequested {
        draft: json!({ "password": "draft-secret-value" }),
    };
    assert!(!format!("{ev:?}").contains("draft-secret-value"));
}

#[cfg(unix)]
#[tokio::test]
async fn test_unix_bind_refuses_to_overwrite_non_socket_file() {
    let dir = TempEndpointDir::new("fw-agent-nonsock");
    fs::write(dir.primary(), b"do-not-delete").expect("write regular file");
    let (core, _) = seed_core(300);

    let err = match AgentServer::bind(
        AgentConfig {
            primary_endpoint: dir.primary(),
            nm_endpoint: dir.nm(),
            lock_check_interval_ms: 100,
        },
        core,
    ) {
        Ok(_) => panic!("bind must refuse regular file"),
        Err(e) => e,
    };
    assert!(matches!(err, fw_agent::AgentError::InsecureEndpoint(_)));
    assert_eq!(
        fs::read(dir.primary()).expect("file preserved"),
        b"do-not-delete"
    );
}

#[tokio::test]
async fn test_immediate_and_concurrent_shutdown_never_hangs() {
    for _ in 0..40 {
        let dir = TempEndpointDir::new("fw-agent-shut");
        let (core, _) = seed_core(300);
        let server = Arc::new(
            AgentServer::bind(
                AgentConfig {
                    primary_endpoint: dir.primary(),
                    nm_endpoint: dir.nm(),
                    lock_check_interval_ms: 10,
                },
                core,
            )
            .expect("bind agent server"),
        );

        let handle = tokio::spawn({
            let server = server.clone();
            async move { server.run().await }
        });
        // Trigger shutdown immediately so it races watcher startup and accept loop entry.
        server.shutdown();

        let res = timeout(Duration::from_secs(2), handle)
            .await
            .expect("AgentServer::run hung on immediate shutdown")
            .expect("server task panicked");
        assert!(res.is_ok(), "unexpected server error: {res:?}");
    }
}

#[tokio::test]
async fn test_nm_ephemeral_passkey_creation_is_capped() {
    let dir = TempEndpointDir::new("fw-agent-pkcap");
    let (server, handle, _) = spawn_server(&dir, 300, 100).await;

    let mut primary = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary");
    assert!(matches!(
        primary
            .call(AgentRequest::Unlock {
                account_id: TEST_ACCOUNT_ID.to_string(),
                password: Zeroizing::new(TEST_PASSWORD.to_string()),
            })
            .await
            .expect("unlock"),
        AgentResponse::Ok(_)
    ));

    let mut nm = AgentClient::connect(&dir.nm()).await.expect("connect nm");
    let make_req = || AgentRequest::PasskeyCreate {
        req: json!({
            "rp_id": "example.com",
            "rp_name": "Example",
            "user_id": URL_SAFE_NO_PAD.encode(b"user-cap"),
            "user_name": "alice",
            "user_display_name": "Alice",
            "challenge": URL_SAFE_NO_PAD.encode(b"challenge-cap"),
            "origin": "https://example.com"
        }),
    };

    for i in 0..64 {
        let resp = nm.call(make_req()).await.expect("ephemeral passkey create");
        assert!(
            matches!(resp, AgentResponse::Ok(_)),
            "expected Ok for passkey #{i}, got {resp:?}"
        );
    }

    let capped = nm.call(make_req()).await.expect("65th ephemeral passkey");
    assert!(
        matches!(capped, AgentResponse::Err { ref code, .. } if code == "RATE_LIMITED"),
        "expected RATE_LIMITED after cap, got {capped:?}"
    );

    // Relocking and unlocking resets the per-session cap.
    assert!(matches!(
        primary.call(AgentRequest::Lock).await.expect("lock"),
        AgentResponse::Ok(_)
    ));
    assert!(matches!(
        primary
            .call(AgentRequest::Unlock {
                account_id: TEST_ACCOUNT_ID.to_string(),
                password: Zeroizing::new(TEST_PASSWORD.to_string()),
            })
            .await
            .expect("re-unlock"),
        AgentResponse::Ok(_)
    ));
    assert!(matches!(
        nm.call(make_req()).await.expect("passkey after re-unlock"),
        AgentResponse::Ok(_)
    ));

    server.shutdown();
    timeout(Duration::from_secs(2), handle)
        .await
        .expect("server join timeout")
        .expect("server join");
}

fn spawn_server_with_secrets(
    dir: &TempEndpointDir,
    idle_timeout_secs: u64,
    lock_check_interval_ms: u64,
) -> (
    Arc<AgentServer>,
    tokio::task::JoinHandle<()>,
    Arc<InMemorySecretStore>,
) {
    let store = VaultStore::open(Path::new(":memory:")).expect("open in-memory store");
    let endpoints = ServerEndpoints::self_hosted("http://127.0.0.1:9", None).expect("endpoints");
    let api = BitwardenApiClient::new(
        endpoints,
        "dev-agent-login".to_string(),
        "FreshWarden".to_string(),
    )
    .expect("api client");
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let secrets = Arc::new(InMemorySecretStore::new());
    let core = Arc::new(Mutex::new(VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        store,
        secrets.clone(),
        api,
        clock,
        idle_timeout_secs,
    )));
    let server = Arc::new(
        AgentServer::bind(
            AgentConfig {
                primary_endpoint: dir.primary(),
                nm_endpoint: dir.nm(),
                lock_check_interval_ms,
            },
            core,
        )
        .expect("bind agent server"),
    );
    let handle = tokio::spawn({
        let server = server.clone();
        async move {
            server.run().await.expect("agent server run");
        }
    });
    (server, handle, secrets)
}

#[tokio::test]
async fn test_restricted_nm_endpoint_rejects_all_new_privileged_requests() {
    let dir = TempEndpointDir::new("fw-agent-nm-new");
    let (server, handle, _) = spawn_server(&dir, 300, 100).await;
    let mut nm = AgentClient::connect(&dir.nm()).await.expect("connect nm");

    let forbidden = vec![
        AgentRequest::LoginPassword {
            server_url: "https://vault.example.com".to_string(),
            custom_ca_pem: None,
            email: TEST_EMAIL.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
            two_factor: Some(TwoFactorDto {
                provider: 0,
                token: Zeroizing::new("123456".to_string()),
                remember: false,
            }),
            new_device_otp: Some(Zeroizing::new("654321".to_string())),
        },
        AgentRequest::LoginApiKey {
            server_url: "https://vault.example.com".to_string(),
            custom_ca_pem: None,
            client_id: "user.123".to_string(),
            client_secret: Zeroizing::new("super-secret-api-key".to_string()),
        },
        AgentRequest::Logout,
        AgentRequest::ListFolders,
        AgentRequest::CreateFolder {
            name: "Work".to_string(),
        },
        AgentRequest::UpdateFolder {
            id: "folder-1".to_string(),
            name: "Personal".to_string(),
        },
        AgentRequest::DeleteFolder {
            id: "folder-1".to_string(),
        },
        AgentRequest::ListCollections,
        AgentRequest::ListOrganizations,
        AgentRequest::UploadAttachment {
            cipher_id: TEST_CIPHER_ID.to_string(),
            file_name: "notes.txt".to_string(),
            bytes_base64: Zeroizing::new(STANDARD.encode(b"hello")),
        },
        AgentRequest::DownloadAttachment {
            cipher_id: TEST_CIPHER_ID.to_string(),
            attachment_id: "att-1".to_string(),
        },
        AgentRequest::BiometricStatus,
        AgentRequest::SetBiometricUnlock { enabled: true },
        AgentRequest::UnlockWithBiometrics {
            account_id: TEST_ACCOUNT_ID.to_string(),
        },
    ];

    for req in forbidden {
        assert!(
            !is_request_allowed(EndpointKind::RestrictedNativeMessaging, &req),
            "nm_scope must deny {:?}",
            req.kind_name()
        );
        let resp = nm.call(req).await.expect("send new forbidden req");
        assert!(
            matches!(resp, AgentResponse::Err { ref code, .. } if code == "FORBIDDEN_SCOPE"),
            "expected FORBIDDEN_SCOPE, got {resp:?}"
        );
    }

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_agent_login_logout_folder_and_attachment_ipc() {
    let dir = TempEndpointDir::new("fw-agent-full-ipc");
    let (server, handle, secrets) = spawn_server_with_secrets(&dir, 300, 100);
    let mock = MockServer::start().await;
    let mock_url = mock.uri();

    // Redaction checks for new sensitive IPC variants.
    let login_dbg = format!(
        "{:?}",
        AgentRequest::LoginPassword {
            server_url: mock_url.clone(),
            custom_ca_pem: Some("PEM-DATA".to_string()),
            email: TEST_EMAIL.to_string(),
            password: Zeroizing::new("ultra-secret-login-pw".to_string()),
            two_factor: Some(TwoFactorDto {
                provider: 0,
                token: Zeroizing::new("987654".to_string()),
                remember: false,
            }),
            new_device_otp: Some(Zeroizing::new("112233".to_string())),
        }
    );
    assert!(!login_dbg.contains("ultra-secret-login-pw"));
    assert!(!login_dbg.contains("987654"));
    assert!(!login_dbg.contains("112233"));

    let apikey_dbg = format!(
        "{:?}",
        AgentRequest::LoginApiKey {
            server_url: mock_url.clone(),
            custom_ca_pem: None,
            client_id: "user.abc".to_string(),
            client_secret: Zeroizing::new("ultra-secret-client-secret".to_string()),
        }
    );
    assert!(!apikey_dbg.contains("ultra-secret-client-secret"));

    let att_dbg = format!(
        "{:?}",
        AgentRequest::UploadAttachment {
            cipher_id: TEST_CIPHER_ID.to_string(),
            file_name: "secret.bin".to_string(),
            bytes_base64: Zeroizing::new(STANDARD.encode(b"top-secret-attachment-bytes")),
        }
    );
    assert!(!att_dbg.contains(&STANDARD.encode(b"top-secret-attachment-bytes")));

    // Prepare crypto fixtures matching the mock server responses.
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let master_key = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .expect("derive master key");
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_user_key = wrap_user_key_v2(&master_key, &user_key, None)
        .expect("wrap user key v2")
        .0;
    let enc = |pt: &str| {
        engine
            .encrypt_for_container(
                pt.as_bytes(),
                &EncryptContext {
                    container_profile: EncryptionProfile::V2,
                    container_key: ContainerKey::User(&user_key),
                    existing_item_profile: None,
                    cipher_key: None,
                    signing_key: None,
                    allow_explicit_org_v1_downgrade: false,
                },
            )
            .expect("encrypt v2")
            .0
    };
    let cipher_key = engine
        .generate_cipher_key(&EncryptionProfile::V2)
        .expect("generate cipher key");
    let enc_cipher_key = engine
        .encrypt_for_container(
            cipher_key.as_bytes(),
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&user_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .expect("wrap cipher key")
        .0;
    let enc_cipher_name = engine
        .encrypt_for_container(
            b"Attachment Host",
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::User(&user_key),
                existing_item_profile: None,
                cipher_key: Some(&cipher_key),
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .expect("encrypt cipher name")
        .0;
    let enc_folder_name = enc("Initial Folder");
    let org_id = "org-v2-1";
    let org_key = fw_crypto::OrgKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_org_key = fw_crypto::wrap_org_key_v2(&user_key, &org_key, None)
        .expect("wrap org key v2")
        .0;
    let enc_col_name = engine
        .encrypt_for_container(
            b"Read Only Col",
            &EncryptContext {
                container_profile: EncryptionProfile::V2,
                container_key: ContainerKey::Org(&org_key),
                existing_item_profile: None,
                cipher_key: None,
                signing_key: None,
                allow_explicit_org_v1_downgrade: false,
            },
        )
        .expect("encrypt col name")
        .0;

    let base_cipher = json!({
        "id": TEST_CIPHER_ID,
        "type": 1,
        "name": enc_cipher_name,
        "key": enc_cipher_key,
        "revisionDate": "2026-12-24T00:00:00.000Z",
        "favorite": false,
        "collectionIds": [],
        "login": { "uris": [] }
    });

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&mock)
        .await;

    // Step 1: 2FA required challenge (matches when neither twoFactorToken nor newDeviceOtp sent).
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("grant_type=password"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "Two factor required.",
            "TwoFactorProviders": ["0"]
        })))
        .with_priority(3)
        .mount(&mock)
        .await;

    // Step 2: New device OTP challenge (when twoFactorToken present but newDeviceOtp missing).
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("twoFactorToken=123456"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "new device verification required"
        })))
        .with_priority(2)
        .mount(&mock)
        .await;

    // Step 3: Successful password login with both 2FA and newDeviceOtp.
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("twoFactorToken=123456"))
        .and(body_string_contains("newDeviceOtp=654321"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-access-1",
            "refresh_token": "tok-refresh-1",
            "expires_in": 3600,
            "Key": enc_user_key,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .with_priority(1)
        .mount(&mock)
        .await;

    // API key login mock.
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("grant_type=client_credentials"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-api-access",
            "refresh_token": "tok-api-refresh",
            "expires_in": 3600,
            "Key": enc_user_key,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": TEST_ACCOUNT_ID,
                "email": TEST_EMAIL,
                "key": enc_user_key
            },
            "ciphers": [base_cipher],
            "folders": [
                { "id": "folder-init", "name": enc_folder_name }
            ],
            "collections": [
                {
                    "id": "col-ro-1",
                    "organizationId": org_id,
                    "name": enc_col_name,
                    "readOnly": true,
                    "hidePasswords": true,
                    "manage": false
                }
            ],
            "organizations": [
                {
                    "id": org_id,
                    "name": "Team V2",
                    "key": enc_org_key,
                    "enabled": true
                }
            ]
        })))
        .mount(&mock)
        .await;

    // Folder CRUD mocks (echo back encrypted name submitted by core).
    Mock::given(method("POST"))
        .and(path("/api/folders"))
        .respond_with(|req: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).expect("folder json");
            ResponseTemplate::new(200).set_body_json(json!({
                "id": "folder-new-1",
                "name": body["name"],
                "revisionDate": "2026-12-24T01:00:00.000Z"
            }))
        })
        .mount(&mock)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/folders/folder-new-1"))
        .respond_with(|req: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).expect("folder json");
            ResponseTemplate::new(200).set_body_json(json!({
                "id": "folder-new-1",
                "name": body["name"],
                "revisionDate": "2026-12-24T02:00:00.000Z"
            }))
        })
        .mount(&mock)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/folders/folder-new-1"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mock)
        .await;

    // Attachment upload mocks (direct upload type 0).
    let uploaded_ciphertext = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    Mock::given(method("POST"))
        .and(path(format!("/api/ciphers/{TEST_CIPHER_ID}/attachment/v2")))
        .respond_with({
            let base_cipher = base_cipher.clone();
            let mock_url = mock_url.clone();
            move |req: &wiremock::Request| {
                let meta: serde_json::Value = serde_json::from_slice(&req.body).expect("init json");
                let mut c = base_cipher.clone();
                c["attachments"] = json!([{
                    "id": "att-1",
                    "fileName": meta["fileName"],
                    "key": meta["key"],
                    "size": meta["fileSize"]
                }]);
                ResponseTemplate::new(200).set_body_json(json!({
                    "url": format!("{mock_url}/api/upload/att-1"),
                    "fileUploadType": 0,
                    "cipherResponse": c
                }))
            }
        })
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/upload/att-1"))
        .respond_with({
            let uploaded_ciphertext = uploaded_ciphertext.clone();
            move |req: &wiremock::Request| {
                *uploaded_ciphertext.lock().unwrap() = req.body.clone();
                ResponseTemplate::new(200)
            }
        })
        .mount(&mock)
        .await;
    let mut client = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary");

    // 1. Login without 2FA -> TWO_FACTOR_REQUIRED
    let tf_err = client
        .call(AgentRequest::LoginPassword {
            server_url: mock_url.clone(),
            custom_ca_pem: None,
            email: TEST_EMAIL.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
            two_factor: None,
            new_device_otp: None,
        })
        .await
        .expect("login 2fa challenge");
    assert!(
        matches!(tf_err, AgentResponse::Err { ref code, .. } if code == "TWO_FACTOR_REQUIRED"),
        "expected TWO_FACTOR_REQUIRED, got {tf_err:?}"
    );

    // 2. Login with 2FA but no OTP -> NEW_DEVICE_OTP_REQUIRED
    let otp_err = client
        .call(AgentRequest::LoginPassword {
            server_url: mock_url.clone(),
            custom_ca_pem: None,
            email: TEST_EMAIL.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
            two_factor: Some(TwoFactorDto {
                provider: 0,
                token: Zeroizing::new("123456".to_string()),
                remember: false,
            }),
            new_device_otp: None,
        })
        .await
        .expect("login otp challenge");
    assert!(
        matches!(otp_err, AgentResponse::Err { ref code, .. } if code == "NEW_DEVICE_OTP_REQUIRED"),
        "expected NEW_DEVICE_OTP_REQUIRED, got {otp_err:?}"
    );

    // 3. Login with both 2FA and new device OTP -> Ok & unlocked
    let login_ok = client
        .call(AgentRequest::LoginPassword {
            server_url: mock_url.clone(),
            custom_ca_pem: None,
            email: TEST_EMAIL.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
            two_factor: Some(TwoFactorDto {
                provider: 0,
                token: Zeroizing::new("123456".to_string()),
                remember: false,
            }),
            new_device_otp: Some(Zeroizing::new("654321".to_string())),
        })
        .await
        .expect("login success");
    match login_ok {
        AgentResponse::Ok(v) => {
            assert_eq!(v["account_id"], json!(TEST_ACCOUNT_ID));
            assert_eq!(v["unlocked"], json!(true));
        }
        other => panic!("expected Ok on login, got {other:?}"),
    }

    // 4. ListOrganizations & ListCollections
    match client
        .call(AgentRequest::ListOrganizations)
        .await
        .expect("list orgs")
    {
        AgentResponse::Ok(v) => {
            let arr = v.as_array().expect("orgs array");
            assert_eq!(arr.len(), 1);
            assert_eq!(arr[0]["id"], json!(org_id));
            assert_eq!(arr[0]["name"], json!("Team V2"));
            assert_eq!(arr[0]["profile"], json!("v2"));
        }
        other => panic!("unexpected list orgs response: {other:?}"),
    }
    match client
        .call(AgentRequest::ListCollections)
        .await
        .expect("list cols")
    {
        AgentResponse::Ok(v) => {
            let arr = v.as_array().expect("cols array");
            assert_eq!(arr.len(), 1);
            assert_eq!(arr[0]["id"], json!("col-ro-1"));
            assert_eq!(arr[0]["name"], json!("Read Only Col"));
            assert_eq!(arr[0]["read_only"], json!(true));
            assert_eq!(arr[0]["hide_passwords"], json!(true));
        }
        other => panic!("unexpected list cols response: {other:?}"),
    }

    // 5. Folder CRUD
    match client
        .call(AgentRequest::ListFolders)
        .await
        .expect("list folders")
    {
        AgentResponse::Ok(v) => {
            let arr = v.as_array().expect("folders array");
            assert_eq!(arr.len(), 1);
            assert_eq!(arr[0]["name"], json!("Initial Folder"));
        }
        other => panic!("unexpected list folders response: {other:?}"),
    }
    match client
        .call(AgentRequest::CreateFolder {
            name: "Work".to_string(),
        })
        .await
        .expect("create folder")
    {
        AgentResponse::Ok(v) => {
            assert_eq!(v["id"], json!("folder-new-1"));
            assert_eq!(v["name"], json!("Work"));
        }
        other => panic!("unexpected create folder response: {other:?}"),
    }
    match client
        .call(AgentRequest::UpdateFolder {
            id: "folder-new-1".to_string(),
            name: "Work Updated".to_string(),
        })
        .await
        .expect("update folder")
    {
        AgentResponse::Ok(v) => {
            assert_eq!(v["id"], json!("folder-new-1"));
            assert_eq!(v["name"], json!("Work Updated"));
        }
        other => panic!("unexpected update folder response: {other:?}"),
    }
    match client
        .call(AgentRequest::DeleteFolder {
            id: "folder-new-1".to_string(),
        })
        .await
        .expect("delete folder")
    {
        AgentResponse::Ok(v) => assert_eq!(v["deleted"], json!(true)),
        other => panic!("unexpected delete folder response: {other:?}"),
    }
    match client
        .call(AgentRequest::ListFolders)
        .await
        .expect("list folders after delete")
    {
        AgentResponse::Ok(v) => {
            assert_eq!(v.as_array().map(Vec::len), Some(1));
        }
        other => panic!("unexpected list folders after delete: {other:?}"),
    }

    // 6. Attachment validation (invalid base64 & oversized base64) + real upload/download
    let bad_b64 = client
        .call(AgentRequest::UploadAttachment {
            cipher_id: TEST_CIPHER_ID.to_string(),
            file_name: "bad.txt".to_string(),
            bytes_base64: Zeroizing::new("!!!not-base64!!!".to_string()),
        })
        .await
        .expect("invalid base64 upload");
    assert!(
        matches!(bad_b64, AgentResponse::Err { ref code, .. } if code == "INVALID_INPUT"),
        "expected INVALID_INPUT for bad base64, got {bad_b64:?}"
    );

    let oversized = client
        .call(AgentRequest::UploadAttachment {
            cipher_id: TEST_CIPHER_ID.to_string(),
            file_name: "huge.bin".to_string(),
            bytes_base64: Zeroizing::new("A".repeat(14 * 1024 * 1024)),
        })
        .await
        .expect("oversized base64 upload");
    assert!(
        matches!(oversized, AgentResponse::Err { ref code, .. } if code == "INVALID_INPUT"),
        "expected INVALID_INPUT for oversized attachment, got {oversized:?}"
    );

    let attachment_plaintext = b"freshwarden-attachment-secret-payload";
    let uploaded = client
        .call(AgentRequest::UploadAttachment {
            cipher_id: TEST_CIPHER_ID.to_string(),
            file_name: "recovery.txt".to_string(),
            bytes_base64: Zeroizing::new(STANDARD.encode(attachment_plaintext)),
        })
        .await
        .expect("upload attachment");
    {
        let raw_upload = uploaded_ciphertext.lock().unwrap();
        assert!(
            !raw_upload.is_empty(),
            "expected multipart ciphertext upload"
        );
        assert!(
            !raw_upload
                .windows(attachment_plaintext.len())
                .any(|w| w == attachment_plaintext),
            "uploaded attachment must be encrypted, never plaintext"
        );
    }
    match uploaded {
        AgentResponse::Ok(v) => {
            let atts = v["attachments"].as_array().expect("attachments array");
            assert_eq!(atts.len(), 1);
            assert_eq!(atts[0]["id"], json!("att-1"));
            assert_eq!(atts[0]["file_name"], json!("recovery.txt"));
        }
        other => panic!("unexpected upload attachment response: {other:?}"),
    }

    let downloaded = client
        .call(AgentRequest::DownloadAttachment {
            cipher_id: TEST_CIPHER_ID.to_string(),
            attachment_id: "att-1".to_string(),
        })
        .await
        .expect("download attachment");
    match downloaded {
        AgentResponse::Ok(v) => {
            let b64 = v["bytes_base64"].as_str().expect("bytes_base64 string");
            assert_eq!(
                STANDARD.decode(b64).expect("decode downloaded attachment"),
                attachment_plaintext
            );
        }
        other => panic!("unexpected download attachment response: {other:?}"),
    }

    // 7. Biometric opt-in (default false -> enable -> lock -> unlock with biometrics -> disable)
    match client
        .call(AgentRequest::BiometricStatus)
        .await
        .expect("bio status default")
    {
        AgentResponse::Ok(v) => {
            assert_eq!(v["available"], json!(true));
            assert_eq!(v["enabled_by_user"], json!(false));
        }
        other => panic!("unexpected bio status: {other:?}"),
    }
    let bio_denied = client
        .call(AgentRequest::UnlockWithBiometrics {
            account_id: TEST_ACCOUNT_ID.to_string(),
        })
        .await
        .expect("bio unlock before opt-in");
    assert!(matches!(bio_denied, AgentResponse::Err { .. }));

    match client
        .call(AgentRequest::SetBiometricUnlock { enabled: true })
        .await
        .expect("enable bio")
    {
        AgentResponse::Ok(v) => assert_eq!(v["enabled_by_user"], json!(true)),
        other => panic!("unexpected set bio response: {other:?}"),
    }
    assert!(matches!(
        client.call(AgentRequest::Lock).await.expect("lock"),
        AgentResponse::Ok(_)
    ));
    match client
        .call(AgentRequest::UnlockWithBiometrics {
            account_id: TEST_ACCOUNT_ID.to_string(),
        })
        .await
        .expect("bio unlock after opt-in")
    {
        AgentResponse::Ok(v) => {
            assert_eq!(v["unlocked"], json!(true));
            // Server is reachable and stored token is valid, so biometric unlock reconnects online.
            assert_eq!(v["online"], json!(true));
            assert_eq!(v["account_id"], json!(TEST_ACCOUNT_ID));
        }
        other => panic!("unexpected bio unlock response: {other:?}"),
    }
    match client
        .call(AgentRequest::SetBiometricUnlock { enabled: false })
        .await
        .expect("disable bio")
    {
        AgentResponse::Ok(v) => assert_eq!(v["enabled_by_user"], json!(false)),
        other => panic!("unexpected disable bio response: {other:?}"),
    }

    // 8. API key login leaves vault locked while storing token; Logout while LOCKED clears token.
    match client
        .call(AgentRequest::LoginApiKey {
            server_url: mock_url.clone(),
            custom_ca_pem: None,
            client_id: "user.api".to_string(),
            client_secret: Zeroizing::new("api-secret".to_string()),
        })
        .await
        .expect("api key login")
    {
        AgentResponse::Ok(v) => {
            assert_eq!(v["account_id"], json!(TEST_ACCOUNT_ID));
            assert_eq!(v["unlocked"], json!(false));
            assert_eq!(v["online"], json!(false));
        }
        other => panic!("unexpected api key login response: {other:?}"),
    }
    match client
        .call(AgentRequest::Status)
        .await
        .expect("status after api key login")
    {
        AgentResponse::Ok(v) => {
            assert_eq!(v["account_id"], json!(TEST_ACCOUNT_ID));
            assert_eq!(v["unlocked"], json!(false));
            assert_eq!(v["online"], json!(false));
        }
        other => panic!("unexpected status after api key login: {other:?}"),
    }
    assert!(secrets
        .get_secret(&AccountId(TEST_ACCOUNT_ID.to_string()), "access_token")
        .expect("get access_token")
        .is_some());

    match client
        .call(AgentRequest::Logout)
        .await
        .expect("logout locked")
    {
        AgentResponse::Ok(v) => {
            assert_eq!(v["logged_out"], json!(true));
            assert_eq!(v["unlocked"], json!(false));
        }
        other => panic!("unexpected logout response: {other:?}"),
    }
    assert!(secrets
        .get_secret(&AccountId(TEST_ACCOUNT_ID.to_string()), "access_token")
        .expect("get access_token after logout")
        .is_none());
    assert!(secrets
        .get_secret(&AccountId(TEST_ACCOUNT_ID.to_string()), "refresh_token")
        .expect("get refresh_token after logout")
        .is_none());

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_server_switch_while_unlocked_emits_locked_and_resets_passkey_counter() {
    let dir = TempEndpointDir::new("fw-agent-switch-lock");
    let (server, handle, _) = spawn_server(&dir, 300, 100).await;

    let sub_client = AgentClient::connect(&dir.primary())
        .await
        .expect("connect subscriber");
    let mut events = sub_client
        .subscribe_events()
        .await
        .expect("subscribe events");

    let mut primary = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary");
    assert!(matches!(
        primary
            .call(AgentRequest::Unlock {
                account_id: TEST_ACCOUNT_ID.to_string(),
                password: Zeroizing::new(TEST_PASSWORD.to_string()),
            })
            .await
            .expect("unlock"),
        AgentResponse::Ok(_)
    ));
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("unlocked event timeout")
            .unwrap()
            .unwrap(),
        AgentEvent::Unlocked
    );

    // Saturate the per-session ephemeral passkey counter (64 max).
    let mut nm = AgentClient::connect(&dir.nm()).await.expect("connect nm");
    let make_pk_req = || AgentRequest::PasskeyCreate {
        req: json!({
            "rp_id": "example.com",
            "rp_name": "Example",
            "user_id": URL_SAFE_NO_PAD.encode(b"user-switch"),
            "user_name": "alice",
            "user_display_name": "Alice",
            "challenge": URL_SAFE_NO_PAD.encode(b"challenge-switch"),
            "origin": "https://example.com"
        }),
    };
    for i in 0..64 {
        let resp = nm.call(make_pk_req()).await.expect("ephemeral passkey");
        assert!(
            matches!(resp, AgentResponse::Ok(_)),
            "expected Ok for passkey #{i}, got {resp:?}"
        );
    }
    let capped = nm
        .call(make_pk_req())
        .await
        .expect("65th ephemeral passkey");
    assert!(
        matches!(capped, AgentResponse::Err { ref code, .. } if code == "RATE_LIMITED"),
        "expected RATE_LIMITED before server switch, got {capped:?}"
    );

    // Switch to a different server whose login fails with TWO_FACTOR_REQUIRED.
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "Two factor required.",
            "TwoFactorProviders": ["0"]
        })))
        .mount(&mock)
        .await;

    let fail_login = primary
        .call(AgentRequest::LoginPassword {
            server_url: mock.uri(),
            custom_ca_pem: None,
            email: TEST_EMAIL.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
            two_factor: None,
            new_device_otp: None,
        })
        .await
        .expect("login on switched server");
    assert!(
        matches!(fail_login, AgentResponse::Err { ref code, .. } if code == "TWO_FACTOR_REQUIRED"),
        "expected TWO_FACTOR_REQUIRED, got {fail_login:?}"
    );

    // Subscribers must immediately receive AgentEvent::Locked even though login failed.
    let locked_ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("locked event timeout after server switch")
        .unwrap()
        .unwrap();
    assert_eq!(locked_ev, AgentEvent::Locked);

    match primary.call(AgentRequest::Status).await.expect("status") {
        AgentResponse::Ok(v) => assert_eq!(v["unlocked"], json!(false)),
        other => panic!("expected unlocked=false after server switch, got {other:?}"),
    }

    // Because `server.rs` checks the passkey cap before calling `VaultCore::passkey_create`,
    // getting `LOCKED` instead of `RATE_LIMITED` proves the counter was reset on server switch.
    let after_switch_pk = nm.call(make_pk_req()).await.expect("passkey after switch");
    assert!(
        matches!(after_switch_pk, AgentResponse::Err { ref code, .. } if code == "LOCKED"),
        "expected LOCKED (counter reset) instead of RATE_LIMITED, got {after_switch_pk:?}"
    );

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_shutdown_ipc_denied_on_nm_and_stops_server_on_primary() {
    let dir = TempEndpointDir::new("fw-agent-shutdown-ipc");
    let (server, handle, _secrets) = spawn_server_with_secrets(&dir, 300, 100);
    let mut primary = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary");
    let mut nm = AgentClient::connect(&dir.nm()).await.expect("connect nm");

    assert!(!is_request_allowed(
        EndpointKind::RestrictedNativeMessaging,
        &AgentRequest::Shutdown
    ));
    let nm_resp = nm
        .call(AgentRequest::Shutdown)
        .await
        .expect("send Shutdown on NM");
    assert!(
        matches!(nm_resp, AgentResponse::Err { ref code, .. } if code == "FORBIDDEN_SCOPE"),
        "expected FORBIDDEN_SCOPE for Shutdown on NM, got {nm_resp:?}"
    );

    let mut events = AgentClient::connect(&dir.primary())
        .await
        .expect("connect events")
        .subscribe_events()
        .await
        .expect("subscribe events");

    let primary_resp = primary
        .call(AgentRequest::Shutdown)
        .await
        .expect("send Shutdown on primary");
    assert_eq!(
        primary_resp,
        AgentResponse::Ok(json!({ "shutting_down": true }))
    );

    let ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("locked event timeout on shutdown")
        .expect("event stream item")
        .expect("event decode");
    assert_eq!(ev, AgentEvent::Locked);

    timeout(Duration::from_secs(3), handle)
        .await
        .expect("server should exit promptly after Shutdown")
        .expect("server task join");
    let _ = server;
}

#[tokio::test]
async fn test_primary_ipc_export_and_offline_account_lifecycle_guards() {
    let dir = TempEndpointDir::new("fw-agent-lifecycle");
    let (server, _handle, _clock) = spawn_server(&dir, 300, 100).await;
    let mut primary = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary");

    let unlock = primary
        .call(AgentRequest::Unlock {
            account_id: TEST_ACCOUNT_ID.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
        })
        .await
        .expect("unlock offline");
    assert!(matches!(unlock, AgentResponse::Ok(_)));

    let bad_pw = primary
        .call(AgentRequest::ExportVault {
            master_password: Zeroizing::new("wrong-password".to_string()),
            format: "json".to_string(),
            export_password: None,
        })
        .await
        .expect("export bad pw");
    assert!(
        matches!(bad_pw, AgentResponse::Err { .. }),
        "expected error for wrong export master password, got {bad_pw:?}"
    );

    let ok_export = primary
        .call(AgentRequest::ExportVault {
            master_password: Zeroizing::new(TEST_PASSWORD.to_string()),
            format: "json".to_string(),
            export_password: None,
        })
        .await
        .expect("export ok");
    match ok_export {
        AgentResponse::Ok(val) => {
            assert_eq!(val["format"], json!("json"));
            let inner: serde_json::Value =
                serde_json::from_str(val["data"].as_str().expect("data str")).expect("valid json");
            assert_eq!(inner["encrypted"], json!(false));
        }
        other => panic!("expected Ok export, got {other:?}"),
    }

    let change_offline = primary
        .call(AgentRequest::ChangeMasterPassword {
            current_password: Zeroizing::new(TEST_PASSWORD.to_string()),
            new_password: Zeroizing::new("rotated-password".to_string()),
            new_hint: None,
        })
        .await
        .expect("change password offline");
    assert!(
        matches!(change_offline, AgentResponse::Err { ref code, .. } if code == "NETWORK_REQUIRED"),
        "expected NETWORK_REQUIRED offline, got {change_offline:?}"
    );

    let delete_offline = primary
        .call(AgentRequest::DeleteAccount {
            master_password: Zeroizing::new(TEST_PASSWORD.to_string()),
        })
        .await
        .expect("delete account offline");
    assert!(
        matches!(delete_offline, AgentResponse::Err { ref code, .. } if code == "NETWORK_REQUIRED"),
        "expected NETWORK_REQUIRED offline, got {delete_offline:?}"
    );

    let set_dbg = primary
        .call(AgentRequest::SetDebugMode { enabled: true })
        .await
        .expect("set debug mode");
    assert!(matches!(set_dbg, AgentResponse::Ok(v) if v["debug_mode"] == json!(true)));
    let logs = primary
        .call(AgentRequest::GetDebugLogs { limit: Some(20) })
        .await
        .expect("get debug logs");
    assert!(matches!(logs, AgentResponse::Ok(v) if v["debug_mode"] == json!(true)));
    let cleared = primary
        .call(AgentRequest::ClearDebugLogs)
        .await
        .expect("clear debug logs");
    assert!(matches!(cleared, AgentResponse::Ok(v) if v["cleared"] == json!(true)));

    server.shutdown();
}

#[tokio::test]
async fn test_stream_events_peer_disconnect_decrements_primary_subscribers() {
    let dir = TempEndpointDir::new("fw-agent-sub-eof");
    let (server, handle, _) = spawn_server(&dir, 300, 100).await;

    let sub = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary subscriber");
    let events = sub.subscribe_events().await.expect("subscribe events");

    let mut nm = AgentClient::connect(&dir.nm()).await.expect("connect nm");
    let connected_resp = nm
        .call(AgentRequest::RequestDesktopUnlock {
            reason: "check connected".into(),
        })
        .await
        .expect("unlock request while subscribed");
    assert!(
        matches!(connected_resp, AgentResponse::Ok(ref v) if v["primary_connected"] == json!(true)),
        "expected primary_connected=true while subscribed, got {connected_resp:?}"
    );

    // Drop the subscriber stream without any server-side events being sent.
    drop(events);

    // Poll briefly for the server's stream_events read probe to observe EOF and decrement count.
    let mut observed_disconnected = false;
    for _ in 0..40 {
        let resp = nm
            .call(AgentRequest::RequestDesktopUnlock {
                reason: "check disconnected".into(),
            })
            .await
            .expect("unlock request after drop");
        if matches!(resp, AgentResponse::Ok(ref v) if v["primary_connected"] == json!(false)) {
            observed_disconnected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        observed_disconnected,
        "dropping primary event subscriber must decrement primary_subscribers promptly on peer EOF"
    );

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_get_item_totp_nm_scoped_and_never_exposes_secret() {
    assert!(is_request_allowed(
        EndpointKind::RestrictedNativeMessaging,
        &AgentRequest::GetItemTotp {
            id: TEST_CIPHER_ID.to_string(),
            url: "https://example.com/login".to_string(),
        }
    ));

    let dir = TempEndpointDir::new("fw-agent-item-totp");
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let master_key = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .expect("derive master key");
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_user_key = wrap_user_key_v2(&master_key, &user_key, None)
        .expect("wrap user key v2")
        .0;
    let enc = |pt: &str| {
        engine
            .encrypt_for_container(
                pt.as_bytes(),
                &EncryptContext {
                    container_profile: EncryptionProfile::V2,
                    container_key: ContainerKey::User(&user_key),
                    existing_item_profile: None,
                    cipher_key: None,
                    signing_key: None,
                    allow_explicit_org_v1_downgrade: false,
                },
            )
            .expect("encrypt v2")
            .0
    };

    let raw_secret = "JBSWY3DPEHPK3PXP";
    let with_totp = json!({
        "id": "cipher-with-totp",
        "type": 1,
        "name": enc("Site With TOTP"),
        "revisionDate": "2026-12-24T00:00:00.000Z",
        "favorite": false,
        "collectionIds": [],
        "login": {
            "username": enc("alice"),
            "password": enc("pw"),
            "totp": enc(raw_secret),
            "uris": [{ "uri": enc("https://example.com/login"), "match": 0 }]
        }
    });
    let no_totp = json!({
        "id": "cipher-no-totp",
        "type": 1,
        "name": enc("Site Without TOTP"),
        "revisionDate": "2026-12-24T00:00:00.000Z",
        "favorite": false,
        "collectionIds": [],
        "login": {
            "username": enc("bob"),
            "password": enc("pw"),
            "uris": [{ "uri": enc("https://example.com/login"), "match": 0 }]
        }
    });
    let trashed_totp = json!({
        "id": "cipher-trashed-totp",
        "type": 1,
        "name": enc("Trashed TOTP"),
        "revisionDate": "2026-12-24T00:00:00.000Z",
        "deletedDate": "2026-12-25T00:00:00.000Z",
        "favorite": false,
        "collectionIds": [],
        "login": {
            "username": enc("carol"),
            "password": enc("pw"),
            "totp": enc(raw_secret),
            "uris": [{ "uri": enc("https://example.com/login"), "match": 0 }]
        }
    });

    let mut store = VaultStore::open(Path::new(":memory:")).expect("open store");
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: AccountId(TEST_ACCOUNT_ID.to_string()),
                server_url: "http://127.0.0.1:9".to_string(),
                identity_url: "http://127.0.0.1:9/identity".to_string(),
                email: TEST_EMAIL.to_string(),
                kdf_json: json!({ "kdf": 0, "kdfIterations": TEST_KDF_ITERATIONS }).to_string(),
                encrypted_profile_key: enc_user_key,
                encrypted_private_key: None,
                user_decryption_options_json: None,
                account_revision: Some("2026-12-24T00:00:00.000Z".to_string()),
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: Some(1_700_000_000),
            },
            ciphers: vec![
                ("cipher-with-totp".into(), with_totp.to_string()),
                ("cipher-no-totp".into(), no_totp.to_string()),
                ("cipher-trashed-totp".into(), trashed_totp.to_string()),
            ],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .expect("seed snapshot");

    let endpoints = ServerEndpoints::self_hosted("http://127.0.0.1:9", None).expect("endpoints");
    let api = BitwardenApiClient::new(
        endpoints,
        "dev-agent-totp".to_string(),
        "FreshWarden".to_string(),
    )
    .expect("api");
    let core = Arc::new(Mutex::new(VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        store,
        Arc::new(InMemorySecretStore::new()),
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    )));
    let server = Arc::new(
        AgentServer::bind(
            AgentConfig {
                primary_endpoint: dir.primary(),
                nm_endpoint: dir.nm(),
                lock_check_interval_ms: 100,
            },
            core,
        )
        .expect("bind"),
    );
    let handle = tokio::spawn({
        let server = server.clone();
        async move {
            server.run().await.expect("run");
        }
    });

    let mut primary = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary");
    let mut nm = AgentClient::connect(&dir.nm()).await.expect("connect nm");

    // 1. Locked vault must reject GetItemTotp with LOCKED.
    let locked_resp = nm
        .call(AgentRequest::GetItemTotp {
            id: "cipher-with-totp".into(),
            url: "https://example.com/login".into(),
        })
        .await
        .expect("call while locked");
    assert!(matches!(
        locked_resp,
        AgentResponse::Err { ref code, .. } if code == "LOCKED"
    ));

    // Unlock vault.
    assert!(matches!(
        primary
            .call(AgentRequest::Unlock {
                account_id: TEST_ACCOUNT_ID.into(),
                password: Zeroizing::new(TEST_PASSWORD.to_string()),
            })
            .await
            .expect("unlock"),
        AgentResponse::Ok(_)
    ));

    // 2. Non-matching URL must be rejected with FORBIDDEN_SCOPE.
    let wrong_url = nm
        .call(AgentRequest::GetItemTotp {
            id: "cipher-with-totp".into(),
            url: "https://evil.example.org/login".into(),
        })
        .await
        .expect("wrong url");
    assert!(matches!(
        wrong_url,
        AgentResponse::Err { ref code, .. } if code == "FORBIDDEN_SCOPE"
    ));

    // 3. Trashed item must be rejected.
    let trashed_resp = nm
        .call(AgentRequest::GetItemTotp {
            id: "cipher-trashed-totp".into(),
            url: "https://example.com/login".into(),
        })
        .await
        .expect("trashed item");
    assert!(matches!(
        trashed_resp,
        AgentResponse::Err { ref code, .. } if code == "FORBIDDEN_SCOPE" || code == "NOT_FOUND"
    ));

    // 4. Item without TOTP must return INVALID_INPUT.
    let missing_totp = nm
        .call(AgentRequest::GetItemTotp {
            id: "cipher-no-totp".into(),
            url: "https://example.com/login".into(),
        })
        .await
        .expect("no totp");
    assert!(matches!(
        missing_totp,
        AgentResponse::Err { ref code, .. } if code == "INVALID_INPUT"
    ));

    // 5. Matching active item returns live TOTP code + remaining_secs + period, NEVER raw secret.
    let ok_resp = nm
        .call(AgentRequest::GetItemTotp {
            id: "cipher-with-totp".into(),
            url: "https://example.com/login".into(),
        })
        .await
        .expect("get item totp");
    match ok_resp {
        AgentResponse::Ok(v) => {
            let serialized = v.to_string();
            assert!(
                !serialized.contains(raw_secret),
                "GetItemTotp must NEVER expose the raw TOTP secret"
            );
            let code = v["code"].as_str().expect("totp code");
            assert_eq!(code.len(), 6);
            assert!(code.chars().all(|c| c.is_ascii_digit()));
            assert_eq!(v["period"], json!(30));
            let rem = v["remaining_secs"].as_u64().expect("remaining_secs");
            assert!((1..=30).contains(&rem));
        }
        other => panic!("expected Ok TOTP response, got {other:?}"),
    }

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_agent_server_connection_cap_and_task_reaping() {
    let dir = TempEndpointDir::new("fw-agent-cap");
    let (core, _clock) = seed_core(300);
    let server = Arc::new(
        AgentServer::bind(
            AgentConfig {
                primary_endpoint: dir.primary(),
                nm_endpoint: dir.nm(),
                lock_check_interval_ms: 100,
            },
            core,
        )
        .expect("bind")
        .with_max_connections(2),
    );
    let handle = tokio::spawn({
        let server = server.clone();
        async move {
            server.run().await.expect("run");
        }
    });

    let mut c1 = AgentClient::connect(&dir.primary()).await.expect("c1");
    let mut c2 = AgentClient::connect(&dir.primary()).await.expect("c2");
    assert!(matches!(
        c1.call(AgentRequest::Status).await.expect("c1 status"),
        AgentResponse::Ok(_)
    ));
    assert!(matches!(
        c2.call(AgentRequest::Status).await.expect("c2 status"),
        AgentResponse::Ok(_)
    ));

    // A 3rd simultaneous client must be rejected/closed because max_connections == 2.
    if let Ok(mut c3) = AgentClient::connect(&dir.primary()).await {
        let res = timeout(Duration::from_secs(2), c3.call(AgentRequest::Status))
            .await
            .expect("c3 call must not hang");
        assert!(
            res.is_err(),
            "connection beyond max_connections cap must be rejected, got {res:?}"
        );
    }

    // Dropping c1 frees a permit; a new client must then succeed.
    drop(c1);
    let mut recovered = false;
    for _ in 0..40 {
        if let Ok(mut c4) = AgentClient::connect(&dir.primary()).await {
            if matches!(
                c4.call(AgentRequest::Status).await,
                Ok(AgentResponse::Ok(_))
            ) {
                recovered = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        recovered,
        "after closing a connection, a new client must be accepted"
    );

    drop(c2);
    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_lock_and_shutdown_cancel_slow_http_sync_promptly() {
    let mock = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let master_key = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .expect("derive master key");
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_user_key = wrap_user_key_v2(&master_key, &user_key, None)
        .expect("wrap user key v2")
        .0;

    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "slow-sync-access-token",
            "refresh_token": "slow-sync-refresh-token",
            "expires_in": 3600,
            "Key": enc_user_key,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&mock)
        .await;

    // Initial login sync succeeds immediately; subsequent /api/sync requests stall for 30s.
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": TEST_ACCOUNT_ID,
                "email": TEST_EMAIL,
                "key": enc_user_key
            },
            "ciphers": [],
            "folders": [],
            "collections": [],
            "organizations": []
        })))
        .up_to_n_times(1)
        .mount(&mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(30))
                .set_body_json(json!({
                    "profile": {
                        "id": TEST_ACCOUNT_ID,
                        "email": TEST_EMAIL,
                        "key": enc_user_key
                    },
                    "ciphers": [],
                    "folders": [],
                    "collections": [],
                    "organizations": []
                })),
        )
        .mount(&mock)
        .await;

    let dir = TempEndpointDir::new("fw-agent-cancel-http");
    let (server, handle, _secrets) = spawn_server_with_secrets(&dir, 300, 100);

    let mut primary = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary");
    let login = primary
        .call(AgentRequest::LoginPassword {
            server_url: mock.uri(),
            custom_ca_pem: None,
            email: TEST_EMAIL.into(),
            password: Zeroizing::new(TEST_PASSWORD.into()),
            two_factor: None,
            new_device_otp: None,
        })
        .await
        .expect("login");
    assert!(matches!(login, AgentResponse::Ok(_)), "login: {login:?}");

    // 1. Start slow Sync on client A; Lock on client B must NOT block for 30s.
    let primary_path = dir.primary();
    let slow_sync = tokio::spawn(async move {
        let mut c = AgentClient::connect(&primary_path).await.expect("cA");
        c.call(AgentRequest::Sync).await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let lock_resp = timeout(Duration::from_secs(2), primary.call(AgentRequest::Lock))
        .await
        .expect("Lock must not starve behind 30s slow HTTP sync")
        .expect("lock ipc");
    assert!(matches!(lock_resp, AgentResponse::Ok(_)));

    let sync_resp = timeout(Duration::from_secs(2), slow_sync)
        .await
        .expect("slow sync task must exit promptly after Lock")
        .expect("join")
        .expect("sync response");
    assert!(
        matches!(sync_resp, AgentResponse::Err { ref code, .. } if code == "LOCKED"),
        "expected cancelled Sync to return LOCKED, got {sync_resp:?}"
    );

    // 2. Re-unlock and start another slow Sync; Shutdown must NOT block for 30s.
    let primary_path2 = dir.primary();
    let slow_login = tokio::spawn(async move {
        let mut c = AgentClient::connect(&primary_path2).await.expect("cA2");
        c.call(AgentRequest::Unlock {
            account_id: TEST_ACCOUNT_ID.into(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
        })
        .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let shutdown_resp = timeout(Duration::from_secs(2), primary.call(AgentRequest::Shutdown))
        .await
        .expect("Shutdown must not starve behind slow HTTP call")
        .expect("shutdown ipc");
    assert!(matches!(shutdown_resp, AgentResponse::Ok(_)));

    let _ = timeout(Duration::from_secs(2), slow_login)
        .await
        .expect("slow unlock task must exit promptly on Shutdown");
    timeout(Duration::from_secs(3), handle)
        .await
        .expect("server must finish shutdown promptly")
        .expect("server join");
    let _ = server;
}

#[tokio::test]
async fn test_status_unlock_metadata_structured_downgrade_details_and_no_spurious_sync_lock() {
    let dir = TempEndpointDir::new("fw-agent-meta-sync");
    let (server, handle, _clock) = spawn_server(&dir, 300, 50).await;

    let sub = AgentClient::connect(&dir.primary())
        .await
        .expect("connect sub");
    let mut events = sub.subscribe_events().await.expect("subscribe");

    let mut client = AgentClient::connect(&dir.primary())
        .await
        .expect("connect client");

    // 1. [P0-10] Status includes encryption_profile and last_sync_utc even while locked.
    match client.call(AgentRequest::Status).await.expect("status") {
        AgentResponse::Ok(v) => {
            assert_eq!(v["unlocked"], json!(false));
            assert_eq!(v["encryption_profile"], json!("v2"));
            assert_eq!(v["last_sync_utc"], json!(1_700_000_000));
        }
        other => panic!("expected Ok status, got {other:?}"),
    }

    // 2. [P0-11] Calling Sync while already locked must NOT emit a spurious Locked event.
    let locked_sync = client
        .call(AgentRequest::Sync)
        .await
        .expect("sync while locked");
    assert!(
        matches!(locked_sync, AgentResponse::Err { ref code, .. } if code == "LOCKED"),
        "expected LOCKED error, got {locked_sync:?}"
    );
    assert!(
        timeout(Duration::from_millis(120), events.next())
            .await
            .is_err(),
        "Sync while already locked must not broadcast AgentEvent::Locked"
    );

    // 3. [P0-10] Unlock response includes encryption_profile, last_sync_utc, email, server_url.
    match client
        .call(AgentRequest::Unlock {
            account_id: TEST_ACCOUNT_ID.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
        })
        .await
        .expect("unlock")
    {
        AgentResponse::Ok(v) => {
            assert_eq!(v["unlocked"], json!(true));
            assert_eq!(v["email"], json!(TEST_EMAIL));
            assert_eq!(v["encryption_profile"], json!("v2"));
            assert_eq!(v["last_sync_utc"], json!(1_700_000_000));
        }
        other => panic!("expected Ok unlock, got {other:?}"),
    }
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("unlocked event")
            .expect("stream ok")
            .expect("event"),
        AgentEvent::Unlocked
    );

    // 4. Structured downgrade details on AgentResponse::Err.
    let dg = fw_agent::protocol::core_error_to_response(
        fw_core::CoreError::DowngradeConfirmationRequired {
            from: fw_crypto::EncryptionProfile::V2,
            to: fw_crypto::EncryptionProfile::Unknown("v0".to_string()),
        },
    );
    match dg {
        AgentResponse::Err { code, details, .. } => {
            assert_eq!(code, "DOWNGRADE_CONFIRMATION_REQUIRED");
            let d = details.expect("structured details must be populated");
            assert_eq!(d["downgrade_from"], json!("v2"));
            assert_eq!(d["downgrade_to"], json!({ "unknown": "v0" }));
        }
        other => panic!("expected Err, got {other:?}"),
    }

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_idle_expired_sync_calls_fail_closed_and_broadcast_locked() {
    let dir = TempEndpointDir::new("fw-agent-idle-sync");
    // Use a very long background watcher interval so the sync IPC calls themselves must enforce
    // check_idle_timeout() before touching any decrypted vault data.
    let (server, handle, clock) = spawn_server(&dir, 60, 60_000).await;

    let sub = AgentClient::connect(&dir.primary())
        .await
        .expect("connect sub");
    let mut events = sub.subscribe_events().await.expect("subscribe");
    let mut primary = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary");
    let mut nm = AgentClient::connect(&dir.nm()).await.expect("connect nm");

    let cases: Vec<(&str, bool, AgentRequest)> = vec![
        (
            "GetFillCredentials",
            true,
            AgentRequest::GetFillCredentials {
                id: TEST_CIPHER_ID.to_string(),
                url: "https://example.com/login".to_string(),
            },
        ),
        ("List", false, AgentRequest::List),
        (
            "Search",
            false,
            AgentRequest::Search {
                query: "Example".to_string(),
            },
        ),
        (
            "MatchUris",
            true,
            AgentRequest::MatchUris {
                url: "https://example.com/login".to_string(),
            },
        ),
        (
            "Get",
            false,
            AgentRequest::Get {
                id: TEST_CIPHER_ID.to_string(),
            },
        ),
        (
            "RecordItemUse",
            false,
            AgentRequest::RecordItemUse {
                id: TEST_CIPHER_ID.to_string(),
                used_at_ms: None,
            },
        ),
        (
            "CheckCredentialSave",
            true,
            AgentRequest::CheckCredentialSave {
                url: "https://example.com/login".to_string(),
                username: "alice".to_string(),
                password: Zeroizing::new("secret".to_string()),
            },
        ),
        ("ListFolders", false, AgentRequest::ListFolders),
        ("ListCollections", false, AgentRequest::ListCollections),
        ("ListOrganizations", false, AgentRequest::ListOrganizations),
        (
            "SetBiometricUnlock",
            false,
            AgentRequest::SetBiometricUnlock { enabled: true },
        ),
        (
            "ExportVault",
            false,
            AgentRequest::ExportVault {
                master_password: Zeroizing::new(TEST_PASSWORD.to_string()),
                format: "json".to_string(),
                export_password: None,
            },
        ),
    ];

    for (label, use_nm, req) in cases {
        assert!(
            matches!(
                primary
                    .call(AgentRequest::Unlock {
                        account_id: TEST_ACCOUNT_ID.to_string(),
                        password: Zeroizing::new(TEST_PASSWORD.to_string()),
                    })
                    .await
                    .expect("unlock"),
                AgentResponse::Ok(_)
            ),
            "{label}: unlock failed"
        );
        assert_eq!(
            timeout(Duration::from_secs(2), events.next())
                .await
                .expect("unlocked event timeout")
                .expect("stream ok")
                .expect("event"),
            AgentEvent::Unlocked,
            "{label}: expected Unlocked event"
        );

        // Expire idle timeout on both monotonic and wall clocks.
        clock.advance_both(Duration::from_secs(61));

        let resp = if use_nm {
            nm.call(req).await.expect("nm call")
        } else {
            primary.call(req).await.expect("primary call")
        };
        assert!(
            matches!(resp, AgentResponse::Err { ref code, .. } if code == "LOCKED"),
            "{label}: expired session must fail closed with LOCKED (never leak data), got {resp:?}"
        );

        let ev = timeout(Duration::from_secs(2), events.next())
            .await
            .expect("locked event timeout")
            .expect("stream ok")
            .expect("event");
        assert_eq!(
            ev,
            AgentEvent::Locked,
            "{label}: expired sync call must emit AgentEvent::Locked (and never ItemUsed)"
        );
    }

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_unlock_and_biometric_unlock_idle_expiry_mid_reconnect_emit_locked_and_fail_closed() {
    use std::sync::atomic::AtomicBool;

    let dir = TempEndpointDir::new("fw-agent-unlock-idle-mid");
    let mock = MockServer::start().await;
    let mock_url = mock.uri();

    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let master_key = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .expect("derive master key");
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_user_key = wrap_user_key_v2(&master_key, &user_key, None)
        .expect("wrap user key v2")
        .0;

    let clock = Arc::new(MockClock::new(1_700_000_000));
    let advance_on_sync = Arc::new(AtomicBool::new(false));
    let sync_body = json!({
        "profile": {
            "id": TEST_ACCOUNT_ID,
            "email": TEST_EMAIL,
            "key": enc_user_key,
        },
        "folders": [],
        "collections": [],
        "ciphers": [],
        "organizations": []
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with({
            let clock = Arc::clone(&clock);
            let advance_on_sync = Arc::clone(&advance_on_sync);
            let sync_body = sync_body.clone();
            move |_req: &wiremock::Request| {
                if advance_on_sync.load(Ordering::SeqCst) {
                    // Simulate idle timeout expiring while the reconnect HTTP await is in flight.
                    clock.advance_both(Duration::from_secs(61));
                }
                ResponseTemplate::new(200).set_body_json(sync_body.clone())
            }
        })
        .mount(&mock)
        .await;

    let mut store = VaultStore::open(Path::new(":memory:")).expect("open store");
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: AccountId(TEST_ACCOUNT_ID.to_string()),
                server_url: format!("{mock_url}/api"),
                identity_url: format!("{mock_url}/identity"),
                email: TEST_EMAIL.to_string(),
                kdf_json: json!({
                    "kdf": 0,
                    "kdfIterations": TEST_KDF_ITERATIONS
                })
                .to_string(),
                encrypted_profile_key: enc_user_key,
                encrypted_private_key: None,
                user_decryption_options_json: None,
                account_revision: Some("2026-12-24T00:00:00.000Z".to_string()),
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: Some(1_700_000_000),
            },
            ciphers: vec![],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .expect("seed snapshot");

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret(
            &AccountId(TEST_ACCOUNT_ID.to_string()),
            "access_token",
            b"stored-access-token",
        )
        .expect("seed access token");

    let endpoints = ServerEndpoints::self_hosted(&mock_url, None).expect("endpoints");
    let api = BitwardenApiClient::new(endpoints, "agent-mid-dev".into(), "FreshWarden".into())
        .expect("api");
    let core = Arc::new(Mutex::new(VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        store,
        secrets,
        api,
        clock.clone(),
        60,
    )));

    // Use a very long watcher interval so `fw-core`'s own `check_idle_timeout()` inside
    // `try_reconnect_online()` is what locks the vault and returns `Ok(())`.
    let server = Arc::new(
        AgentServer::bind(
            AgentConfig {
                primary_endpoint: dir.primary(),
                nm_endpoint: dir.nm(),
                lock_check_interval_ms: 60_000,
            },
            core,
        )
        .expect("bind"),
    );
    let handle = tokio::spawn({
        let server = server.clone();
        async move {
            let _ = server.run().await;
        }
    });

    let mut primary = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary");
    let mut events = AgentClient::connect(&dir.primary())
        .await
        .expect("connect events")
        .subscribe_events()
        .await
        .expect("subscribe events");

    // Initial clean unlock so we can enroll biometric unlock, then lock again.
    assert!(matches!(
        primary
            .call(AgentRequest::Unlock {
                account_id: TEST_ACCOUNT_ID.to_string(),
                password: Zeroizing::new(TEST_PASSWORD.to_string()),
            })
            .await
            .expect("initial unlock"),
        AgentResponse::Ok(_)
    ));
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        AgentEvent::Unlocked
    );
    assert!(matches!(
        primary
            .call(AgentRequest::SetBiometricUnlock { enabled: true })
            .await
            .expect("enable biometric"),
        AgentResponse::Ok(_)
    ));
    assert!(matches!(
        primary.call(AgentRequest::Lock).await.expect("lock"),
        AgentResponse::Ok(_)
    ));
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        AgentEvent::Locked
    );

    // Now expire idle timeout during `/api/sync` inside reconnect.
    advance_on_sync.store(true, Ordering::SeqCst);

    // 1. Password Unlock must NOT lie with `unlocked: true` or broadcast `Unlocked`.
    let pw_resp = primary
        .call(AgentRequest::Unlock {
            account_id: TEST_ACCOUNT_ID.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
        })
        .await
        .expect("password unlock call");
    assert!(
        matches!(pw_resp, AgentResponse::Err { ref code, .. } if code == "LOCKED"),
        "expected LOCKED when idle timeout expired mid-reconnect, got {pw_resp:?}"
    );
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("locked event timeout")
            .expect("stream ok")
            .expect("event"),
        AgentEvent::Locked,
        "password unlock mid-reconnect expiry must emit Locked, never Unlocked"
    );
    match primary.call(AgentRequest::Status).await.expect("status") {
        AgentResponse::Ok(v) => assert_eq!(v["unlocked"], json!(false)),
        other => panic!("expected status Ok, got {other:?}"),
    }

    // 2. Biometric Unlock must NOT lie with `unlocked: true` or broadcast `Unlocked`.
    let bio_resp = primary
        .call(AgentRequest::UnlockWithBiometrics {
            account_id: TEST_ACCOUNT_ID.to_string(),
        })
        .await
        .expect("biometric unlock call");
    assert!(
        matches!(bio_resp, AgentResponse::Err { ref code, .. } if code == "LOCKED"),
        "expected LOCKED when idle timeout expired mid-biometric-reconnect, got {bio_resp:?}"
    );
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("locked event timeout")
            .expect("stream ok")
            .expect("event"),
        AgentEvent::Locked,
        "biometric unlock mid-reconnect expiry must emit Locked, never Unlocked"
    );
    match primary.call(AgentRequest::Status).await.expect("status") {
        AgentResponse::Ok(v) => assert_eq!(v["unlocked"], json!(false)),
        other => panic!("expected status Ok, got {other:?}"),
    }

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_idle_lock_watcher_cancels_stalled_unlock_reconnect_and_locks_vault() {
    let dir = TempEndpointDir::new("fw-agent-unlock-stall-idle");
    let mock = MockServer::start().await;
    let mock_url = mock.uri();

    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let master_key = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .expect("derive master key");
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_user_key = wrap_user_key_v2(&master_key, &user_key, None)
        .expect("wrap user key v2")
        .0;

    // Stall `/api/sync` for 15s during reconnect; idle timeout is 1s so the watcher must actively
    // cancel the stalled reconnect and lock `guard` well before 15s.
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(15))
                .set_body_json(json!({
                    "profile": {
                        "id": TEST_ACCOUNT_ID,
                        "email": TEST_EMAIL,
                        "key": enc_user_key,
                    },
                    "folders": [],
                    "collections": [],
                    "ciphers": [],
                    "organizations": []
                })),
        )
        .mount(&mock)
        .await;

    let mut store = VaultStore::open(Path::new(":memory:")).expect("open store");
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: AccountId(TEST_ACCOUNT_ID.to_string()),
                server_url: format!("{mock_url}/api"),
                identity_url: format!("{mock_url}/identity"),
                email: TEST_EMAIL.to_string(),
                kdf_json: json!({
                    "kdf": 0,
                    "kdfIterations": TEST_KDF_ITERATIONS
                })
                .to_string(),
                encrypted_profile_key: enc_user_key,
                encrypted_private_key: None,
                user_decryption_options_json: None,
                account_revision: Some("2026-12-24T00:00:00.000Z".to_string()),
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: Some(1_700_000_000),
            },
            ciphers: vec![],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .expect("seed snapshot");

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret(
            &AccountId(TEST_ACCOUNT_ID.to_string()),
            "access_token",
            b"stalled-access-token",
        )
        .expect("seed access token");

    let endpoints = ServerEndpoints::self_hosted(&mock_url, None).expect("endpoints");
    let api = BitwardenApiClient::new(endpoints, "agent-stall-dev".into(), "FreshWarden".into())
        .expect("api");
    let core = Arc::new(Mutex::new(VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        store,
        secrets,
        api,
        Arc::new(fw_core::SystemClock),
        1,
    )));

    let server = Arc::new(
        AgentServer::bind(
            AgentConfig {
                primary_endpoint: dir.primary(),
                nm_endpoint: dir.nm(),
                lock_check_interval_ms: 25,
            },
            core,
        )
        .expect("bind"),
    );
    let handle = tokio::spawn({
        let server = server.clone();
        async move {
            let _ = server.run().await;
        }
    });

    let mut primary = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary");
    let mut events = AgentClient::connect(&dir.primary())
        .await
        .expect("connect events")
        .subscribe_events()
        .await
        .expect("subscribe events");

    let resp = timeout(
        Duration::from_secs(4),
        primary.call(AgentRequest::Unlock {
            account_id: TEST_ACCOUNT_ID.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
        }),
    )
    .await
    .expect("idle watcher must cancel stalled unlock reconnect well before 15s HTTP delay")
    .expect("unlock ipc response");
    assert!(
        matches!(resp, AgentResponse::Err { ref code, .. } if code == "LOCKED"),
        "expected LOCKED after watcher-cancelled unlock reconnect, got {resp:?}"
    );
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("locked event timeout")
            .expect("stream ok")
            .expect("event"),
        AgentEvent::Locked,
        "watcher cancellation mid-reconnect must emit Locked"
    );
    match primary.call(AgentRequest::Status).await.expect("status") {
        AgentResponse::Ok(v) => {
            assert_eq!(
                v["unlocked"],
                json!(false),
                "guard must be locked immediately when unlock reconnect is cancelled"
            );
        }
        other => panic!("expected status Ok, got {other:?}"),
    }

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_lock_request_cancels_in_flight_unlock_reconnect_and_locks_vault() {
    use tokio::sync::Notify;

    let dir = TempEndpointDir::new("fw-agent-unlock-lock-cancel");
    let mock = MockServer::start().await;
    let mock_url = mock.uri();

    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let master_key = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .expect("derive master key");
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_user_key = wrap_user_key_v2(&master_key, &user_key, None)
        .expect("wrap user key v2")
        .0;

    let sync_entered = Arc::new(Notify::new());
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with({
            let sync_entered = Arc::clone(&sync_entered);
            let enc_user_key = enc_user_key.clone();
            move |_req: &wiremock::Request| {
                sync_entered.notify_one();
                ResponseTemplate::new(200)
                    .set_delay(Duration::from_secs(15))
                    .set_body_json(json!({
                        "profile": {
                            "id": TEST_ACCOUNT_ID,
                            "email": TEST_EMAIL,
                            "key": enc_user_key,
                        },
                        "folders": [],
                        "collections": [],
                        "ciphers": [],
                        "organizations": []
                    }))
            }
        })
        .mount(&mock)
        .await;

    let mut store = VaultStore::open(Path::new(":memory:")).expect("open store");
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: AccountId(TEST_ACCOUNT_ID.to_string()),
                server_url: format!("{mock_url}/api"),
                identity_url: format!("{mock_url}/identity"),
                email: TEST_EMAIL.to_string(),
                kdf_json: json!({
                    "kdf": 0,
                    "kdfIterations": TEST_KDF_ITERATIONS
                })
                .to_string(),
                encrypted_profile_key: enc_user_key,
                encrypted_private_key: None,
                user_decryption_options_json: None,
                account_revision: Some("2026-12-24T00:00:00.000Z".to_string()),
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: Some(1_700_000_000),
            },
            ciphers: vec![],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .expect("seed snapshot");

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret(
            &AccountId(TEST_ACCOUNT_ID.to_string()),
            "access_token",
            b"cancel-access-token",
        )
        .expect("seed access token");

    let endpoints = ServerEndpoints::self_hosted(&mock_url, None).expect("endpoints");
    let api = BitwardenApiClient::new(endpoints, "agent-cancel-dev".into(), "FreshWarden".into())
        .expect("api");
    let core = Arc::new(Mutex::new(VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        store,
        secrets,
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    )));

    let server = Arc::new(
        AgentServer::bind(
            AgentConfig {
                primary_endpoint: dir.primary(),
                nm_endpoint: dir.nm(),
                lock_check_interval_ms: 50,
            },
            core,
        )
        .expect("bind"),
    );
    let handle = tokio::spawn({
        let server = server.clone();
        async move {
            let _ = server.run().await;
        }
    });

    let mut events = AgentClient::connect(&dir.primary())
        .await
        .expect("connect events")
        .subscribe_events()
        .await
        .expect("subscribe events");
    let mut unlock_client = AgentClient::connect(&dir.primary())
        .await
        .expect("connect unlock client");
    let mut lock_client = AgentClient::connect(&dir.primary())
        .await
        .expect("connect lock client");

    let unlock_task = tokio::spawn(async move {
        unlock_client
            .call(AgentRequest::Unlock {
                account_id: TEST_ACCOUNT_ID.to_string(),
                password: Zeroizing::new(TEST_PASSWORD.to_string()),
            })
            .await
            .expect("unlock call")
    });

    // Wait until `unlock_with_password_and_reconnect` has unlocked locally and entered `/api/sync`.
    timeout(Duration::from_secs(3), sync_entered.notified())
        .await
        .expect("unlock reconnect must reach /api/sync");

    let lock_resp = timeout(Duration::from_secs(2), lock_client.call(AgentRequest::Lock))
        .await
        .expect("lock must complete promptly")
        .expect("lock call");
    assert!(matches!(lock_resp, AgentResponse::Ok(_)));

    let unlock_resp = timeout(Duration::from_secs(2), unlock_task)
        .await
        .expect("unlock must cancel promptly")
        .expect("join unlock");
    assert!(
        matches!(unlock_resp, AgentResponse::Err { ref code, .. } if code == "LOCKED"),
        "expected cancelled unlock to return LOCKED, got {unlock_resp:?}"
    );
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .expect("locked event timeout")
            .expect("stream ok")
            .expect("event"),
        AgentEvent::Locked
    );
    match lock_client
        .call(AgentRequest::Status)
        .await
        .expect("status")
    {
        AgentResponse::Ok(v) => assert_eq!(v["unlocked"], json!(false)),
        other => panic!("expected status Ok, got {other:?}"),
    }

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_unlock_with_biometrics_local_returns_immediately_and_sync_upgrades_online() {
    let dir = TempEndpointDir::new("fw-agent-bio-local");
    let mock = MockServer::start().await;
    let mock_url = mock.uri();

    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let master_key = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .expect("derive master key");
    let user_key = UserKey::new(generate_xaes256_gcm_key().as_bytes().to_vec());
    let enc_user_key = wrap_user_key_v2(&master_key, &user_key, None)
        .expect("wrap user key v2")
        .0;

    let delay_sync = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sync_body = json!({
        "profile": {
            "id": TEST_ACCOUNT_ID,
            "email": TEST_EMAIL,
            "key": enc_user_key,
        },
        "folders": [],
        "collections": [],
        "ciphers": [],
        "organizations": []
    });
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with({
            let delay_sync = Arc::clone(&delay_sync);
            move |_req: &wiremock::Request| {
                let tmpl = ResponseTemplate::new(200).set_body_json(sync_body.clone());
                if delay_sync.load(Ordering::SeqCst) {
                    tmpl.set_delay(Duration::from_secs(3))
                } else {
                    tmpl
                }
            }
        })
        .mount(&mock)
        .await;

    let mut store = VaultStore::open(Path::new(":memory:")).expect("open store");
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: AccountId(TEST_ACCOUNT_ID.to_string()),
                server_url: format!("{mock_url}/api"),
                identity_url: format!("{mock_url}/identity"),
                email: TEST_EMAIL.to_string(),
                kdf_json: json!({
                    "kdf": 0,
                    "kdfIterations": TEST_KDF_ITERATIONS
                })
                .to_string(),
                encrypted_profile_key: enc_user_key,
                encrypted_private_key: None,
                user_decryption_options_json: None,
                account_revision: Some("2026-12-24T00:00:00.000Z".to_string()),
                encryption_profile_hint: "v2".to_string(),
                last_sync_utc: Some(1_700_000_000),
            },
            ciphers: vec![],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .expect("seed snapshot");

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret(
            &AccountId(TEST_ACCOUNT_ID.to_string()),
            "access_token",
            b"bio-local-access-token",
        )
        .expect("seed access token");

    let endpoints = ServerEndpoints::self_hosted(&mock_url, None).expect("endpoints");
    let api = BitwardenApiClient::new(endpoints, "agent-bio-local".into(), "FreshWarden".into())
        .expect("api");
    let core = Arc::new(Mutex::new(VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        store,
        secrets,
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        300,
    )));

    let server = Arc::new(
        AgentServer::bind(
            AgentConfig {
                primary_endpoint: dir.primary(),
                nm_endpoint: dir.nm(),
                lock_check_interval_ms: 50,
            },
            core,
        )
        .expect("bind"),
    );
    let handle = tokio::spawn({
        let server = server.clone();
        async move {
            let _ = server.run().await;
        }
    });

    // NM endpoint must reject UnlockWithBiometricsLocal.
    assert!(!is_request_allowed(
        EndpointKind::RestrictedNativeMessaging,
        &AgentRequest::UnlockWithBiometricsLocal {
            account_id: TEST_ACCOUNT_ID.to_string(),
        }
    ));

    let mut primary = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary");
    let mut events = AgentClient::connect(&dir.primary())
        .await
        .expect("connect events")
        .subscribe_events()
        .await
        .expect("subscribe events");

    assert!(matches!(
        primary
            .call(AgentRequest::Unlock {
                account_id: TEST_ACCOUNT_ID.to_string(),
                password: Zeroizing::new(TEST_PASSWORD.to_string()),
            })
            .await
            .expect("initial unlock"),
        AgentResponse::Ok(_)
    ));
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        AgentEvent::Unlocked
    );
    assert!(matches!(
        primary
            .call(AgentRequest::SetBiometricUnlock { enabled: true })
            .await
            .expect("enable biometric"),
        AgentResponse::Ok(_)
    ));
    assert!(matches!(
        primary.call(AgentRequest::Lock).await.expect("lock"),
        AgentResponse::Ok(_)
    ));
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        AgentEvent::Locked
    );

    delay_sync.store(true, Ordering::SeqCst);
    let started = std::time::Instant::now();
    let resp = primary
        .call(AgentRequest::UnlockWithBiometricsLocal {
            account_id: TEST_ACCOUNT_ID.to_string(),
        })
        .await
        .expect("bio local unlock call");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "UnlockWithBiometricsLocal must not wait for 3s /api/sync (took {elapsed:?})"
    );
    match resp {
        AgentResponse::Ok(v) => {
            assert_eq!(v["unlocked"], json!(true));
            assert_eq!(v["online"], json!(false));
            assert_eq!(v["account_id"], json!(TEST_ACCOUNT_ID));
        }
        other => panic!("expected Ok from UnlockWithBiometricsLocal, got {other:?}"),
    }
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        AgentEvent::Unlocked
    );

    // Follow-up Sync upgrades the session online and emits SyncCompleted.
    delay_sync.store(false, Ordering::SeqCst);
    match primary.call(AgentRequest::Sync).await.expect("sync") {
        AgentResponse::Ok(v) => assert_eq!(v["synced"], json!(true)),
        other => panic!("expected Sync Ok, got {other:?}"),
    }
    assert_eq!(
        timeout(Duration::from_secs(2), events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        AgentEvent::SyncCompleted
    );
    match primary.call(AgentRequest::Status).await.expect("status") {
        AgentResponse::Ok(v) => {
            assert_eq!(v["unlocked"], json!(true));
            assert_eq!(v["online"], json!(true));
        }
        other => panic!("expected Status Ok, got {other:?}"),
    }

    server.shutdown();
    handle.await.expect("server join");
}
