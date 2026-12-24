#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use fw_agent::nm_scope::is_request_allowed;
use fw_agent::transport;
use fw_agent::{
    AgentClient, AgentConfig, AgentEvent, AgentFrame, AgentRequest, AgentResponse, AgentServer,
    EndpointKind, AGENT_PROTOCOL_VERSION, MAX_FRAME_LEN,
};
use fw_api::{BitwardenApiClient, ServerEndpoints};
use fw_core::{MockClock, VaultCore};
use fw_crypto::{
    generate_xaes256_gcm_key, wrap_user_key_v2, ContainerKey, CryptoEngine, DefaultCryptoEngine,
    EncryptContext, EncryptionProfile, KdfConfig, UserKey,
};
use fw_storage::{AccountId, InMemorySecretStore, StoredAccountProfile, SyncSnapshot, VaultStore};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio::time::timeout;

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
        AgentResponse::Ok(v) => assert_eq!(v["unlocked"], json!(false)),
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
            password: TEST_PASSWORD.to_string(),
        })
        .await
        .expect("unlock");
    assert!(matches!(unlock, AgentResponse::Ok(_)));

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
            password: TEST_PASSWORD.to_string(),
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
        AgentRequest::ExportVault,
        AgentRequest::ChangeMasterPassword,
        AgentRequest::DeleteAccount,
        AgentRequest::Delete {
            id: TEST_CIPHER_ID.to_string(),
        },
        AgentRequest::Unlock {
            account_id: TEST_ACCOUNT_ID.to_string(),
            password: TEST_PASSWORD.to_string(),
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
                password: TEST_PASSWORD.to_string(),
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

#[test]
fn test_sensitive_ipc_types_redact_debug_output() {
    let unlock = AgentRequest::Unlock {
        account_id: TEST_ACCOUNT_ID.to_string(),
        password: "super-secret-master-password".to_string(),
    };
    assert!(!format!("{unlock:?}").contains("super-secret-master-password"));

    let totp = AgentRequest::Totp {
        secret_or_uri: "JBSWY3DPEHPK3PXP".to_string(),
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
                password: TEST_PASSWORD.to_string(),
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
                password: TEST_PASSWORD.to_string(),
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
