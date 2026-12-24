#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use fw_agent::nm_scope::{is_event_allowed, is_request_allowed};
use fw_agent::{
    AgentClient, AgentConfig, AgentEvent, AgentRequest, AgentResponse, AgentServer, EndpointKind,
};
use fw_api::{BitwardenApiClient, ServerEndpoints};
use fw_core::{MockClock, VaultCore};
use fw_crypto::{
    generate_xaes256_gcm_key, wrap_user_key_v2, ContainerKey, CryptoEngine, DefaultCryptoEngine,
    EncryptContext, EncryptionProfile, KdfConfig, UserKey,
};
use fw_storage::{AccountId, InMemorySecretStore, StoredAccountProfile, SyncSnapshot, VaultStore};
use serde_json::json;
use tokio::sync::Mutex;
use tokio::time::timeout;

const TEST_EMAIL: &str = "uv-test@example.com";
const TEST_PASSWORD: &str = "Correct-Horse-Battery-Staple-42!";
const TEST_ACCOUNT_ID: &str = "acct-uv-1";
const TEST_CIPHER_ID: &str = "cipher-uv-1";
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

async fn spawn_server(dir: &TempEndpointDir) -> (Arc<AgentServer>, tokio::task::JoinHandle<()>) {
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
        "name": enc("Example UV Login"),
        "revisionDate": "2026-12-24T00:00:00.000Z",
        "favorite": false,
        "collectionIds": [],
        "login": {
            "username": enc("alice@example.com"),
            "password": enc("super-secret-password"),
            "uris": [{ "uri": enc("https://example.com") }]
        }
    });

    let mut store = VaultStore::open(std::path::Path::new(":memory:")).expect("open store");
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
        .expect("bind agent server"),
    );
    let handle = tokio::spawn({
        let server = server.clone();
        async move {
            server.run().await.expect("agent server run");
        }
    });
    (server, handle)
}

fn decode_auth_data_flags(resp: &serde_json::Value) -> u8 {
    let raw = URL_SAFE_NO_PAD
        .decode(
            resp["authenticator_data"]
                .as_str()
                .expect("authenticator_data"),
        )
        .expect("decode authenticator_data");
    assert!(raw.len() >= 37);
    raw[32]
}

#[tokio::test]
async fn test_passkey_uv_required_blocks_without_approval_and_locked_returns_immediately() {
    let dir = TempEndpointDir::new("fw-agent-uv");
    let (server, handle) = spawn_server(&dir).await;

    let mut primary = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary");
    let mut primary_events = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary events")
        .subscribe_events()
        .await
        .expect("subscribe primary events");
    let mut nm = AgentClient::connect(&dir.nm()).await.expect("connect nm");
    let mut nm_events = AgentClient::connect(&dir.nm())
        .await
        .expect("connect nm events")
        .subscribe_events()
        .await
        .expect("subscribe nm events");

    // Scope checks: RespondPasskeyUv denied on NM; RequestDesktopUnlock allowed on NM.
    assert!(!is_request_allowed(
        EndpointKind::RestrictedNativeMessaging,
        &AgentRequest::RespondPasskeyUv {
            request_id: "r1".into(),
            approved: true,
            uv_verified: true,
        }
    ));
    assert!(is_request_allowed(
        EndpointKind::RestrictedNativeMessaging,
        &AgentRequest::RequestDesktopUnlock {
            reason: "passkey".into(),
        }
    ));
    assert!(!is_event_allowed(
        EndpointKind::RestrictedNativeMessaging,
        &AgentEvent::PasskeyUvRequested {
            request_id: "r1".into(),
            rp_id: "example.com".into(),
            origin: "https://example.com".into(),
            action: "create".into(),
        }
    ));
    assert!(!is_event_allowed(
        EndpointKind::RestrictedNativeMessaging,
        &AgentEvent::DesktopUnlockRequested {
            reason: "passkey".into(),
        }
    ));

    let make_create_req = |uv: &str, spoofed_uv_verified: bool| AgentRequest::PasskeyCreate {
        req: json!({
            "rp_id": "example.com",
            "rp_name": "Example",
            "user_id": URL_SAFE_NO_PAD.encode(b"user-uv"),
            "user_name": "alice@example.com",
            "user_display_name": "Alice",
            "challenge": URL_SAFE_NO_PAD.encode(b"challenge-uv"),
            "origin": "https://example.com",
            "cipher_id": null,
            "user_verification": uv,
            "uv_verified": spoofed_uv_verified
        }),
    };
    let make_assert_req = |cred_id: Option<&str>, uv: &str| AgentRequest::PasskeyAssert {
        req: json!({
            "rp_id": "example.com",
            "challenge": URL_SAFE_NO_PAD.encode(b"assert-uv"),
            "origin": "https://example.com",
            "credential_id": cred_id,
            "user_verification": uv
        }),
    };

    // 1. When locked: PasskeyCreate and PasskeyAssert return LOCKED in < 200ms without UV event.
    let start = Instant::now();
    let locked_create = nm
        .call(make_create_req("required", true))
        .await
        .expect("locked create");
    assert!(start.elapsed() < Duration::from_millis(200));
    assert!(
        matches!(locked_create, AgentResponse::Err { ref code, .. } if code == "LOCKED"),
        "expected LOCKED for create, got {locked_create:?}"
    );
    let start = Instant::now();
    let locked_assert = nm
        .call(make_assert_req(None, "required"))
        .await
        .expect("locked assert");
    assert!(start.elapsed() < Duration::from_millis(200));
    assert!(
        matches!(locked_assert, AgentResponse::Err { ref code, .. } if code == "LOCKED"),
        "expected LOCKED for assert, got {locked_assert:?}"
    );
    assert!(
        timeout(Duration::from_millis(60), primary_events.next())
            .await
            .is_err(),
        "locked passkey request must not emit PasskeyUvRequested"
    );

    // 2. RequestDesktopUnlock is allowed on NM and only delivered to PrimaryUser.
    let unlock_req_resp = nm
        .call(AgentRequest::RequestDesktopUnlock {
            reason: "Passkey sign-in on example.com".into(),
        })
        .await
        .expect("request desktop unlock");
    assert!(matches!(unlock_req_resp, AgentResponse::Ok(_)));
    let ev = timeout(Duration::from_secs(2), primary_events.next())
        .await
        .expect("desktop unlock event timeout")
        .unwrap()
        .unwrap();
    assert_eq!(
        ev,
        AgentEvent::DesktopUnlockRequested {
            reason: "Passkey sign-in on example.com".into(),
        }
    );

    // Unlock vault.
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

    // 3. Spoofed uv_verified: true from NM with preferred UV must NOT set FLAGS_UV (0x04).
    let preferred_resp = nm
        .call(make_create_req("preferred", true))
        .await
        .expect("preferred create");
    match preferred_resp {
        AgentResponse::Ok(v) => {
            assert_eq!(decode_auth_data_flags(&v), 0x41, "NM must not spoof UV bit");
        }
        other => panic!("unexpected preferred create response: {other:?}"),
    }

    // 4. Required UV blocks until PrimaryUser approves with uv_verified: true; NM cannot respond.
    let nm_endpoint = dir.nm();
    let create_task = tokio::spawn(async move {
        let mut c = AgentClient::connect(&nm_endpoint)
            .await
            .expect("connect nm create");
        c.call(make_create_req("required", true))
            .await
            .expect("create call")
    });
    let uv_ev = timeout(Duration::from_secs(2), primary_events.next())
        .await
        .expect("uv create event timeout")
        .unwrap()
        .unwrap();
    let req_id = match uv_ev {
        AgentEvent::PasskeyUvRequested {
            request_id,
            rp_id,
            origin,
            action,
        } => {
            assert_eq!(rp_id, "example.com");
            assert_eq!(origin, "https://example.com");
            assert_eq!(action, "create");
            request_id
        }
        other => panic!("expected PasskeyUvRequested, got {other:?}"),
    };
    assert!(
        !create_task.is_finished(),
        "create must stay pending without approval"
    );

    let forbidden = nm
        .call(AgentRequest::RespondPasskeyUv {
            request_id: req_id.clone(),
            approved: true,
            uv_verified: true,
        })
        .await
        .expect("nm respond uv");
    assert!(
        matches!(forbidden, AgentResponse::Err { ref code, .. } if code == "FORBIDDEN_SCOPE"),
        "expected FORBIDDEN_SCOPE, got {forbidden:?}"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !create_task.is_finished(),
        "NM RespondPasskeyUv must not unblock request"
    );

    assert!(matches!(
        primary
            .call(AgentRequest::RespondPasskeyUv {
                request_id: req_id,
                approved: true,
                uv_verified: true,
            })
            .await
            .expect("primary approve uv"),
        AgentResponse::Ok(_)
    ));
    let created_cred_id = match timeout(Duration::from_secs(2), create_task)
        .await
        .expect("create finish timeout")
        .expect("join")
    {
        AgentResponse::Ok(v) => {
            assert_eq!(
                decode_auth_data_flags(&v),
                0x45,
                "UV bit must be set after approval"
            );
            v["credential_id"]
                .as_str()
                .expect("credential_id")
                .to_string()
        }
        other => panic!("expected Ok after UV approval, got {other:?}"),
    };

    // 5. approved: false -> USER_CANCELLED; approved: true + uv_verified: false -> UV_REQUIRED.
    let nm_endpoint = dir.nm();
    let cancel_task = tokio::spawn(async move {
        let mut c = AgentClient::connect(&nm_endpoint)
            .await
            .expect("connect nm");
        c.call(make_create_req("required", false))
            .await
            .expect("create cancel")
    });
    let req_id = match timeout(Duration::from_secs(2), primary_events.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    {
        AgentEvent::PasskeyUvRequested { request_id, .. } => request_id,
        other => panic!("expected PasskeyUvRequested, got {other:?}"),
    };
    let _ = primary
        .call(AgentRequest::RespondPasskeyUv {
            request_id: req_id,
            approved: false,
            uv_verified: false,
        })
        .await
        .expect("cancel");
    let cancel_resp = timeout(Duration::from_secs(2), cancel_task)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(cancel_resp, AgentResponse::Err { ref code, .. } if code == "USER_CANCELLED"),
        "expected USER_CANCELLED, got {cancel_resp:?}"
    );

    let nm_endpoint = dir.nm();
    let unverified_task = tokio::spawn(async move {
        let mut c = AgentClient::connect(&nm_endpoint)
            .await
            .expect("connect nm");
        c.call(make_create_req("required", false))
            .await
            .expect("create unverified")
    });
    let req_id = match timeout(Duration::from_secs(2), primary_events.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    {
        AgentEvent::PasskeyUvRequested { request_id, .. } => request_id,
        other => panic!("expected PasskeyUvRequested, got {other:?}"),
    };
    let _ = primary
        .call(AgentRequest::RespondPasskeyUv {
            request_id: req_id,
            approved: true,
            uv_verified: false,
        })
        .await
        .expect("unverified");
    let unverified_resp = timeout(Duration::from_secs(2), unverified_task)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(unverified_resp, AgentResponse::Err { ref code, .. } if code == "UV_REQUIRED"),
        "expected UV_REQUIRED, got {unverified_resp:?}"
    );

    // 6. PasskeyAssert with required UV sets FLAGS_UV (0x05) when approved & verified.
    let nm_endpoint = dir.nm();
    let cred_clone = created_cred_id.clone();
    let assert_task = tokio::spawn(async move {
        let mut c = AgentClient::connect(&nm_endpoint)
            .await
            .expect("connect nm");
        c.call(make_assert_req(Some(&cred_clone), "required"))
            .await
            .expect("assert")
    });
    let req_id = match timeout(Duration::from_secs(2), primary_events.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    {
        AgentEvent::PasskeyUvRequested {
            request_id, action, ..
        } => {
            assert_eq!(action, "assert");
            request_id
        }
        other => panic!("expected PasskeyUvRequested(assert), got {other:?}"),
    };
    let _ = primary
        .call(AgentRequest::RespondPasskeyUv {
            request_id: req_id,
            approved: true,
            uv_verified: true,
        })
        .await
        .expect("approve assert");
    match timeout(Duration::from_secs(2), assert_task)
        .await
        .unwrap()
        .unwrap()
    {
        AgentResponse::Ok(v) => {
            assert_eq!(
                decode_auth_data_flags(&v),
                0x05,
                "assert UV bit must be set"
            );
        }
        other => panic!("expected Ok assertion, got {other:?}"),
    }

    // 7. Pending UV approval is cleared immediately on Lock and returns LOCKED.
    let nm_endpoint = dir.nm();
    let lock_task = tokio::spawn(async move {
        let mut c = AgentClient::connect(&nm_endpoint)
            .await
            .expect("connect nm");
        c.call(make_assert_req(Some(&created_cred_id), "required"))
            .await
            .expect("assert lock")
    });
    let _ = timeout(Duration::from_secs(2), primary_events.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(
        primary.call(AgentRequest::Lock).await.expect("lock"),
        AgentResponse::Ok(_)
    ));
    let locked_resp = timeout(Duration::from_secs(2), lock_task)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(locked_resp, AgentResponse::Err { ref code, .. } if code == "LOCKED"),
        "expected LOCKED when cleared on Lock, got {locked_resp:?}"
    );

    // NM subscriber must never have seen PasskeyUvRequested or DesktopUnlockRequested.
    let nm_ev = timeout(Duration::from_secs(2), nm_events.next())
        .await
        .expect("nm locked timeout")
        .unwrap()
        .unwrap();
    assert_eq!(nm_ev, AgentEvent::Locked);

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_pending_desktop_edit_replayed_to_first_primary_subscriber() {
    let dir = TempEndpointDir::new("fw-agent-edit-replay");
    let (server, handle) = spawn_server(&dir).await;

    let mut primary = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary");
    let mut nm = AgentClient::connect(&dir.nm()).await.expect("connect nm");

    let draft = json!({ "name": "Queued Draft", "password": "secret-draft-value" });
    let resp = nm
        .call(AgentRequest::RequestDesktopEdit {
            draft: draft.clone(),
        })
        .await
        .expect("request desktop edit");
    assert!(matches!(resp, AgentResponse::Ok(_)));

    // First primary subscriber receives the queued draft once.
    let mut sub1 = AgentClient::connect(&dir.primary())
        .await
        .expect("connect sub1")
        .subscribe_events()
        .await
        .expect("subscribe sub1");
    let ev1 = timeout(Duration::from_secs(2), sub1.next())
        .await
        .expect("replay timeout")
        .unwrap()
        .unwrap();
    assert_eq!(ev1, AgentEvent::DesktopEditRequested { draft });

    // Second primary subscriber does NOT receive the already-replayed draft.
    let mut sub2 = AgentClient::connect(&dir.primary())
        .await
        .expect("connect sub2")
        .subscribe_events()
        .await
        .expect("subscribe sub2");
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
    let ev2 = timeout(Duration::from_secs(2), sub2.next())
        .await
        .expect("sub2 unlock timeout")
        .unwrap()
        .unwrap();
    assert_eq!(ev2, AgentEvent::Unlocked);

    server.shutdown();
    handle.await.expect("server join");
}
