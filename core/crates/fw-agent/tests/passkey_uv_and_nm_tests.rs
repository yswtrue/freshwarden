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
            master_password: None,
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
            user_name: None,
            persist_mode: None,
            target_item_name: None,
            uv_required: true,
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
                password: zeroize::Zeroizing::new(TEST_PASSWORD.to_string()),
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
            ..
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
            master_password: None,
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
                master_password: None,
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
            master_password: None,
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
            master_password: None,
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
            master_password: None,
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
async fn test_passkey_cancel_matches_client_request_id_and_rejects_cross_origin() {
    let dir = TempEndpointDir::new("fw-agent-pk-cancel");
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
    let mut nm_events = AgentClient::connect(&dir.nm())
        .await
        .expect("connect nm events")
        .subscribe_events()
        .await
        .expect("subscribe nm events");
    let mut nm = AgentClient::connect(&dir.nm()).await.expect("connect nm");

    // nm_scope allows PasskeyCancel on RestrictedNativeMessaging.
    assert!(is_request_allowed(
        EndpointKind::RestrictedNativeMessaging,
        &AgentRequest::PasskeyCancel {
            request_id: "tab-1:https://example.com:r1".into(),
            origin: Some("https://example.com".into()),
        }
    ));
    assert!(!is_event_allowed(
        EndpointKind::RestrictedNativeMessaging,
        &AgentEvent::PasskeyUvCancelled {
            request_id: "pk-uv-1".into(),
        }
    ));

    assert!(matches!(
        primary
            .call(AgentRequest::Unlock {
                account_id: TEST_ACCOUNT_ID.to_string(),
                password: zeroize::Zeroizing::new(TEST_PASSWORD.to_string()),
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

    fn make_create(rp_id: &str, origin: &str, client_request_id: &str) -> AgentRequest {
        AgentRequest::PasskeyCreate {
            req: json!({
                "rp_id": rp_id,
                "rp_name": "Cancel Test",
                "user_id": URL_SAFE_NO_PAD.encode(b"user-cancel"),
                "user_name": "alice@example.com",
                "user_display_name": "Alice",
                "challenge": URL_SAFE_NO_PAD.encode(b"challenge-cancel"),
                "origin": origin,
                "user_verification": "required",
                "client_request_id": client_request_id
            }),
        }
    }

    // Start a pending UV request bound to origin `https://example.com` and `client_request_id`.
    let nm_ep = dir.nm();
    let client_id = "tab-7:https://example.com:fw-pk-cancel-1";
    let create_task = tokio::spawn(async move {
        let mut c = AgentClient::connect(&nm_ep).await.expect("connect nm");
        c.call(make_create("example.com", "https://example.com", client_id))
            .await
            .expect("create call")
    });
    let internal_uv_id = match timeout(Duration::from_secs(2), primary_events.next())
        .await
        .expect("uv event timeout")
        .unwrap()
        .unwrap()
    {
        AgentEvent::PasskeyUvRequested { request_id, .. } => request_id,
        other => panic!("expected PasskeyUvRequested, got {other:?}"),
    };

    // 1. Missing origin on NM fails closed with FORBIDDEN_SCOPE.
    let missing_origin = nm
        .call(AgentRequest::PasskeyCancel {
            request_id: client_id.into(),
            origin: None,
        })
        .await
        .expect("missing origin cancel");
    assert!(
        matches!(missing_origin, AgentResponse::Err { ref code, .. } if code == "FORBIDDEN_SCOPE"),
        "expected FORBIDDEN_SCOPE without origin, got {missing_origin:?}"
    );

    // 2. Cross-origin cancel fails closed with FORBIDDEN_SCOPE and keeps request pending.
    let cross_origin = nm
        .call(AgentRequest::PasskeyCancel {
            request_id: client_id.into(),
            origin: Some("https://evil.example".into()),
        })
        .await
        .expect("cross origin cancel");
    assert!(
        matches!(cross_origin, AgentResponse::Err { ref code, .. } if code == "FORBIDDEN_SCOPE"),
        "expected FORBIDDEN_SCOPE on cross-origin cancel, got {cross_origin:?}"
    );

    // 3. Guessing internal pk-uv-* id on NM when client_request_id is bound returns NOT_FOUND.
    let guessed_internal = nm
        .call(AgentRequest::PasskeyCancel {
            request_id: internal_uv_id.clone(),
            origin: Some("https://example.com".into()),
        })
        .await
        .expect("guessed internal id cancel");
    assert!(
        matches!(guessed_internal, AgentResponse::Err { ref code, .. } if code == "NOT_FOUND"),
        "expected NOT_FOUND when bypassing client_request_id on NM, got {guessed_internal:?}"
    );
    assert!(
        !create_task.is_finished(),
        "rejected cancel calls must leave pending UV request alive"
    );

    // Record a failed UV master-password attempt so we confirm PasskeyCancel clears attempts too.
    let bad_pw = primary
        .call(AgentRequest::RespondPasskeyUv {
            request_id: internal_uv_id.clone(),
            approved: true,
            uv_verified: false,
            master_password: Some(zeroize::Zeroizing::new("wrong-password".into())),
        })
        .await
        .expect("bad pw");
    assert!(matches!(
        bad_pw,
        AgentResponse::Err { ref code, .. } if code == "INVALID_MASTER_PASSWORD"
    ));

    // 4. Matching origin + client_request_id cancels immediately with USER_CANCELLED.
    let ok_cancel = nm
        .call(AgentRequest::PasskeyCancel {
            request_id: client_id.into(),
            origin: Some("https://example.com".into()),
        })
        .await
        .expect("matching cancel");
    assert!(
        matches!(ok_cancel, AgentResponse::Ok(ref v) if v["cancelled"] == json!(true)),
        "expected Ok(cancelled: true), got {ok_cancel:?}"
    );
    let create_resp = timeout(Duration::from_secs(2), create_task)
        .await
        .expect("create finish timeout")
        .expect("join");
    assert!(
        matches!(create_resp, AgentResponse::Err { ref code, .. } if code == "USER_CANCELLED"),
        "expected USER_CANCELLED after PasskeyCancel, got {create_resp:?}"
    );
    let cancelled_ev = timeout(Duration::from_secs(2), primary_events.next())
        .await
        .expect("cancelled event timeout")
        .unwrap()
        .unwrap();
    assert_eq!(
        cancelled_ev,
        AgentEvent::PasskeyUvCancelled {
            request_id: internal_uv_id.clone(),
        }
    );

    // Pending slot is evicted: subsequent RespondPasskeyUv returns NOT_FOUND.
    let stale = primary
        .call(AgentRequest::RespondPasskeyUv {
            request_id: internal_uv_id,
            approved: true,
            uv_verified: true,
            master_password: None,
        })
        .await
        .expect("stale respond");
    assert!(
        matches!(stale, AgentResponse::Err { ref code, .. } if code == "NOT_FOUND"),
        "expected NOT_FOUND after cancel eviction, got {stale:?}"
    );

    // 5. Two origins sharing identical client_request_id cancel independently without interference.
    let nm_ep_a = dir.nm();
    let task_a = tokio::spawn(async move {
        let mut c = AgentClient::connect(&nm_ep_a).await.expect("connect nm a");
        c.call(make_create("a.example", "https://a.example", "shared-id"))
            .await
            .expect("create a")
    });
    let uv_id_a = match timeout(Duration::from_secs(2), primary_events.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    {
        AgentEvent::PasskeyUvRequested { request_id, .. } => request_id,
        other => panic!("expected PasskeyUvRequested a, got {other:?}"),
    };
    let nm_ep_b = dir.nm();
    let task_b = tokio::spawn(async move {
        let mut c = AgentClient::connect(&nm_ep_b).await.expect("connect nm b");
        c.call(make_create("b.example", "https://b.example", "shared-id"))
            .await
            .expect("create b")
    });
    let uv_id_b = match timeout(Duration::from_secs(2), primary_events.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    {
        AgentEvent::PasskeyUvRequested { request_id, .. } => request_id,
        other => panic!("expected PasskeyUvRequested b, got {other:?}"),
    };

    let cancel_b = nm
        .call(AgentRequest::PasskeyCancel {
            request_id: "shared-id".into(),
            origin: Some("https://b.example".into()),
        })
        .await
        .expect("cancel b");
    assert!(matches!(cancel_b, AgentResponse::Ok(ref v) if v["cancelled"] == json!(true)));
    let resp_b = timeout(Duration::from_secs(2), task_b)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        resp_b,
        AgentResponse::Err { ref code, .. } if code == "USER_CANCELLED"
    ));
    let cancelled_ev_b = timeout(Duration::from_secs(2), primary_events.next())
        .await
        .expect("cancelled event b timeout")
        .unwrap()
        .unwrap();
    assert_eq!(
        cancelled_ev_b,
        AgentEvent::PasskeyUvCancelled {
            request_id: uv_id_b,
        }
    );
    assert!(
        !task_a.is_finished(),
        "cancelling origin B must not cancel origin A with the same client_request_id"
    );

    assert!(matches!(
        primary
            .call(AgentRequest::RespondPasskeyUv {
                request_id: uv_id_a,
                approved: true,
                uv_verified: true,
                master_password: None,
            })
            .await
            .expect("approve a"),
        AgentResponse::Ok(_)
    ));
    assert!(matches!(
        timeout(Duration::from_secs(2), task_a)
            .await
            .unwrap()
            .unwrap(),
        AgentResponse::Ok(_)
    ));

    // NM subscriber must never receive PasskeyUvRequested or PasskeyUvCancelled (internal pk-uv-* IDs).
    assert!(matches!(
        primary.call(AgentRequest::Lock).await.expect("lock"),
        AgentResponse::Ok(_)
    ));
    assert_eq!(
        timeout(Duration::from_secs(2), nm_events.next())
            .await
            .expect("nm locked timeout")
            .unwrap()
            .unwrap(),
        AgentEvent::Locked
    );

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
                password: zeroize::Zeroizing::new(TEST_PASSWORD.to_string()),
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

#[tokio::test]
async fn test_passkey_uv_fast_fails_without_approver_and_validates_preconditions() {
    let dir = TempEndpointDir::new("fw-agent-uv-pre");
    let (server, handle) = spawn_server(&dir).await;

    let mut primary = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary");
    let mut nm = AgentClient::connect(&dir.nm()).await.expect("connect nm");

    assert!(matches!(
        primary
            .call(AgentRequest::Unlock {
                account_id: TEST_ACCOUNT_ID.to_string(),
                password: zeroize::Zeroizing::new(TEST_PASSWORD.to_string()),
            })
            .await
            .expect("unlock"),
        AgentResponse::Ok(_)
    ));

    let make_create =
        |origin: &str, uv: &str, cipher_id: Option<&str>| AgentRequest::PasskeyCreate {
            req: json!({
                "rp_id": "example.com",
                "rp_name": "Example",
                "user_id": URL_SAFE_NO_PAD.encode(b"user-pre"),
                "user_name": "alice@example.com",
                "user_display_name": "Alice",
                "challenge": URL_SAFE_NO_PAD.encode(b"challenge-pre"),
                "origin": origin,
                "cipher_id": cipher_id,
                "user_verification": uv
            }),
        };

    // 1. Typo / unknown user_verification value rejected with INVALID_INPUT.
    let bad_uv = nm
        .call(make_create("https://example.com", "requried", None))
        .await
        .expect("bad uv");
    assert!(
        matches!(bad_uv, AgentResponse::Err { ref code, .. } if code == "INVALID_INPUT"),
        "expected INVALID_INPUT for bad user_verification, got {bad_uv:?}"
    );

    // 2. No PrimaryUser subscriber connected -> fast-fail NO_APPROVER (< 200ms).
    let start = Instant::now();
    let no_approver = nm
        .call(make_create("https://example.com", "required", None))
        .await
        .expect("no approver");
    assert!(start.elapsed() < Duration::from_millis(200));
    assert!(
        matches!(no_approver, AgentResponse::Err { ref code, .. } if code == "NO_APPROVER"),
        "expected NO_APPROVER, got {no_approver:?}"
    );

    // Subscribe primary and verify invalid preconditions fail BEFORE emitting PasskeyUvRequested.
    let mut primary_events = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary events")
        .subscribe_events()
        .await
        .expect("subscribe primary events");

    let bad_origin = nm
        .call(make_create("https://evil.com", "required", None))
        .await
        .expect("bad origin");
    assert!(
        matches!(bad_origin, AgentResponse::Err { ref code, .. } if code == "INVALID_INPUT"),
        "expected INVALID_INPUT for mismatched origin, got {bad_origin:?}"
    );

    let missing_cipher = primary
        .call(make_create(
            "https://example.com",
            "required",
            Some("missing-cipher-id"),
        ))
        .await
        .expect("missing cipher");
    assert!(
        matches!(missing_cipher, AgentResponse::Err { ref code, .. } if code == "NOT_FOUND"),
        "expected NOT_FOUND for missing cipher_id, got {missing_cipher:?}"
    );

    let missing_cred = nm
        .call(AgentRequest::PasskeyAssert {
            req: json!({
                "rp_id": "example.com",
                "challenge": URL_SAFE_NO_PAD.encode(b"assert-missing"),
                "origin": "https://example.com",
                "credential_id": "nonexistent-cred",
                "user_verification": "required"
            }),
        })
        .await
        .expect("missing cred");
    assert!(
        matches!(missing_cred, AgentResponse::Err { ref code, .. } if code == "NOT_FOUND"),
        "expected NOT_FOUND for missing credential, got {missing_cred:?}"
    );

    assert!(
        timeout(Duration::from_millis(60), primary_events.next())
            .await
            .is_err(),
        "invalid preconditions must not emit PasskeyUvRequested"
    );

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_passkey_uv_disconnect_releases_pending_slots_and_draft_size_is_capped() {
    let dir = TempEndpointDir::new("fw-agent-uv-drop");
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

    assert!(matches!(
        primary
            .call(AgentRequest::Unlock {
                account_id: TEST_ACCOUNT_ID.to_string(),
                password: zeroize::Zeroizing::new(TEST_PASSWORD.to_string()),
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

    let make_req = || AgentRequest::PasskeyCreate {
        req: json!({
            "rp_id": "example.com",
            "rp_name": "Example",
            "user_id": URL_SAFE_NO_PAD.encode(b"user-drop"),
            "user_name": "alice@example.com",
            "user_display_name": "Alice",
            "challenge": URL_SAFE_NO_PAD.encode(b"challenge-drop"),
            "origin": "https://example.com",
            "user_verification": "required"
        }),
    };

    // Open and abruptly drop 16 pending UV requests; none may remain pinned.
    for i in 0..16 {
        let nm_endpoint = dir.nm();
        let req_task = tokio::spawn(async move {
            let mut c = AgentClient::connect(&nm_endpoint)
                .await
                .expect("connect nm");
            let _ = timeout(Duration::from_millis(20), c.call(make_req())).await;
            drop(c);
        });
        let req_id = match timeout(Duration::from_secs(2), primary_events.next())
            .await
            .expect("uv event timeout")
            .unwrap()
            .unwrap()
        {
            AgentEvent::PasskeyUvRequested { request_id, .. } => request_id,
            other => panic!("expected PasskeyUvRequested #{i}, got {other:?}"),
        };
        req_task.await.expect("drop task");
        // Allow server EOF handler to detect client disconnect and evict the slot.
        tokio::time::sleep(Duration::from_millis(60)).await;
        let resp = primary
            .call(AgentRequest::RespondPasskeyUv {
                request_id: req_id.clone(),
                approved: false,
                uv_verified: false,
                master_password: None,
            })
            .await
            .expect("probe stale uv");
        assert!(
            matches!(resp, AgentResponse::Err { ref code, .. } if code == "NOT_FOUND"),
            "disconnected UV request #{i} ({req_id}) was not evicted: {resp:?}"
        );
    }

    // A 17th live UV request succeeds (slots were released, not exhausted).
    let nm_endpoint = dir.nm();
    let live_task = tokio::spawn(async move {
        let mut c = AgentClient::connect(&nm_endpoint)
            .await
            .expect("connect nm");
        c.call(make_req()).await.expect("17th create")
    });
    let req_id = match timeout(Duration::from_secs(2), primary_events.next())
        .await
        .expect("17th uv event timeout")
        .unwrap()
        .unwrap()
    {
        AgentEvent::PasskeyUvRequested { request_id, .. } => request_id,
        other => panic!("expected PasskeyUvRequested #17, got {other:?}"),
    };
    let _ = primary
        .call(AgentRequest::RespondPasskeyUv {
            request_id: req_id,
            approved: true,
            uv_verified: true,
            master_password: None,
        })
        .await
        .expect("approve 17th");
    assert!(matches!(
        timeout(Duration::from_secs(2), live_task)
            .await
            .unwrap()
            .unwrap(),
        AgentResponse::Ok(_)
    ));

    // RequestDesktopEdit draft > 64 KiB rejected with DRAFT_TOO_LARGE.
    let huge = json!({ "notes": "x".repeat(65 * 1024) });
    let resp = nm
        .call(AgentRequest::RequestDesktopEdit { draft: huge })
        .await
        .expect("huge draft");
    assert!(
        matches!(resp, AgentResponse::Err { ref code, .. } if code == "DRAFT_TOO_LARGE"),
        "expected DRAFT_TOO_LARGE, got {resp:?}"
    );

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_logout_clears_pending_desktop_edits_before_next_subscriber() {
    let dir = TempEndpointDir::new("fw-agent-logout-drafts");
    let (server, handle) = spawn_server(&dir).await;
    let mut primary = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary");
    let mut nm = AgentClient::connect(&dir.nm()).await.expect("connect nm");

    // Queue a desktop edit draft while no primary subscriber is attached.
    let resp = nm
        .call(AgentRequest::RequestDesktopEdit {
            draft: json!({ "origin": "https://example.com", "username": "prior-user" }),
        })
        .await
        .expect("queue desktop edit");
    assert!(matches!(resp, AgentResponse::Ok(_)), "got {resp:?}");

    // Logout must clear pending_desktop_edits so a subsequent subscriber never
    // receives the prior account's draft.
    let resp = primary.call(AgentRequest::Logout).await.expect("logout");
    assert!(matches!(resp, AgentResponse::Ok(_)), "got {resp:?}");

    let mut events = AgentClient::connect(&dir.primary())
        .await
        .expect("connect events")
        .subscribe_events()
        .await
        .expect("subscribe events");
    let replayed = timeout(Duration::from_millis(120), events.next()).await;
    assert!(
        replayed.is_err(),
        "expected no replayed draft after Logout, got {replayed:?}"
    );

    server.shutdown();
    handle.await.expect("server join");

    // Verify Lock (same-user) still preserves pending_desktop_edits replay.
    let lock_dir = TempEndpointDir::new("fw-agent-lock-drafts");
    let (lock_server, lock_handle) = spawn_server(&lock_dir).await;
    let mut lock_primary = AgentClient::connect(&lock_dir.primary())
        .await
        .expect("connect lock primary");
    let mut lock_nm = AgentClient::connect(&lock_dir.nm())
        .await
        .expect("connect lock nm");

    let resp = lock_nm
        .call(AgentRequest::RequestDesktopEdit {
            draft: json!({ "origin": "https://example.com", "username": "same-user" }),
        })
        .await
        .expect("queue desktop edit on lock server");
    assert!(matches!(resp, AgentResponse::Ok(_)), "got {resp:?}");
    let resp = lock_primary.call(AgentRequest::Lock).await.expect("lock");
    assert!(matches!(resp, AgentResponse::Ok(_)), "got {resp:?}");

    let mut lock_events = AgentClient::connect(&lock_dir.primary())
        .await
        .expect("connect lock events")
        .subscribe_events()
        .await
        .expect("subscribe lock events");
    let ev = timeout(Duration::from_secs(2), lock_events.next())
        .await
        .expect("expected replayed draft after Lock")
        .unwrap()
        .unwrap();
    match ev {
        AgentEvent::DesktopEditRequested { draft } => {
            assert_eq!(draft["username"], "same-user");
        }
        other => panic!("expected DesktopEditRequested, got {other:?}"),
    }

    lock_server.shutdown();
    lock_handle.await.expect("lock server join");
}

#[tokio::test]
async fn test_nm_record_item_use_and_fill_emit_item_used_event() {
    let dir = TempEndpointDir::new("fw-agent-item-use");
    let (server, handle) = spawn_server(&dir).await;
    let mut primary = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary");
    let mut events = AgentClient::connect(&dir.primary())
        .await
        .expect("connect events")
        .subscribe_events()
        .await
        .expect("subscribe events");
    let mut nm = AgentClient::connect(&dir.nm()).await.expect("connect nm");

    let mock_bw = wiremock::MockServer::start().await;
    let crypto = fw_crypto::DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let mk = crypto
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let uk = fw_crypto::UserKey::new(vec![0x33u8; 64]);
    let wrapped_uk = crypto.wrap_user_key(&mk, &uk).unwrap();
    let enc_name = crypto.encrypt_v1(b"Example Login", uk.as_bytes()).unwrap();
    let enc_user = crypto.encrypt_v1(b"alice", uk.as_bytes()).unwrap();
    let enc_pass = crypto.encrypt_v1(b"secret", uk.as_bytes()).unwrap();
    let enc_uri = crypto
        .encrypt_v1(b"https://example.com/login", uk.as_bytes())
        .unwrap();

    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/identity/accounts/prelogin"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0,
            "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&mock_bw)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/identity/connect/token"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok",
            "expires_in": 3600,
            "token_type": "Bearer",
            "Key": wrapped_uk.0,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&mock_bw)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/api/sync"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": "acct-nm-use",
                "email": TEST_EMAIL,
                "key": wrapped_uk.0
            },
            "folders": [],
            "collections": [],
            "organizations": [],
            "ciphers": [{
                "id": "cipher-1",
                "type": 1,
                "name": enc_name.0,
                "revisionDate": "2026-12-20T00:00:00Z",
                "login": {
                    "username": enc_user.0,
                    "password": enc_pass.0,
                    "uris": [{ "uri": enc_uri.0 }]
                }
            }]
        })))
        .mount(&mock_bw)
        .await;

    let resp = primary
        .call(AgentRequest::LoginPassword {
            server_url: mock_bw.uri(),
            custom_ca_pem: None,
            email: TEST_EMAIL.to_string(),
            password: zeroize::Zeroizing::new(TEST_PASSWORD.to_string()),
            two_factor: None,
            new_device_otp: None,
        })
        .await
        .expect("login");
    assert!(matches!(resp, AgentResponse::Ok(_)), "got {resp:?}");

    // Drain Unlocked event.
    let _ = timeout(Duration::from_secs(2), events.next()).await;

    // NM RecordItemUse is allowed and ignores bogus far-future client timestamps.
    let resp = nm
        .call(AgentRequest::RecordItemUse {
            id: "cipher-1".to_string(),
            used_at_ms: Some(9_999_999_999_999),
        })
        .await
        .expect("nm record_item_use");
    let ts_nm = match resp {
        AgentResponse::Ok(v) => v["last_used_utc"].as_i64().expect("last_used_utc"),
        other => panic!("expected Ok from NM RecordItemUse, got {other:?}"),
    };
    assert!(
        ts_nm < 9_000_000_000_000,
        "NM must ignore client used_at_ms"
    );

    let ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("ItemUsed event timeout")
        .unwrap()
        .unwrap();
    assert!(
        matches!(ev, AgentEvent::ItemUsed { ref id, last_used_utc } if id == "cipher-1" && last_used_utc == ts_nm),
        "expected ItemUsed for cipher-1, got {ev:?}"
    );

    // GetFillCredentials also records usage and emits ItemUsed.
    let fill_resp = nm
        .call(AgentRequest::GetFillCredentials {
            id: "cipher-1".to_string(),
            url: "https://example.com/login".to_string(),
        })
        .await
        .expect("nm fill");
    assert!(
        matches!(fill_resp, AgentResponse::Ok(_)),
        "got {fill_resp:?}"
    );
    let ev2 = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("ItemUsed after fill timeout")
        .unwrap()
        .unwrap();
    assert!(
        matches!(ev2, AgentEvent::ItemUsed { ref id, .. } if id == "cipher-1"),
        "expected ItemUsed after GetFillCredentials, got {ev2:?}"
    );

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_nm_persistent_passkey_create_approval_and_master_password_retry() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    let mock_http = MockServer::start().await;
    let engine = DefaultCryptoEngine;
    let kdf = KdfConfig::Pbkdf2Sha256 {
        iterations: TEST_KDF_ITERATIONS,
    };
    let mk = engine
        .derive_master_key(TEST_EMAIL, TEST_PASSWORD, &kdf)
        .unwrap();
    let user_key = UserKey::new(vec![0x55u8; 64]);
    let enc_user_key = engine.wrap_user_key(&mk, &user_key).unwrap().0;
    let account_id = AccountId("acct-nm-persist-pk".to_string());
    let sync_body = json!({
        "profile": {
            "id": account_id.0,
            "email": TEST_EMAIL,
            "key": enc_user_key,
            "encryptionProfileHint": "v1"
        },
        "ciphers": [],
        "folders": [],
        "collections": [],
        "organizations": []
    });
    Mock::given(method("POST"))
        .and(path("/identity/accounts/prelogin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "kdf": 0, "kdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&mock_http)
        .await;
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok-nm-persist",
            "token_type": "Bearer",
            "expires_in": 3600,
            "Key": enc_user_key
        })))
        .mount(&mock_http)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sync_body))
        .mount(&mock_http)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(|req: &Request| {
            let mut body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            body["id"] = json!("persisted-nm-pk-1");
            body["revisionDate"] = json!("2026-12-27T03:00:00.000Z");
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&mock_http)
        .await;

    let dir = TempEndpointDir::new("nm-persist-pk");
    let store = VaultStore::open(std::path::Path::new(":memory:")).unwrap();
    let endpoints = ServerEndpoints::self_hosted(&mock_http.uri(), None).unwrap();
    let api = BitwardenApiClient::new(
        endpoints,
        "dev-agent-persist".to_string(),
        "FreshWarden".to_string(),
    )
    .unwrap();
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
        .expect("bind agent"),
    );
    let handle = tokio::spawn({
        let server = server.clone();
        async move {
            server.run().await.expect("agent server run");
        }
    });

    let mut primary = AgentClient::connect(&dir.primary()).await.unwrap();
    let mut nm = AgentClient::connect(&dir.nm()).await.unwrap();

    // Verify nm_scope allows PasskeyList, PasskeyCreateContext, create_new, attach_existing.
    assert!(is_request_allowed(
        EndpointKind::RestrictedNativeMessaging,
        &AgentRequest::PasskeyList {
            rp_id: "example.com".into(),
            origin: "https://example.com".into(),
            allow_credential_ids: vec![],
        }
    ));
    assert!(is_request_allowed(
        EndpointKind::RestrictedNativeMessaging,
        &AgentRequest::PasskeyCreateContext {
            rp_id: "example.com".into(),
            origin: "https://example.com".into(),
            exclude_credential_ids: vec![],
        }
    ));
    assert!(is_request_allowed(
        EndpointKind::RestrictedNativeMessaging,
        &AgentRequest::PasskeyCreate {
            req: json!({
                "persist_mode": "attach_existing",
                "cipher_id": "abc"
            })
        }
    ));
    assert!(!is_request_allowed(
        EndpointKind::RestrictedNativeMessaging,
        &AgentRequest::PasskeyCreate {
            req: json!({
                "persist_mode": "bogus",
                "cipher_id": null
            })
        }
    ));

    // Online login so persistent writes are allowed.
    assert!(matches!(
        primary
            .call(AgentRequest::LoginPassword {
                server_url: mock_http.uri(),
                custom_ca_pem: None,
                email: TEST_EMAIL.to_string(),
                password: zeroize::Zeroizing::new(TEST_PASSWORD.to_string()),
                two_factor: None,
                new_device_otp: None,
            })
            .await
            .unwrap(),
        AgentResponse::Ok(_)
    ));

    // 1. Without a connected primary subscriber, persistent create_new MUST fail closed with NO_APPROVER.
    let create_req = |uv: &str| AgentRequest::PasskeyCreate {
        req: json!({
            "rp_id": "example.com",
            "rp_name": "Example",
            "user_id": URL_SAFE_NO_PAD.encode(b"alice-id"),
            "user_name": "alice@example.com",
            "user_display_name": "Alice",
            "challenge": URL_SAFE_NO_PAD.encode(b"chal-persist"),
            "origin": "https://example.com",
            "persist_mode": "create_new",
            "item_name": "Example Passkey",
            "user_verification": uv
        }),
    };
    let no_approver = nm.call(create_req("preferred")).await.unwrap();
    assert!(
        matches!(no_approver, AgentResponse::Err { ref code, .. } if code == "NO_APPROVER"),
        "expected NO_APPROVER without primary subscriber, got {no_approver:?}"
    );

    // 2. Subscribe primary client; preferred create_new accepts approved=true, uv_verified=false (FLAGS_UP only = 0x41).
    let events_client = AgentClient::connect(&dir.primary()).await.unwrap();
    let mut primary_events = events_client.subscribe_events().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let nm_ep = dir.nm();
    let create_task = tokio::spawn(async move {
        let mut c = AgentClient::connect(&nm_ep).await.unwrap();
        c.call(create_req("preferred")).await.unwrap()
    });
    let (req_id, uv_required, persist_mode, target_item_name, user_name) =
        match timeout(Duration::from_secs(2), primary_events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            AgentEvent::PasskeyUvRequested {
                request_id,
                uv_required,
                persist_mode,
                target_item_name,
                user_name,
                ..
            } => (
                request_id,
                uv_required,
                persist_mode,
                target_item_name,
                user_name,
            ),
            other => panic!("expected PasskeyUvRequested, got {other:?}"),
        };
    assert!(!uv_required);
    assert_eq!(persist_mode.as_deref(), Some("create_new"));
    assert_eq!(target_item_name.as_deref(), Some("Example Passkey"));
    assert_eq!(user_name.as_deref(), Some("alice@example.com"));

    assert!(matches!(
        primary
            .call(AgentRequest::RespondPasskeyUv {
                request_id: req_id,
                approved: true,
                uv_verified: false,
                master_password: None,
            })
            .await
            .unwrap(),
        AgentResponse::Ok(_)
    ));
    let created_cred_id = match timeout(Duration::from_secs(2), create_task)
        .await
        .unwrap()
        .unwrap()
    {
        AgentResponse::Ok(v) => {
            let auth_data = URL_SAFE_NO_PAD
                .decode(v["authenticator_data"].as_str().unwrap())
                .unwrap();
            assert_eq!(auth_data[32], 0x41, "expected UP+AT without UV");
            v["credential_id"].as_str().unwrap().to_string()
        }
        other => panic!("expected Ok persisted passkey, got {other:?}"),
    };

    // Drain SyncCompleted event emitted after persistence.
    let sync_ev = timeout(Duration::from_secs(2), primary_events.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(sync_ev, AgentEvent::SyncCompleted));

    // PasskeyList now returns the persisted credential with item_id.
    let listed = nm
        .call(AgentRequest::PasskeyList {
            rp_id: "example.com".into(),
            origin: "https://example.com".into(),
            allow_credential_ids: vec![created_cred_id.clone()],
        })
        .await
        .unwrap();
    match listed {
        AgentResponse::Ok(v) => {
            let creds = v["credentials"].as_array().unwrap();
            assert_eq!(creds.len(), 1);
            assert_eq!(creds[0]["credential_id"], json!(created_cred_id));
            assert_eq!(creds[0]["item_id"], json!("persisted-nm-pk-1"));
        }
        other => panic!("expected Ok PasskeyList, got {other:?}"),
    }

    // 3. UV=required assert with wrong master_password returns INVALID_MASTER_PASSWORD and stays pending;
    // retrying with the right master_password completes with FLAGS_UV (0x05).
    let nm_ep = dir.nm();
    let assert_cred = created_cred_id.clone();
    let assert_task = tokio::spawn(async move {
        let mut c = AgentClient::connect(&nm_ep).await.unwrap();
        c.call(AgentRequest::PasskeyAssert {
            req: json!({
                "rp_id": "example.com",
                "challenge": URL_SAFE_NO_PAD.encode(b"assert-mp-uv"),
                "origin": "https://example.com",
                "credential_id": assert_cred,
                "user_verification": "required"
            }),
        })
        .await
        .unwrap()
    });
    let req_id = match timeout(Duration::from_secs(2), primary_events.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    {
        AgentEvent::PasskeyUvRequested {
            request_id,
            uv_required,
            ..
        } => {
            assert!(uv_required);
            request_id
        }
        other => panic!("expected PasskeyUvRequested for assert, got {other:?}"),
    };

    let bad_pw = primary
        .call(AgentRequest::RespondPasskeyUv {
            request_id: req_id.clone(),
            approved: true,
            uv_verified: false,
            master_password: Some(zeroize::Zeroizing::new("wrong-master-pw".to_string())),
        })
        .await
        .unwrap();
    assert!(
        matches!(bad_pw, AgentResponse::Err { ref code, .. } if code == "INVALID_MASTER_PASSWORD"),
        "expected INVALID_MASTER_PASSWORD, got {bad_pw:?}"
    );
    assert!(
        !assert_task.is_finished(),
        "pending request must remain alive for retry"
    );

    assert!(matches!(
        primary
            .call(AgentRequest::RespondPasskeyUv {
                request_id: req_id,
                approved: true,
                uv_verified: false,
                master_password: Some(zeroize::Zeroizing::new(TEST_PASSWORD.to_string())),
            })
            .await
            .unwrap(),
        AgentResponse::Ok(_)
    ));
    match timeout(Duration::from_secs(2), assert_task)
        .await
        .unwrap()
        .unwrap()
    {
        AgentResponse::Ok(v) => {
            let auth_data = URL_SAFE_NO_PAD
                .decode(v["authenticator_data"].as_str().unwrap())
                .unwrap();
            assert_eq!(
                auth_data[32], 0x05,
                "expected UP+UV after master password verification"
            );
        }
        other => panic!("expected Ok assertion after retry, got {other:?}"),
    }

    server.shutdown();
    handle.await.expect("server join");
}

#[tokio::test]
async fn test_passkey_uv_unexpected_client_bytes_returns_invalid_request_and_closes_connection() {
    use fw_agent::protocol::{read_frame, write_frame};
    use fw_agent::{AgentFrame, AGENT_PROTOCOL_VERSION};
    use tokio::io::AsyncWriteExt;

    let dir = TempEndpointDir::new("fw-agent-uv-desync-close");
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

    assert!(matches!(
        primary
            .call(AgentRequest::Unlock {
                account_id: TEST_ACCOUNT_ID.to_string(),
                password: zeroize::Zeroizing::new(TEST_PASSWORD.to_string()),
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

    // Seed a passkey for `example.com` so `PasskeyAssert` passes precondition checks and enters
    // `await_passkey_uv`.
    assert!(matches!(
        primary
            .call(AgentRequest::PasskeyCreate {
                req: json!({
                    "rp_id": "example.com",
                    "rp_name": "Example",
                    "user_id": URL_SAFE_NO_PAD.encode(b"user-seed-assert"),
                    "user_name": "alice@example.com",
                    "user_display_name": "Alice",
                    "challenge": URL_SAFE_NO_PAD.encode(b"challenge-seed-assert"),
                    "origin": "https://example.com",
                    "cipher_id": TEST_CIPHER_ID,
                    "uv_verified": true
                }),
            })
            .await
            .expect("seed passkey"),
        AgentResponse::Ok(_)
    ));

    let cases: [(&str, AgentRequest, bool); 2] = [
        (
            "PasskeyCreate",
            AgentRequest::PasskeyCreate {
                req: json!({
                    "rp_id": "example.com",
                    "rp_name": "Example",
                    "user_id": URL_SAFE_NO_PAD.encode(b"user-desync"),
                    "user_name": "alice@example.com",
                    "user_display_name": "Alice",
                    "challenge": URL_SAFE_NO_PAD.encode(b"challenge-desync-create"),
                    "origin": "https://example.com",
                    "user_verification": "required"
                }),
            },
            true,
        ),
        (
            "PasskeyAssert",
            AgentRequest::PasskeyAssert {
                req: json!({
                    "rp_id": "example.com",
                    "challenge": URL_SAFE_NO_PAD.encode(b"challenge-desync-assert"),
                    "origin": "https://example.com",
                    "allow_credential_ids": [],
                    "user_verification": "required"
                }),
            },
            false,
        ),
    ];

    for (label, uv_req, send_full_frame) in cases {
        let mut raw_stream = fw_agent::transport::connect(&dir.nm())
            .await
            .expect("connect raw nm");

        let req_frame = AgentFrame {
            protocol_version: AGENT_PROTOCOL_VERSION,
            request_id: 77,
            payload: uv_req,
        };
        write_frame(&mut raw_stream, &req_frame)
            .await
            .expect("write uv request");

        let uv_req_id = match timeout(Duration::from_secs(2), primary_events.next())
            .await
            .expect("uv event timeout")
            .expect("event stream ok")
            .expect("event")
        {
            AgentEvent::PasskeyUvRequested { request_id, .. } => request_id,
            other => panic!("{label}: expected PasskeyUvRequested, got {other:?}"),
        };

        // Write unexpected client bytes while UV approval is pending.
        if send_full_frame {
            let unexpected = AgentFrame {
                protocol_version: AGENT_PROTOCOL_VERSION,
                request_id: 78,
                payload: AgentRequest::Status,
            };
            write_frame(&mut raw_stream, &unexpected)
                .await
                .expect("write unexpected pipelined frame");
        } else {
            raw_stream
                .write_all(&[0xFF])
                .await
                .expect("write single unexpected byte");
            raw_stream.flush().await.expect("flush single byte");
        }

        // Server must return INVALID_REQUEST for request 77...
        let resp = timeout(
            Duration::from_secs(2),
            read_frame::<_, AgentResponse>(&mut raw_stream),
        )
        .await
        .expect("response timeout")
        .expect("read response ok")
        .expect("response frame present");
        assert_eq!(resp.request_id, 77, "{label}: response request_id mismatch");
        assert!(
            matches!(resp.payload, AgentResponse::Err { ref code, .. } if code == "INVALID_REQUEST"),
            "{label}: expected INVALID_REQUEST, got {:?}",
            resp.payload
        );

        // ...and immediately close the connection (EOF or peer reset when unread pipelined bytes
        // remain in the kernel receive buffer) instead of looping with a 1-byte-desynced buffer.
        let after = timeout(
            Duration::from_secs(2),
            read_frame::<_, AgentResponse>(&mut raw_stream),
        )
        .await
        .expect("connection close timeout");
        if send_full_frame {
            match after {
                Ok(None) => {}
                Err(fw_agent::AgentError::Io(ref io_err))
                    if matches!(
                        io_err.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::UnexpectedEof
                    ) => {}
                other => {
                    panic!(
                        "{label}: expected server to close connection after INVALID_REQUEST, got {other:?}"
                    );
                }
            }
        } else {
            assert!(
                matches!(after, Ok(None)),
                "{label}: expected clean EOF after 1-byte unexpected probe, got {after:?}"
            );
        }

        // Pending UV slot must also be evicted.
        let stale = primary
            .call(AgentRequest::RespondPasskeyUv {
                request_id: uv_req_id,
                approved: true,
                uv_verified: true,
                master_password: None,
            })
            .await
            .expect("respond stale uv");
        assert!(
            matches!(stale, AgentResponse::Err { ref code, .. } if code == "NOT_FOUND"),
            "{label}: expected pending UV slot evicted (NOT_FOUND), got {stale:?}"
        );
    }

    server.shutdown();
    handle.await.expect("server join");
}
