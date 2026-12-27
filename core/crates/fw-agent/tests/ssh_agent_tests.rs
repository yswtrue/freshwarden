#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use fw_agent::nm_scope::{is_event_allowed, is_request_allowed};
use fw_agent::ssh_agent::{
    SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST, SSH_AGENT_FAILURE,
    SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512,
    SSH_AGENT_SIGN_RESPONSE,
};
use fw_agent::ssh_transport::{self, resolve_ssh_endpoint_with_probe};
use fw_agent::{
    AgentClient, AgentConfig, AgentError, AgentEvent, AgentRequest, AgentResponse, AgentServer,
    EndpointKind, SshAgentConfig,
};
use fw_api::{BitwardenApiClient, ServerEndpoints};
use fw_core::{MockClock, VaultCore};
use fw_crypto::{
    generate_xaes256_gcm_key, wrap_user_key_v2, ContainerKey, CryptoEngine, DefaultCryptoEngine,
    EncryptContext, EncryptionProfile, KdfConfig, UserKey,
};
use fw_storage::{AccountId, InMemorySecretStore, StoredAccountProfile, SyncSnapshot, VaultStore};
use rsa::signature::Verifier as _;
use serde_json::json;
use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::{LineEnding, PrivateKey, PublicKey, Signature};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio::time::timeout;

const TEST_EMAIL: &str = "ssh-test@example.com";
const TEST_PASSWORD: &str = "Correct-Horse-Battery-Staple-99!";
const TEST_ACCOUNT_ID: &str = "acct-ssh-1";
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

    fn ssh(&self) -> PathBuf {
        #[cfg(unix)]
        {
            self.dir.join("ssh-agent.sock")
        }
        #[cfg(windows)]
        {
            PathBuf::from(format!("{}-ssh", self.pipe_prefix))
        }
    }

    #[cfg(unix)]
    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempEndpointDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct SeededSshKey {
    id: String,
    name: String,
    private_pem: String,
    public_openssh: String,
    fingerprint: String,
}

fn generate_ed25519_key(seed_byte: u8, name: &str) -> SeededSshKey {
    let keypair = Ed25519Keypair::from_seed(&[seed_byte; 32]);
    let private_key = PrivateKey::new(KeypairData::Ed25519(keypair), name).expect("private key");
    let private_pem = private_key
        .to_openssh(LineEnding::LF)
        .expect("encode private pem")
        .to_string();
    let public_openssh = private_key
        .public_key()
        .to_openssh()
        .expect("encode public key");
    let fingerprint = private_key
        .public_key()
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string();
    SeededSshKey {
        id: format!("ssh-item-{seed_byte}"),
        name: name.to_string(),
        private_pem,
        public_openssh,
        fingerprint,
    }
}

async fn spawn_server_with_keys(
    dir: &TempEndpointDir,
    keys: &[SeededSshKey],
    approval_timeout: Duration,
) -> (Arc<AgentServer>, tokio::task::JoinHandle<()>) {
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

    let ciphers: Vec<(String, String)> = keys
        .iter()
        .map(|k| {
            let raw = json!({
                "id": k.id,
                "type": 5,
                "name": enc(&k.name),
                "revisionDate": "2026-12-24T00:00:00.000Z",
                "favorite": false,
                "collectionIds": [],
                "sshKey": {
                    "privateKey": enc(&k.private_pem),
                    "publicKey": enc(&k.public_openssh),
                    "keyFingerprint": enc(&k.fingerprint),
                }
            });
            (k.id.clone(), raw.to_string())
        })
        .collect();

    let mut store = VaultStore::open(Path::new(":memory:")).expect("open store");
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
            ciphers,
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .expect("seed snapshot");

    let endpoints = ServerEndpoints::self_hosted("http://127.0.0.1:9", None).expect("endpoints");
    let api = BitwardenApiClient::new(
        endpoints,
        "dev-agent-ssh".to_string(),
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
    let ssh_config = SshAgentConfig {
        socket_path: Some(dir.ssh()),
        approval_timeout,
    };
    let server = Arc::new(
        AgentServer::bind_with_ssh(
            AgentConfig {
                primary_endpoint: dir.primary(),
                nm_endpoint: dir.nm(),
                lock_check_interval_ms: 100,
            },
            Some(ssh_config),
            core,
        )
        .expect("bind agent server with ssh"),
    );
    let handle = tokio::spawn({
        let server = server.clone();
        async move {
            server.run().await.expect("agent server run");
        }
    });
    (server, handle)
}

async fn write_ssh_msg(stream: &mut fw_agent::transport::LocalStream, payload: &[u8]) {
    let len = (payload.len() as u32).to_be_bytes();
    stream.write_all(&len).await.expect("write msg len");
    stream.write_all(payload).await.expect("write msg payload");
    stream.flush().await.expect("flush msg");
}

async fn read_ssh_msg(stream: &mut fw_agent::transport::LocalStream) -> Vec<u8> {
    let mut len_buf = [0u8; 4];
    timeout(Duration::from_secs(5), stream.read_exact(&mut len_buf))
        .await
        .expect("read msg len timeout")
        .expect("read msg len");
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut buf = vec![0u8; len];
    timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
        .await
        .expect("read msg body timeout")
        .expect("read msg body");
    buf
}

fn read_ssh_string<'a>(cur: &mut &'a [u8]) -> &'a [u8] {
    let len = u32::from_be_bytes(cur[..4].try_into().unwrap()) as usize;
    *cur = &cur[4..];
    let val = &cur[..len];
    *cur = &cur[len..];
    val
}

fn parse_identities(msg: &[u8]) -> Vec<(Vec<u8>, String)> {
    assert_eq!(msg[0], SSH_AGENT_IDENTITIES_ANSWER);
    let mut cur = &msg[1..];
    let count = u32::from_be_bytes(cur[..4].try_into().unwrap()) as usize;
    cur = &cur[4..];
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let blob = read_ssh_string(&mut cur).to_vec();
        let comment = String::from_utf8(read_ssh_string(&mut cur).to_vec()).expect("utf8 comment");
        out.push((blob, comment));
    }
    assert!(cur.is_empty(), "trailing bytes in IDENTITIES_ANSWER");
    out
}

fn build_sign_request(key_blob: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.push(SSH_AGENTC_SIGN_REQUEST);
    buf.extend_from_slice(&(key_blob.len() as u32).to_be_bytes());
    buf.extend_from_slice(key_blob);
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
    buf.extend_from_slice(&flags.to_be_bytes());
    buf
}

async fn unlock_vault(primary: &Path) {
    let mut client = AgentClient::connect(primary).await.expect("connect");
    let resp = client
        .call(AgentRequest::Unlock {
            account_id: TEST_ACCOUNT_ID.to_string(),
            password: TEST_PASSWORD.to_string().into(),
        })
        .await
        .expect("unlock rpc");
    assert!(matches!(resp, AgentResponse::Ok(_)), "unexpected: {resp:?}");
}

async fn lock_vault(primary: &Path) {
    let mut client = AgentClient::connect(primary).await.expect("connect");
    let resp = client.call(AgentRequest::Lock).await.expect("lock rpc");
    assert!(matches!(resp, AgentResponse::Ok(_)), "unexpected: {resp:?}");
}

#[tokio::test]
async fn test_ssh_agent_fails_closed_on_lock_denial_timeout_and_pipe_fallback() {
    // 1. Pipe/socket fallback helper unit test.
    let (chosen, info) = resolve_ssh_endpoint_with_probe(
        Path::new(r"\\.\pipe\openssh-ssh-agent"),
        Path::new(r"\\.\pipe\freshwarden-ssh-agent-S-1-5-21-1"),
        |p| {
            if p == Path::new(r"\\.\pipe\openssh-ssh-agent") {
                Err(AgentError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "pipe occupied",
                )))
            } else {
                Ok(p.to_path_buf())
            }
        },
        |_| true,
    )
    .expect("fallback should succeed");
    assert_eq!(
        chosen,
        PathBuf::from(r"\\.\pipe\freshwarden-ssh-agent-S-1-5-21-1")
    );
    assert!(info.using_fallback);
    assert_eq!(
        info.socket_path,
        r"\\.\pipe\freshwarden-ssh-agent-S-1-5-21-1"
    );

    let (_chosen_primary, info_primary) = resolve_ssh_endpoint_with_probe(
        Path::new(r"\\.\pipe\openssh-ssh-agent"),
        Path::new(r"\\.\pipe\freshwarden-ssh-agent-S-1-5-21-1"),
        |p| Ok(p.to_path_buf()),
        |_| true,
    )
    .expect("primary should succeed");
    assert!(!info_primary.using_fallback);
    assert_eq!(info_primary.socket_path, r"\\.\pipe\openssh-ssh-agent");

    // 2. Scope policy unit checks.
    assert!(!is_request_allowed(
        EndpointKind::RestrictedNativeMessaging,
        &AgentRequest::SshAgentStatus
    ));
    assert!(!is_request_allowed(
        EndpointKind::RestrictedNativeMessaging,
        &AgentRequest::RespondSshApproval {
            request_id: "ssh-sign-1".into(),
            approved: true,
            grace_seconds: 0,
            until_lock: false,
        }
    ));
    assert!(!is_event_allowed(
        EndpointKind::RestrictedNativeMessaging,
        &AgentEvent::SshApprovalRequested {
            request_id: "ssh-sign-1".into(),
            key_name: "Work Key".into(),
            host: "unknown".into(),
        }
    ));

    let dir = TempEndpointDir::new("fw-agent-ssh");
    let key = generate_ed25519_key(7, "Work Ed25519");
    let pub_key = PublicKey::from_openssh(&key.public_openssh).expect("parse pub key");
    let expected_blob = pub_key.to_bytes().expect("pub key bytes");
    let (server, handle) = spawn_server_with_keys(&dir, &[key], Duration::from_secs(60)).await;

    #[cfg(unix)]
    {
        let meta = fs::symlink_metadata(dir.ssh()).expect("ssh socket metadata");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    // 3. RestrictedNativeMessaging must receive FORBIDDEN_SCOPE for SSH IPC.
    {
        let mut nm_client = AgentClient::connect(&dir.nm()).await.expect("connect nm");
        let resp = nm_client
            .call(AgentRequest::SshAgentStatus)
            .await
            .expect("nm status");
        assert!(matches!(
            resp,
            AgentResponse::Err { ref code, .. } if code == "FORBIDDEN_SCOPE"
        ));
        let resp = nm_client
            .call(AgentRequest::RespondSshApproval {
                request_id: "ssh-sign-1".into(),
                approved: true,
                grace_seconds: 0,
                until_lock: false,
            })
            .await
            .expect("nm respond");
        assert!(matches!(
            resp,
            AgentResponse::Err { ref code, .. } if code == "FORBIDDEN_SCOPE"
        ));
    }

    // 4. Vault locked: REQUEST_IDENTITIES returns 0 keys, SIGN_REQUEST returns SSH_AGENT_FAILURE.
    {
        let mut ssh = ssh_transport::connect(&dir.ssh())
            .await
            .expect("connect ssh");
        write_ssh_msg(&mut ssh, &[SSH_AGENTC_REQUEST_IDENTITIES]).await;
        let ids = parse_identities(&read_ssh_msg(&mut ssh).await);
        assert!(ids.is_empty());

        let req = build_sign_request(&expected_blob, b"challenge-locked", 0);
        write_ssh_msg(&mut ssh, &req).await;
        assert_eq!(read_ssh_msg(&mut ssh).await, vec![SSH_AGENT_FAILURE]);
    }

    // 5. Unlock vault: REQUEST_IDENTITIES lists public key blob + comment.
    unlock_vault(&dir.primary()).await;
    let key_blob = {
        let mut ssh = ssh_transport::connect(&dir.ssh())
            .await
            .expect("connect ssh");
        write_ssh_msg(&mut ssh, &[SSH_AGENTC_REQUEST_IDENTITIES]).await;
        let ids = parse_identities(&read_ssh_msg(&mut ssh).await);
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0].0, expected_blob);
        assert_eq!(ids[0].1, "Work Ed25519");

        // Mutating ops must fail with SSH_AGENT_FAILURE.
        for op in [17u8, 18, 19, 22, 23, 25, 27] {
            write_ssh_msg(&mut ssh, &[op, 0, 0, 0, 0]).await;
            assert_eq!(read_ssh_msg(&mut ssh).await, vec![SSH_AGENT_FAILURE]);
        }
        ids[0].0.clone()
    };

    // 6. Status on PrimaryUser reflects running + unlocked + 1 key.
    {
        let mut primary = AgentClient::connect(&dir.primary())
            .await
            .expect("connect primary");
        let resp = primary
            .call(AgentRequest::SshAgentStatus)
            .await
            .expect("ssh status");
        let AgentResponse::Ok(val) = resp else {
            panic!("expected Ok, got {resp:?}");
        };
        assert_eq!(val["enabled"], json!(true));
        assert_eq!(val["running"], json!(true));
        assert_eq!(val["unlocked"], json!(true));
        assert_eq!(val["keys_count"], json!(1));
        assert_eq!(val["using_fallback"], json!(false));
        assert_eq!(
            val["socket_path"],
            json!(dir.ssh().to_string_lossy().into_owned())
        );
    }

    // 7. With zero primary subscribers, SIGN_REQUEST fails fast instead of hanging 60s.
    {
        let mut ssh = ssh_transport::connect(&dir.ssh())
            .await
            .expect("connect ssh");
        let req = build_sign_request(&key_blob, b"no-approver", 0);
        write_ssh_msg(&mut ssh, &req).await;
        let resp = timeout(Duration::from_secs(2), read_ssh_msg(&mut ssh))
            .await
            .expect("must fail fast when no subscriber");
        assert_eq!(resp, vec![SSH_AGENT_FAILURE]);
    }

    // 8. Subscribe primary and NM event streams.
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
    let mut primary_ctrl = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary ctrl");

    // 9. Denial returns SSH_AGENT_FAILURE.
    {
        let ssh_path = dir.ssh();
        let blob = key_blob.clone();
        let sign_task = tokio::spawn(async move {
            let mut ssh = ssh_transport::connect(&ssh_path).await.expect("connect");
            let req = build_sign_request(&blob, b"deny-me", 0);
            write_ssh_msg(&mut ssh, &req).await;
            read_ssh_msg(&mut ssh).await
        });
        let ev = timeout(Duration::from_secs(5), primary_events.next())
            .await
            .expect("event timeout")
            .expect("event io")
            .expect("event some");
        let AgentEvent::SshApprovalRequested {
            request_id,
            key_name,
            host,
        } = ev
        else {
            panic!("expected SshApprovalRequested, got {ev:?}");
        };
        assert_eq!(key_name, "Work Ed25519");
        assert_eq!(host, "unknown");
        let resp = primary_ctrl
            .call(AgentRequest::RespondSshApproval {
                request_id,
                approved: false,
                grace_seconds: 0,
                until_lock: false,
            })
            .await
            .expect("deny rpc");
        assert!(matches!(resp, AgentResponse::Ok(_)));
        assert_eq!(sign_task.await.unwrap(), vec![SSH_AGENT_FAILURE]);
    }

    // 10. Approval with grace_seconds = 0 signs validly and prompts again on second call.
    for round in 0..2 {
        let payload = format!("approve-once-{round}");
        let ssh_path = dir.ssh();
        let blob = key_blob.clone();
        let payload_bytes = payload.into_bytes();
        let payload_for_verify = payload_bytes.clone();
        let sign_task = tokio::spawn(async move {
            let mut ssh = ssh_transport::connect(&ssh_path).await.expect("connect");
            let req = build_sign_request(&blob, &payload_bytes, 0);
            write_ssh_msg(&mut ssh, &req).await;
            read_ssh_msg(&mut ssh).await
        });
        let ev = timeout(Duration::from_secs(5), primary_events.next())
            .await
            .expect("prompt timeout")
            .expect("prompt io")
            .expect("prompt some");
        let AgentEvent::SshApprovalRequested { request_id, .. } = ev else {
            panic!("expected SshApprovalRequested, got {ev:?}");
        };
        let resp = primary_ctrl
            .call(AgentRequest::RespondSshApproval {
                request_id,
                approved: true,
                grace_seconds: 0,
                until_lock: false,
            })
            .await
            .expect("approve rpc");
        assert!(matches!(resp, AgentResponse::Ok(_)));
        let msg = sign_task.await.unwrap();
        assert_eq!(msg[0], SSH_AGENT_SIGN_RESPONSE);
        let mut cur = &msg[1..];
        let sig_bytes = read_ssh_string(&mut cur);
        assert!(cur.is_empty());
        let sig = Signature::try_from(sig_bytes).expect("decode signature");
        pub_key
            .key_data()
            .verify(&payload_for_verify, &sig)
            .expect("verify signature");
    }

    // 11. Approval with grace_seconds = 30 allows second sign without prompt.
    {
        let ssh_path = dir.ssh();
        let blob = key_blob.clone();
        let sign_task = tokio::spawn(async move {
            let mut ssh = ssh_transport::connect(&ssh_path).await.expect("connect");
            let req = build_sign_request(&blob, b"grace-first", 0);
            write_ssh_msg(&mut ssh, &req).await;
            read_ssh_msg(&mut ssh).await
        });
        let ev = timeout(Duration::from_secs(5), primary_events.next())
            .await
            .expect("grace prompt timeout")
            .expect("grace prompt io")
            .expect("grace prompt some");
        let AgentEvent::SshApprovalRequested { request_id, .. } = ev else {
            panic!("expected SshApprovalRequested, got {ev:?}");
        };
        let resp = primary_ctrl
            .call(AgentRequest::RespondSshApproval {
                request_id,
                approved: true,
                grace_seconds: 30,
                until_lock: false,
            })
            .await
            .expect("approve grace rpc");
        assert!(matches!(resp, AgentResponse::Ok(_)));
        let msg = sign_task.await.unwrap();
        assert_eq!(msg[0], SSH_AGENT_SIGN_RESPONSE);

        // Second call must succeed without prompting.
        let mut ssh = ssh_transport::connect(&dir.ssh()).await.expect("connect");
        let req = build_sign_request(&key_blob, b"grace-second", 0);
        write_ssh_msg(&mut ssh, &req).await;
        let msg = read_ssh_msg(&mut ssh).await;
        assert_eq!(msg[0], SSH_AGENT_SIGN_RESPONSE);
        let mut cur = &msg[1..];
        let sig = Signature::try_from(read_ssh_string(&mut cur)).expect("decode sig");
        pub_key
            .key_data()
            .verify(b"grace-second", &sig)
            .expect("verify grace");
    }

    // 12. Lock clears grace cache and rejects immediately.
    lock_vault(&dir.primary()).await;
    {
        let mut ssh = ssh_transport::connect(&dir.ssh()).await.expect("connect");
        let req = build_sign_request(&key_blob, b"after-lock", 0);
        write_ssh_msg(&mut ssh, &req).await;
        assert_eq!(read_ssh_msg(&mut ssh).await, vec![SSH_AGENT_FAILURE]);
    }
    // NM stream must have received ONLY Locked (never SshApprovalRequested).
    let nm_ev = timeout(Duration::from_secs(2), nm_events.next())
        .await
        .expect("nm event timeout")
        .expect("nm event io")
        .expect("nm event some");
    assert_eq!(nm_ev, AgentEvent::Locked);

    // 13. Unlock and verify Lock mid-wait fails closed immediately AND client EOF cleans up slot.
    unlock_vault(&dir.primary()).await;
    loop {
        let ev = timeout(Duration::from_secs(2), primary_events.next())
            .await
            .expect("drain event")
            .expect("io")
            .expect("some");
        if ev == AgentEvent::Unlocked {
            break;
        }
    }
    // 13a. Client EOF mid-wait cleans up pending slot.
    {
        let mut ssh = ssh_transport::connect(&dir.ssh()).await.expect("connect");
        let req = build_sign_request(&key_blob, b"disconnect-mid-wait", 0);
        write_ssh_msg(&mut ssh, &req).await;
        let ev = timeout(Duration::from_secs(5), primary_events.next())
            .await
            .expect("ev timeout")
            .expect("ev io")
            .expect("ev some");
        let AgentEvent::SshApprovalRequested { request_id, .. } = ev else {
            panic!("expected SshApprovalRequested, got {ev:?}");
        };
        drop(ssh);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let resp = primary_ctrl
            .call(AgentRequest::RespondSshApproval {
                request_id,
                approved: true,
                grace_seconds: 0,
                until_lock: false,
            })
            .await
            .expect("stale approve");
        assert!(matches!(
            resp,
            AgentResponse::Err { ref code, .. } if code == "NOT_FOUND"
        ));
    }
    // 13b. Lock mid-wait immediately wakes and fails closed.
    {
        let ssh_path = dir.ssh();
        let blob = key_blob.clone();
        let sign_task = tokio::spawn(async move {
            let mut ssh = ssh_transport::connect(&ssh_path).await.expect("connect");
            let req = build_sign_request(&blob, b"lock-mid-wait", 0);
            write_ssh_msg(&mut ssh, &req).await;
            read_ssh_msg(&mut ssh).await
        });
        let ev = timeout(Duration::from_secs(5), primary_events.next())
            .await
            .expect("ev timeout")
            .expect("ev io")
            .expect("ev some");
        assert!(matches!(ev, AgentEvent::SshApprovalRequested { .. }));
        lock_vault(&dir.primary()).await;
        let msg = timeout(Duration::from_secs(2), sign_task)
            .await
            .expect("must fail immediately on lock")
            .unwrap();
        assert_eq!(msg, vec![SSH_AGENT_FAILURE]);
    }

    server.shutdown();
    handle.await.unwrap();

    // 14. Timeout fails closed when approval is not sent in time.
    let timeout_dir = TempEndpointDir::new("fw-agent-ssh-timeout");
    let key2 = generate_ed25519_key(9, "Timeout Ed25519");
    let pub2 = PublicKey::from_openssh(&key2.public_openssh).expect("parse pub2");
    let blob2 = pub2.to_bytes().expect("blob2");
    let (server2, handle2) =
        spawn_server_with_keys(&timeout_dir, &[key2], Duration::from_millis(150)).await;
    unlock_vault(&timeout_dir.primary()).await;
    let mut sub2 = AgentClient::connect(&timeout_dir.primary())
        .await
        .expect("connect sub2")
        .subscribe_events()
        .await
        .expect("sub2");
    {
        let mut ssh = ssh_transport::connect(&timeout_dir.ssh())
            .await
            .expect("connect ssh2");
        write_ssh_msg(&mut ssh, &build_sign_request(&blob2, b"wait-timeout", 0)).await;
        let ev = timeout(Duration::from_secs(2), sub2.next())
            .await
            .expect("ev")
            .expect("io")
            .expect("some");
        assert!(matches!(ev, AgentEvent::SshApprovalRequested { .. }));
        let resp = timeout(Duration::from_secs(2), read_ssh_msg(&mut ssh))
            .await
            .expect("timeout failure expected");
        assert_eq!(resp, vec![SSH_AGENT_FAILURE]);
    }
    server2.shutdown();
    handle2.await.unwrap();
}

fn tool_exists(name: &str) -> bool {
    Command::new(name)
        .arg("-V")
        .output()
        .or_else(|_| Command::new(name).arg("--version").output())
        .is_ok()
}

fn keygen_temp_key(dir: &Path, key_type: &str, bits: Option<&str>, name: &str) -> SeededSshKey {
    let key_path = dir.join(name);
    let mut cmd = Command::new("ssh-keygen");
    cmd.args(["-q", "-t", key_type, "-N", "", "-C", name, "-f"])
        .arg(&key_path);
    if let Some(b) = bits {
        cmd.args(["-b", b]);
    }
    let status = cmd.status().expect("run ssh-keygen");
    assert!(status.success(), "ssh-keygen failed for {key_type}");
    let private_pem = std::fs::read_to_string(&key_path).expect("read private key");
    let public_openssh =
        std::fs::read_to_string(key_path.with_extension("pub")).expect("read public key");
    let pk = PublicKey::from_openssh(&public_openssh).expect("parse generated public key");
    SeededSshKey {
        id: format!("id-{name}"),
        name: name.to_string(),
        private_pem,
        public_openssh,
        fingerprint: pk.fingerprint(ssh_key::HashAlg::Sha256).to_string(),
    }
}

#[cfg(unix)]
#[tokio::test]
async fn test_ssh_agent_real_openssh_tools_ed25519() {
    if !tool_exists("ssh-add") || !tool_exists("ssh-keygen") {
        eprintln!("skipping test_ssh_agent_real_openssh_tools_ed25519: tools missing");
        return;
    }

    let dir = TempEndpointDir::new("fw-agent-openssh");
    let key = generate_ed25519_key(42, "OpenSSH Tool Key");
    let pub_path = dir.path().join("id_ed25519.pub");
    fs::write(&pub_path, format!("{}\n", key.public_openssh)).expect("write pub file");
    let allowed_signers = dir.path().join("allowed_signers");
    fs::write(
        &allowed_signers,
        format!("alice@example.com {}\n", key.public_openssh),
    )
    .expect("write allowed_signers");
    let msg_path = dir.path().join("message.txt");
    fs::write(&msg_path, b"hello freshwarden ssh-agent\n").expect("write message");

    let (server, handle) = spawn_server_with_keys(&dir, &[key], Duration::from_secs(60)).await;
    unlock_vault(&dir.primary()).await;

    let mut events = AgentClient::connect(&dir.primary())
        .await
        .expect("connect events")
        .subscribe_events()
        .await
        .expect("subscribe");
    let mut ctrl = AgentClient::connect(&dir.primary())
        .await
        .expect("connect ctrl");

    let ssh_sock = dir.ssh();
    let list_out = tokio::task::spawn_blocking(move || {
        Command::new("ssh-add")
            .arg("-L")
            .env("SSH_AUTH_SOCK", &ssh_sock)
            .output()
            .expect("run ssh-add -L")
    })
    .await
    .unwrap();
    assert!(
        list_out.status.success(),
        "ssh-add -L failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(stdout.contains("ssh-ed25519"), "stdout: {stdout}");
    assert!(stdout.contains("OpenSSH Tool Key"), "stdout: {stdout}");

    let ssh_sock = dir.ssh();
    let pub_for_sign = pub_path.clone();
    let msg_for_sign = msg_path.clone();
    let sign_proc = tokio::task::spawn_blocking(move || {
        Command::new("ssh-keygen")
            .args(["-Y", "sign", "-f"])
            .arg(&pub_for_sign)
            .args(["-n", "file"])
            .arg(&msg_for_sign)
            .env("SSH_AUTH_SOCK", &ssh_sock)
            .output()
            .expect("run ssh-keygen -Y sign")
    });

    let ev = timeout(Duration::from_secs(5), events.next())
        .await
        .expect("ev timeout")
        .expect("ev io")
        .expect("ev some");
    let AgentEvent::SshApprovalRequested {
        request_id, host, ..
    } = ev
    else {
        panic!("expected SshApprovalRequested, got {ev:?}");
    };
    assert_eq!(host, "sshsig:file");
    let resp = ctrl
        .call(AgentRequest::RespondSshApproval {
            request_id,
            approved: true,
            grace_seconds: 0,
            until_lock: false,
        })
        .await
        .expect("approve");
    assert!(matches!(resp, AgentResponse::Ok(_)));

    let sign_out = sign_proc.await.unwrap();
    assert!(
        sign_out.status.success(),
        "ssh-keygen -Y sign failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    let sig_path = dir.path().join("message.txt.sig");
    let verify_out = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-f"])
        .arg(&allowed_signers)
        .args(["-I", "alice@example.com", "-n", "file", "-s"])
        .arg(&sig_path)
        .stdin(fs::File::open(&msg_path).expect("open message"))
        .output()
        .expect("run ssh-keygen -Y verify");
    assert!(
        verify_out.status.success(),
        "ssh-keygen -Y verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    server.shutdown();
    handle.await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn test_ssh_agent_ecdsa_p256_p384_and_rsa_sha2_signing() {
    if !tool_exists("ssh-keygen") {
        eprintln!(
            "skipping test_ssh_agent_ecdsa_p256_p384_and_rsa_sha2_signing: ssh-keygen missing"
        );
        return;
    }

    let dir = TempEndpointDir::new("fw-agent-algos");
    let p256 = keygen_temp_key(dir.path(), "ecdsa", Some("256"), "ecdsa256");
    let p384 = keygen_temp_key(dir.path(), "ecdsa", Some("384"), "ecdsa384");
    let rsa_key = keygen_temp_key(dir.path(), "rsa", Some("2048"), "rsa2048");
    let p256_pub = PublicKey::from_openssh(&p256.public_openssh).unwrap();
    let p384_pub = PublicKey::from_openssh(&p384.public_openssh).unwrap();
    let rsa_pub = PublicKey::from_openssh(&rsa_key.public_openssh).unwrap();

    let (server, handle) =
        spawn_server_with_keys(&dir, &[p256, p384, rsa_key], Duration::from_secs(60)).await;
    unlock_vault(&dir.primary()).await;

    let mut events = AgentClient::connect(&dir.primary())
        .await
        .expect("events")
        .subscribe_events()
        .await
        .expect("sub");
    let mut ctrl = AgentClient::connect(&dir.primary()).await.expect("ctrl");

    let cases = [
        (&p256_pub, 0u32, true, b"p256-msg".as_slice()),
        (&p384_pub, 0u32, true, b"p384-msg".as_slice()),
        (
            &rsa_pub,
            SSH_AGENT_RSA_SHA2_256,
            true,
            b"rsa-sha256-msg".as_slice(),
        ),
        (
            &rsa_pub,
            SSH_AGENT_RSA_SHA2_512,
            true,
            b"rsa-sha512-msg".as_slice(),
        ),
        (&rsa_pub, 0u32, false, b"rsa-sha1-rejected".as_slice()),
    ];

    for (pub_key, flags, expect_ok, data) in cases {
        let blob = pub_key.to_bytes().unwrap();
        let ssh_path = dir.ssh();
        let sign_task = tokio::spawn(async move {
            let mut ssh = ssh_transport::connect(&ssh_path).await.expect("connect");
            write_ssh_msg(&mut ssh, &build_sign_request(&blob, data, flags)).await;
            read_ssh_msg(&mut ssh).await
        });
        if expect_ok {
            let ev = timeout(Duration::from_secs(5), events.next())
                .await
                .expect("ev timeout")
                .expect("ev io")
                .expect("ev some");
            let AgentEvent::SshApprovalRequested { request_id, .. } = ev else {
                panic!("expected SshApprovalRequested, got {ev:?}");
            };
            let resp = ctrl
                .call(AgentRequest::RespondSshApproval {
                    request_id,
                    approved: true,
                    grace_seconds: 0,
                    until_lock: false,
                })
                .await
                .expect("approve");
            assert!(matches!(resp, AgentResponse::Ok(_)));
            let msg = sign_task.await.unwrap();
            assert_eq!(msg[0], SSH_AGENT_SIGN_RESPONSE, "flags={flags}");
            let mut cur = &msg[1..];
            let sig = Signature::try_from(read_ssh_string(&mut cur)).expect("decode sig");
            pub_key.key_data().verify(data, &sig).expect("verify sig");
        } else {
            let msg = sign_task.await.unwrap();
            assert_eq!(msg, vec![SSH_AGENT_FAILURE]);
            let maybe_ev = timeout(Duration::from_millis(150), events.next()).await;
            assert!(
                maybe_ev.is_err(),
                "rejected legacy SHA-1 RSA request must not emit SshApprovalRequested, got {maybe_ev:?}"
            );
        }
    }

    // Verify SshAgentStatus reports 3 keys.
    let AgentResponse::Ok(status) = ctrl.call(AgentRequest::SshAgentStatus).await.unwrap() else {
        panic!("expected Ok status");
    };
    assert!(status.is_object());
    assert_eq!(status["keys_count"], json!(3));

    server.shutdown();
    handle.await.unwrap();
}

#[tokio::test]
async fn test_ssh_agent_locked_request_identities_emits_unlock_and_returns_keys_after_unlock() {
    let dir = TempEndpointDir::new("fw-agent-ssh-unlock");
    let key = generate_ed25519_key(21, "Unlock Prompt Key");
    let pub_key = PublicKey::from_openssh(&key.public_openssh).expect("parse pub key");
    let expected_blob = pub_key.to_bytes().expect("pub key bytes");
    let (server, handle) = spawn_server_with_keys(&dir, &[key], Duration::from_secs(5)).await;

    let mut primary_events = AgentClient::connect(&dir.primary())
        .await
        .expect("connect primary")
        .subscribe_events()
        .await
        .expect("subscribe primary");
    let mut nm_events = AgentClient::connect(&dir.nm())
        .await
        .expect("connect nm")
        .subscribe_events()
        .await
        .expect("subscribe nm");
    // Give the server a brief moment to increment primary_subscribers.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let ssh_path = dir.ssh();
    let req_task = tokio::spawn(async move {
        let mut ssh = ssh_transport::connect(&ssh_path)
            .await
            .expect("connect ssh");
        write_ssh_msg(&mut ssh, &[SSH_AGENTC_REQUEST_IDENTITIES]).await;
        read_ssh_msg(&mut ssh).await
    });

    let ev = timeout(Duration::from_secs(2), primary_events.next())
        .await
        .expect("unlock event timeout")
        .expect("unlock event io")
        .expect("unlock event some");
    assert!(
        matches!(ev, AgentEvent::DesktopUnlockRequested { .. }),
        "expected DesktopUnlockRequested, got {ev:?}"
    );

    // Unlock vault; the in-flight REQUEST_IDENTITIES must now return the key.
    unlock_vault(&dir.primary()).await;
    let resp = timeout(Duration::from_secs(2), req_task)
        .await
        .expect("identities response timeout")
        .expect("task join");
    let ids = parse_identities(&resp);
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].0, expected_blob);
    assert_eq!(ids[0].1, "Unlock Prompt Key");

    // RestrictedNativeMessaging must receive only Unlocked (never DesktopUnlockRequested).
    let nm_ev = timeout(Duration::from_secs(2), nm_events.next())
        .await
        .expect("nm event timeout")
        .expect("nm event io")
        .expect("nm event some");
    assert_eq!(nm_ev, AgentEvent::Unlocked);

    server.shutdown();
    handle.await.unwrap();
}

#[tokio::test]
async fn test_ssh_agent_until_lock_grant_persists_per_key_until_relocked() {
    let dir = TempEndpointDir::new("fw-agent-ssh-until-lock");
    let key_a = generate_ed25519_key(31, "Key A");
    let key_b = generate_ed25519_key(32, "Key B");
    let pub_a = PublicKey::from_openssh(&key_a.public_openssh).expect("parse pub a");
    let pub_b = PublicKey::from_openssh(&key_b.public_openssh).expect("parse pub b");
    let blob_a = pub_a.to_bytes().expect("blob a");
    let blob_b = pub_b.to_bytes().expect("blob b");

    let (server, handle) =
        spawn_server_with_keys(&dir, &[key_a, key_b], Duration::from_secs(60)).await;
    unlock_vault(&dir.primary()).await;

    let mut events = AgentClient::connect(&dir.primary())
        .await
        .expect("events")
        .subscribe_events()
        .await
        .expect("sub");
    let mut ctrl = AgentClient::connect(&dir.primary()).await.expect("ctrl");

    // 1. Deny with until_lock = true must NOT cache any grant.
    {
        let ssh_path = dir.ssh();
        let blob = blob_a.clone();
        let sign_task = tokio::spawn(async move {
            let mut ssh = ssh_transport::connect(&ssh_path).await.expect("connect");
            write_ssh_msg(&mut ssh, &build_sign_request(&blob, b"deny-until-lock", 0)).await;
            read_ssh_msg(&mut ssh).await
        });
        let ev = timeout(Duration::from_secs(5), events.next())
            .await
            .expect("ev timeout")
            .expect("ev io")
            .expect("ev some");
        let AgentEvent::SshApprovalRequested { request_id, .. } = ev else {
            panic!("expected SshApprovalRequested, got {ev:?}");
        };
        let resp = ctrl
            .call(AgentRequest::RespondSshApproval {
                request_id,
                approved: false,
                grace_seconds: 0,
                until_lock: true,
            })
            .await
            .expect("deny rpc");
        assert!(matches!(resp, AgentResponse::Ok(_)));
        assert_eq!(sign_task.await.unwrap(), vec![SSH_AGENT_FAILURE]);
    }

    // 2. Approve key A with until_lock = true (still prompts because deny did not cache).
    {
        let ssh_path = dir.ssh();
        let blob = blob_a.clone();
        let sign_task = tokio::spawn(async move {
            let mut ssh = ssh_transport::connect(&ssh_path).await.expect("connect");
            write_ssh_msg(&mut ssh, &build_sign_request(&blob, b"allow-a-1", 0)).await;
            read_ssh_msg(&mut ssh).await
        });
        let ev = timeout(Duration::from_secs(5), events.next())
            .await
            .expect("ev timeout")
            .expect("ev io")
            .expect("ev some");
        let AgentEvent::SshApprovalRequested { request_id, .. } = ev else {
            panic!("expected SshApprovalRequested, got {ev:?}");
        };
        let resp = ctrl
            .call(AgentRequest::RespondSshApproval {
                request_id,
                approved: true,
                grace_seconds: 0,
                until_lock: true,
            })
            .await
            .expect("approve until_lock rpc");
        assert!(matches!(resp, AgentResponse::Ok(_)));
        let msg = sign_task.await.unwrap();
        assert_eq!(msg[0], SSH_AGENT_SIGN_RESPONSE);
    }

    // 3. Subsequent sign with key A must succeed without prompting.
    {
        let mut ssh = ssh_transport::connect(&dir.ssh()).await.expect("connect");
        write_ssh_msg(&mut ssh, &build_sign_request(&blob_a, b"allow-a-2", 0)).await;
        let msg = read_ssh_msg(&mut ssh).await;
        assert_eq!(msg[0], SSH_AGENT_SIGN_RESPONSE);
        let mut cur = &msg[1..];
        let sig = Signature::try_from(read_ssh_string(&mut cur)).expect("decode sig");
        pub_a
            .key_data()
            .verify(b"allow-a-2", &sig)
            .expect("verify sig");
        assert!(timeout(Duration::from_millis(120), events.next())
            .await
            .is_err());
    }

    // 4. Different key B must still prompt for approval.
    {
        let ssh_path = dir.ssh();
        let blob = blob_b.clone();
        let sign_task = tokio::spawn(async move {
            let mut ssh = ssh_transport::connect(&ssh_path).await.expect("connect");
            write_ssh_msg(&mut ssh, &build_sign_request(&blob, b"key-b-req", 0)).await;
            read_ssh_msg(&mut ssh).await
        });
        let ev = timeout(Duration::from_secs(5), events.next())
            .await
            .expect("key B should prompt")
            .expect("ev io")
            .expect("ev some");
        let AgentEvent::SshApprovalRequested {
            request_id,
            key_name,
            ..
        } = ev
        else {
            panic!("expected SshApprovalRequested for key B, got {ev:?}");
        };
        assert_eq!(key_name, "Key B");
        let resp = ctrl
            .call(AgentRequest::RespondSshApproval {
                request_id,
                approved: false,
                grace_seconds: 0,
                until_lock: false,
            })
            .await
            .expect("deny key B");
        assert!(matches!(resp, AgentResponse::Ok(_)));
        assert_eq!(sign_task.await.unwrap(), vec![SSH_AGENT_FAILURE]);
    }

    // 5. Lock then unlock: key A grant must be cleared and prompt again.
    assert!(matches!(
        ctrl.call(AgentRequest::Lock).await.expect("lock"),
        AgentResponse::Ok(_)
    ));
    let locked_ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("locked ev")
        .expect("ev io")
        .expect("ev some");
    assert_eq!(locked_ev, AgentEvent::Locked);

    unlock_vault(&dir.primary()).await;
    let unlocked_ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("unlocked ev")
        .expect("ev io")
        .expect("ev some");
    assert_eq!(unlocked_ev, AgentEvent::Unlocked);

    {
        let ssh_path = dir.ssh();
        let blob = blob_a.clone();
        let sign_task = tokio::spawn(async move {
            let mut ssh = ssh_transport::connect(&ssh_path).await.expect("connect");
            write_ssh_msg(&mut ssh, &build_sign_request(&blob, b"after-relock", 0)).await;
            read_ssh_msg(&mut ssh).await
        });
        let ev = timeout(Duration::from_secs(5), events.next())
            .await
            .expect("key A must prompt again after lock")
            .expect("ev io")
            .expect("ev some");
        let AgentEvent::SshApprovalRequested {
            request_id,
            key_name,
            ..
        } = ev
        else {
            panic!("expected SshApprovalRequested for key A after relock, got {ev:?}");
        };
        assert_eq!(key_name, "Key A");
        let resp = ctrl
            .call(AgentRequest::RespondSshApproval {
                request_id,
                approved: true,
                grace_seconds: 0,
                until_lock: false,
            })
            .await
            .expect("approve after relock");
        assert!(matches!(resp, AgentResponse::Ok(_)));
        assert_eq!(sign_task.await.unwrap()[0], SSH_AGENT_SIGN_RESPONSE);
    }

    server.shutdown();
    handle.await.unwrap();
}

#[tokio::test]
async fn test_ssh_agent_filters_unsignable_identities_and_skips_unsignable_duplicate() {
    let dir = TempEndpointDir::new("fw-ssh-filter-dup");
    let valid_a = generate_ed25519_key(0x51, "Signable A");
    let unsignable_dup_a = SeededSshKey {
        id: "ssh-item-00-pubonly-a".to_string(),
        name: "Public-Only Duplicate A".to_string(),
        private_pem: String::new(),
        public_openssh: valid_a.public_openssh.clone(),
        fingerprint: valid_a.fingerprint.clone(),
    };
    let pubonly_b = generate_ed25519_key(0x52, "Public-Only B");
    let unsignable_b = SeededSshKey {
        id: "ssh-item-01-pubonly-b".to_string(),
        name: "Public-Only B".to_string(),
        private_pem: "not-a-valid-openssh-private-key".to_string(),
        public_openssh: pubonly_b.public_openssh.clone(),
        fingerprint: pubonly_b.fingerprint.clone(),
    };
    // Ensure the unsignable duplicate sorts BEFORE the signable item by ID/name.
    let signable_a = SeededSshKey {
        id: "ssh-item-99-valid-a".to_string(),
        ..valid_a
    };

    let expected_blob = PublicKey::from_openssh(&signable_a.public_openssh)
        .expect("parse pub")
        .to_bytes()
        .expect("blob");

    let (server, handle) = spawn_server_with_keys(
        &dir,
        &[unsignable_dup_a, unsignable_b, signable_a],
        Duration::from_secs(10),
    )
    .await;

    let mut ctrl = AgentClient::connect(&dir.primary()).await.expect("ctrl");
    let mut events = AgentClient::connect(&dir.primary())
        .await
        .expect("sub")
        .subscribe_events()
        .await
        .expect("subscribe");
    unlock_vault(&dir.primary()).await;
    let _ = timeout(Duration::from_secs(2), events.next()).await;

    // REQUEST_IDENTITIES must filter out unsignable items and return only Signable A.
    let mut ssh = ssh_transport::connect(&dir.ssh())
        .await
        .expect("connect ssh");
    write_ssh_msg(&mut ssh, &[SSH_AGENTC_REQUEST_IDENTITIES]).await;
    let ids = parse_identities(&read_ssh_msg(&mut ssh).await);
    assert_eq!(
        ids.len(),
        1,
        "only signable SSH identities should be listed"
    );
    assert_eq!(ids[0].1, "Signable A");
    assert_eq!(ids[0].0, expected_blob);

    // SIGN_REQUEST must skip the unsignable duplicate and sign using Signable A.
    let ssh_path = dir.ssh();
    let blob = expected_blob.clone();
    let sign_task = tokio::spawn(async move {
        let mut ssh = ssh_transport::connect(&ssh_path).await.expect("connect");
        write_ssh_msg(&mut ssh, &build_sign_request(&blob, b"dup-sign-payload", 0)).await;
        read_ssh_msg(&mut ssh).await
    });

    let ev = timeout(Duration::from_secs(5), events.next())
        .await
        .expect("approval event timeout")
        .expect("ev io")
        .expect("ev some");
    let AgentEvent::SshApprovalRequested {
        request_id,
        key_name,
        ..
    } = ev
    else {
        panic!("expected SshApprovalRequested, got {ev:?}");
    };
    assert_eq!(key_name, "Signable A");

    let approve = ctrl
        .call(AgentRequest::RespondSshApproval {
            request_id,
            approved: true,
            grace_seconds: 0,
            until_lock: false,
        })
        .await
        .expect("approve");
    assert!(matches!(approve, AgentResponse::Ok(_)));

    let resp = sign_task.await.expect("sign task join");
    assert_eq!(resp[0], SSH_AGENT_SIGN_RESPONSE);

    server.shutdown();
    handle.await.expect("server join");
}
