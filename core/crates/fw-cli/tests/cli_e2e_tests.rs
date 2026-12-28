#[cfg(unix)]
use std::fs;
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use fw_agent::{AgentConfig, AgentServer};
use fw_api::{BitwardenApiClient, ServerEndpoints};
use fw_cli::native_messaging;
use fw_cli::BROWSER_PROTOCOL_VERSION;
use fw_core::{MockClock, VaultCore};
use fw_crypto::{
    generate_xaes256_gcm_key, wrap_user_key_v2, ContainerKey, CryptoEngine, DefaultCryptoEngine,
    EncryptContext, EncryptionProfile, KdfConfig, UserKey,
};
use fw_storage::{
    AccountId, InMemorySecretStore, SecretStore, StoredAccountProfile, SyncSnapshot, VaultStore,
};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio::time::timeout;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TEST_EMAIL: &str = "cli-test@example.com";
const TEST_PASSWORD: &str = "Correct-Horse-Battery-Staple-42!";
const TEST_ACCOUNT_ID: &str = "acct-cli-1";
const TEST_CIPHER_ID: &str = "cipher-cli-1";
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

fn seed_core(idle_timeout_secs: u64) -> Arc<Mutex<VaultCore>> {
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
        "name": enc("Example CLI Item"),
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
        "dev-cli-1".to_string(),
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
        clock,
        idle_timeout_secs,
    );
    Arc::new(Mutex::new(core))
}

async fn spawn_test_server(
    dir: &TempEndpointDir,
) -> (Arc<AgentServer>, tokio::task::JoinHandle<()>) {
    let server = Arc::new(
        AgentServer::bind(
            AgentConfig {
                primary_endpoint: dir.primary(),
                nm_endpoint: dir.nm(),
                lock_check_interval_ms: 50,
            },
            seed_core(900),
        )
        .expect("bind test AgentServer"),
    );
    let task = tokio::spawn({
        let s = server.clone();
        async move {
            s.run().await.expect("AgentServer::run");
        }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    (server, task)
}

async fn run_fw_blocking(args: Vec<String>, stdin_data: Option<String>) -> Output {
    tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_fw"));
        cmd.args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd.spawn().expect("spawn fw binary");
        if let Some(input) = stdin_data {
            let mut stdin = child.stdin.take().expect("piped stdin");
            stdin.write_all(input.as_bytes()).expect("write stdin");
        }
        child.wait_with_output().expect("wait for fw")
    })
    .await
    .expect("spawn_blocking join")
}

fn parse_json_stdout(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "fw exited with {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout ({e}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

async fn write_nm_frame<W: AsyncWrite + Unpin>(writer: &mut W, msg: &Value) {
    let bytes = serde_json::to_vec(msg).expect("serialize NM JSON");
    let len = (bytes.len() as u32).to_le_bytes();
    writer.write_all(&len).await.expect("write NM length");
    writer.write_all(&bytes).await.expect("write NM payload");
    writer.flush().await.expect("flush NM frame");
}

async fn read_nm_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Value {
    let mut header = [0u8; 4];
    reader
        .read_exact(&mut header)
        .await
        .expect("read NM response header");
    let len = u32::from_le_bytes(header) as usize;
    assert!(len > 0 && len <= 1024 * 1024, "unexpected NM length: {len}");
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .await
        .expect("read NM response payload");
    serde_json::from_slice(&buf).expect("parse NM response JSON")
}

#[tokio::test]
async fn test_cli_agent_status_unlock_list_totp_gen_lock_json() {
    let dir = TempEndpointDir::new("fw-cli-e2e");
    let (server, task) = spawn_test_server(&dir).await;
    let sock = dir.primary().to_string_lossy().into_owned();

    // 1. status (locked)
    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "status".into(),
        ],
        None,
    )
    .await;
    let status_val = parse_json_stdout(&out);
    assert_eq!(status_val["unlocked"], json!(false));
    assert_eq!(status_val["protocol_version"], json!(1));

    // 2. unlock via piped stdin
    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "unlock".into(),
            TEST_ACCOUNT_ID.into(),
        ],
        Some(format!("{TEST_PASSWORD}\n")),
    )
    .await;
    let unlock_val = parse_json_stdout(&out);
    assert_eq!(unlock_val["unlocked"], json!(true));

    // 3. list
    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "list".into(),
        ],
        None,
    )
    .await;
    let list_val = parse_json_stdout(&out);
    let items = list_val.as_array().expect("list JSON array");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], json!(TEST_CIPHER_ID));
    assert_eq!(items[0]["name"], json!("Example CLI Item"));

    // 4. get
    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "get".into(),
            TEST_CIPHER_ID.into(),
        ],
        None,
    )
    .await;
    let get_val = parse_json_stdout(&out);
    assert_eq!(get_val["id"], json!(TEST_CIPHER_ID));
    assert_eq!(get_val["data"]["username"], json!("alice"));

    // 5. totp by item ID
    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "totp".into(),
            TEST_CIPHER_ID.into(),
        ],
        None,
    )
    .await;
    let totp_val = parse_json_stdout(&out);
    let code = totp_val["code"].as_str().expect("totp code string");
    assert_eq!(code.len(), 6);
    assert!(code.chars().all(|c| c.is_ascii_digit()));
    assert_eq!(totp_val["period"], json!(30));

    // 6. gen
    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "gen".into(),
            "--length".into(),
            "24".into(),
            "--numbers".into(),
            "--special".into(),
        ],
        None,
    )
    .await;
    let gen_val = parse_json_stdout(&out);
    let password = gen_val["password"].as_str().expect("generated password");
    assert_eq!(password.len(), 24);

    // 7. search + totp with raw secret + offline add error JSON
    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "search".into(),
            "Example".into(),
        ],
        None,
    )
    .await;
    let search_val = parse_json_stdout(&out);
    assert_eq!(search_val.as_array().map(Vec::len), Some(1));

    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "totp".into(),
            "--secret".into(),
            "JBSWY3DPEHPK3PXP".into(),
        ],
        None,
    )
    .await;
    let raw_totp_val = parse_json_stdout(&out);
    assert_eq!(raw_totp_val["code"].as_str().map(str::len), Some(6));

    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "add".into(),
            "--name".into(),
            "Offline Item".into(),
            "--username".into(),
            "bob".into(),
        ],
        None,
    )
    .await;
    assert!(!out.status.success(), "offline add must fail");
    let err_json: Value =
        serde_json::from_slice(&out.stderr).expect("parse structured JSON error from stderr");
    assert_eq!(err_json["ok"], json!(false));
    assert_eq!(err_json["error"]["code"], json!("NETWORK_REQUIRED"));

    // 8. lock & status
    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "lock".into(),
        ],
        None,
    )
    .await;
    let lock_val = parse_json_stdout(&out);
    assert_eq!(lock_val["unlocked"], json!(false));

    let out = run_fw_blocking(
        vec!["--json".into(), "--socket".into(), sock, "status".into()],
        None,
    )
    .await;
    let status_after = parse_json_stdout(&out);
    assert_eq!(status_after["unlocked"], json!(false));

    server.shutdown();
    let _ = task.await;
}

#[tokio::test]
async fn test_cli_binary_native_messaging_accepts_browser_origin_arg() {
    let dir = TempEndpointDir::new("fw-cli-bin-nm");
    let (server, task) = spawn_test_server(&dir).await;
    let nm_sock = dir.nm().to_string_lossy().into_owned();

    let req = json!({
        "version": BROWSER_PROTOCOL_VERSION,
        "request_id": "bin-1",
        "request": "Status"
    });
    let req_bytes = serde_json::to_vec(&req).expect("serialize");
    let mut stdin_bytes = Vec::with_capacity(4 + req_bytes.len());
    stdin_bytes.extend_from_slice(&(req_bytes.len() as u32).to_le_bytes());
    stdin_bytes.extend_from_slice(&req_bytes);

    let output = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(env!("CARGO_BIN_EXE_fw"))
            .args([
                "--socket",
                &nm_sock,
                "native-messaging",
                "chrome-extension://abcdefghijklmnop/",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fw native-messaging");
        {
            let mut stdin = child.stdin.take().expect("stdin");
            stdin.write_all(&stdin_bytes).expect("write NM request");
        }
        child.wait_with_output().expect("wait fw native-messaging")
    })
    .await
    .expect("join");

    assert!(
        output.status.success(),
        "fw native-messaging failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.len() > 4, "expected 4-byte LE response frame");
    let resp_len = u32::from_le_bytes(output.stdout[..4].try_into().unwrap()) as usize;
    assert_eq!(output.stdout.len(), 4 + resp_len);
    let resp: Value = serde_json::from_slice(&output.stdout[4..]).expect("parse NM response");
    assert_eq!(resp["ok"], json!(true));
    assert_eq!(resp["request_id"], json!("bin-1"));
    assert_eq!(resp["data"]["unlocked"], json!(false));

    server.shutdown();
    let _ = task.await;
}

#[tokio::test]
async fn test_cli_native_messaging_stdio_framing_and_version_check() {
    let dir = TempEndpointDir::new("fw-cli-nm");
    let (server, task) = spawn_test_server(&dir).await;

    let (bridge_in_read, mut client_write) = tokio::io::duplex(64 * 1024);
    let (mut client_read, bridge_out_write) = tokio::io::duplex(64 * 1024);

    let nm_endpoint = server.nm_endpoint().to_path_buf();
    let bridge_task = tokio::spawn(async move {
        native_messaging::run_stdio_bridge(bridge_in_read, bridge_out_write, &nm_endpoint).await
    });

    // Valid version = BROWSER_PROTOCOL_VERSION (1)
    write_nm_frame(
        &mut client_write,
        &json!({
            "version": BROWSER_PROTOCOL_VERSION,
            "request_id": 1,
            "request": "Status"
        }),
    )
    .await;
    let resp1 = timeout(Duration::from_secs(3), read_nm_frame(&mut client_read))
        .await
        .expect("NM response 1 timeout");
    assert_eq!(resp1["version"], json!(BROWSER_PROTOCOL_VERSION));
    assert_eq!(resp1["request_id"], json!(1));
    assert_eq!(resp1["ok"], json!(true));
    assert_eq!(resp1["data"]["unlocked"], json!(false));

    // Mismatched version = 99
    write_nm_frame(
        &mut client_write,
        &json!({
            "version": 99,
            "request_id": 2,
            "request": "Status"
        }),
    )
    .await;
    let resp2 = timeout(Duration::from_secs(3), read_nm_frame(&mut client_read))
        .await
        .expect("NM response 2 timeout");
    assert_eq!(resp2["version"], json!(BROWSER_PROTOCOL_VERSION));
    assert_eq!(resp2["request_id"], json!(2));
    assert_eq!(resp2["ok"], json!(false));
    assert_eq!(resp2["error"]["code"], json!("BROWSER_VERSION_MISMATCH"));
    assert_eq!(resp2["error"]["expected"], json!(BROWSER_PROTOCOL_VERSION));
    assert_eq!(resp2["error"]["got"], json!(99));

    // Bridge remains healthy for subsequent valid request
    write_nm_frame(
        &mut client_write,
        &json!({
            "version": BROWSER_PROTOCOL_VERSION,
            "request_id": 3,
            "request": { "GeneratePassword": { "opts": { "length": 18 } } }
        }),
    )
    .await;
    let resp3 = timeout(Duration::from_secs(3), read_nm_frame(&mut client_read))
        .await
        .expect("NM response 3 timeout");
    assert_eq!(resp3["ok"], json!(true));
    assert_eq!(resp3["request_id"], json!(3));
    assert_eq!(resp3["data"]["password"].as_str().map(str::len), Some(18));

    drop(client_write);
    let bridge_res = timeout(Duration::from_secs(3), bridge_task)
        .await
        .expect("bridge shutdown timeout")
        .expect("bridge task join");
    assert!(
        bridge_res.is_ok(),
        "bridge exited with error: {bridge_res:?}"
    );

    server.shutdown();
    let _ = task.await;
}

#[tokio::test]
async fn test_cli_native_messaging_cannot_export_vault() {
    let dir = TempEndpointDir::new("fw-cli-nm-scope");
    let (server, task) = spawn_test_server(&dir).await;

    let (bridge_in_read, mut client_write) = tokio::io::duplex(64 * 1024);
    let (mut client_read, bridge_out_write) = tokio::io::duplex(64 * 1024);

    let nm_endpoint = server.nm_endpoint().to_path_buf();
    let bridge_task = tokio::spawn(async move {
        native_messaging::run_stdio_bridge(bridge_in_read, bridge_out_write, &nm_endpoint).await
    });

    write_nm_frame(
        &mut client_write,
        &json!({
            "version": BROWSER_PROTOCOL_VERSION,
            "request_id": 42,
            "request": "ExportVault"
        }),
    )
    .await;
    let resp = timeout(Duration::from_secs(3), read_nm_frame(&mut client_read))
        .await
        .expect("NM ExportVault response timeout");
    assert_eq!(resp["ok"], json!(false));
    assert_eq!(resp["request_id"], json!(42));
    assert_eq!(resp["error"]["code"], json!("FORBIDDEN_SCOPE"));

    // Structured object-form ExportVault must also be forbidden on NM.
    write_nm_frame(
        &mut client_write,
        &json!({
            "version": BROWSER_PROTOCOL_VERSION,
            "request_id": 43,
            "request": {
                "ExportVault": {
                    "master_password": "secret",
                    "format": "json"
                }
            }
        }),
    )
    .await;
    let resp_obj = timeout(Duration::from_secs(3), read_nm_frame(&mut client_read))
        .await
        .expect("NM structured ExportVault response timeout");
    assert_eq!(resp_obj["ok"], json!(false));
    assert_eq!(resp_obj["request_id"], json!(43));
    assert_eq!(resp_obj["error"]["code"], json!("FORBIDDEN_SCOPE"));

    drop(client_write);
    let bridge_res = timeout(Duration::from_secs(3), bridge_task)
        .await
        .expect("bridge shutdown timeout")
        .expect("bridge task join");
    assert!(
        bridge_res.is_ok(),
        "bridge exited with error: {bridge_res:?}"
    );

    server.shutdown();
    let _ = task.await;
}

#[tokio::test]
async fn test_cli_native_messaging_rejects_oversized_and_zero_frames() {
    let dir = TempEndpointDir::new("fw-cli-nm-bounds");
    let (server, task) = spawn_test_server(&dir).await;

    // 1. Oversized frame header sent without body — must reject before allocating.
    {
        let (bridge_in_read, mut client_write) = tokio::io::duplex(1024);
        let (_client_read, bridge_out_write) = tokio::io::duplex(1024);
        let nm_endpoint = server.nm_endpoint().to_path_buf();
        let bridge_task = tokio::spawn(async move {
            native_messaging::run_stdio_bridge(bridge_in_read, bridge_out_write, &nm_endpoint).await
        });

        let huge_len = ((fw_agent::MAX_FRAME_LEN + 1) as u32).to_le_bytes();
        client_write
            .write_all(&huge_len)
            .await
            .expect("write huge length");
        client_write.flush().await.expect("flush huge length");

        let res = timeout(Duration::from_secs(3), bridge_task)
            .await
            .expect("oversized frame timeout")
            .expect("bridge task join");
        assert!(res.is_err(), "oversized NM frame must be rejected");
    }

    // 2. Zero-length frame must be rejected.
    {
        let (bridge_in_read, mut client_write) = tokio::io::duplex(1024);
        let (_client_read, bridge_out_write) = tokio::io::duplex(1024);
        let nm_endpoint = server.nm_endpoint().to_path_buf();
        let bridge_task = tokio::spawn(async move {
            native_messaging::run_stdio_bridge(bridge_in_read, bridge_out_write, &nm_endpoint).await
        });

        client_write
            .write_all(&0u32.to_le_bytes())
            .await
            .expect("write zero length");
        client_write.flush().await.expect("flush zero length");

        let res = timeout(Duration::from_secs(3), bridge_task)
            .await
            .expect("zero frame timeout")
            .expect("bridge task join");
        assert!(res.is_err(), "zero-length NM frame must be rejected");
    }

    server.shutdown();
    let _ = task.await;
}

#[cfg(unix)]
#[tokio::test]
async fn test_cli_auto_spawn_agent_and_agent_stop() {
    let temp = tempfile::tempdir().expect("create temp dir");
    let runtime_dir = temp.path().join("runtime");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&runtime_dir).expect("create runtime dir");
    fs::create_dir_all(&data_dir).expect("create data dir");
    fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700)).expect("chmod runtime");
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).expect("chmod data");

    // Ensure sibling fw-agent binary exists in the same target directory as `fw`.
    let fw_exe = PathBuf::from(env!("CARGO_BIN_EXE_fw"));
    let agent_exe = fw_exe
        .parent()
        .expect("fw parent dir")
        .join(format!("fw-agent{}", std::env::consts::EXE_SUFFIX));
    if !agent_exe.exists() {
        let status = Command::new(env!("CARGO"))
            .args(["build", "-p", "fw-agent", "--bin", "fw-agent"])
            .status()
            .expect("build fw-agent binary");
        assert!(status.success(), "cargo build -p fw-agent failed");
    }

    // `agent status` before auto-spawn must report running: false (without spawning).
    let status_before = tokio::task::spawn_blocking({
        let r = runtime_dir.clone();
        let d = data_dir.clone();
        move || {
            Command::new(&fw_exe)
                .env("XDG_RUNTIME_DIR", &r)
                .env("XDG_DATA_HOME", &d)
                .args(["--json", "agent", "status"])
                .output()
                .expect("run fw agent status")
        }
    })
    .await
    .expect("join");
    let before_json = parse_json_stdout(&status_before);
    assert_eq!(before_json["running"], json!(false));

    // `fw --json status` must auto-spawn `fw-agent` and succeed.
    let status_auto = tokio::task::spawn_blocking({
        let r = runtime_dir.clone();
        let d = data_dir.clone();
        let fw_exe = PathBuf::from(env!("CARGO_BIN_EXE_fw"));
        move || {
            Command::new(&fw_exe)
                .env("XDG_RUNTIME_DIR", &r)
                .env("XDG_DATA_HOME", &d)
                .args(["--json", "status"])
                .output()
                .expect("run fw status")
        }
    })
    .await
    .expect("join");
    let auto_json = parse_json_stdout(&status_auto);
    assert_eq!(auto_json["unlocked"], json!(false));
    assert_eq!(auto_json["protocol_version"], json!(1));

    // `agent status` must now report running: true.
    let status_running = tokio::task::spawn_blocking({
        let r = runtime_dir.clone();
        let d = data_dir.clone();
        let fw_exe = PathBuf::from(env!("CARGO_BIN_EXE_fw"));
        move || {
            Command::new(&fw_exe)
                .env("XDG_RUNTIME_DIR", &r)
                .env("XDG_DATA_HOME", &d)
                .args(["--json", "agent", "status"])
                .output()
                .expect("run fw agent status")
        }
    })
    .await
    .expect("join");
    let running_json = parse_json_stdout(&status_running);
    assert_eq!(running_json["running"], json!(true));

    // `agent stop` must cleanly stop the auto-spawned agent.
    let stop_out = tokio::task::spawn_blocking({
        let r = runtime_dir.clone();
        let d = data_dir.clone();
        let fw_exe = PathBuf::from(env!("CARGO_BIN_EXE_fw"));
        move || {
            Command::new(&fw_exe)
                .env("XDG_RUNTIME_DIR", &r)
                .env("XDG_DATA_HOME", &d)
                .args(["--json", "agent", "stop"])
                .output()
                .expect("run fw agent stop")
        }
    })
    .await
    .expect("join");
    let stop_json = parse_json_stdout(&stop_out);
    assert_eq!(stop_json["stopped"], json!(true));
}

fn spawn_empty_test_server(
    dir: &TempEndpointDir,
) -> (
    Arc<AgentServer>,
    tokio::task::JoinHandle<()>,
    Arc<InMemorySecretStore>,
) {
    let store = VaultStore::open(Path::new(":memory:")).expect("open in-memory store");
    let endpoints = ServerEndpoints::self_hosted("http://127.0.0.1:9", None).expect("endpoints");
    let api = BitwardenApiClient::new(
        endpoints,
        "dev-cli-login".to_string(),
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
        900,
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
        .expect("bind test AgentServer"),
    );
    let task = tokio::spawn({
        let s = server.clone();
        async move {
            s.run().await.expect("AgentServer::run");
        }
    });
    (server, task, secrets)
}

#[tokio::test]
async fn test_cli_login_and_logout_via_agent() {
    let dir = TempEndpointDir::new("fw-cli-login");
    let (server, task, secrets) = spawn_empty_test_server(&dir);
    let sock = dir.primary().to_string_lossy().into_owned();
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
        .and(body_string_contains("grant_type=password"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "Two factor required.",
            "TwoFactorProviders": ["0"]
        })))
        .with_priority(3)
        .mount(&mock)
        .await;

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

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("twoFactorToken=123456"))
        .and(body_string_contains("newDeviceOtp=654321"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "cli-access-tok",
            "refresh_token": "cli-refresh-tok",
            "expires_in": 3600,
            "Key": enc_user_key,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .with_priority(1)
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("grant_type=client_credentials"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "cli-api-access",
            "refresh_token": "cli-api-refresh",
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
            "ciphers": [],
            "folders": [],
            "collections": [],
            "organizations": []
        })))
        .mount(&mock)
        .await;

    // 1. Password login without 2FA returns exit code 10 and TWO_FACTOR_REQUIRED without echoing secret.
    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "login".into(),
            "--email".into(),
            TEST_EMAIL.into(),
            "--server-url".into(),
            mock_url.clone(),
        ],
        Some(format!("{TEST_PASSWORD}\n")),
    )
    .await;
    assert_eq!(out.status.code(), Some(10), "expected 2FA exit code 10");
    assert!(!String::from_utf8_lossy(&out.stdout).contains(TEST_PASSWORD));
    assert!(!String::from_utf8_lossy(&out.stderr).contains(TEST_PASSWORD));
    let err_json: Value = serde_json::from_slice(&out.stderr).expect("2fa error json");
    assert_eq!(err_json["error"]["code"], json!("TWO_FACTOR_REQUIRED"));

    // 2. Password login with 2FA but no OTP returns exit code 11 and NEW_DEVICE_OTP_REQUIRED.
    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "login".into(),
            "--email".into(),
            TEST_EMAIL.into(),
            "--server-url".into(),
            mock_url.clone(),
            "--two-factor".into(),
            "123456".into(),
        ],
        Some(format!("{TEST_PASSWORD}\n")),
    )
    .await;
    assert_eq!(out.status.code(), Some(11), "expected OTP exit code 11");
    let err_json: Value = serde_json::from_slice(&out.stderr).expect("otp error json");
    assert_eq!(err_json["error"]["code"], json!("NEW_DEVICE_OTP_REQUIRED"));

    // 3. Password login with 2FA and OTP succeeds and unlocks vault.
    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "login".into(),
            "--email".into(),
            TEST_EMAIL.into(),
            "--server-url".into(),
            mock_url.clone(),
            "--two-factor".into(),
            "123456".into(),
            "--new-device-otp".into(),
            "654321".into(),
        ],
        Some(format!("{TEST_PASSWORD}\n")),
    )
    .await;
    assert!(!String::from_utf8_lossy(&out.stdout).contains(TEST_PASSWORD));
    let login_json = parse_json_stdout(&out);
    assert_eq!(login_json["account_id"], json!(TEST_ACCOUNT_ID));
    assert_eq!(login_json["unlocked"], json!(true));
    assert!(secrets
        .get_secret(&AccountId(TEST_ACCOUNT_ID.to_string()), "access_token")
        .expect("read access_token")
        .is_some());

    // 4. Logout while unlocked locks vault and clears tokens.
    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "logout".into(),
        ],
        None,
    )
    .await;
    let logout_json = parse_json_stdout(&out);
    assert_eq!(logout_json["logged_out"], json!(true));
    assert_eq!(logout_json["unlocked"], json!(false));
    assert!(secrets
        .get_secret(&AccountId(TEST_ACCOUNT_ID.to_string()), "access_token")
        .expect("read access_token after logout")
        .is_none());

    // 5. API key login keeps vault locked while storing tokens, and logout while LOCKED clears them.
    let secret = "my-api-client-secret";
    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "login".into(),
            "--api-key".into(),
            "--client-id".into(),
            "user.cli".into(),
            "--server-url".into(),
            mock_url,
        ],
        Some(format!("{secret}\n")),
    )
    .await;
    assert!(!String::from_utf8_lossy(&out.stdout).contains(secret));
    assert!(!String::from_utf8_lossy(&out.stderr).contains(secret));
    let api_login_json = parse_json_stdout(&out);
    assert_eq!(api_login_json["account_id"], json!(TEST_ACCOUNT_ID));
    assert_eq!(api_login_json["unlocked"], json!(false));
    assert!(secrets
        .get_secret(&AccountId(TEST_ACCOUNT_ID.to_string()), "access_token")
        .expect("read api access_token")
        .is_some());

    let out = run_fw_blocking(
        vec!["--json".into(), "--socket".into(), sock, "logout".into()],
        None,
    )
    .await;
    let logout_locked = parse_json_stdout(&out);
    assert_eq!(logout_locked["logged_out"], json!(true));
    assert_eq!(logout_locked["unlocked"], json!(false));
    assert!(secrets
        .get_secret(&AccountId(TEST_ACCOUNT_ID.to_string()), "access_token")
        .expect("read api access_token after locked logout")
        .is_none());
    assert!(secrets
        .get_secret(&AccountId(TEST_ACCOUNT_ID.to_string()), "refresh_token")
        .expect("read api refresh_token after locked logout")
        .is_none());

    server.shutdown();
    let _ = task.await;
}

#[tokio::test]
async fn test_nm_manifest_install_chrome_and_firefox_dry_run_and_write() {
    let temp = tempfile::tempdir().expect("create temp dir");
    let chrome_dir = temp.path().join("chrome");
    let firefox_dir = temp.path().join("firefox");
    let all_dir = temp.path().join("all");
    let chrome_id = "abcdefghijklmnopabcdefghijklmnop";
    let firefox_id = "freshwarden@example.org";

    // Dry-run must succeed, print valid JSON schema, and write no files.
    let dry_out = run_fw_blocking(
        vec![
            "--json".into(),
            "native-messaging".into(),
            "install-manifest".into(),
            "--browser".into(),
            "chrome".into(),
            "--extension-id".into(),
            chrome_id.into(),
            "--output-dir".into(),
            chrome_dir.to_string_lossy().into_owned(),
            "--dry-run".into(),
        ],
        None,
    )
    .await;
    let dry_json = parse_json_stdout(&dry_out);
    assert_eq!(dry_json["dry_run"], json!(true));
    assert_eq!(
        dry_json["manifests"][0]["manifest"]["allowed_origins"],
        json!([format!("chrome-extension://{chrome_id}/")])
    );
    assert!(!chrome_dir.exists(), "--dry-run must not create output dir");

    // Write Chrome manifest.
    let chrome_out = run_fw_blocking(
        vec![
            "--json".into(),
            "native-messaging".into(),
            "install-manifest".into(),
            "--browser".into(),
            "chrome".into(),
            "--extension-id".into(),
            chrome_id.into(),
            "--output-dir".into(),
            chrome_dir.to_string_lossy().into_owned(),
        ],
        None,
    )
    .await;
    let chrome_json = parse_json_stdout(&chrome_out);
    assert_eq!(chrome_json["dry_run"], json!(false));
    let chrome_manifest_path = chrome_dir.join("com.freshwarden.nm.json");
    let chrome_manifest: Value = serde_json::from_slice(
        &std::fs::read(&chrome_manifest_path).expect("read chrome manifest"),
    )
    .expect("parse chrome manifest");
    assert_eq!(chrome_manifest["name"], json!("com.freshwarden.nm"));
    assert_eq!(chrome_manifest["type"], json!("stdio"));
    assert_eq!(
        chrome_manifest["allowed_origins"],
        json!([format!("chrome-extension://{chrome_id}/")])
    );
    assert!(chrome_manifest.get("allowed_extensions").is_none());
    let wrapper_path = PathBuf::from(chrome_manifest["path"].as_str().expect("wrapper path"));
    assert!(wrapper_path.exists(), "NM wrapper script must exist");
    #[cfg(unix)]
    {
        let mode = std::fs::metadata(&wrapper_path)
            .expect("wrapper metadata")
            .permissions()
            .mode()
            & 0o111;
        assert_ne!(mode, 0, "NM wrapper script must be executable");
    }

    // Write Firefox manifest.
    let firefox_out = run_fw_blocking(
        vec![
            "--json".into(),
            "native-messaging".into(),
            "install-manifest".into(),
            "--browser".into(),
            "firefox".into(),
            "--extension-id".into(),
            firefox_id.into(),
            "--output-dir".into(),
            firefox_dir.to_string_lossy().into_owned(),
        ],
        None,
    )
    .await;
    let firefox_json = parse_json_stdout(&firefox_out);
    assert_eq!(firefox_json["dry_run"], json!(false));
    let firefox_manifest_path = firefox_dir.join("com.freshwarden.nm.json");
    let firefox_manifest: Value =
        serde_json::from_slice(&std::fs::read(&firefox_manifest_path).expect("read ff manifest"))
            .expect("parse firefox manifest");
    assert_eq!(firefox_manifest["name"], json!("com.freshwarden.nm"));
    assert_eq!(firefox_manifest["type"], json!("stdio"));
    assert_eq!(firefox_manifest["allowed_extensions"], json!([firefox_id]));
    assert!(firefox_manifest.get("allowed_origins").is_none());

    // Write all browsers under per-browser subdirectories with separate Firefox ID.
    let all_out = run_fw_blocking(
        vec![
            "--json".into(),
            "native-messaging".into(),
            "install-manifest".into(),
            "--browser".into(),
            "all".into(),
            "--extension-id".into(),
            chrome_id.into(),
            "--firefox-extension-id".into(),
            firefox_id.into(),
            "--output-dir".into(),
            all_dir.to_string_lossy().into_owned(),
            "--dry-run".into(),
        ],
        None,
    )
    .await;
    let all_json = parse_json_stdout(&all_out);
    let manifests = all_json["manifests"].as_array().expect("manifests");
    assert_eq!(manifests.len(), 5);
    assert_eq!(
        manifests[0]["manifest"]["allowed_origins"],
        json!([format!("chrome-extension://{chrome_id}/")])
    );
    assert_eq!(
        manifests[4]["manifest"]["allowed_extensions"],
        json!([firefox_id])
    );
}

#[tokio::test]
async fn test_nm_manifest_install_validates_extension_ids() {
    let temp = tempfile::tempdir().expect("create temp dir");
    let out_dir = temp.path().to_string_lossy().into_owned();
    let chrome_id = "abcdefghijklmnopabcdefghijklmnop";

    let invalid_cases = vec![
        vec!["chrome", "."],
        vec!["chrome", ".."],
        vec!["chrome", "short"],
        vec!["chrome", "abcdefghijklmnopabcdefghijklmnoq"],
        vec!["chrome", "ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP"],
        vec!["firefox", "."],
        vec!["firefox", ".."],
        vec!["firefox", "not-an-id"],
        vec!["firefox", "a b@example.org"],
        vec!["firefox", "bad..local@example.org"],
        vec!["firefox", "bad@domain"],
        vec!["all", chrome_id],
    ];
    for case in invalid_cases {
        let out = run_fw_blocking(
            vec![
                "--json".into(),
                "native-messaging".into(),
                "install-manifest".into(),
                "--browser".into(),
                case[0].into(),
                "--extension-id".into(),
                case[1].into(),
                "--output-dir".into(),
                out_dir.clone(),
                "--dry-run".into(),
            ],
            None,
        )
        .await;
        assert!(
            !out.status.success(),
            "expected failure for browser={} id={}",
            case[0],
            case[1]
        );
    }

    // Overlength Firefox ID (> 256 bytes) rejected.
    let long_ff = format!("{}@example.org", "a".repeat(250));
    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "native-messaging".into(),
            "install-manifest".into(),
            "--browser".into(),
            "firefox".into(),
            "--extension-id".into(),
            long_ff,
            "--output-dir".into(),
            out_dir.clone(),
            "--dry-run".into(),
        ],
        None,
    )
    .await;
    assert!(!out.status.success(), "expected failure for overlength ID");

    // --firefox-extension-id rejected for single browser target.
    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "native-messaging".into(),
            "install-manifest".into(),
            "--browser".into(),
            "chrome".into(),
            "--extension-id".into(),
            chrome_id.into(),
            "--firefox-extension-id".into(),
            "freshwarden@example.org".into(),
            "--output-dir".into(),
            out_dir.clone(),
            "--dry-run".into(),
        ],
        None,
    )
    .await;
    assert!(
        !out.status.success(),
        "expected failure for --firefox-extension-id with single browser"
    );

    // Braced Gecko UUID accepted for Firefox.
    let uuid_id = "{12345678-1234-1234-1234-123456789abc}";
    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "native-messaging".into(),
            "install-manifest".into(),
            "--browser".into(),
            "firefox".into(),
            "--extension-id".into(),
            uuid_id.into(),
            "--output-dir".into(),
            out_dir,
            "--dry-run".into(),
        ],
        None,
    )
    .await;
    let parsed = parse_json_stdout(&out);
    assert_eq!(
        parsed["manifests"][0]["manifest"]["allowed_extensions"],
        json!([uuid_id])
    );
}

#[tokio::test]
async fn test_nm_manifest_install_all_uses_official_extension_ids_by_default() {
    let temp = tempfile::tempdir().expect("create temp dir");
    let out_dir = temp.path().to_string_lossy().into_owned();
    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "native-messaging".into(),
            "install-manifest".into(),
            "--browser".into(),
            "all".into(),
            "--output-dir".into(),
            out_dir,
            "--dry-run".into(),
        ],
        None,
    )
    .await;
    let parsed = parse_json_stdout(&out);
    assert_eq!(parsed["dry_run"], json!(true));
    let manifests = parsed["manifests"].as_array().expect("manifests");
    assert_eq!(manifests.len(), 5);
    assert_eq!(
        manifests[0]["manifest"]["allowed_origins"],
        json!(["chrome-extension://mklhjhmjolnhbfimjnnicbgejncfgjjk/"])
    );
    assert_eq!(
        manifests[2]["manifest"]["allowed_origins"],
        json!([
            "chrome-extension://hcjnikmmbnbbaocapgdkcclhmboccelp/",
            "chrome-extension://mklhjhmjolnhbfimjnnicbgejncfgjjk/",
        ])
    );
    assert_eq!(
        manifests[4]["manifest"]["allowed_extensions"],
        json!(["freshwarden@yswtrue.github.io"])
    );
}

#[tokio::test]
async fn test_fw_login_ca_cert_flag_rejects_missing_file() {
    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "login".into(),
            "--email".into(),
            TEST_EMAIL.into(),
            "--server-url".into(),
            "https://vault.internal.example".into(),
            "--ca-cert".into(),
            "/nonexistent.pem".into(),
        ],
        None,
    )
    .await;
    assert!(
        !out.status.success(),
        "expected non-zero exit for missing CA cert"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("ca-cert") || stderr.contains("/nonexistent.pem"),
        "expected clear error mentioning ca-cert, got: {stderr}"
    );
}

#[tokio::test]
async fn test_fw_ssh_agent_cli_subcommands() {
    // 1. Disabled SSH agent (AgentServer::bind) reports disabled and rejects env/list.
    let dir_disabled = TempEndpointDir::new("fw-cli-ssh-off");
    let (server_off, task_off, _) = spawn_empty_test_server(&dir_disabled);
    let sock_off = dir_disabled.primary().to_string_lossy().into_owned();

    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock_off.clone(),
            "ssh-agent".into(),
            "status".into(),
        ],
        None,
    )
    .await;
    let parsed = parse_json_stdout(&out);
    assert_eq!(parsed["enabled"], json!(false));
    assert_eq!(parsed["running"], json!(false));

    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock_off,
            "ssh-agent".into(),
            "env".into(),
        ],
        None,
    )
    .await;
    assert!(
        !out.status.success(),
        "expected failure when SSH agent is disabled"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("SSH_AGENT_DISABLED"), "stderr: {stderr}");

    server_off.shutdown();
    task_off.await.unwrap();

    // 2. Enabled SSH agent reports running socket_path, shell export, and empty key list.
    let dir = TempEndpointDir::new("fw-cli-ssh-on");
    let ssh_path = {
        #[cfg(unix)]
        {
            dir.dir.join("ssh-agent.sock")
        }
        #[cfg(windows)]
        {
            PathBuf::from(format!("{}-ssh", dir.pipe_prefix))
        }
    };
    let store = VaultStore::open(Path::new(":memory:")).expect("open in-memory store");
    let endpoints = ServerEndpoints::self_hosted("http://127.0.0.1:9", None).expect("endpoints");
    let api = BitwardenApiClient::new(
        endpoints,
        "dev-cli-ssh".to_string(),
        "FreshWarden".to_string(),
    )
    .expect("api client");
    let core = Arc::new(Mutex::new(VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        store,
        Arc::new(InMemorySecretStore::new()),
        api,
        Arc::new(MockClock::new(1_700_000_000)),
        900,
    )));
    let server = Arc::new(
        AgentServer::bind_with_ssh(
            AgentConfig {
                primary_endpoint: dir.primary(),
                nm_endpoint: dir.nm(),
                lock_check_interval_ms: 50,
            },
            Some(fw_agent::SshAgentConfig {
                socket_path: Some(ssh_path.clone()),
                ..fw_agent::SshAgentConfig::default()
            }),
            core,
        )
        .expect("bind ssh agent server"),
    );
    let task = tokio::spawn({
        let s = server.clone();
        async move {
            s.run().await.expect("AgentServer::run");
        }
    });
    let sock = dir.primary().to_string_lossy().into_owned();
    let expected_ssh = ssh_path.to_string_lossy().into_owned();

    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "ssh-agent".into(),
            "status".into(),
        ],
        None,
    )
    .await;
    let status = parse_json_stdout(&out);
    assert_eq!(status["enabled"], json!(true));
    assert_eq!(status["running"], json!(true));
    assert_eq!(status["socket_path"], json!(expected_ssh));
    assert_eq!(status["using_fallback"], json!(false));

    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "ssh-agent".into(),
            "env".into(),
        ],
        None,
    )
    .await;
    let env_out = parse_json_stdout(&out);
    assert_eq!(env_out["socket_path"], json!(expected_ssh));
    assert!(
        env_out["export"]
            .as_str()
            .unwrap()
            .contains("SSH_AUTH_SOCK"),
        "unexpected export: {env_out}"
    );

    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock,
            "ssh-agent".into(),
            "list".into(),
        ],
        None,
    )
    .await;
    let list = parse_json_stdout(&out);
    assert_eq!(list, json!([]));

    server.shutdown();
    task.await.unwrap();
}

#[tokio::test]
async fn test_cli_export_and_delete_account_confirm_guard() {
    let dir = TempEndpointDir::new("fw-cli-account-ops");
    let (server, task) = spawn_test_server(&dir).await;
    let sock = dir.primary().to_string_lossy().to_string();

    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "unlock".into(),
            "--account".into(),
            TEST_ACCOUNT_ID.into(),
            "--password-stdin".into(),
        ],
        Some(format!("{TEST_PASSWORD}\n")),
    )
    .await;
    assert!(
        out.status.success(),
        "unlock failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let export_out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "export".into(),
            "--format".into(),
            "json".into(),
            "--password-stdin".into(),
        ],
        Some(format!("{TEST_PASSWORD}\n")),
    )
    .await;
    assert!(
        export_out.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&export_out.stderr)
    );
    let parsed = parse_json_stdout(&export_out);
    assert_eq!(parsed["format"], json!("json"));
    assert!(parsed["data"]
        .as_str()
        .unwrap()
        .contains("\"encrypted\": false"));

    let del_guard = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock,
            "delete-account".into(),
            "--password-stdin".into(),
        ],
        Some(format!("{TEST_PASSWORD}\n")),
    )
    .await;
    assert!(
        !del_guard.status.success(),
        "delete-account without --confirm must fail"
    );
    let stderr_str = String::from_utf8_lossy(&del_guard.stderr);
    let err_json: Value = serde_json::from_str(stderr_str.trim()).expect("stderr json");
    assert_eq!(err_json["error"]["code"], json!("INVALID_INPUT"));

    server.shutdown();
    task.await.unwrap();
}

#[test]
fn test_sort_summary_list_recent_and_modified() {
    use fw_cli::{sort_summary_list, ListSort};

    let mut items = json!([
        {
            "id": "c1",
            "name": "Alpha",
            "revision_date": "2026-12-01T00:00:00Z",
            "last_used_utc": null
        },
        {
            "id": "c2",
            "name": "Beta",
            "revision_date": "2026-12-10T00:00:00Z",
            "last_used_utc": 1000
        },
        {
            "id": "c3",
            "name": "Gamma",
            "revision_date": "2026-12-05T00:00:00Z",
            "last_used_utc": 2000
        }
    ]);

    sort_summary_list(&mut items, ListSort::Recent);
    assert_eq!(
        items
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["c3", "c2", "c1"]
    );

    sort_summary_list(&mut items, ListSort::Modified);
    assert_eq!(
        items
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["c2", "c3", "c1"]
    );
}

#[tokio::test]
async fn test_cli_native_messaging_passkey_does_not_block_status() {
    use fw_agent::{AgentClient, AgentEvent, AgentRequest, AgentResponse};

    let dir = TempEndpointDir::new("fw-cli-nm-concurrent");
    let (server, task) = spawn_test_server(&dir).await;
    let mut primary = AgentClient::connect(&dir.primary()).await.unwrap();
    let mut events = AgentClient::connect(&dir.primary())
        .await
        .unwrap()
        .subscribe_events()
        .await
        .unwrap();

    // Unlock vault so PasskeyCreate enters await_passkey_uv and stays pending.
    assert!(matches!(
        primary
            .call(AgentRequest::Unlock {
                account_id: TEST_ACCOUNT_ID.to_string(),
                password: TEST_PASSWORD.to_string().into(),
            })
            .await
            .unwrap(),
        AgentResponse::Ok(_)
    ));

    let (bridge_in_read, mut client_write) = tokio::io::duplex(64 * 1024);
    let (mut client_read, bridge_out_write) = tokio::io::duplex(64 * 1024);
    let nm_endpoint = server.nm_endpoint().to_path_buf();
    let bridge_task = tokio::spawn(async move {
        native_messaging::run_stdio_bridge(bridge_in_read, bridge_out_write, &nm_endpoint).await
    });

    // Send a pending UV=required ephemeral PasskeyCreate (base64url of "u1" and "chal-concurrent").
    write_nm_frame(
        &mut client_write,
        &json!({
            "version": BROWSER_PROTOCOL_VERSION,
            "request_id": 100,
            "request": {
                "PasskeyCreate": {
                    "req": {
                        "rp_id": "example.com",
                        "rp_name": "Example",
                        "user_id": "dTE",
                        "user_name": "alice",
                        "user_display_name": "Alice",
                        "challenge": "Y2hhbC1jb25jdXJyZW50",
                        "origin": "https://example.com",
                        "user_verification": "required"
                    }
                }
            }
        }),
    )
    .await;

    let uv_req_id = loop {
        match timeout(Duration::from_secs(2), events.next())
            .await
            .expect("uv event timeout")
            .unwrap()
            .unwrap()
        {
            AgentEvent::PasskeyUvRequested { request_id, .. } => break request_id,
            AgentEvent::Unlocked => continue,
            other => panic!("expected PasskeyUvRequested, got {other:?}"),
        }
    };

    // While PasskeyCreate is blocked awaiting desktop approval, Status MUST respond immediately!
    write_nm_frame(
        &mut client_write,
        &json!({
            "version": BROWSER_PROTOCOL_VERSION,
            "request_id": 101,
            "request": "Status"
        }),
    )
    .await;
    let status_resp = timeout(Duration::from_secs(2), read_nm_frame(&mut client_read))
        .await
        .expect("Status must not be head-of-line blocked by pending PasskeyCreate");
    assert_eq!(status_resp["request_id"], json!(101));
    assert_eq!(status_resp["ok"], json!(true));

    // Approve pending passkey and receive response 100.
    assert!(matches!(
        primary
            .call(AgentRequest::RespondPasskeyUv {
                request_id: uv_req_id,
                approved: true,
                uv_verified: true,
                master_password: None,
            })
            .await
            .unwrap(),
        AgentResponse::Ok(_)
    ));
    let pk_resp = timeout(Duration::from_secs(2), read_nm_frame(&mut client_read))
        .await
        .expect("PasskeyCreate response timeout");
    assert_eq!(pk_resp["request_id"], json!(100));
    assert_eq!(pk_resp["ok"], json!(true));

    drop(client_write);
    timeout(Duration::from_secs(2), bridge_task)
        .await
        .expect("bridge shutdown")
        .expect("bridge join")
        .expect("bridge ok");
    server.shutdown();
    let _ = task.await;
}

#[tokio::test]
async fn test_cli_native_messaging_eof_aborts_pending_passkey_immediately() {
    use fw_agent::{AgentClient, AgentEvent, AgentRequest, AgentResponse};

    let dir = TempEndpointDir::new("fw-cli-nm-eof-abort");
    let (server, task) = spawn_test_server(&dir).await;
    let mut primary = AgentClient::connect(&dir.primary()).await.unwrap();
    let mut events = AgentClient::connect(&dir.primary())
        .await
        .unwrap()
        .subscribe_events()
        .await
        .unwrap();

    assert!(matches!(
        primary
            .call(AgentRequest::Unlock {
                account_id: TEST_ACCOUNT_ID.to_string(),
                password: TEST_PASSWORD.to_string().into(),
            })
            .await
            .unwrap(),
        AgentResponse::Ok(_)
    ));

    let (bridge_in_read, mut client_write) = tokio::io::duplex(64 * 1024);
    let (_client_read, bridge_out_write) = tokio::io::duplex(64 * 1024);
    let nm_endpoint = server.nm_endpoint().to_path_buf();
    let bridge_task = tokio::spawn(async move {
        native_messaging::run_stdio_bridge(bridge_in_read, bridge_out_write, &nm_endpoint).await
    });

    write_nm_frame(
        &mut client_write,
        &json!({
            "version": BROWSER_PROTOCOL_VERSION,
            "request_id": 200,
            "request": {
                "PasskeyCreate": {
                    "req": {
                        "rp_id": "example.com",
                        "rp_name": "Example",
                        "user_id": "dTE",
                        "user_name": "alice",
                        "user_display_name": "Alice",
                        "challenge": "Y2hhbC1lb2Y",
                        "origin": "https://example.com",
                        "user_verification": "required"
                    }
                }
            }
        }),
    )
    .await;

    // Wait until the passkey UV request is pending on the daemon.
    loop {
        match timeout(Duration::from_secs(2), events.next())
            .await
            .expect("uv event timeout")
            .unwrap()
            .unwrap()
        {
            AgentEvent::PasskeyUvRequested { .. } => break,
            AgentEvent::Unlocked => continue,
            other => panic!("expected PasskeyUvRequested, got {other:?}"),
        }
    }

    // Close browser stdin WITHOUT approving UV; run_stdio_bridge must abort pending tasks immediately.
    drop(client_write);
    timeout(Duration::from_secs(2), bridge_task)
        .await
        .expect("bridge must abort pending passkey task on browser stdin EOF")
        .expect("bridge join")
        .expect("bridge ok");

    server.shutdown();
    let _ = task.await;
}

#[cfg(unix)]
#[tokio::test]
async fn test_agent_stop_stale_pid_never_signals_unrelated_process() {
    let temp = tempfile::tempdir().expect("create temp dir");
    let custom_sock = temp.path().join("stale-agent.sock");
    let stale_pid_file = custom_sock.with_extension("pid");

    // Spawn an unrelated benign child process and record its PID in the stale PID file.
    let mut sleeper = Command::new("sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sleep");
    let sleeper_pid = sleeper.id();
    fs::write(&stale_pid_file, format!("{sleeper_pid}\n")).expect("write stale pid");

    let out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            custom_sock.to_string_lossy().into_owned(),
            "agent".into(),
            "stop".into(),
        ],
        None,
    )
    .await;
    let parsed = parse_json_stdout(&out);
    assert_eq!(parsed["stopped"], json!(false));
    assert_eq!(parsed["was_running"], json!(false));
    assert!(
        !stale_pid_file.exists(),
        "stale PID file should be unlinked"
    );

    // The unrelated process MUST still be alive (never signaled).
    assert!(
        sleeper.try_wait().expect("try_wait").is_none(),
        "fw agent stop must NEVER signal an unrelated process when was_running == false"
    );
    let _ = sleeper.kill();
    let _ = sleeper.wait();
}

#[cfg(unix)]
#[tokio::test]
async fn test_cli_custom_socket_agent_start_derives_nm_and_ssh_and_wires_debug() {
    let temp = tempfile::tempdir().expect("create temp dir");
    let sock_dir = temp.path().join("custom-rt");
    let state_dir = temp.path().join("state");
    let db_path = temp.path().join("vault.db");
    fs::create_dir_all(&sock_dir).expect("create sock dir");
    fs::create_dir_all(&state_dir).expect("create state dir");
    fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    let custom_sock = sock_dir.join("custom.sock");
    let expected_nm = sock_dir.join("custom-nm.sock");
    let expected_ssh = sock_dir.join("custom-ssh.sock");

    let fw_exe = PathBuf::from(env!("CARGO_BIN_EXE_fw"));
    let agent_exe = fw_exe
        .parent()
        .expect("fw parent dir")
        .join(format!("fw-agent{}", std::env::consts::EXE_SUFFIX));
    if !agent_exe.exists() {
        let status = Command::new(env!("CARGO"))
            .args(["build", "-p", "fw-agent", "--bin", "fw-agent"])
            .status()
            .expect("build fw-agent binary");
        assert!(status.success(), "cargo build -p fw-agent failed");
    }

    let start_out = tokio::task::spawn_blocking({
        let s = state_dir.clone();
        let sock = custom_sock.to_string_lossy().into_owned();
        let db = db_path.to_string_lossy().into_owned();
        move || {
            Command::new(env!("CARGO_BIN_EXE_fw"))
                .env("XDG_STATE_HOME", &s)
                .args([
                    "--json", "--debug", "--socket", &sock, "agent", "start", "--db", &db,
                ])
                .output()
                .expect("run fw agent start")
        }
    })
    .await
    .expect("join");
    let start_json = parse_json_stdout(&start_out);
    assert_eq!(start_json["started"], json!(true));
    assert!(
        state_dir.join("freshwarden/logs/fw-cli.log").exists(),
        "--debug must emit CLI debug log under XDG_STATE_HOME"
    );

    // Derived NM endpoint must be listening.
    let mut nm_client = fw_agent::AgentClient::connect(&expected_nm)
        .await
        .expect("derived custom NM endpoint must be listening");
    assert!(matches!(
        nm_client
            .call(fw_agent::AgentRequest::Status)
            .await
            .expect("nm status"),
        fw_agent::AgentResponse::Ok(_)
    ));

    // Derived SSH socket must match `custom-ssh.sock`, and `--debug` must be active on agent.
    let ssh_out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            custom_sock.to_string_lossy().into_owned(),
            "ssh-agent".into(),
            "status".into(),
        ],
        None,
    )
    .await;
    let ssh_json = parse_json_stdout(&ssh_out);
    assert_eq!(
        ssh_json["socket_path"],
        json!(expected_ssh.to_string_lossy())
    );

    let mut primary_client = fw_agent::AgentClient::connect(&custom_sock)
        .await
        .expect("primary client");
    let logs = primary_client
        .call(fw_agent::AgentRequest::GetDebugLogs { limit: Some(10) })
        .await
        .expect("get debug logs");
    assert!(
        matches!(logs, fw_agent::AgentResponse::Ok(ref v) if v["debug_mode"] == json!(true)),
        "expected --debug to start fw-agent in debug mode, got {logs:?}"
    );
    drop(primary_client);
    drop(nm_client);

    // Stop via IPC and ensure PID file is unlinked and endpoint is closed.
    let stop_out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            custom_sock.to_string_lossy().into_owned(),
            "agent".into(),
            "stop".into(),
        ],
        None,
    )
    .await;
    let stop_json = parse_json_stdout(&stop_out);
    assert_eq!(stop_json["stopped"], json!(true));
    assert_eq!(stop_json["was_running"], json!(true));
    assert!(!custom_sock.with_extension("pid").exists());
    assert!(fw_agent::AgentClient::connect(&custom_sock).await.is_err());
}

#[tokio::test]
async fn test_cli_export_to_output_file_atomic_0600() {
    let dir = TempEndpointDir::new("fw-cli-export-file");
    let (server, task) = spawn_test_server(&dir).await;
    let sock = dir.primary().to_string_lossy().to_string();
    let temp = tempfile::tempdir().expect("tempdir");
    let out_file = temp.path().join("vault-export.json");

    let unlock_out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock.clone(),
            "unlock".into(),
            "--account".into(),
            TEST_ACCOUNT_ID.into(),
            "--password-stdin".into(),
        ],
        Some(format!("{TEST_PASSWORD}\n")),
    )
    .await;
    assert!(unlock_out.status.success());

    let export_out = run_fw_blocking(
        vec![
            "--json".into(),
            "--socket".into(),
            sock,
            "export".into(),
            "--format".into(),
            "json".into(),
            "--output".into(),
            out_file.to_string_lossy().into_owned(),
            "--password-stdin".into(),
        ],
        Some(format!("{TEST_PASSWORD}\n")),
    )
    .await;
    let parsed = parse_json_stdout(&export_out);
    assert_eq!(parsed["format"], json!("json"));
    assert!(out_file.exists());
    #[cfg(unix)]
    {
        let mode = fs::metadata(&out_file).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    server.shutdown();
    task.await.unwrap();
}
