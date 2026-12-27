use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use fw_agent::{AgentClient, AgentConfig, AgentRequest, AgentServer, SshAgentConfig};
use fw_api::{ApiError, BitwardenApiClient, ServerEndpoints};
use fw_core::{CoreError, MockClock, VaultCore};
use fw_crypto::{
    generate_xaes256_gcm_key, wrap_user_key_v2, ContainerKey, CryptoEngine, DefaultCryptoEngine,
    EncryptContext, EncryptionProfile, KdfConfig, UserKey,
};
use fw_frb::desktop_agent::{DesktopAgentClient, DesktopAgentConfig};
use fw_frb::{
    decode_otpauth_qr_png, CardDataDto, CoreClient, CustomFieldDto, EncryptionProfileDto,
    Fido2CredentialDto, FrbError, LoginApiKeyRequest, LoginDataDto, LoginPasswordRequest,
    LoginUriDto, NewVaultItemDto, OtpAlgorithmDto, OtpAuthSpecDto, PassphraseGenOptionsDto,
    PasswordGenOptionsDto, SignatureStatusDto, SshAgentStatusDto, SshKeyDataDto, TotpCodeDto,
    TwoFactorSubmissionDto, UnlockRequest, UriMatchTypeDto, UsernameGenOptionsDto,
    VaultItemDataDto, VaultUiEvent, MAX_QR_PNG_BYTES,
};
use fw_storage::{AccountId, InMemorySecretStore, StoredAccountProfile, SyncSnapshot, VaultStore};
use image::codecs::png::PngEncoder;
use image::{ColorType, GrayImage, ImageBuffer, ImageEncoder, Luma, Rgba, RgbaImage};
use qrcode::{Color as QrColor, QrCode};
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tokio::time::timeout;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};
use zeroize::Zeroizing;

const TEST_EMAIL: &str = "frb-test@example.com";
const TEST_PASSWORD: &str = "Super-Secret-Master-Pass-99!";
const TEST_ACCOUNT_ID: &str = "acct-frb-1";
const TEST_CIPHER_ID: &str = "cipher-frb-initial";
const TEST_CREATED_CIPHER_ID: &str = "cipher-frb-created";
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
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create temp endpoint dir");
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                    .expect("chmod 0700");
            }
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
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn encode_qr_png(payload: &str, transparent_bg: bool) -> Vec<u8> {
    let qr = QrCode::new(payload.as_bytes()).expect("encode qr matrix");
    let width = qr.width();
    let quiet = 4usize;
    let scale = 6usize;
    let total_modules = width + quiet * 2;
    let img_size = (total_modules * scale) as u32;
    let colors = qr.into_colors();

    let mut out = Vec::new();
    let encoder = PngEncoder::new(Cursor::new(&mut out));

    if transparent_bg {
        let mut img = RgbaImage::from_pixel(img_size, img_size, Rgba([0, 0, 0, 0]));
        for my in 0..width {
            for mx in 0..width {
                if colors[my * width + mx] == QrColor::Dark {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            let px = ((mx + quiet) * scale + dx) as u32;
                            let py = ((my + quiet) * scale + dy) as u32;
                            img.put_pixel(px, py, Rgba([0, 0, 0, 255]));
                        }
                    }
                }
            }
        }
        encoder
            .write_image(img.as_raw(), img_size, img_size, ColorType::Rgba8.into())
            .expect("write rgba png");
    } else {
        let mut img = GrayImage::from_pixel(img_size, img_size, Luma([255u8]));
        for my in 0..width {
            for mx in 0..width {
                if colors[my * width + mx] == QrColor::Dark {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            let px = ((mx + quiet) * scale + dx) as u32;
                            let py = ((my + quiet) * scale + dy) as u32;
                            img.put_pixel(px, py, Luma([0u8]));
                        }
                    }
                }
            }
        }
        encoder
            .write_image(img.as_raw(), img_size, img_size, ColorType::L8.into())
            .expect("write luma png");
    }
    out
}

fn encode_solid_white_png(width: u32, height: u32) -> Vec<u8> {
    let img = GrayImage::from_pixel(width, height, Luma([255u8]));
    let mut out = Vec::new();
    let encoder = PngEncoder::new(Cursor::new(&mut out));
    encoder
        .write_image(img.as_raw(), width, height, ColorType::L8.into())
        .expect("write solid white png");
    out
}

fn encode_qr_png_rgba16(payload: &str) -> Vec<u8> {
    let qr = QrCode::new(payload.as_bytes()).expect("encode qr matrix");
    let width = qr.width();
    let quiet = 4usize;
    let scale = 6usize;
    let total_modules = width + quiet * 2;
    let img_size = (total_modules * scale) as u32;
    let colors = qr.into_colors();

    let mut img =
        ImageBuffer::<Rgba<u16>, Vec<u16>>::from_pixel(img_size, img_size, Rgba([0, 0, 0, 0]));
    for my in 0..width {
        for mx in 0..width {
            if colors[my * width + mx] == QrColor::Dark {
                for dy in 0..scale {
                    for dx in 0..scale {
                        let px = ((mx + quiet) * scale + dx) as u32;
                        let py = ((my + quiet) * scale + dy) as u32;
                        img.put_pixel(px, py, Rgba([0, 0, 0, u16::MAX]));
                    }
                }
            }
        }
    }
    let raw_bytes: Vec<u8> = img.as_raw().iter().flat_map(|v| v.to_be_bytes()).collect();
    let mut out = Vec::new();
    let encoder = PngEncoder::new(Cursor::new(&mut out));
    encoder
        .write_image(&raw_bytes, img_size, img_size, ColorType::Rgba16.into())
        .expect("write rgba16 png");
    out
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320u32 & mask);
        }
    }
    !crc
}

fn craft_png_header(width: u32, height: u32, bit_depth: u8, color_type: u8) -> Vec<u8> {
    let mut png = Vec::from(*b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::with_capacity(17);
    ihdr.extend_from_slice(b"IHDR");
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(bit_depth);
    ihdr.push(color_type);
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(&ihdr);
    png.extend_from_slice(&crc32_ieee(&ihdr).to_be_bytes());
    let idat = b"IDAT";
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(idat);
    png.extend_from_slice(&crc32_ieee(idat).to_be_bytes());
    let iend = b"IEND";
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(iend);
    png.extend_from_slice(&crc32_ieee(iend).to_be_bytes());
    png
}

async fn setup_mocked_agent(
    dir: &TempEndpointDir,
) -> (MockServer, Arc<AgentServer>, tokio::task::JoinHandle<()>) {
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

    let initial_cipher = json!({
        "id": TEST_CIPHER_ID,
        "type": 1,
        "name": enc("Seeded Item"),
        "revisionDate": "2026-12-24T00:00:00.000Z",
        "favorite": false,
        "collectionIds": [],
        "login": {
            "username": enc("alice"),
            "password": enc("initial-password"),
            "uris": [{ "uri": enc("https://example.com"), "match": 0 }]
        }
    });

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
            "access_token": "tok-frb-access",
            "refresh_token": "tok-frb-refresh",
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
            "ciphers": [initial_cipher],
            "folders": [],
            "collections": [],
            "organizations": []
        })))
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/ciphers"))
        .respond_with(|req: &Request| {
            let mut body: Value = serde_json::from_slice(&req.body).expect("POST cipher json");
            body["id"] = json!(TEST_CREATED_CIPHER_ID);
            body["revisionDate"] = json!("2026-12-24T01:00:00.000Z");
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&mock)
        .await;

    Mock::given(method("PUT"))
        .and(path(format!("/api/ciphers/{TEST_CREATED_CIPHER_ID}")))
        .respond_with(|req: &Request| {
            let mut body: Value = serde_json::from_slice(&req.body).expect("PUT cipher json");
            body["id"] = json!(TEST_CREATED_CIPHER_ID);
            body["revisionDate"] = json!("2026-12-24T02:00:00.000Z");
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&mock)
        .await;

    let mut store = VaultStore::open(Path::new(":memory:")).expect("open in-memory store");
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: AccountId(TEST_ACCOUNT_ID.to_string()),
                server_url: mock_url.clone(),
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
            ciphers: vec![(TEST_CIPHER_ID.to_string(), initial_cipher.to_string())],
            folders: vec![],
            collections: vec![],
            organizations: vec![],
        })
        .expect("seed snapshot");

    let endpoints = ServerEndpoints::self_hosted(&mock_url, None).expect("endpoints");
    let api = BitwardenApiClient::new(
        endpoints,
        "frb-test-device".to_string(),
        "FreshWarden".to_string(),
    )
    .expect("api client");
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let secrets = Arc::new(InMemorySecretStore::new());
    let core = Arc::new(Mutex::new(VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        store,
        secrets,
        api,
        clock,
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
        .expect("bind agent server"),
    );

    let handle = tokio::spawn({
        let server = server.clone();
        async move {
            let _ = server.run().await;
        }
    });

    (mock, server, handle)
}

#[tokio::test]
async fn test_desktop_agent_client_unlock_sync_crud_and_events() {
    let dir = TempEndpointDir::new("fw-frb-test");
    let (mock, server, handle) = setup_mocked_agent(&dir).await;

    let client = DesktopAgentClient::with_endpoint(dir.primary());

    // Subscribe before authenticating so every state transition event is observed.
    let mut events = client
        .subscribe_events()
        .await
        .expect("subscribe to agent events");

    let login_status = client
        .login_password(LoginPasswordRequest {
            server_url: mock.uri(),
            custom_ca_pem: None,
            email: TEST_EMAIL.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
            two_factor: None,
            new_device_otp: None,
        })
        .await
        .expect("login via DesktopAgentClient");
    assert!(login_status.unlocked);
    assert!(login_status.online);
    assert_eq!(login_status.account_id.as_deref(), Some(TEST_ACCOUNT_ID));

    let ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("wait unlocked event after login")
        .expect("unlocked event present");
    assert_eq!(ev, VaultUiEvent::Unlocked);

    client.sync().await.expect("sync vault");
    let ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("wait sync completed event")
        .expect("sync completed event present");
    assert_eq!(ev, VaultUiEvent::SyncCompleted);

    let created = client
        .create_item(NewVaultItemDto {
            name: "FRB Created Login".to_string(),
            notes: Some("initial note".to_string()),
            folder_id: None,
            organization_id: None,
            collection_ids: vec![],
            favorite: false,
            reprompt: 0,
            fields: vec![],
            data: VaultItemDataDto::Login(LoginDataDto {
                username: Some("bob".to_string()),
                password: Some("created-secret".to_string()),
                totp: None,
                uris: vec![LoginUriDto {
                    uri: "https://frb.example.com".to_string(),
                    match_type: Some(UriMatchTypeDto::BaseDomain),
                }],
                fido2_credentials: vec![],
            }),
        })
        .await
        .expect("create item via DesktopAgentClient");
    assert_eq!(created.id, TEST_CREATED_CIPHER_ID);
    assert_eq!(created.name, "FRB Created Login");
    assert_eq!(created.profile, EncryptionProfileDto::V2);

    let mut patch = created.clone();
    patch.name = "FRB Updated Login".to_string();
    patch.favorite = true;
    if let VaultItemDataDto::Login(ref mut login) = patch.data {
        login.password = Some("updated-secret".to_string());
    }
    let updated = client
        .update_item(&created.id, patch)
        .await
        .expect("update item via DesktopAgentClient");
    assert_eq!(updated.id, TEST_CREATED_CIPHER_ID);
    assert_eq!(updated.name, "FRB Updated Login");
    assert!(updated.favorite);

    let fetched = client
        .get_item(&created.id)
        .await
        .expect("get updated item");
    assert_eq!(fetched.name, "FRB Updated Login");
    assert_eq!(fetched.signature, SignatureStatusDto::Missing);

    let generated = client
        .generate_password(PasswordGenOptionsDto::default())
        .await
        .expect("generate password over IPC");
    assert!(generated.len() >= 16);

    client.lock().await.expect("lock vault");
    let ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("wait locked event")
        .expect("locked event present");
    assert_eq!(ev, VaultUiEvent::Locked);

    let locked_status = client.status().await.expect("status while locked");
    assert!(!locked_status.unlocked);
    assert!(!locked_status.online);
    assert_eq!(locked_status.account_id.as_deref(), Some(TEST_ACCOUNT_ID));

    let locked_err = client.list_items().await.expect_err("list while locked");
    assert!(matches!(locked_err, FrbError::Locked { .. }));

    mock.reset().await;
    drop(mock);

    let unlock_status = client
        .unlock(UnlockRequest {
            account_id: TEST_ACCOUNT_ID.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
        })
        .await
        .expect("unlock via DesktopAgentClient");
    assert!(unlock_status.unlocked);
    assert!(!unlock_status.online);
    assert_eq!(unlock_status.account_id.as_deref(), Some(TEST_ACCOUNT_ID));

    let ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("wait unlocked event after unlock")
        .expect("unlocked event present");
    assert_eq!(ev, VaultUiEvent::Unlocked);

    let items = client
        .list_items()
        .await
        .expect("list items after offline unlock");
    assert!(items.iter().any(|item| item.id == TEST_CREATED_CIPHER_ID));

    let offline_sync_err = client
        .sync()
        .await
        .expect_err("sync after offline unlock requires network session");
    assert!(matches!(offline_sync_err, FrbError::NetworkRequired { .. }));

    client.lock().await.expect("final lock");
    let ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("wait final locked event")
        .expect("final locked event present");
    assert_eq!(ev, VaultUiEvent::Locked);

    server.shutdown();
    let _ = handle.await;

    let ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("wait disconnected event")
        .expect("disconnected event present");
    assert_eq!(ev, VaultUiEvent::Disconnected);
}

#[test]
fn test_decode_otpauth_qr_png_valid_and_invalid() {
    let uri = "otpauth://totp/AcmeCorp:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=AcmeCorp&algorithm=SHA256&digits=6&period=45";
    let png = encode_qr_png(uri, false);
    let spec = decode_otpauth_qr_png(&png).expect("decode valid otpauth QR PNG");
    assert_eq!(spec.issuer.as_deref(), Some("AcmeCorp"));
    assert_eq!(spec.account_name.as_deref(), Some("alice@example.com"));
    assert_eq!(spec.secret.as_str(), "JBSWY3DPEHPK3PXP");
    assert_eq!(spec.algorithm, OtpAlgorithmDto::Sha256);
    assert_eq!(spec.digits, 6);
    assert_eq!(spec.period, 45);
    assert!(!spec.is_hotp);
    assert!(spec.raw_uri.starts_with("otpauth://totp/"));

    // Uppercase OTPAUTH:// URI must be canonicalized to lowercase otpauth://.
    let upper_uri = "OTPAUTH://TOTP/AcmeCorp:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=AcmeCorp&algorithm=SHA256&digits=6&period=30";
    let upper_png = encode_qr_png(upper_uri, false);
    let upper_spec = decode_otpauth_qr_png(&upper_png).expect("decode uppercase OTPAUTH QR");
    assert!(
        upper_spec.raw_uri.starts_with("otpauth://totp/"),
        "expected canonical lowercase otpauth://, got: {}",
        upper_spec.raw_uri.as_str()
    );
    assert!(!upper_spec.raw_uri.contains("OTPAUTH://"));

    // Multi-account otpauth-migration:// payload must return a canonical single-account otpauth:// URI
    // (never leaking otpauth-migration:// or the second account's secret in raw_uri).
    let encode_entry = |secret: &[u8], name: &str, issuer: &str| -> Vec<u8> {
        let mut e = Vec::new();
        e.push(0x0a);
        e.push(secret.len() as u8);
        e.extend_from_slice(secret);
        e.push(0x12);
        e.push(name.len() as u8);
        e.extend_from_slice(name.as_bytes());
        e.push(0x1a);
        e.push(issuer.len() as u8);
        e.extend_from_slice(issuer.as_bytes());
        e.extend_from_slice(&[0x20, 1, 0x28, 1, 0x30, 2]);
        e
    };
    let e1 = encode_entry(b"FIRSTSECRET12345", "alice@example.com", "FirstIssuer");
    let e2 = encode_entry(b"SECONDSECRET9999", "bob@example.com", "SecondIssuer");
    let mut payload = Vec::new();
    payload.push(0x0a);
    payload.push(e1.len() as u8);
    payload.extend_from_slice(&e1);
    payload.push(0x0a);
    payload.push(e2.len() as u8);
    payload.extend_from_slice(&e2);
    use base64::Engine as _;
    let data_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&payload);
    let migration_uri = format!("otpauth-migration://offline?data={data_b64}");
    let migration_png = encode_qr_png(&migration_uri, false);
    let migration_spec =
        decode_otpauth_qr_png(&migration_png).expect("decode otpauth-migration QR");
    assert!(migration_spec.raw_uri.starts_with("otpauth://totp/"));
    assert!(!migration_spec.raw_uri.contains("otpauth-migration://"));
    assert!(!migration_spec.raw_uri.contains("SecondIssuer"));
    assert!(!migration_spec.raw_uri.contains("bob"));
    assert_eq!(migration_spec.issuer.as_deref(), Some("FirstIssuer"));
    assert_eq!(
        migration_spec.account_name.as_deref(),
        Some("alice@example.com")
    );

    // Transparent RGBA background must composite onto white instead of turning black.
    let transparent_png = encode_qr_png(uri, true);
    let transparent_spec =
        decode_otpauth_qr_png(&transparent_png).expect("decode transparent QR PNG");
    assert_eq!(transparent_spec.issuer.as_deref(), Some("AcmeCorp"));
    assert_eq!(transparent_spec.secret.as_str(), "JBSWY3DPEHPK3PXP");

    // Transparent 16-bit RGBA QR PNG must decode via the direct ImageRgba16 path.
    let rgba16_png = encode_qr_png_rgba16(uri);
    let rgba16_spec = decode_otpauth_qr_png(&rgba16_png).expect("decode transparent RGBA16 QR PNG");
    assert_eq!(rgba16_spec.issuer.as_deref(), Some("AcmeCorp"));
    assert_eq!(rgba16_spec.secret.as_str(), "JBSWY3DPEHPK3PXP");

    // Empty bytes.
    assert!(matches!(
        decode_otpauth_qr_png(&[]),
        Err(FrbError::InvalidInput { .. })
    ));

    // Corrupted PNG bytes (valid magic, truncated body).
    let corrupt = b"\x89PNG\r\n\x1a\nnot-a-valid-ihdr-chunk";
    assert!(matches!(
        decode_otpauth_qr_png(corrupt),
        Err(FrbError::InvalidInput { .. })
    ));

    // Non-PNG bytes (JPEG magic).
    let jpeg_magic = b"\xff\xd8\xff\xe0\x00\x10JFIF";
    assert!(matches!(
        decode_otpauth_qr_png(jpeg_magic),
        Err(FrbError::InvalidInput { .. })
    ));

    // Valid PNG without any QR code.
    let blank_png = encode_solid_white_png(128, 128);
    assert!(matches!(
        decode_otpauth_qr_png(&blank_png),
        Err(FrbError::InvalidInput { .. })
    ));

    // Valid QR PNG encoding non-otpauth URL.
    let url_qr_png = encode_qr_png("https://example.com/not-otp", false);
    assert!(matches!(
        decode_otpauth_qr_png(&url_qr_png),
        Err(FrbError::InvalidInput { .. })
    ));

    // Valid QR PNG encoding otpauth URI without secret.
    let missing_secret_png = encode_qr_png("otpauth://totp/AcmeCorp:alice", false);
    assert!(matches!(
        decode_otpauth_qr_png(&missing_secret_png),
        Err(FrbError::InvalidInput { .. })
    ));

    // Oversized PNG byte buffer rejected before decoding.
    let oversized = vec![0u8; MAX_QR_PNG_BYTES + 1];
    assert!(matches!(
        decode_otpauth_qr_png(&oversized),
        Err(FrbError::InvalidInput { .. })
    ));

    // Oversized IHDR width (4097x1) rejected by dimension limit before pixel allocation.
    let wide_ihdr = encode_solid_white_png(4097, 1);
    let err = decode_otpauth_qr_png(&wide_ihdr).expect_err("4097x1 must be rejected");
    assert!(
        matches!(err, FrbError::InvalidInput { ref message } if message.contains("limits")),
        "expected limit rejection for 4097x1, got: {err:?}"
    );

    // Oversized RGBA16 allocation / pixel count (2049x2049 RGBA16 = ~33.6 MiB > 32 MiB cap,
    // and 4,198,401 px > 4 Mi px cap) rejected from IHDR before pixel allocation.
    let bomb_rgba16 = craft_png_header(2049, 2049, 16, 6);
    let err = decode_otpauth_qr_png(&bomb_rgba16).expect_err("2049x2049 RGBA16 must be rejected");
    assert!(
        matches!(err, FrbError::InvalidInput { ref message } if message.contains("limits")),
        "expected limit rejection for 2049x2049 RGBA16, got: {err:?}"
    );

    // Exact MAX_QR_DIMENSION x 1025 RGBA16 (4096x1025 = 4,198,400 px > 4 Mi px, ~33.6 MiB).
    let rect_bomb_rgba16 = craft_png_header(4096, 1025, 16, 6);
    let err =
        decode_otpauth_qr_png(&rect_bomb_rgba16).expect_err("4096x1025 RGBA16 must be rejected");
    assert!(
        matches!(err, FrbError::InvalidInput { ref message } if message.contains("limits")),
        "expected limit rejection for 4096x1025 RGBA16, got: {err:?}"
    );
}

#[test]
fn test_sensitive_dto_debug_redaction_and_error_mapping() {
    let login_req = LoginPasswordRequest {
        server_url: "https://vault.example.com".to_string(),
        custom_ca_pem: Some("PEM-MARKER".to_string()),
        email: "alice@example.com".to_string(),
        password: Zeroizing::new("SUPER-SECRET-PW".to_string()),
        two_factor: Some(TwoFactorSubmissionDto {
            provider: 0,
            token: Zeroizing::new("654321".to_string()),
            remember: false,
        }),
        new_device_otp: Some(Zeroizing::new("112233".to_string())),
    };
    let dbg = format!("{login_req:?}");
    assert!(!dbg.contains("SUPER-SECRET-PW"));
    assert!(!dbg.contains("654321"));
    assert!(!dbg.contains("112233"));
    assert!(!dbg.contains("PEM-MARKER"));

    let api_req = LoginApiKeyRequest {
        server_url: "https://vault.example.com".to_string(),
        custom_ca_pem: None,
        client_id: "user.123".to_string(),
        client_secret: Zeroizing::new("API-SECRET-XYZ".to_string()),
    };
    assert!(!format!("{api_req:?}").contains("API-SECRET-XYZ"));

    let unlock_req = UnlockRequest {
        account_id: "acct-1".to_string(),
        password: Zeroizing::new("UNLOCK-SECRET-42".to_string()),
    };
    assert!(!format!("{unlock_req:?}").contains("UNLOCK-SECRET-42"));

    let otp = OtpAuthSpecDto {
        raw_uri: Zeroizing::new("otpauth://totp/X?secret=MYBASE32SECRET".to_string()),
        secret: Zeroizing::new("MYBASE32SECRET".to_string()),
        issuer: Some("X".to_string()),
        account_name: Some("alice".to_string()),
        algorithm: OtpAlgorithmDto::Sha1,
        digits: 6,
        period: 30,
        is_hotp: false,
        counter: None,
    };
    assert!(!format!("{otp:?}").contains("MYBASE32SECRET"));

    let totp = TotpCodeDto {
        code: Zeroizing::new("987654".to_string()),
        period: 30,
        remaining_secs: 12,
    };
    assert!(!format!("{totp:?}").contains("987654"));

    let ev = VaultUiEvent::DesktopEditRequested {
        draft_json: r#"{"password":"DRAFT-SECRET-VAL"}"#.to_string(),
    };
    assert!(!format!("{ev:?}").contains("DRAFT-SECRET-VAL"));

    let card = CardDataDto {
        cardholder_name: Some("Alice".to_string()),
        brand: Some("Visa".to_string()),
        number: Some("4111111111111111".to_string()),
        exp_month: Some("12".to_string()),
        exp_year: Some("2030".to_string()),
        code: Some("999".to_string()),
    };
    let card_dbg = format!("{card:?}");
    assert!(!card_dbg.contains("4111111111111111"));
    assert!(!card_dbg.contains("999"));

    let ssh = SshKeyDataDto {
        private_key: Some("PRIVATE-KEY-BODY".to_string()),
        public_key: Some("ssh-ed25519 AAAA".to_string()),
        key_fingerprint: Some("SHA256:abc".to_string()),
    };
    assert!(!format!("{ssh:?}").contains("PRIVATE-KEY-BODY"));

    let field = CustomFieldDto {
        field_type: 1,
        name: Some("PIN".to_string()),
        value: Some("4321".to_string()),
        linked_id: None,
    };
    assert!(!format!("{field:?}").contains("4321"));

    let cred = Fido2CredentialDto {
        credential_id: "cred-1".to_string(),
        key_type: "public-key".to_string(),
        key_algorithm: "ECDSA".to_string(),
        key_curve: "P-256".to_string(),
        key_value: "PKCS8-SECRET".to_string(),
        rp_id: "example.com".to_string(),
        rp_name: None,
        user_handle: "USER-HANDLE-SECRET".to_string(),
        user_name: Some("alice".to_string()),
        user_display_name: None,
        counter: 0,
        discoverable: true,
        creation_date: "2026-12-24T00:00:00Z".to_string(),
    };
    assert!(!format!("{cred:?}").contains("PKCS8-SECRET"));
    assert!(!format!("{cred:?}").contains("USER-HANDLE-SECRET"));

    let cases = [
        ("LOCKED", "Locked"),
        ("NETWORK_REQUIRED", "NetworkRequired"),
        (
            "DOWNGRADE_CONFIRMATION_REQUIRED",
            "DowngradeConfirmationRequired",
        ),
        ("READ_ONLY_COLLECTION", "ReadOnlyCollection"),
        ("SIGNATURE_INVALID", "SignatureInvalid"),
        ("TWO_FACTOR_REQUIRED", "TwoFactorRequired"),
        ("NEW_DEVICE_OTP_REQUIRED", "NewDeviceVerificationRequired"),
        ("VERSION_MISMATCH", "VersionMismatch"),
        ("INVALID_INPUT", "InvalidInput"),
        ("NOT_IMPLEMENTED", "PlatformUnavailable"),
        ("UNAUTHORIZED", "Unauthorized"),
        ("AUTH_REQUIRED", "Unauthorized"),
        ("UNKNOWN_CODE", "Internal"),
    ];
    for (agent_code, expected) in cases {
        let err = FrbError::from_agent_error_code(agent_code, "detail".to_string());
        assert_eq!(err.code(), expected, "code mismatch for {agent_code}");
    }

    let api_unauth = FrbError::from_agent_error_code("API_ERROR", "unauthorized".to_string());
    assert_eq!(api_unauth.code(), "Unauthorized");

    let api_other = FrbError::from_agent_error_code("API_ERROR", "server error 500".to_string());
    assert_eq!(api_other.code(), "Internal");

    let core_unauth = FrbError::from(CoreError::Api(ApiError::Unauthorized));
    assert_eq!(core_unauth.code(), "Unauthorized");
    assert!(matches!(core_unauth, FrbError::Unauthorized { .. }));
}

#[tokio::test]
async fn test_ssh_agent_status_passkey_uv_and_desktop_unlock_forwarding() {
    let dir = TempEndpointDir::new("fw-frb-ecosystem");
    let (_mock, server, handle) = setup_mocked_agent(&dir).await;
    let client = DesktopAgentClient::with_endpoint(dir.primary());

    let mut events = client
        .subscribe_events()
        .await
        .expect("subscribe to agent events");

    // SSH agent disabled on setup_mocked_agent.
    let disabled_status: SshAgentStatusDto = client
        .ssh_agent_status()
        .await
        .expect("ssh_agent_status while disabled");
    assert!(!disabled_status.running);
    assert!(disabled_status.socket_path.is_none());
    assert!(!disabled_status.using_fallback);
    assert_eq!(disabled_status.key_count, 0);

    // RequestDesktopUnlock forwarded from NM endpoint to PrimaryUser stream.
    let mut nm_client = AgentClient::connect(&dir.nm())
        .await
        .expect("connect nm client");
    nm_client
        .call(AgentRequest::RequestDesktopUnlock {
            reason: "Browser extension needs vault unlock".to_string(),
        })
        .await
        .expect("send RequestDesktopUnlock");
    let ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("wait desktop unlock event")
        .expect("desktop unlock event present");
    assert_eq!(
        ev,
        VaultUiEvent::DesktopUnlockRequested {
            reason: "Browser extension needs vault unlock".to_string(),
        }
    );

    // Unlock vault so PasskeyCreate triggers PasskeyUvRequested.
    client
        .unlock(UnlockRequest {
            account_id: TEST_ACCOUNT_ID.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
        })
        .await
        .expect("unlock vault");
    let unlocked_ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("wait unlocked event")
        .expect("unlocked event present");
    assert_eq!(unlocked_ev, VaultUiEvent::Unlocked);

    // Spawn PasskeyCreate requiring UV in a separate task using a raw AgentClient.
    let pk_endpoint = dir.nm();
    let pk_task = tokio::spawn(async move {
        let mut pk_client = AgentClient::connect(&pk_endpoint)
            .await
            .expect("connect nm client for passkey");
        pk_client
            .call(AgentRequest::PasskeyCreate {
                req: json!({
                    "rp_id": "example.com",
                    "rp_name": "Example",
                    "user_id": "dXNlci0x",
                    "user_name": "alice@example.com",
                    "user_display_name": "Alice",
                    "challenge": "Y2hhbGxlbmdl",
                    "origin": "https://example.com",
                    "cipher_id": null,
                    "user_verification": "required",
                    "uv_verified": false
                }),
            })
            .await
            .expect("passkey create call")
    });

    let uv_ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("wait passkey uv event")
        .expect("passkey uv event present");
    let request_id = match uv_ev {
        VaultUiEvent::PasskeyUvRequested {
            request_id,
            rp_id,
            origin,
            action,
            ..
        } => {
            assert_eq!(rp_id, "example.com");
            assert_eq!(origin, "https://example.com");
            assert!(!action.is_empty());
            request_id
        }
        other => panic!("expected PasskeyUvRequested, got {other:?}"),
    };

    // Deny with uv_verified=true must fail closed (forces uv_verified=false and cancels).
    client
        .respond_passkey_uv(&request_id, false, true, None)
        .await
        .expect("respond_passkey_uv deny");
    let pk_resp = timeout(Duration::from_secs(2), pk_task)
        .await
        .expect("wait passkey task")
        .expect("join passkey task");
    match pk_resp {
        fw_agent::AgentResponse::Err { code, .. } => assert_eq!(code, "USER_CANCELLED"),
        other => panic!("expected USER_CANCELLED, got {other:?}"),
    }

    // Approve with uv_verified=false must be rejected with UV_REQUIRED.
    let spawn_passkey_create = || {
        let pk_endpoint = dir.nm();
        tokio::spawn(async move {
            let mut pk_client = AgentClient::connect(&pk_endpoint)
                .await
                .expect("connect nm client for passkey");
            pk_client
                .call(AgentRequest::PasskeyCreate {
                    req: json!({
                        "rp_id": "example.com",
                        "rp_name": "Example",
                        "user_id": "dXNlci0x",
                        "user_name": "alice@example.com",
                        "user_display_name": "Alice",
                        "challenge": "Y2hhbGxlbmdl",
                        "origin": "https://example.com",
                        "cipher_id": null,
                        "user_verification": "required",
                        "uv_verified": false
                    }),
                })
                .await
                .expect("passkey create call")
        })
    };

    let pk_unverified_task = spawn_passkey_create();
    let uv_ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("wait passkey uv event for unverified approval")
        .expect("passkey uv event present");
    let unverified_req_id = match uv_ev {
        VaultUiEvent::PasskeyUvRequested { request_id, .. } => request_id,
        other => panic!("expected PasskeyUvRequested, got {other:?}"),
    };
    client
        .respond_passkey_uv(&unverified_req_id, true, false, None)
        .await
        .expect("respond_passkey_uv unverified approve");
    let pk_resp = timeout(Duration::from_secs(2), pk_unverified_task)
        .await
        .expect("wait unverified passkey task")
        .expect("join unverified passkey task");
    match pk_resp {
        fw_agent::AgentResponse::Err { code, .. } => assert_eq!(code, "UV_REQUIRED"),
        other => panic!("expected UV_REQUIRED, got {other:?}"),
    }

    // Approve with uv_verified=true succeeds.
    let pk_approved_task = spawn_passkey_create();
    let uv_ev = timeout(Duration::from_secs(2), events.next())
        .await
        .expect("wait passkey uv event for verified approval")
        .expect("passkey uv event present");
    let approved_req_id = match uv_ev {
        VaultUiEvent::PasskeyUvRequested { request_id, .. } => request_id,
        other => panic!("expected PasskeyUvRequested, got {other:?}"),
    };
    client
        .respond_passkey_uv(&approved_req_id, true, true, None)
        .await
        .expect("respond_passkey_uv verified approve");
    let pk_resp = timeout(Duration::from_secs(2), pk_approved_task)
        .await
        .expect("wait approved passkey task")
        .expect("join approved passkey task");
    match pk_resp {
        fw_agent::AgentResponse::Ok(_) => {}
        other => panic!("expected Ok for verified passkey UV, got {other:?}"),
    }

    // Empty request_id rejected cleanly.
    let empty_ssh = client.respond_ssh_approval("   ", true, 0, false).await;
    assert!(matches!(empty_ssh, Err(FrbError::InvalidInput { .. })));

    server.shutdown();
    let _ = handle.await;
}

#[tokio::test]
async fn test_ssh_agent_status_enabled_and_respond_ssh_approval() {
    let dir = TempEndpointDir::new("fw-frb-ssh");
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

    let mut store = VaultStore::open(Path::new(":memory:")).expect("open store");
    store
        .replace_sync_snapshot(&SyncSnapshot {
            profile: StoredAccountProfile {
                account_id: AccountId(TEST_ACCOUNT_ID.to_string()),
                server_url: mock_url.clone(),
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

    let endpoints = ServerEndpoints::self_hosted(&mock_url, None).expect("endpoints");
    let api = BitwardenApiClient::new(
        endpoints,
        "frb-ssh-dev".to_string(),
        "FreshWarden".to_string(),
    )
    .expect("api client");
    let clock = Arc::new(MockClock::new(1_700_000_000));
    let secrets = Arc::new(InMemorySecretStore::new());
    let core = Arc::new(Mutex::new(VaultCore::new(
        Arc::new(DefaultCryptoEngine),
        store,
        secrets,
        api,
        clock,
        300,
    )));

    #[cfg(unix)]
    let ssh_path = dir.dir.join("ssh.sock");
    #[cfg(windows)]
    let ssh_path = PathBuf::from(format!("{}-ssh", dir.pipe_prefix));

    let server = Arc::new(
        AgentServer::bind_with_ssh(
            AgentConfig {
                primary_endpoint: dir.primary(),
                nm_endpoint: dir.nm(),
                lock_check_interval_ms: 50,
            },
            Some(SshAgentConfig {
                socket_path: Some(ssh_path.clone()),
                ..SshAgentConfig::default()
            }),
            core,
        )
        .expect("bind agent server with ssh"),
    );
    let handle = tokio::spawn({
        let server = server.clone();
        async move {
            let _ = server.run().await;
        }
    });

    let client = DesktopAgentClient::with_endpoint(dir.primary());
    let status = client.ssh_agent_status().await.expect("ssh_agent_status");
    assert!(status.running);
    assert_eq!(status.socket_path.as_deref(), ssh_path.to_str());
    assert!(!status.using_fallback);
    assert_eq!(status.key_count, 0);
    assert!(status.notice.is_none());

    // Unknown request ID fails cleanly with typed NotFound.
    let err = client
        .respond_ssh_approval("ssh-sign-missing", false, 300, false)
        .await
        .expect_err("unknown ssh request id");
    assert!(matches!(err, FrbError::NotFound { .. }));

    server.shutdown();
    let _ = handle.await;
}

#[tokio::test]
async fn test_offline_generators_and_missing_endpoint_error() {
    let dir = TempEndpointDir::new("fw-frb-missing");
    let client = DesktopAgentClient::new(DesktopAgentConfig {
        primary_endpoint: dir.primary(),
        nm_endpoint: None,
        agent_binary: None,
        db_path: None,
        server_url: None,
        max_connect_attempts: 2,
        initial_backoff: Duration::from_millis(10),
        max_backoff: Duration::from_millis(20),
    });

    let err = client.status().await.expect_err("missing agent endpoint");
    assert!(matches!(
        err,
        FrbError::PlatformUnavailable { .. } | FrbError::Internal { .. }
    ));

    let phrase = client
        .generate_passphrase(PassphraseGenOptionsDto {
            num_words: 5,
            separator: "-".to_string(),
            capitalize: true,
            include_number: true,
        })
        .await
        .expect("generate passphrase");
    assert_eq!(phrase.split('-').count(), 5);
    assert!(phrase.chars().any(|c| c.is_ascii_digit()));

    let bad_phrase = client
        .generate_passphrase(PassphraseGenOptionsDto {
            num_words: 100,
            ..Default::default()
        })
        .await;
    assert!(matches!(bad_phrase, Err(FrbError::InvalidInput { .. })));

    let plus_email = client
        .generate_username(UsernameGenOptionsDto::PlusAddressedEmail {
            base_email: "alice@example.com".to_string(),
        })
        .await
        .expect("plus-addressed username");
    assert!(plus_email.starts_with("alice+"));
    assert!(plus_email.ends_with("@example.com"));
}

#[tokio::test]
async fn test_desktop_agent_control_connection_locks_promptly_during_slow_sync() {
    let dir = TempEndpointDir::new("fw-frb-ctrl-conn");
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

    // Online login mocks + slow sync endpoint (15s) to prove Lock on the same DesktopAgentClient
    // bypasses `self.rpc` via the dedicated control connection.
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
            "access_token": "ctrl-access",
            "refresh_token": "ctrl-refresh",
            "expires_in": 3600,
            "Key": enc_user_key,
            "Kdf": 0,
            "KdfIterations": TEST_KDF_ITERATIONS
        })))
        .mount(&mock)
        .await;
    // First sync during login returns immediately; second sync hangs 15s to prove Lock on the
    // same DesktopAgentClient bypasses `self.rpc` via the dedicated control connection.
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "profile": {
                "id": TEST_ACCOUNT_ID,
                "email": TEST_EMAIL,
                "key": enc_user_key,
            },
            "folders": [],
            "collections": [],
            "ciphers": []
        })))
        .up_to_n_times(1)
        .mount(&mock)
        .await;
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
                    "ciphers": []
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

    let endpoints = ServerEndpoints::self_hosted(&mock_url, None).expect("endpoints");
    let api = BitwardenApiClient::new(
        endpoints,
        "frb-ctrl-dev".to_string(),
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

    let client = Arc::new(DesktopAgentClient::with_endpoint(dir.primary()));
    let unlocked = client
        .login_password(LoginPasswordRequest {
            server_url: mock_url,
            custom_ca_pem: None,
            email: TEST_EMAIL.to_string(),
            password: Zeroizing::new(TEST_PASSWORD.to_string()),
            two_factor: None,
            new_device_otp: None,
        })
        .await
        .expect("online login");
    assert!(unlocked.unlocked);
    assert!(unlocked.online);
    assert_eq!(unlocked.encryption_profile, Some(EncryptionProfileDto::V2));
    assert_eq!(unlocked.last_sync_utc, Some(1_700_000_000));

    // Start slow sync holding `client.rpc` mutex.
    let sync_task = tokio::spawn({
        let client = Arc::clone(&client);
        async move { client.sync().await }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Lock on the SAME DesktopAgentClient must use the dedicated control connection and finish
    // promptly instead of deadlocking behind the 15s sync RPC.
    timeout(Duration::from_secs(2), client.lock())
        .await
        .expect("lock must bypass busy rpc mutex via control connection")
        .expect("lock ok");

    let sync_res = timeout(Duration::from_secs(2), sync_task)
        .await
        .expect("sync must cancel promptly after lock")
        .expect("join");
    assert!(
        matches!(sync_res, Err(FrbError::Locked { .. })),
        "expected cancelled sync to return Locked, got {sync_res:?}"
    );

    server.shutdown();
    let _ = handle.await;
}

#[tokio::test]
async fn test_desktop_agent_subscribe_events_drop_decrements_primary_subscribers_and_queues_edits()
{
    let dir = TempEndpointDir::new("fw-frb-sub-drop");
    let (_mock, server, handle) = setup_mocked_agent(&dir).await;

    let client = DesktopAgentClient::with_endpoint(dir.primary());
    let mut nm = AgentClient::connect(&dir.nm()).await.expect("connect nm");

    let events = client
        .subscribe_events()
        .await
        .expect("subscribe_events initial");

    // While `events` is alive, `fw-agent` sees `primary_subscribers == 1`.
    match nm
        .call(AgentRequest::RequestDesktopUnlock {
            reason: "check-connected".to_string(),
        })
        .await
        .expect("request desktop unlock while subscribed")
    {
        fw_agent::AgentResponse::Ok(v) => {
            assert_eq!(v["primary_connected"], json!(true));
        }
        other => panic!("expected Ok response, got {other:?}"),
    }

    // Drop `VaultEventStream` without emitting any further events. The forwarding task must select
    // on `tx.closed()`, drop `EventStream`, trigger EOF on `fw-agent`, and decrement
    // `primary_subscribers` to 0 immediately.
    drop(events);

    let mut disconnected = false;
    for _ in 0..40 {
        match nm
            .call(AgentRequest::RequestDesktopUnlock {
                reason: "check-disconnected".to_string(),
            })
            .await
            .expect("request desktop unlock after drop")
        {
            fw_agent::AgentResponse::Ok(v) if v["primary_connected"] == json!(false) => {
                disconnected = true;
                break;
            }
            fw_agent::AgentResponse::Ok(_) => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            other => panic!("unexpected response polling primary_connected: {other:?}"),
        }
    }
    assert!(
        disconnected,
        "dropping VaultEventStream must promptly decrement fw-agent primary_subscribers to 0"
    );

    // Because `primary_subscribers == 0`, `RequestDesktopEdit` must queue the draft instead of
    // broadcasting it to a dead subscriber task, so the next subscriber replays it intact.
    let draft = json!({
        "name": "Queued Draft After Drop",
        "username": "alice@example.com",
        "uri": "https://queued.example.com"
    });
    assert!(matches!(
        nm.call(AgentRequest::RequestDesktopEdit {
            draft: draft.clone()
        })
        .await
        .expect("request desktop edit"),
        fw_agent::AgentResponse::Ok(_)
    ));

    let mut reconnected_events = client
        .subscribe_events()
        .await
        .expect("subscribe_events reconnect");
    let replayed = timeout(Duration::from_secs(2), reconnected_events.next())
        .await
        .expect("replayed desktop edit timeout")
        .expect("replayed event present");
    match replayed {
        VaultUiEvent::DesktopEditRequested { draft_json } => {
            let parsed: Value = serde_json::from_str(&draft_json).expect("valid draft json");
            assert_eq!(parsed, draft);
        }
        other => panic!("expected replayed DesktopEditRequested, got {other:?}"),
    }

    drop(reconnected_events);
    server.shutdown();
    let _ = handle.await;
}
