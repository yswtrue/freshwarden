use std::io::Cursor;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fw_frb::api::{unlock_with_biometrics_gated, unlock_with_host_verified_biometrics_with_client};
use fw_frb::platform::{
    build_linux_pkcheck_process_arg, classify_linux_pkcheck_output, combine_biometric_capability,
    detect_linux_session_type, is_wl_paste_empty_stderr, linux_biometric_capability,
    macos_system_biometric_capability, parse_linux_proc_stat_start_time,
    parse_linux_proc_status_uid, resolve_linux_autotype_backend, resolve_linux_polkit_action,
    scan_qr_from_screenshot, validate_linux_polkit_uid, AutoTypeError, AutoTypeProvider,
    BiometricAssurance, BiometricCapability, BiometricProvider, ClipboardGuard, ClipboardProvider,
    LinuxAutoTypeBackend, LinuxAutoTypeProvider, LinuxSessionType, ScreenshotProvider,
    LINUX_POLKIT_ACTION_ID, LINUX_POLKIT_FALLBACK_ACTION_ID, LINUX_SOFTWARE_GATED_NOTICE,
    MACOS_NATIVE_BRIDGE_PENDING_NOTICE,
};
use fw_frb::{
    BiometricStatusDto, CollectionDto, CoreClient, DownloadedAttachmentDto, FolderDto, FrbError,
    LoginApiKeyRequest, LoginPasswordRequest, NewVaultItemDto, OrganizationDto, OtpAlgorithmDto,
    PasskeyAssertionRequestDto, PasskeyAssertionResponseDto, PasskeyCreateRequestDto,
    PasskeyCreateResponseDto, PassphraseGenOptionsDto, PasswordGenOptionsDto, SessionStatusDto,
    TotpCodeDto, UnlockRequest, UploadAttachmentRequest, UsernameGenOptionsDto, VaultEventStream,
    VaultItemDto, VaultItemSummaryDto,
};
use image::codecs::png::PngEncoder;
use image::{ColorType, GrayImage, ImageEncoder, Luma};
use qrcode::{Color as QrColor, QrCode};
use zeroize::Zeroizing;

#[derive(Default)]
struct MockClipboard {
    content: Mutex<Option<String>>,
    clear_calls: Mutex<usize>,
}

impl MockClipboard {
    fn set_external(&self, value: &str) {
        *self.content.lock().expect("lock") = Some(value.to_string());
    }

    fn current(&self) -> Option<String> {
        self.content.lock().expect("lock").clone()
    }

    fn clears(&self) -> usize {
        *self.clear_calls.lock().expect("lock")
    }
}

impl ClipboardProvider for MockClipboard {
    fn copy_sensitive(&self, text: &str) -> Result<(), FrbError> {
        *self.content.lock().expect("lock") = Some(text.to_string());
        Ok(())
    }

    fn get_text(&self) -> Result<Option<Zeroizing<String>>, FrbError> {
        Ok(self
            .content
            .lock()
            .expect("lock")
            .clone()
            .map(Zeroizing::new))
    }

    fn clear(&self) -> Result<(), FrbError> {
        *self.clear_calls.lock().expect("lock") += 1;
        *self.content.lock().expect("lock") = None;
        Ok(())
    }
}

struct MockScreenshotProvider {
    result: Result<Vec<u8>, FrbError>,
}

impl ScreenshotProvider for MockScreenshotProvider {
    fn capture_region_png(&self) -> Result<Vec<u8>, FrbError> {
        self.result.clone()
    }
}

fn encode_qr_png(payload: &str) -> Vec<u8> {
    let qr = QrCode::new(payload.as_bytes()).expect("encode qr matrix");
    let width = qr.width();
    let quiet = 4usize;
    let scale = 6usize;
    let total_modules = width + quiet * 2;
    let img_size = (total_modules * scale) as u32;
    let colors = qr.into_colors();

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

    let mut out = Vec::new();
    let encoder = PngEncoder::new(Cursor::new(&mut out));
    encoder
        .write_image(img.as_raw(), img_size, img_size, ColorType::L8.into())
        .expect("write luma png");
    out
}

#[test]
fn test_clipboard_autoclear_skips_changed_content() {
    let provider = Arc::new(MockClipboard::default());
    let guard = ClipboardGuard::new(Arc::clone(&provider) as Arc<dyn ClipboardProvider>);

    let secret_a = "super-secret-password-A";
    let user_value_b = "unrelated-note-B";

    // Case 1: Clipboard changed to B before expiry -> B MUST remain intact.
    guard.copy_sensitive(secret_a).expect("copy secret A");
    assert_eq!(provider.current().as_deref(), Some(secret_a));
    // Guard Debug output must never leak plaintext (or even digest bytes).
    let debug_text = format!("{guard:?}");
    assert!(!debug_text.contains(secret_a));

    provider.set_external(user_value_b);
    let cleared = guard
        .clear_if_unchanged()
        .expect("clear_if_unchanged should succeed");
    assert!(!cleared, "must not clear clipboard when content changed");
    assert_eq!(provider.current().as_deref(), Some(user_value_b));
    assert_eq!(provider.clears(), 0);

    // Case 2: Clipboard unchanged (still secret A) -> MUST be cleared.
    guard.copy_sensitive(secret_a).expect("copy secret A again");
    assert_eq!(provider.current().as_deref(), Some(secret_a));

    let cleared = guard
        .clear_if_unchanged()
        .expect("clear_if_unchanged should succeed");
    assert!(cleared, "must clear clipboard when digest still matches");
    assert_eq!(provider.current(), None);
    assert_eq!(provider.clears(), 1);

    // Second clear call is a no-op because tracking state was reset.
    let cleared_again = guard.clear_if_unchanged().expect("second clear no-op");
    assert!(!cleared_again);
    assert_eq!(provider.clears(), 1);
}

#[tokio::test]
async fn test_clipboard_autoclear_timer_respects_newer_copy_generation() {
    let provider = Arc::new(MockClipboard::default());
    let guard = Arc::new(ClipboardGuard::new(
        Arc::clone(&provider) as Arc<dyn ClipboardProvider>
    ));

    let handle_first = guard
        .copy_sensitive_with_ttl("secret-one", Duration::from_millis(40))
        .expect("schedule first copy");
    guard
        .copy_sensitive("secret-one")
        .expect("second copy supersedes first timer");

    let first_cleared = handle_first
        .await
        .expect("join timer task")
        .expect("timer clear result");
    assert!(
        !first_cleared,
        "stale timer must not clear a newer copy even if text matches"
    );
    assert_eq!(provider.current().as_deref(), Some("secret-one"));

    assert!(guard.clear_if_unchanged().expect("manual clear"));
    assert_eq!(provider.current(), None);
}

#[test]
fn test_linux_biometric_defaults_off_and_marks_software_gated() {
    let cap = linux_biometric_capability(true, true);
    assert!(cap.available);
    assert!(
        !cap.enabled_by_user,
        "Linux biometrics must default to enabled_by_user == false"
    );
    assert_eq!(cap.assurance, BiometricAssurance::SoftwareGated);
    let notice = cap.notice.as_deref().expect("notice must be present");
    assert_eq!(notice, LINUX_SOFTWARE_GATED_NOTICE);
    assert!(notice.to_ascii_lowercase().contains("software-gated"));
    assert!(notice.to_ascii_lowercase().contains("lower security"));

    // Combining with fw-agent default status keeps opt-in disabled.
    let combined_default = combine_biometric_capability(
        cap.clone(),
        &BiometricStatusDto {
            available: true,
            enabled_by_user: false,
            account_id: Some("acct-1".to_string()),
        },
    );
    assert!(combined_default.available);
    assert!(!combined_default.enabled_by_user);
    assert_eq!(
        combined_default.assurance,
        BiometricAssurance::SoftwareGated
    );
    assert!(combined_default.notice.is_some());

    // Explicit user opt-in in fw-agent flips enabled_by_user while preserving SoftwareGated notice.
    let combined_enabled = combine_biometric_capability(
        cap,
        &BiometricStatusDto {
            available: true,
            enabled_by_user: true,
            account_id: Some("acct-1".to_string()),
        },
    );
    assert!(combined_enabled.available);
    assert!(combined_enabled.enabled_by_user);
    assert_eq!(
        combined_enabled.assurance,
        BiometricAssurance::SoftwareGated
    );
    assert!(combined_enabled.notice.is_some());

    // Polkit alone suffices for Linux system authentication (password + optional fprintd).
    let polkit_only = linux_biometric_capability(false, true);
    assert!(polkit_only.available);
    assert!(!polkit_only.enabled_by_user);
    assert_eq!(polkit_only.assurance, BiometricAssurance::SoftwareGated);
    assert_eq!(
        polkit_only.notice.as_deref(),
        Some(LINUX_SOFTWARE_GATED_NOTICE)
    );

    // Missing Polkit reports Unavailable and disables opt-in.
    let missing_polkit = combine_biometric_capability(
        linux_biometric_capability(true, false),
        &BiometricStatusDto {
            available: true,
            enabled_by_user: true,
            account_id: Some("acct-1".to_string()),
        },
    );
    assert!(!missing_polkit.available);
    assert!(!missing_polkit.enabled_by_user);
    assert_eq!(missing_polkit.assurance, BiometricAssurance::Unavailable);
    assert!(missing_polkit.notice.is_some());
}

#[test]
fn test_linux_polkit_helpers_parse_proc_and_classify_output() {
    assert_eq!(
        resolve_linux_polkit_action(true, true).expect("custom action should succeed"),
        LINUX_POLKIT_ACTION_ID
    );
    assert_eq!(
        resolve_linux_polkit_action(false, true).expect("fallback action should succeed"),
        LINUX_POLKIT_FALLBACK_ACTION_ID
    );
    assert!(matches!(
        resolve_linux_polkit_action(false, false),
        Err(FrbError::PlatformUnavailable { .. })
    ));

    // Running as root (uid 0) must be rejected with PlatformUnavailable.
    assert!(matches!(
        validate_linux_polkit_uid(Some(0)),
        Err(FrbError::PlatformUnavailable { .. })
    ));
    assert!(validate_linux_polkit_uid(Some(1000)).is_ok());
    assert!(validate_linux_polkit_uid(None).is_ok());

    // wl-paste stderr classification must treat "no suitable type" as empty/non-text.
    assert!(is_wl_paste_empty_stderr("Nothing is copied"));
    assert!(is_wl_paste_empty_stderr("Clipboard is empty"));
    assert!(is_wl_paste_empty_stderr(
        "No suitable type of content copied"
    ));
    assert!(!is_wl_paste_empty_stderr(
        "Failed to connect to a compositor"
    ));

    // Process comm containing spaces and nested parentheses must not break field 22 parsing.
    let stat = "1234 (fresh warden (gui)) S 1 1234 1234 0 -1 4194304 \
                100 0 0 0 10 2 0 0 20 0 8 0 987654321 10000 500 18446744073709551615";
    assert_eq!(parse_linux_proc_stat_start_time(stat), Some(987654321));
    assert_eq!(parse_linux_proc_stat_start_time("invalid"), None);

    let status = "Name:\tfreshwarden\nUid:\t1000\t1000\t1000\t1000\nGid:\t100\t100\t100\t100\n";
    assert_eq!(parse_linux_proc_status_uid(status), Some(1000));
    assert_eq!(parse_linux_proc_status_uid("Name:\tx\n"), None);

    assert_eq!(
        build_linux_pkcheck_process_arg(1234, Some(987654321), Some(1000)),
        "1234,987654321,1000"
    );
    assert_eq!(
        build_linux_pkcheck_process_arg(1234, None, Some(1000)),
        "1234"
    );

    assert!(classify_linux_pkcheck_output(true, "").unwrap());
    assert!(!classify_linux_pkcheck_output(false, "Not authorized.").unwrap());
    assert!(!classify_linux_pkcheck_output(false, "Error: user cancelled").unwrap());
    let err = classify_linux_pkcheck_output(
        false,
        "Error checking for authorization: No authentication agent available",
    )
    .expect_err("missing agent must return PlatformUnavailable");
    assert!(matches!(err, FrbError::PlatformUnavailable { .. }));
    let err = classify_linux_pkcheck_output(
        false,
        "Authorization requires authentication but no agent is available.\n",
    )
    .expect_err("pkcheck no-agent stderr must return PlatformUnavailable");
    assert!(matches!(err, FrbError::PlatformUnavailable { .. }));
    let err = classify_linux_pkcheck_output(
        false,
        "Error checking for authorization com.freshwarden.unlock: \
         GDBus.Error:org.freedesktop.PolicyKit1.Error.Failed: Action is not registered",
    )
    .expect_err("unregistered action error must return PlatformUnavailable");
    assert!(matches!(err, FrbError::PlatformUnavailable { .. }));
    assert!(
        !classify_linux_pkcheck_output(false, "Authentication request was dismissed.").unwrap()
    );
}

#[test]
fn test_macos_system_biometric_capability_is_honestly_unavailable() {
    let cap = macos_system_biometric_capability();
    assert!(!cap.available);
    assert!(!cap.enabled_by_user);
    assert_eq!(cap.assurance, BiometricAssurance::Unavailable);
    let notice = cap
        .notice
        .as_deref()
        .expect("macOS pending notice required");
    assert_eq!(notice, MACOS_NATIVE_BRIDGE_PENDING_NOTICE);
    assert!(notice.contains("LocalAuthentication"));
    assert!(notice.contains("master password"));

    // Even if fw-agent reports available + opted in, combined macOS capability remains unavailable.
    let combined = combine_biometric_capability(
        cap,
        &BiometricStatusDto {
            available: true,
            enabled_by_user: true,
            account_id: Some("acct-mac".to_string()),
        },
    );
    assert!(!combined.available);
    assert!(!combined.enabled_by_user);
    assert_eq!(combined.assurance, BiometricAssurance::Unavailable);
}

#[cfg(target_os = "macos")]
#[test]
fn test_macos_system_biometric_provider_matches_authenticate() {
    let provider = fw_frb::platform::SystemBiometricProvider;
    let cap = provider.probe_capability();
    assert!(!cap.available);
    assert!(!cap.enabled_by_user);
    assert_eq!(cap.assurance, BiometricAssurance::Unavailable);
    let err = provider
        .authenticate("Unlock FreshWarden vault")
        .expect_err("macOS authenticate must fail while native bridge is disabled");
    assert!(matches!(err, FrbError::PlatformUnavailable { .. }));
}

#[test]
fn test_wayland_autotype_returns_structured_degradation_error() {
    // Even when XWayland sets DISPLAY alongside WAYLAND_DISPLAY, Wayland MUST take precedence.
    let session = detect_linux_session_type(Some("wayland-0"), Some(":0"), Some("wayland"));
    assert_eq!(session, LinuxSessionType::Wayland);

    // Without ydotool/socket, Wayland returns structured WaylandRestricted error.
    let err = resolve_linux_autotype_backend(session, true, false, false)
        .expect_err("restricted Wayland must return WaylandRestricted");
    assert!(
        matches!(err, AutoTypeError::WaylandRestricted(_)),
        "expected WaylandRestricted, got {err:?}"
    );

    // Provider constructed for restricted Wayland fails cleanly without panicking.
    let provider = LinuxAutoTypeProvider::with_env(
        Some("wayland-0".to_string()),
        Some(":0".to_string()),
        Some("wayland".to_string()),
        true,
        true,
        false,
    );
    let err = provider
        .type_sequence("alice@example.com", "secret", true)
        .expect_err("restricted Wayland Auto-Type must fail cleanly");
    assert!(
        matches!(err, AutoTypeError::WaylandRestricted(_)),
        "expected WaylandRestricted, got {err:?}"
    );

    // Wayland with ydotool binary and active socket selects Ydotool.
    assert_eq!(
        resolve_linux_autotype_backend(LinuxSessionType::Wayland, false, true, true),
        Ok(LinuxAutoTypeBackend::Ydotool)
    );

    // Pure X11 selects xdotool when installed, or Unavailable otherwise.
    assert_eq!(
        detect_linux_session_type(None, Some(":0"), Some("x11")),
        LinuxSessionType::X11
    );
    assert_eq!(
        resolve_linux_autotype_backend(LinuxSessionType::X11, true, false, false),
        Ok(LinuxAutoTypeBackend::Xdotool)
    );
    assert!(matches!(
        resolve_linux_autotype_backend(LinuxSessionType::X11, false, false, false),
        Err(AutoTypeError::Unavailable(_))
    ));
}

#[test]
fn test_scan_qr_from_mock_screenshot_provider() {
    let uri = "otpauth://totp/AcmeCorp:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=AcmeCorp&algorithm=SHA256&digits=6&period=30";
    let png = encode_qr_png(uri);

    let mock = MockScreenshotProvider { result: Ok(png) };
    let spec = scan_qr_from_screenshot(&mock).expect("decode QR from mock screenshot");
    assert_eq!(spec.issuer.as_deref(), Some("AcmeCorp"));
    assert_eq!(spec.account_name.as_deref(), Some("alice@example.com"));
    assert_eq!(spec.secret.as_str(), "JBSWY3DPEHPK3PXP");
    assert_eq!(spec.algorithm, OtpAlgorithmDto::Sha256);
    assert_eq!(spec.digits, 6);
    assert_eq!(spec.period, 30);
    assert!(!spec.is_hotp);

    // Provider error propagates unchanged.
    let failing = MockScreenshotProvider {
        result: Err(FrbError::PlatformUnavailable {
            message: "screen capture cancelled".to_string(),
        }),
    };
    let err = scan_qr_from_screenshot(&failing).expect_err("propagate capture failure");
    assert!(matches!(err, FrbError::PlatformUnavailable { .. }));
}

struct MockBiometricProvider {
    capability: BiometricCapability,
    auth_result: Result<bool, FrbError>,
    auth_calls: AtomicUsize,
}

impl MockBiometricProvider {
    fn new(capability: BiometricCapability, auth_result: Result<bool, FrbError>) -> Self {
        Self {
            capability,
            auth_result,
            auth_calls: AtomicUsize::new(0),
        }
    }

    fn auth_call_count(&self) -> usize {
        self.auth_calls.load(Ordering::SeqCst)
    }
}

impl BiometricProvider for MockBiometricProvider {
    fn probe_capability(&self) -> BiometricCapability {
        self.capability.clone()
    }

    fn authenticate(&self, _reason: &str) -> Result<bool, FrbError> {
        self.auth_calls.fetch_add(1, Ordering::SeqCst);
        self.auth_result.clone()
    }
}

struct MockBiometricClient {
    status: BiometricStatusDto,
    unlock_calls: AtomicUsize,
}

impl MockBiometricClient {
    fn new(status: BiometricStatusDto) -> Self {
        Self {
            status,
            unlock_calls: AtomicUsize::new(0),
        }
    }

    fn unlock_call_count(&self) -> usize {
        self.unlock_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl CoreClient for MockBiometricClient {
    async fn status(&self) -> Result<SessionStatusDto, FrbError> {
        unimplemented!()
    }
    async fn login_password(
        &self,
        _req: LoginPasswordRequest,
    ) -> Result<SessionStatusDto, FrbError> {
        unimplemented!()
    }
    async fn login_api_key(&self, _req: LoginApiKeyRequest) -> Result<SessionStatusDto, FrbError> {
        unimplemented!()
    }
    async fn logout(&self) -> Result<(), FrbError> {
        unimplemented!()
    }
    async fn unlock(&self, _req: UnlockRequest) -> Result<SessionStatusDto, FrbError> {
        unimplemented!()
    }
    async fn unlock_with_biometrics(&self, account_id: &str) -> Result<SessionStatusDto, FrbError> {
        self.unlock_calls.fetch_add(1, Ordering::SeqCst);
        Ok(SessionStatusDto {
            unlocked: true,
            online: false,
            protocol_version: 1,
            account_id: Some(account_id.to_string()),
            email: None,
            server_url: None,
            encryption_profile: None,
            last_sync_utc: None,
        })
    }
    async fn lock(&self) -> Result<(), FrbError> {
        unimplemented!()
    }
    async fn shutdown_agent(&self) -> Result<(), FrbError> {
        Ok(())
    }
    async fn sync(&self) -> Result<(), FrbError> {
        unimplemented!()
    }
    async fn list_items(&self) -> Result<Vec<VaultItemSummaryDto>, FrbError> {
        unimplemented!()
    }
    async fn search_items(&self, _query: &str) -> Result<Vec<VaultItemSummaryDto>, FrbError> {
        unimplemented!()
    }
    async fn match_uris(&self, _url: &str) -> Result<Vec<VaultItemSummaryDto>, FrbError> {
        unimplemented!()
    }
    async fn record_item_use(&self, _id: &str, _used_at_ms: Option<i64>) -> Result<i64, FrbError> {
        unimplemented!()
    }
    async fn get_item(&self, _id: &str) -> Result<VaultItemDto, FrbError> {
        unimplemented!()
    }
    async fn create_item(&self, _item: NewVaultItemDto) -> Result<VaultItemDto, FrbError> {
        unimplemented!()
    }
    async fn update_item(&self, _id: &str, _item: VaultItemDto) -> Result<VaultItemDto, FrbError> {
        unimplemented!()
    }
    async fn move_item_to_org(
        &self,
        _id: &str,
        _org_id: &str,
        _collection_ids: Vec<String>,
        _confirm_v1_downgrade: bool,
    ) -> Result<VaultItemDto, FrbError> {
        unimplemented!()
    }
    async fn trash_item(&self, _id: &str) -> Result<(), FrbError> {
        unimplemented!()
    }
    async fn restore_item(&self, _id: &str) -> Result<VaultItemDto, FrbError> {
        unimplemented!()
    }
    async fn delete_item(&self, _id: &str) -> Result<(), FrbError> {
        unimplemented!()
    }
    async fn list_folders(&self) -> Result<Vec<FolderDto>, FrbError> {
        unimplemented!()
    }
    async fn create_folder(&self, _name: &str) -> Result<FolderDto, FrbError> {
        unimplemented!()
    }
    async fn update_folder(&self, _id: &str, _name: &str) -> Result<FolderDto, FrbError> {
        unimplemented!()
    }
    async fn delete_folder(&self, _id: &str) -> Result<(), FrbError> {
        unimplemented!()
    }
    async fn list_collections(&self) -> Result<Vec<CollectionDto>, FrbError> {
        unimplemented!()
    }
    async fn list_organizations(&self) -> Result<Vec<OrganizationDto>, FrbError> {
        unimplemented!()
    }
    async fn upload_attachment(
        &self,
        _req: UploadAttachmentRequest,
    ) -> Result<VaultItemDto, FrbError> {
        unimplemented!()
    }
    async fn download_attachment(
        &self,
        _cipher_id: &str,
        _attachment_id: &str,
    ) -> Result<DownloadedAttachmentDto, FrbError> {
        unimplemented!()
    }
    async fn biometric_status(&self) -> Result<BiometricStatusDto, FrbError> {
        Ok(self.status.clone())
    }
    async fn set_biometric_unlock(&self, _enabled: bool) -> Result<BiometricStatusDto, FrbError> {
        unimplemented!()
    }
    async fn export_vault(
        &self,
        _master_password: zeroize::Zeroizing<String>,
        _format: fw_frb::ExportFormatDto,
        _export_password: Option<zeroize::Zeroizing<String>>,
    ) -> Result<fw_frb::ExportVaultResultDto, FrbError> {
        unimplemented!()
    }
    async fn export_vault_to_file(
        &self,
        _master_password: zeroize::Zeroizing<String>,
        _format: fw_frb::ExportFormatDto,
        _export_password: Option<zeroize::Zeroizing<String>>,
        _destination_path: &std::path::Path,
    ) -> Result<String, FrbError> {
        unimplemented!()
    }
    async fn change_master_password(
        &self,
        _current_password: zeroize::Zeroizing<String>,
        _new_password: zeroize::Zeroizing<String>,
        _new_hint: Option<String>,
    ) -> Result<(), FrbError> {
        unimplemented!()
    }
    async fn delete_account(
        &self,
        _master_password: zeroize::Zeroizing<String>,
    ) -> Result<(), FrbError> {
        unimplemented!()
    }
    async fn set_debug_mode(&self, _enabled: bool) -> Result<fw_frb::DebugLogsDto, FrbError> {
        unimplemented!()
    }
    async fn get_debug_logs(&self, _limit: u32) -> Result<fw_frb::DebugLogsDto, FrbError> {
        unimplemented!()
    }
    async fn clear_debug_logs(&self) -> Result<fw_frb::DebugLogsDto, FrbError> {
        unimplemented!()
    }
    async fn compute_totp(&self, _secret_or_uri: &str) -> Result<TotpCodeDto, FrbError> {
        unimplemented!()
    }
    async fn generate_password(&self, _opts: PasswordGenOptionsDto) -> Result<String, FrbError> {
        unimplemented!()
    }
    async fn generate_passphrase(
        &self,
        _opts: PassphraseGenOptionsDto,
    ) -> Result<String, FrbError> {
        unimplemented!()
    }
    async fn generate_username(&self, _opts: UsernameGenOptionsDto) -> Result<String, FrbError> {
        unimplemented!()
    }
    async fn passkey_create(
        &self,
        _req: PasskeyCreateRequestDto,
    ) -> Result<PasskeyCreateResponseDto, FrbError> {
        unimplemented!()
    }
    async fn passkey_assert(
        &self,
        _req: PasskeyAssertionRequestDto,
    ) -> Result<PasskeyAssertionResponseDto, FrbError> {
        unimplemented!()
    }
    async fn ssh_agent_status(&self) -> Result<fw_frb::SshAgentStatusDto, FrbError> {
        unimplemented!()
    }
    async fn respond_ssh_approval(
        &self,
        _request_id: &str,
        _approved: bool,
        _grace_seconds: u64,
        _until_lock: bool,
    ) -> Result<(), FrbError> {
        unimplemented!()
    }
    async fn set_auto_lock_timeout(&self, _idle_timeout_secs: u64) -> Result<(), FrbError> {
        unimplemented!()
    }
    async fn respond_passkey_uv(
        &self,
        _request_id: &str,
        _approved: bool,
        _uv_verified: bool,
        _master_password: Option<zeroize::Zeroizing<String>>,
    ) -> Result<(), FrbError> {
        unimplemented!()
    }
    async fn subscribe_events(&self) -> Result<VaultEventStream, FrbError> {
        unimplemented!()
    }
}

#[tokio::test]
async fn test_unlock_with_biometrics_gated_denies_when_auth_false_or_err() {
    let client = MockBiometricClient::new(BiometricStatusDto {
        available: true,
        enabled_by_user: true,
        account_id: Some("acct-1".to_string()),
    });

    let denied_bio = Arc::new(MockBiometricProvider::new(
        linux_biometric_capability(true, true),
        Ok(false),
    ));
    let err = unlock_with_biometrics_gated(
        &client,
        Arc::clone(&denied_bio) as Arc<dyn BiometricProvider>,
        "acct-1",
        "Unlock FreshWarden vault",
    )
    .await
    .expect_err("auth Ok(false) must deny unlock");
    assert!(matches!(err, FrbError::PlatformUnavailable { .. }));
    assert_eq!(denied_bio.auth_call_count(), 1);
    assert_eq!(client.unlock_call_count(), 0);

    let err_bio = Arc::new(MockBiometricProvider::new(
        linux_biometric_capability(true, true),
        Err(FrbError::PlatformUnavailable {
            message: "sensor busy".to_string(),
        }),
    ));
    let err = unlock_with_biometrics_gated(
        &client,
        Arc::clone(&err_bio) as Arc<dyn BiometricProvider>,
        "acct-1",
        "Unlock FreshWarden vault",
    )
    .await
    .expect_err("auth Err(_) must deny unlock");
    assert!(matches!(err, FrbError::PlatformUnavailable { .. }));
    assert_eq!(err_bio.auth_call_count(), 1);
    assert_eq!(client.unlock_call_count(), 0);
}

#[tokio::test]
async fn test_unlock_with_biometrics_gated_denies_when_disabled_or_unavailable() {
    // Available on OS and agent, but user opt-in is disabled.
    let disabled_client = MockBiometricClient::new(BiometricStatusDto {
        available: true,
        enabled_by_user: false,
        account_id: Some("acct-1".to_string()),
    });
    let bio = Arc::new(MockBiometricProvider::new(
        linux_biometric_capability(true, true),
        Ok(true),
    ));
    let err = unlock_with_biometrics_gated(
        &disabled_client,
        Arc::clone(&bio) as Arc<dyn BiometricProvider>,
        "acct-1",
        "Unlock FreshWarden vault",
    )
    .await
    .expect_err("disabled biometric unlock must fail closed");
    assert!(matches!(err, FrbError::InvalidInput { .. }));
    assert_eq!(bio.auth_call_count(), 0);
    assert_eq!(disabled_client.unlock_call_count(), 0);

    // Enabled in agent, but OS backend is unavailable.
    let enabled_client = MockBiometricClient::new(BiometricStatusDto {
        available: true,
        enabled_by_user: true,
        account_id: Some("acct-1".to_string()),
    });
    let unavailable_bio = Arc::new(MockBiometricProvider::new(
        linux_biometric_capability(true, false),
        Ok(true),
    ));
    let err = unlock_with_biometrics_gated(
        &enabled_client,
        Arc::clone(&unavailable_bio) as Arc<dyn BiometricProvider>,
        "acct-1",
        "Unlock FreshWarden vault",
    )
    .await
    .expect_err("unavailable OS backend must fail closed");
    assert!(matches!(err, FrbError::PlatformUnavailable { .. }));
    assert_eq!(unavailable_bio.auth_call_count(), 0);
    assert_eq!(enabled_client.unlock_call_count(), 0);
}

#[tokio::test]
async fn test_unlock_with_biometrics_gated_allows_when_enabled_and_verified() {
    let client = MockBiometricClient::new(BiometricStatusDto {
        available: true,
        enabled_by_user: true,
        account_id: Some("acct-1".to_string()),
    });
    let bio = Arc::new(MockBiometricProvider::new(
        linux_biometric_capability(true, true),
        Ok(true),
    ));
    let status = unlock_with_biometrics_gated(
        &client,
        Arc::clone(&bio) as Arc<dyn BiometricProvider>,
        "acct-1",
        "Unlock FreshWarden vault",
    )
    .await
    .expect("enabled + verified biometrics must unlock");
    assert!(status.unlocked);
    assert_eq!(status.account_id.as_deref(), Some("acct-1"));
    assert_eq!(bio.auth_call_count(), 1);
    assert_eq!(client.unlock_call_count(), 1);
}

#[tokio::test]
async fn test_unlock_with_host_verified_biometrics_enforces_status_and_platform_gate() {
    let unavailable = MockBiometricClient::new(BiometricStatusDto {
        available: false,
        enabled_by_user: true,
        account_id: Some("acct-1".to_string()),
    });
    let err = unlock_with_host_verified_biometrics_with_client(&unavailable, "acct-1")
        .await
        .expect_err("unavailable storage must fail closed");
    assert!(matches!(err, FrbError::PlatformUnavailable { .. }));
    assert_eq!(unavailable.unlock_call_count(), 0);

    let disabled = MockBiometricClient::new(BiometricStatusDto {
        available: true,
        enabled_by_user: false,
        account_id: Some("acct-1".to_string()),
    });
    let err = unlock_with_host_verified_biometrics_with_client(&disabled, "acct-1")
        .await
        .expect_err("disabled account opt-in must fail closed");
    assert!(matches!(err, FrbError::InvalidInput { .. }));
    assert_eq!(disabled.unlock_call_count(), 0);

    let enabled = MockBiometricClient::new(BiometricStatusDto {
        available: true,
        enabled_by_user: true,
        account_id: Some("acct-1".to_string()),
    });
    let status = unlock_with_host_verified_biometrics_with_client(&enabled, "acct-1")
        .await
        .expect("available + enabled host-verified unlock must succeed");
    assert!(status.unlocked);
    assert_eq!(enabled.unlock_call_count(), 1);

    #[cfg(not(any(target_os = "android", target_os = "ios", target_os = "macos")))]
    {
        let err = fw_frb::api::unlock_with_host_verified_biometrics("acct-1".to_string())
            .await
            .expect_err("desktop Linux/Windows must reject host-verified unlock");
        assert!(matches!(err, FrbError::PlatformUnavailable { .. }));
    }
}
