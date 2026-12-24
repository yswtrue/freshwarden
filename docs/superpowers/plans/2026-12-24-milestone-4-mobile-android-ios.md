# Milestone 4: Android & iOS 移动端 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver FreshWarden's Android and iOS mobile clients by adding an in-process `EmbeddedCoreClient` (no `fw-agent` daemon), Passkey `clientDataHash` C ABI support (also unlocking macOS `.appex` Passkeys), an adaptive Flutter `MobileShell` with lifecycle auto-lock and camera QR/biometric/sensitive-clipboard platform channels, Android Kotlin `AutofillService` + Android 14+ `CredentialProviderService`, and iOS Swift `.appex` AutoFill & Passkey extension.

**Architecture:** Mobile runs `fw-core` in-process via `fw-frb`'s `EmbeddedCoreClient` (implementing the same `CoreClient` trait as desktop `DesktopAgentClient`) backed by host-provided `CallbackSecretStore` (Android Keystore / iOS Keychain) and WAL-mode SQLite. Native system autofill and Passkey extensions (`AutofillService` / `CredentialProviderService` on Android, Swift `.appex` on iOS & macOS) link `fw-ffi` (`staticlib`/`cdylib`) strictly in read-only WAL mode using Keychain/Keystore-wrapped `UserKey` (zero Argon2id inside extension processes).

**Tech Stack:** Rust (`fw-storage`, `fw-core`, `fw-ffi`, `fw-frb` with `EmbeddedCoreClient`), Flutter 3.50.4 (`material_ui: ^1.14.0`, `flutter_riverpod: ^3.5.0`, FRB v2), Android (Gradle Kotlin DSL, JNI C bridge, Kotlin `AutofillService` + AndroidX `CredentialProviderService`, `BiometricPrompt`, Android Keystore), iOS/macOS (Swift, UIKit/AppKit, `AuthenticationServices`, `LocalAuthentication`, Data Protection Keychain), `packaging/scripts/validate-mobile.sh`, `.github/workflows/m4-ci.yml`.

**Spec:** [2026-12-24-freshwarden-architecture-design.md](file:///home/yswtrue/Codes/freshwarden/docs/superpowers/specs/2026-12-24-freshwarden-architecture-design.md)

## Global Constraints

- License is strictly `GPL-3.0-only`; every new Rust dependency must pass `mise exec -- cargo deny check licenses` and `core/crates/fw-crypto/tests/workspace_boundary.rs`.
- `bitwarden/sdk-internal` stays isolated strictly inside `fw-crypto`; `fw-ffi` may depend only on `fw-core`, `fw-storage`, and `fw-crypto` (never `bitwarden-*`, `fw-agent`, `fw-cli`, `fw-frb`).
- On Android and iOS targets, `fw-frb` must compile **without** `fw-agent` and `fw-storage` must compile **without** desktop `keyring`; `staticlib` and `cdylib` targets remain supported cleanly.
- No Argon2id KDF, no network calls, and no SQLite writes inside Android `AutofillService` / `CredentialProviderService` or iOS/macOS `.appex` extensions.
- `uv_verified` in WebAuthn / Passkey assertions MUST reflect genuine `BiometricPrompt` / `LAContext` success — never forged from UI confirmation alone; tampered-signature items MUST return `FW_FFI_SIGNATURE_INVALID` and stay excluded from autofill.
- Desktop-only plugins (`window_manager`, `tray_manager`, `hotkey_manager`) MUST never execute on Android/iOS; Flutter follows M2 conventions (`package:material_ui/material_ui.dart` and `NotifierProvider`).
- Zero plaintext secrets or private keys logged or written to disk; mobile clipboard copies mark sensitive (`EXTRA_IS_SENSITIVE` on Android 13+, `.localOnly` + `.expirationDate` on iOS).
- Maintain `core/crates/fw-ffi/include/freshwarden_ffi.h` as the single C ABI source of truth across JNI, iOS Swift `.appex`, and macOS Swift `.appex`.

## Review Focus

1. **`EmbeddedCoreClient` parity, idle lock, and zero-daemon isolation** — `EmbeddedCoreClient` must enforce idle/sleep timeout locking, clear keys via `Zeroize`, and work without `fw-agent` on mobile targets. Pinned by Task 1 (`test_embedded_core_client_full_lifecycle_and_idle_lock`).
2. **Passkey `clientDataHash` UV & tamper enforcement** — `fw_ffi_passkey_assert_client_data_hash` must require exactly 32 decoded bytes, reject tampered-signature items with `FW_FFI_SIGNATURE_INVALID`, reject `user_verification: "required"` when `uv_verified == false`, and never set `FLAGS_UV` unless `uv_verified == true`. Pinned by Task 1 (`test_ffi_passkey_assert_client_data_hash_enforces_uv_and_tamper_guard`).
3. **Mobile shell layout switching, background auto-lock, and desktop plugin crash prevention** — narrow/mobile layouts must switch cleanly to `MobileShell`, auto-lock on `AppLifecycleState.paused`/`hidden`, and skip desktop tray/window/hotkey plugins completely. Pinned by Task 2 (`test_mobile_shell_switches_at_narrow_width_locks_on_background_and_skips_desktop_plugins`).
4. **JNI / Swift C ABI symbol parity & secret buffer wiping** — every `fw_ffi_*` symbol and `FW_FFI_*` enum across Android JNI (`fw_ffi_jni.c` / `FreshWardenFfi.kt`), iOS `.appex` (`FwFfiBridge.swift`), and macOS `.appex` (`FwFfiBridge.swift`) must match `freshwarden_ffi.h` verbatim and wipe transient key/string buffers. Pinned by Task 5 (`packaging/scripts/validate-mobile.sh`).
5. **macOS & iOS `ProvidesPasskeys = true` honesty** — flip `ProvidesPasskeys` to `<true/>` ONLY after both `FwFfiBridge.swift` and `CredentialProviderViewController.swift` wire `fw_ffi_passkey_assert_client_data_hash` with real `LAContext` UV verification. Pinned by Task 4 & Task 5 (`validate-mobile.sh`).

## Parallel Execution Waves

| Wave | Track A | Track B | File Overlap |
| --- | --- | --- | --- |
| **Wave 1** | Task 1: `CallbackSecretStore`, `clientDataHash` C ABI & `EmbeddedCoreClient` (`core/crates/fw-{storage,core,ffi,frb}`, `app/lib/bridge/generated/**`) | Task 2: Flutter `MobileShell`, lifecycle auto-lock & mobile platform channel (`app/lib/features/mobile/`, `app/lib/{main,app}.dart`, `app/lib/features/{vault,editor,desktop}/`, `app/lib/state/providers.dart`, `app/test/mobile_shell_test.dart`) | None |
| **Wave 2** | Task 3: Android host, JNI bridge, `AutofillService` & Android 14+ `CredentialProviderService` (`app/android/`, `packaging/android/`) | Task 4: iOS host, Swift `.appex` & macOS `.appex` Passkey upgrade (`app/ios/`, `app/macos/AutoFillExtension/`, `packaging/ios/`) | None |
| **Wave 3** | Task 5: `validate-mobile.sh`, mobile signing docs & `.github/workflows/m4-ci.yml` (`packaging/scripts/validate-mobile.sh`, `docs/mobile-architecture-and-signing.md`, `.github/workflows/m4-ci.yml`) | — | Sequential gate |

---

### Task 1: `fw-storage` Mobile `CallbackSecretStore`, `fw-core`/`fw-ffi` Passkey `clientDataHash` & `fw-frb` `EmbeddedCoreClient`

**Files:**
- Modify: `core/crates/fw-storage/{Cargo.toml,src/lib.rs,src/secret_store.rs}`
- Modify: `core/crates/fw-core/src/{passkey.rs,readonly_unlock.rs,session.rs}`
- Modify: `core/crates/fw-ffi/{include/freshwarden_ffi.h,src/lib.rs,tests/ffi_c_abi_tests.rs}`
- Create: `core/crates/fw-frb/src/embedded_core.rs`
- Modify: `core/crates/fw-frb/{Cargo.toml,src/lib.rs,src/api.rs,src/client.rs}` (+ regenerated `frb_generated.rs` & `app/lib/bridge/generated/**`)
- Test: `core/crates/fw-storage/tests/storage_tests.rs`, `core/crates/fw-ffi/tests/ffi_c_abi_tests.rs`, `core/crates/fw-frb/tests/embedded_core_tests.rs`

**Interfaces:**
- Consumes: `fw_storage::SecretStore`, `fw_core::{VaultCore, ReadOnlyVaultSession, PasskeyAssertionResponse}`, `fw_frb::CoreClient`.
- Produces:
  - `fw_storage::CallbackSecretStore` implementing `SecretStore` over `Send + Sync` host closures (`get`, `set`, `delete`); desktop `keyring` / `OsSecretStore` gated behind `#[cfg(not(any(target_os = "android", target_os = "ios")))]`.
  - `fw_core::passkey::sign_assertion_with_client_data_hash(cred: &Fido2Credential, rp_id: &str, client_data_hash: &[u8; 32], uv_verified: bool) -> Result<PasskeyAssertionResponse, CoreError>` (signs `authenticatorData || clientDataHash`, sets `FLAGS_UV` strictly from `uv_verified`, returns empty `client_data_json` since host owns it).
  - `ReadOnlyVaultSession::passkey_assert_client_data_hash(...)` and C ABI:
    ```c
    FwFfiResult fw_ffi_passkey_assert_client_data_hash(
        FwFfiHandle* handle,
        const char* req_json,
        char** out_json
    );
    ```
    where `req_json` accepts strictly `{ rp_id, client_data_hash, credential_id?, user_verification?, uv_verified? }` (`#[serde(deny_unknown_fields)]`, `client_data_hash` base64url no-pad decoding to exactly 32 bytes).
  - `fw_frb::embedded_core::EmbeddedCoreClient` implementing `CoreClient` directly over `Arc<Mutex<VaultCore>>` + `broadcast::Sender<VaultUiEvent>` + idle-lock watcher (`ssh_agent_status` returns `running: false` with mobile notice; `respond_ssh_approval` returns `FrbError::PlatformUnavailable`).
  - `fw-frb/Cargo.toml`: `crate-type = ["cdylib", "staticlib", "rlib"]`; gate `fw-agent` dependency under `[target.'cfg(not(any(target_os = "android", target_os = "ios")))'.dependencies]`.
  - `fw_frb::api::configure_embedded_client(db_path: String, server_url: Option<String>, idle_timeout_secs: u64)` switching the global client slot to `Arc<dyn CoreClient>` (keeping desktop default `DesktopAgentClient`).

- [ ] **Step 1: Write failing tests for `CallbackSecretStore`, `clientDataHash` C ABI, and `EmbeddedCoreClient`**
  - `core/crates/fw-storage/tests/storage_tests.rs`: round-trip set/get/delete via `CallbackSecretStore` and error propagation.
  - `core/crates/fw-ffi/tests/ffi_c_abi_tests.rs` (`test_ffi_passkey_assert_client_data_hash_enforces_uv_and_tamper_guard`): valid 32-byte hash verifies ES256 signature over `authData || clientDataHash`; wrong length (`31`/`33` bytes) returns `FW_FFI_INVALID_ARG`; unknown JSON field returns `FW_FFI_INVALID_ARG`; `user_verification: "required"` with `uv_verified: false` returns `FW_FFI_INVALID_ARG`; tampered-signature item returns `FW_FFI_SIGNATURE_INVALID`.
  - `core/crates/fw-frb/tests/embedded_core_tests.rs` (`test_embedded_core_client_full_lifecycle_and_idle_lock`): mock Bitwarden server login → sync → CRUD → lock → offline unlock → idle timeout auto-lock emitting `VaultUiEvent::Locked` → `ssh_agent_status` returns `running: false` → `respond_ssh_approval` returns `PlatformUnavailable`.

- [ ] **Step 2: Run tests to verify they fail**
  Run: `cargo test -p fw-storage -p fw-ffi -p fw-frb`
  Expected: FAIL (symbols/modules missing).

- [ ] **Step 3: Implement `CallbackSecretStore`, `sign_assertion_with_client_data_hash`, `fw_ffi_passkey_assert_client_data_hash`, and `EmbeddedCoreClient`, then regenerate FRB v2 bindings**
  Keep `fw-agent` gated out on Android/iOS in `fw-frb`, update `api.rs` client slot to `Arc<dyn CoreClient>`, run `mise exec -- flutter_rust_bridge_codegen generate`.

- [ ] **Step 4: Run Rust, boundary, license, and FRB verification**
  Run: `cargo fmt --check && cargo clippy -p fw-storage -p fw-core -p fw-ffi -p fw-frb --all-targets -- -D warnings && cargo test -p fw-storage -p fw-core -p fw-ffi -p fw-frb && cargo test -p fw-crypto --test workspace_boundary && mise exec -- cargo deny check licenses`
  Expected: PASS (0 warnings, `licenses ok`).

- [ ] **Step 5: Commit**
  ```bash
  git add Cargo.lock core/crates/fw-storage/ core/crates/fw-core/ core/crates/fw-ffi/ core/crates/fw-frb/ app/lib/bridge/generated/
  git commit -m "feat(storage,core,ffi,frb): add CallbackSecretStore, passkey clientDataHash C ABI, and EmbeddedCoreClient"
  ```

---

### Task 2: Flutter Adaptive Mobile UI (`MobileShell`), Lifecycle Auto-Lock, Platform Channel & Desktop-Plugin Guards

**Files:**
- Create: `app/lib/features/mobile/{mobile_shell.dart,mobile_platform_channel.dart,mobile_qr_scanner_sheet.dart}`
- Modify: `app/lib/{main.dart,app.dart}`
- Modify: `app/lib/features/vault/desktop_shell.dart`
- Modify: `app/lib/features/editor/item_editor_pane.dart`
- Modify: `app/lib/features/desktop/settings_screen.dart`
- Modify: `app/lib/state/providers.dart`
- Test: `app/test/mobile_shell_test.dart`

**Interfaces:**
- Consumes: `FreshWardenBridge`, `sessionProvider`, `vaultProvider`, `settingsProvider`, `VaultItemSummary` / `VaultItem`.
- Produces:
  - `MobilePlatformChannel` wrapping `MethodChannel('com.freshwarden/mobile_platform')` with methods: `biometricCapability()`, `authenticateBiometrics(reason)`, `copySensitiveClipboard(text, ttlSeconds)`, `scanQrCode()`, `keystoreSet(accountId, key, bytes)`, `keystoreGet(accountId, key)`, `keystoreDelete(accountId, key)` (clean injectable test interface `MobilePlatformHost`).
  - `MobileShell`: single-pane adaptive layout with bottom `NavigationBar` (`Vault`, `Generator`, `Settings`), search bar, item list, pushed `ItemDetailPane` & `ItemEditorPane` routes, and mobile-safe TOTP QR button routing to `MobileQrScannerSheet`.
  - Strict platform guard (`!kIsWeb && (Platform.isLinux || Platform.isMacOS || Platform.isWindows)`) around `window_manager`, `tray_manager`, `hotkey_manager` in `app.dart` / `main.dart` / `window_lifecycle.dart`.
  - `WidgetsBindingObserver` handler on mobile locking the vault on `AppLifecycleState.paused` / `hidden` (when configured / default-on).

- [ ] **Step 1: Write failing widget tests in `app/test/mobile_shell_test.dart`**
  - `test_mobile_shell_switches_at_narrow_width_locks_on_background_and_skips_desktop_plugins`: renders at `390x844` verifying bottom `NavigationBar` (`MobileShell`), no 3-pane overflow, zero calls to `DesktopWindowHost` / `TrayHost` / `HotkeyHost`, background lifecycle (`AppLifecycleState.paused`) triggers `lock()`, and `800x600`/`1200x800` desktop renders `DesktopShell`.
  - `test_mobile_qr_sheet_parses_otpauth_and_rejects_invalid_payload`: verifies scanned `otpauth://` URI fills editor TOTP field and invalid text surfaces an inline error.
  - `test_mobile_settings_hides_desktop_hotkey_and_ssh_agent_sections`: confirms desktop-only cards stay hidden on mobile layout.

- [ ] **Step 2: Run test to verify it fails**
  Run: `cd app && mise exec -- flutter test test/mobile_shell_test.dart`
  Expected: FAIL.

- [ ] **Step 3: Implement `MobileShell`, `MobilePlatformChannel`, `MobileQrScannerSheet`, and platform guards**
  Follow `package:material_ui/material_ui.dart` and `NotifierProvider` conventions. Hide desktop-only hotkey/tray/SSH sections on mobile `SettingsScreen`.

- [ ] **Step 4: Run Flutter analyze and full test suite**
  Run: `cd app && mise exec -- flutter analyze && mise exec -- flutter test`
  Expected: PASS (0 analyzer issues, all tests green).

- [ ] **Step 5: Commit**
  ```bash
  git add app/lib/ app/test/mobile_shell_test.dart
  git commit -m "feat(app): add adaptive MobileShell, lifecycle auto-lock, mobile platform channel, and desktop plugin guards"
  ```

---

### Task 3: Android Host Project, JNI Bridge (`libfw_ffi.so`), `AutofillService` & Android 14+ `CredentialProviderService`

**Files:**
- Create: `app/android/{settings.gradle.kts,build.gradle.kts,gradle.properties}`
- Create: `app/android/app/{build.gradle.kts,CMakeLists.txt}`
- Create: `app/android/app/src/main/AndroidManifest.xml`
- Create: `app/android/app/src/main/cpp/fw_ffi_jni.c`
- Create: `app/android/app/src/main/kotlin/com/freshwarden/{MainActivity.kt,FreshWardenFfi.kt,AndroidKeystoreStore.kt,MobilePlatformChannel.kt,FreshWardenAutofillService.kt,FreshWardenCredentialProviderService.kt}`
- Create: `app/android/app/src/main/res/xml/{autofill_service.xml,credential_provider.xml}`
- Create: `packaging/android/build-android.sh`

**Interfaces:**
- Consumes: `core/crates/fw-ffi/include/freshwarden_ffi.h`, `com.freshwarden/mobile_platform` `MethodChannel` contract from Task 2.
- Produces:
  - `fw_ffi_jni.c` + `FreshWardenFfi.kt` binding all 9 `fw_ffi_*` entrypoints (including `fw_ffi_passkey_assert_client_data_hash`) with `ByteArray` zeroization and `fw_ffi_string_free` in `finally`.
  - `AndroidKeystoreStore.kt`: AES-256-GCM wrapped `UserKey` protected by Android Keystore + `BiometricPrompt` (`CryptoObject`).
  - `FreshWardenAutofillService.kt`: `AutofillService` URI/package matching over read-only WAL SQLite + BiometricPrompt unlock activity (zero Argon2id).
  - `FreshWardenCredentialProviderService.kt`: Android 14+ (`API 34+`) `CredentialProviderService` for Passkeys calling `fw_ffi_passkey_assert_client_data_hash` with genuine `BiometricPrompt` UV verification (`uvVerified = true` strictly after auth succeeds).
  - `MobilePlatformChannel.kt`: implements `com.freshwarden/mobile_platform` with Android 13+ `ClipDescription.EXTRA_IS_SENSITIVE`, `BiometricPrompt`, Keystore secret store, and QR camera handoff hook.
  - `packaging/android/build-android.sh`: `set -euo pipefail`, builds `libfw_ffi.so` / `libfw_frb.so` via `cargo-ndk` when installed (`--dry-run` supported).

- [ ] **Step 1: Author Android Gradle Kotlin DSL scaffold, manifest, XML service configs, JNI C glue, and Kotlin services**
  Keep `minSdk = 26`, `compileSdk = 35`, `targetSdk = 35`, `android:allowBackup="false"`, and zero plaintext logging.

- [ ] **Step 2: Author `packaging/android/build-android.sh` (`chmod +x`)**
  Support `--abi arm64-v8a|x86_64|all`, `--release`, and `--dry-run`.

- [ ] **Step 3: Validate XML/JNI/symbol parity locally on Linux**
  Run: `python3 -c "import xml.etree.ElementTree as ET; [ET.parse(p) for p in ['app/android/app/src/main/AndroidManifest.xml','app/android/app/src/main/res/xml/autofill_service.xml','app/android/app/src/main/res/xml/credential_provider.xml']]" && bash -n packaging/android/build-android.sh`
  Expected: exit 0 (full Gradle/NDK build runs in `m4-ci.yml`).

- [ ] **Step 4: Commit**
  ```bash
  git add app/android/ packaging/android/
  git commit -m "feat(android): add Android host, JNI fw-ffi bridge, AutofillService, and CredentialProviderService"
  ```

---

### Task 4: iOS Host Project, Swift `.appex` AutoFill & Passkey Extension (`app/ios/AutoFillExtension/`) & macOS `.appex` Passkey Upgrade

**Files:**
- Create: `app/ios/Runner/{AppDelegate.swift,Info.plist,Runner.entitlements}`
- Create: `app/ios/AutoFillExtension/{CredentialProviderViewController.swift,FwFfiBridge.swift,KeychainGroupStore.swift,AutoFillExtension-Bridging-Header.h,Info.plist,AutoFillExtension.entitlements,README.md}`
- Create: `packaging/ios/build-ios.sh`
- Modify: `app/macos/AutoFillExtension/{FwFfiBridge.swift,CredentialProviderViewController.swift,Info.plist,README.md}`

**Interfaces:**
- Consumes: `core/crates/fw-ffi/include/freshwarden_ffi.h` (including `fw_ffi_passkey_assert_client_data_hash`), `com.freshwarden/mobile_platform` `MethodChannel` contract from Task 2.
- Produces:
  - iOS `Runner/AppDelegate.swift`: implements `com.freshwarden/mobile_platform` (`LAContext` Face ID/Touch ID, `UIPasteboard.setItems(..., options: [.localOnly: true, .expirationDate: ...])`, Keychain secret store, QR camera handoff hook).
  - iOS `AutoFillExtension/`: `UIKit` + `ASCredentialProviderViewController` + `LAContext` + App Group read-only WAL SQLite + Data Protection Keychain wrapped `UserKey` (zero Argon2id), calling `fw_ffi_passkey_assert_client_data_hash` (`ProvidesPasskeys = true`, `uv_verified` set strictly after `LAContext.evaluatePolicy` succeeds).
  - Upgraded macOS `AutoFillExtension/`: wires `fw_ffi_passkey_assert_client_data_hash` in `FwFfiBridge.swift` & `CredentialProviderViewController.swift` (removing the M3 fail-closed stub), flips `ProvidesPasskeys` to `<true/>` in `app/macos/AutoFillExtension/Info.plist`, and updates `README.md`.
  - `packaging/ios/build-ios.sh`: `set -euo pipefail`, builds `libfw_ffi.a` + `libfw_frb.a` (`aarch64-apple-ios` / `aarch64-apple-ios-sim`), `--team-id` entitlement expansion, `--dry-run`.

- [ ] **Step 1: Author iOS Runner, iOS Swift `.appex`, and `packaging/ios/build-ios.sh` (`chmod +x`)**
  Match all 9 `fw_ffi_*` symbols and `FW_FFI_*` enums verbatim; wipe transient `Data` buffers via `resetBytes(in:)`; downcast `any ASCredentialIdentity` cleanly (`as? ASPasswordCredentialIdentity` / `as? ASPasskeyCredentialIdentity`).

- [ ] **Step 2: Upgrade macOS `AutoFillExtension` to wire `fw_ffi_passkey_assert_client_data_hash` and flip `ProvidesPasskeys = true`**
  Ensure `uv_verified` is strictly `true` only when `LAContext.evaluatePolicy` succeeds.

- [ ] **Step 3: Validate plists, entitlements, bash syntax, and `fw_ffi_*` header alignment**
  Run: `python3 -c "import plistlib; [plistlib.load(open(p,'rb')) for p in ['app/ios/Runner/Info.plist','app/ios/Runner/Runner.entitlements','app/ios/AutoFillExtension/Info.plist','app/ios/AutoFillExtension/AutoFillExtension.entitlements','app/macos/AutoFillExtension/Info.plist']]" && bash -n packaging/ios/build-ios.sh`
  Expected: exit 0 (full Swift/Xcode compilation runs in `m4-ci.yml`).

- [ ] **Step 4: Commit**
  ```bash
  git add app/ios/ app/macos/AutoFillExtension/ packaging/ios/
  git commit -m "feat(ios,macos): add iOS host and Swift AutoFill/Passkey .appex, enable macOS Passkeys via clientDataHash"
  ```

---

### Task 5: Mobile Validation Script (`validate-mobile.sh`), Docs (`docs/mobile-architecture-and-signing.md`) & M4 CI (`.github/workflows/m4-ci.yml`)

**Files:**
- Create: `packaging/scripts/validate-mobile.sh`
- Create: `docs/mobile-architecture-and-signing.md`
- Create: `.github/workflows/m4-ci.yml`
- Modify: `packaging/scripts/validate-packaging.sh` (relax M3 `ProvidesPasskeys = false` check now that macOS `.appex` wires real `fw_ffi_passkey_assert_client_data_hash`, replacing it with a parity check confirming `fw_ffi_passkey_assert_client_data_hash` is referenced!)

**Interfaces:**
- Consumes: Tasks 1–4 outputs (`freshwarden_ffi.h`, `app/android/`, `app/ios/`, `app/macos/AutoFillExtension/`, `packaging/android/build-android.sh`, `packaging/ios/build-ios.sh`).
- Produces:
  - `packaging/scripts/validate-mobile.sh`: verifies `bash -n`/`set -euo pipefail` on `build-android.sh` & `build-ios.sh`, XML/plist parsing for Android & iOS manifests/entitlements, exact `fw_ffi_*` symbol parity across `freshwarden_ffi.h`, `fw_ffi_jni.c`, `FreshWardenFfi.kt`, iOS `FwFfiBridge.swift`, and macOS `FwFfiBridge.swift`, `ProvidesPasskeys = true` paired with `fw_ffi_passkey_assert_client_data_hash`, `android:allowBackup="false"`, and zero hardcoded developer paths.
  - `docs/mobile-architecture-and-signing.md`: Android Keystore/Play App Signing, iOS App Group/Keychain Access Group/AutoFill provisioning, and `EmbeddedCoreClient` vs `DesktopAgentClient` diagram.
  - `.github/workflows/m4-ci.yml`: Rust (`fw-storage`, `fw-core`, `fw-ffi`, `fw-frb` `EmbeddedCoreClient`), `cargo deny check licenses`, Flutter analyze/test, `validate-packaging.sh`, `validate-mobile.sh`, Android build job (`ubuntu-latest` with JDK/NDK), and iOS `.appex` `swiftc -typecheck` job (`macos-latest`).

- [ ] **Step 1: Write `packaging/scripts/validate-mobile.sh` first (`chmod +x`)**
- [ ] **Step 2: Run validator to verify failure before docs/CI/parity updates**
- [ ] **Step 3: Author `docs/mobile-architecture-and-signing.md`, `.github/workflows/m4-ci.yml`, and update `validate-packaging.sh` macOS Passkey check**
- [ ] **Step 4: Run full Milestone 4 local verification**
  ```bash
  bash packaging/scripts/validate-packaging.sh && \
  bash packaging/scripts/validate-mobile.sh && \
  cargo fmt --check && \
  cargo clippy --workspace --all-targets -- -D warnings && \
  cargo test --workspace --quiet && \
  mise exec -- cargo deny check licenses && \
  (cd browser && node scripts/build.mjs && node --test) && \
  (cd app && mise exec -- flutter analyze && mise exec -- flutter test) && \
  devenv shell -- bash -c 'cd app && mise exec -- flutter build linux --debug'
  ```
- [ ] **Step 5: Commit**
  ```bash
  git add packaging/ docs/mobile-architecture-and-signing.md .github/workflows/m4-ci.yml
  git commit -m "feat(mobile,ci): add mobile validation script, signing docs, and M4 CI workflow"
  ```

---

## Self-Review Checklist

- [x] **Spec coverage:** Covers every Milestone 4 deliverable in spec §8 (`EmbeddedCoreClient`, Flutter mobile adaptive UI/biometrics/camera QR, Android `AutofillService` + Android 14+ `CredentialProviderService`, iOS Swift `.appex` AutoFill & Passkey extension) plus closes M3's `fw_ffi_passkey_assert_client_data_hash` gap on macOS `.appex`.
- [x] **Review Focus:** All 5 high-risk failure modes are named and pinned to concrete tests/validators in Tasks 1, 2, 4, and 5.
- [x] **Type consistency:** `CallbackSecretStore`, `sign_assertion_with_client_data_hash`, `fw_ffi_passkey_assert_client_data_hash`, `EmbeddedCoreClient`, `MobileShell`, and `com.freshwarden/mobile_platform` align across Rust, C, Kotlin, Swift, and Dart.
- [x] **Host reality acknowledged:** Linux host executes Rust, `fw-ffi`, `EmbeddedCoreClient`, `browser/`, Flutter analyze/test/Linux debug build, `validate-packaging.sh`, and `validate-mobile.sh` locally; Android Gradle/NDK and iOS/macOS Swift/Xcode compilation execute in `m4-ci.yml`.
