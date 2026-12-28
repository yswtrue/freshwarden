# Mobile Architecture, Provisioning & Signing Guide

This document describes FreshWarden's Android and iOS architecture (Milestone 4), signing and provisioning requirements, `fw-ffi` read-only WAL invariants, and the wrapped-`UserKey` enrollment roadmap.

## 1. `EmbeddedCoreClient` vs `DesktopAgentClient`

Both desktop and mobile Flutter clients share the `fw-frb` `CoreClient` trait (`core/crates/fw-frb/src/client.rs`). On desktop, `DesktopAgentClient` talks to the standalone `fw-agent` daemon over local IPC. On Android and iOS, there is no background daemon; `EmbeddedCoreClient` embeds `VaultCore` in-process inside the Flutter host app while native AutoFill and Passkey extensions read the same SQLite mirror strictly read-only through `fw-ffi`.

```mermaid
flowchart TB
  subgraph Desktop["Desktop Mode (Linux / macOS / Windows)"]
    D_UI["Flutter GUI\n(fw-frb: DesktopAgentClient)"] -->|"Unix socket / Named Pipe\n(UID / SID ACL)"| AGENT["fw-agent daemon\n(owns unlocked keys & writes)"]
    D_EXT["macOS AutoFillExtension.appex\n(Swift)"] -->|"fw-ffi C ABI\n(read-only WAL)"| D_DB[("vault.db (WAL)\nApp Group container")]
    AGENT -->|"exclusive writer"| D_DB
  end

  subgraph Mobile["Mobile Mode (Android / iOS)"]
    M_UI["Flutter MobileShell\n(fw-frb: EmbeddedCoreClient)"] -->|"in-process Arc<Mutex<VaultCore>>"| M_CORE["fw-core\n(writer + sync + idle lock)"]
    M_UI <-->|"MethodChannel:\ncom.freshwarden/mobile_platform"| M_HOST["Native Host\n(Biometrics, QR, Clipboard,\nCallbackSecretStore)"]
    M_CORE -->|"exclusive writer"| M_DB[("vault.db (WAL)\nnoBackupFilesDir / App Group")]
    M_EXT["Android AutofillService &\nCredentialProviderService (Kotlin/JNI)\nor iOS AutoFillExtension.appex (Swift)"] -->|"fw-ffi C ABI\n(read-only WAL)"| M_DB
    M_HOST -.->|"wrapped UserKey\n(Keystore / Keychain Access Group)"| M_EXT
  end
```

| Dimension | `DesktopAgentClient` (Desktop) | `EmbeddedCoreClient` (Android / iOS) |
| --- | --- | --- |
| Process model | Separate `fw-agent` daemon + Flutter GUI | In-process `Arc<Mutex<VaultCore>>` in Flutter host |
| Secret storage | `OsSecretStore` (Secret Service / Keychain / DPAPI) | Host-provided `CallbackSecretStore` (`fw-storage`) backed by Android Keystore / iOS Keychain |
| Sync & SQLite writes | Owned exclusively by `fw-agent` | Owned exclusively by Flutter host (`EmbeddedCoreClient`) |
| AutoFill / Passkey extension | macOS `AutoFillExtension.appex` via `fw-ffi` | Android Kotlin/JNI services and iOS `AutoFillExtension.appex` via `fw-ffi` |
| Idle lock | Daemon monotonic + wall-clock watcher | In-process background idle-lock watcher zeroizing memory keys |

Desktop-only Flutter plugins (tray, global hotkey, window management) are strictly gated behind `isDesktopPlatform` in `app/lib/features/mobile/mobile_platform_channel.dart`.

## 2. `fw-ffi` Read-Only WAL Architecture

Both mobile extensions (Android JNI and iOS `.appex`) and the macOS `.appex` share the single 10-function C ABI in `core/crates/fw-ffi/include/freshwarden_ffi.h`:

- **Strictly read-only SQLite WAL mirror**: `fw_ffi_open_readonly` opens `vault.db` with `PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;` (`core/crates/fw-storage/src/db.rs`). It never creates files, runs migrations, or writes to SQLite.
- **Zero Argon2id / PBKDF2 in extensions**: `fw_ffi_unlock_with_wrapped_key` accepts only a pre-unwrapped `UserKey` (zeroizing it in memory and dropping any previously unlocked session on error). Extensions stay well inside OS memory and latency budgets.
- **Memory hygiene**: Every returned C string is freed via `fw_ffi_string_free` (zeroizes bytes before free). Handles are freed via `fw_ffi_lock_and_free`.
- **Android JNI UTF-8 safety**: `app/android/app/src/main/cpp/fw_ffi_jni.c` exchanges standard UTF-8 via `jbyteArray` (rejecting embedded NUL bytes) and never calls `NewStringUTF`, `GetStringUTFChars`, or `freeNativeString`, avoiding Modified UTF-8 truncation/aborts on 4-byte characters.
- **Passkeys & honest User Verification**: `fw_ffi_passkey_assert_client_data_hash` signs WebAuthn ES256 assertions over the host-supplied 32-byte `clientDataHash`. Extensions set `uv_verified = true` only when `BiometricPrompt` / `LAContext.evaluatePolicy` succeeded; silent requests always pass `uv_verified = false` and fail closed when `userVerification` is `"required"`.

## 3. Android Architecture, Keystore & Play App Signing

### 3.1 Storage, Backup Exclusion & Biometric Wrapping
- `vault.db` lives inside `noBackupFilesDir`, writable only by the Flutter host (`EmbeddedCoreClient`) and opened read-only by `FreshWardenAutofillService` and `FreshWardenCredentialProviderService`.
- `app/android/app/src/main/AndroidManifest.xml` enforces:
  - `android:allowBackup="false"`
  - `android:fullBackupContent="false"`
  - `android:dataExtractionRules="@xml/data_extraction_rules"` (excludes `sharedpref`, `file`, `database`, and `root` from both `<cloud-backup>` and `<device-transfer>`)
  - `android.permission.BIND_AUTOFILL_SERVICE` on `FreshWardenAutofillService`
  - `android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE` on `FreshWardenCredentialProviderService` (Android 14+ / API 34+)
- `AndroidKeystoreStore` wraps the `UserKey` using an AES-256-GCM key in `AndroidKeyStore` (StrongBox when available, with per-operation `BiometricPrompt.CryptoObject` and `AUTH_BIOMETRIC_STRONG` on API 30+, invalidated on biometric enrollment changes). Only ciphertext + 12-byte GCM IV are stored in `MODE_PRIVATE` SharedPreferences.

### 3.2 Privileged Browser Allowlist (`assets/privileged_browsers.json`)
- For Android 14+ Credential Manager requests, `FreshWardenAutofillService.kt` (`TrustedBrowserAllowlist.loadPrivilegedAllowlistJson`) reads `assets/privileged_browsers.json` and passes it to `callingAppInfo.getOrigin(allowlistJson)`.
- When the asset is absent, it fails closed to `{"apps":[]}` so arbitrary apps cannot spoof a browser `rpId` origin.
- Before shipping a release APK/AAB, bundle a verified `app/android/app/src/main/assets/privileged_browsers.json` containing the approved browser package names and SHA-256 signing certificate digests (never trust debug/unverified certificates in release builds).
- Classic Autofill `node.webDomain` is likewise accepted only for explicitly allowlisted browser packages.

### 3.3 Build, 16 KB Page Alignment & Play App Signing
- Run `packaging/android/build-android.sh [--abi arm64-v8a|x86_64|all] [--release] [--dry-run]` with `cargo-ndk` to stage:
  - `app/android/app/src/main/jniLibs/<abi>/libfw_frb.so`
  - `app/android/app/src/main/rust-libs/<abi>/libfw_ffi.a`
- `app/android/app/CMakeLists.txt` compiles `fw_ffi_jni.c` and links `libfw_ffi.a` into `libfw_ffi.so` with `-Wl,-z,max-page-size=16384`.
- `app/android/app/build.gradle.kts` sets `useLegacyPackaging = false` and `-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON` for Android 15+ 16 KB page-size compliance.
- **Play App Signing**:
  - Maintain a dedicated **upload key** (stored offline/CI secret, never committed) and enroll the app in Google Play App Signing so Google manages the final app signing key.
  - Keep Digital Asset Links (`assetlinks.json`) aligned with the **Play App Signing certificate SHA-256** (not only the upload key) if hosting web/app association domains.
  - Do not enable debug signing keys for store distribution; CI release signing injects keystore credentials via environment variables.

## 4. iOS (and macOS `.appex`) App Group, Keychain & AutoFill Provisioning

### 4.1 Entitlements & Identifier Conventions
Both `app/ios/Runner/Runner.entitlements` and `app/ios/AutoFillExtension/AutoFillExtension.entitlements` must be signed with the **same Apple Developer Team ID** and matching provisioning profiles:

| Entitlement | iOS Value | macOS `.appex` Value |
| --- | --- | --- |
| `com.apple.developer.authentication-services.autofill-credential-provider` | `true` | `true` |
| `com.apple.security.application-groups` | `["group.com.freshwarden.shared"]` (no Team ID prefix) | `["$(TeamIdentifierPrefix)group.com.freshwarden.shared"]` |
| `keychain-access-groups` | `["$(AppIdentifierPrefix)com.freshwarden.shared"]` | `["$(AppIdentifierPrefix)com.freshwarden.shared"]` |
| `com.apple.security.app-sandbox` | managed by iOS sandbox | `true` |

Both iOS and macOS `AutoFillExtension/Info.plist` declare `ProvidesPasswords = true` and `ProvidesPasskeys = true`, backed by `fw_ffi_passkey_assert_client_data_hash` in each target's `FwFfiBridge.swift`.

### 4.2 Macro Expansion & XCFrameworks
- Xcode does **not** expand `$(AppIdentifierPrefix)` or `$(TeamIdentifierPrefix)` in custom `Info.plist` keys (`FWKeychainAccessGroup`, `FWAppGroupIdentifier`) unless `INFOPLIST_PREPROCESS = YES` or concrete build settings (e.g. `FW_TEAM_ID`) are configured. `KeychainGroupStore` fails closed if any `$(...)` placeholder remains.
- `codesign --entitlements` also does not expand those macros. Use `packaging/ios/build-ios.sh --team-id <TEAM_ID>` (or `--expand-entitlements <OUT_DIR> --team-id <TEAM_ID>`) for signing and CI verification.
- Because `aarch64-apple-ios` (device) and `aarch64-apple-ios-sim` (Apple Silicon simulator) share the `arm64` architecture, they cannot be merged with `lipo`. `packaging/ios/build-ios.sh` keeps per-target archives and wraps them into `FreshWardenFfi.xcframework` and `FreshWardenFrb.xcframework` via `xcodebuild -create-xcframework`.
- Ad-hoc signing (`--ad-hoc`) cannot satisfy restricted entitlements (`autofill-credential-provider`, App Groups, Keychain Access Groups) on physical iOS devices. End-to-end AutoFill and Passkey verification requires an Apple Developer Program provisioning profile on physical hardware.

### 4.3 Host App `MethodChannel` Contract
`app/lib/features/mobile/mobile_platform_channel.dart`, `app/android/app/src/main/kotlin/com/freshwarden/MobilePlatformChannel.kt`, and `app/ios/Runner/AppDelegate.swift` implement the exact 8 methods on `com.freshwarden/mobile_platform`:

- `biometricCapability`
- `authenticateBiometrics`
- `copySensitiveClipboard`
- `scanQrCode`
- `drainPendingAutofillUsage`
- `getNoBackupDir`
- `enrollBiometricUserKey`
- `clearBiometricUserKey`

`packaging/scripts/validate-mobile.sh` enforces exact 8-method parity and exact 10-function `fw_ffi_*` parity across all bridges.

### 4.4 Free Apple ID (Personal Team) Host App Builds
Paid Apple Developer Program enrollment is only required for the restricted entitlements used by `AutoFillExtension` (`autofill-credential-provider`, App Groups, and shared `keychain-access-groups`). To build and run the iOS host app locally on a free Apple ID (Personal Team):

- `app/ios/Runner.xcodeproj` defaults to `app/ios/Runner/Runner-PersonalTeam.entitlements` (empty entitlements dictionary with no restricted entitlements) and bundle identifier `com.freshwarden.app`. Select your Personal Team in Xcode's **Signing & Capabilities** tab and customize the bundle ID locally if needed.
- `app/ios/Runner/build_rust.sh` builds `libfw_frb.a` for the active Xcode `PLATFORM_NAME` and `ARCHS` (`aarch64-apple-ios` on device, `aarch64-apple-ios-sim` / `x86_64-apple-ios` on simulator; honors `FW_SKIP_CARGO_BUILD=1`), linked statically via `-force_load` and loaded in Dart through `ExternalLibrary.process(iKnowHowToUseIt: true)`.
- `core/crates/fw-frb/src/ios_secret_store.rs` (`include/fw_ios_secret_store.h`) and `app/ios/Runner/IosKeychainSecretStore.swift` register a synchronous C-callback `CallbackSecretStore` into `embedded_core::register_mobile_secret_store` before Flutter initializes. Secrets never cross the Dart isolate.
- When `FWKeychainAccessGroup` is unconfigured/unexpanded (free Personal Team or simulator) or returns `errSecMissingEntitlement`, `IosKeychainSecretStore` and `AppDelegate.swift` automatically fall back to the app-default private Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and `.userPresence` `SecAccessControl`. Paid builds keep using `app/ios/Runner/Runner.entitlements` and explicit private/shared Keychain Access Groups.

## 5. Wrapped-`UserKey` Enrollment Roadmap

The storage primitives, read-only `fw-ffi` contract, and native host/extension scaffolds are in place. Remaining steps to ship end-to-end mobile biometric AutoFill and Passkeys in production:

1. **Host enrollment bridge**: Wire `EmbeddedCoreClient` (`CallbackSecretStore`) and Flutter unlock settings so opt-in biometric enablement prompts `BiometricPrompt.CryptoObject` (Android) or `SecAccessControl` (iOS) and persists the wrapped `UserKey` in the shared Keystore/Keychain Access Group.
2. **Invalidation & lock lifecycle**: Handle `KeyPermanentlyInvalidatedException` (Android) and Keychain item invalidation (iOS) by prompting master-password unlock and re-enrolling the wrapped `UserKey`; ensure logout/lock wipes both the wrapped key and in-memory handles.
3. **Android allowlist pipeline**: Generate and verify `app/android/app/src/main/assets/privileged_browsers.json` against official browser signing digests during release builds and add Gradle instrumentation tests on an API 34+ emulator.
4. **Xcode AutoFill target & TestFlight wiring** (requires paid Apple Developer Program): Add the `AutoFillExtension` target to `app/ios/Runner.xcodeproj` linking `FreshWardenFfi.xcframework` / `FreshWardenFrb.xcframework`, switch `CODE_SIGN_ENTITLEMENTS` to `Runner/Runner.entitlements`, configure signing profiles for both `Runner` and `AutoFillExtension`, and verify AutoFill + Passkeys on physical iOS hardware.
