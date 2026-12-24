# FreshWarden iOS AutoFill & Passkey Extension (`.appex`)

This directory contains the native Swift `UIKit` + `ASCredentialProviderViewController` extension backed by the read-only `fw-ffi` C ABI static library (`core/crates/fw-ffi/include/freshwarden_ffi.h`).

## Security Design

- **Strictly read-only SQLite WAL mirror**: `FwFfiBridge` opens `vault.db` in the App Group container (`group.com.freshwarden.shared`) via `fw_ffi_open_readonly` (`PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;`). The host iOS app (`EmbeddedCoreClient`) owns all writes and synchronization.
- **Zero Argon2id / PBKDF2 in `.appex`**: `KeychainGroupStore` reads a pre-unwrapped `UserKey` from the shared Data Protection Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, defaulting to `.userPresence` paired 1:1 with `LAContext.evaluatePolicy(.deviceOwnerAuthentication)`; opt into strict `.biometryCurrentSet` only when both writer and reader enforce `.deviceOwnerAuthenticationWithBiometrics`).
- **Memory hygiene**: Every C string returned by Rust is released via `fw_ffi_string_free` (which zeroizes before freeing). Transient Swift `Data` buffers copied for FFI unlock or JSON encoding/decoding are cleared with `resetBytes(in:)`. Handle access is serialized via `NSLock`, and `FwFfiBridge.lockAndFree()` runs on completion, cancellation, error, and `deinit`. Zero plaintext or secret payloads are logged.
- **Passkeys (`ProvidesPasskeys = true`)**: `CredentialProviderViewController` signs WebAuthn ES256 assertions over Apple's 32-byte `clientDataHash` via `fw_ffi_passkey_assert_client_data_hash` (`FwFfiBridge.passkeyAssertClientDataHash(request:)`).
- **Honest User Verification**: `uvVerified` is set to `true` strictly when `LAContext.evaluatePolicy` actually succeeded. Silent requests (`provideCredentialWithoutUserInteraction`) always pass `uvVerified = false` and immediately cancel with `ASExtensionError.userInteractionRequired` when `userVerificationPreference == .required`.

## Host App (`app/ios/Runner/`)

`app/ios/Runner/AppDelegate.swift` registers `MethodChannel("com.freshwarden/mobile_platform")` with all 7 methods:

- `biometricCapability` → `{ available, enabledByUser, assurance, notice? }` (`LAContext`, classified as `"hardwareBound"` when available)
- `authenticateBiometrics` (`{ reason }`) → `Bool` (`true` strictly on `LAContext.evaluatePolicy` success)
- `copySensitiveClipboard` (`{ text, ttlSeconds }`) → `UIPasteboard.general.setItems(..., options: [.localOnly: true, .expirationDate: ...])`
- `scanQrCode` → native `AVCaptureSession` QR scanner modal returning scanned string or `nil` on cancel (never logs payload)
- `keystoreSet` / `keystoreGet` / `keystoreDelete` → Keychain generic password store (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, collision-free length-prefixed account scoping)

All `FlutterResult` callbacks are dispatched on `DispatchQueue.main.async`.

## Entitlements & App Group Convention

Both `app/ios/Runner/Runner.entitlements` and `app/ios/AutoFillExtension/AutoFillExtension.entitlements` declare:

- `com.apple.developer.authentication-services.autofill-credential-provider = true`
- `com.apple.security.application-groups = ["group.com.freshwarden.shared"]` (no Team ID prefix on iOS)
- `keychain-access-groups = ["$(AppIdentifierPrefix)com.freshwarden.shared"]`

> **Important (`Info.plist` & `codesign` macro expansion):**
> Xcode does **not** automatically expand `$(AppIdentifierPrefix)` in custom `Info.plist` keys (`FWKeychainAccessGroup`) unless `INFOPLIST_PREPROCESS = YES` or a concrete build setting (e.g. `FW_TEAM_ID`) is configured. `KeychainGroupStore` fails closed with `KeychainGroupStoreError.invalidConfiguration` if any `$(...)` placeholder remains. When signing outside Xcode, pass `--team-id <TEAM_ID>` to `packaging/ios/build-ios.sh` to expand `$(TeamIdentifierPrefix)` and `$(AppIdentifierPrefix)`.

## Building & Xcode Integration

Run `packaging/ios/build-ios.sh` on macOS to build `libfw_ffi.a` and `libfw_frb.a` for `aarch64-apple-ios` and `aarch64-apple-ios-sim` (packaged as XCFrameworks when `xcodebuild` is available). Note that device and simulator `arm64` static libraries cannot be merged with `lipo`.

Use `--dry-run` on Linux or macOS to inspect the build plan, or `--expand-entitlements <OUT> --team-id <TEAM_ID>` to preprocess entitlements.

Full Swift/Xcode compilation runs on `macos-latest` CI. Credential Provider Extensions require a physical iOS device and matching Apple Developer provisioning profile for end-to-end testing.
