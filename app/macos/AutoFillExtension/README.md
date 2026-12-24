# FreshWarden macOS AutoFill & Passkey Extension (`.appex`)

This directory contains the native Swift `ASCredentialProviderViewController` extension backed by the read-only `fw-ffi` C ABI static library (`core/crates/fw-ffi/include/freshwarden_ffi.h`).

## Security Design

- **Strictly read-only SQLite WAL mirror**: `FwFfiBridge` opens `vault.db` in the App Group container via `fw_ffi_open_readonly` (`PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;`). The desktop app / `fw-agent` owns all writes and synchronization.
- **Zero Argon2id / PBKDF2 in `.appex`**: `KeychainGroupStore` reads a pre-unwrapped `UserKey` from the shared Data Protection Keychain (`kSecUseDataProtectionKeychain = true`, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, defaulting to `.userPresence` paired 1:1 with `LAContext.evaluatePolicy(.deviceOwnerAuthentication)` so Macs without Touch ID remain supported; opt into strict `.biometryCurrentSet` only when both writer and reader enforce `.deviceOwnerAuthenticationWithBiometrics`).
- **Memory hygiene**: Every C string returned by Rust is released via `fw_ffi_string_free` (which zeroizes before freeing). Transient Swift `Data` buffers copied for FFI unlock or JSON decoding are cleared with `resetBytes(in:)`. `FwFfiBridge.lockAndFree()` runs on completion, cancellation, error, and `deinit`.
- **Honest User Verification**: `CredentialProviderViewController` never sets `uvVerified = true` unless `LAContext.evaluatePolicy` actually succeeded. Silent requests with `userVerificationPreference == .required` always cancel with `ASExtensionError.userInteractionRequired`.

## Team ID, Entitlements & App Group Convention

`AutoFillExtension.entitlements` enables:

- `com.apple.security.app-sandbox = true` (required by Apple for macOS `.appex` targets)
- `com.apple.developer.authentication-services.autofill-credential-provider = true` (restricted entitlement; requires a matching Apple Developer provisioning profile)
- `com.apple.security.application-groups = ["$(TeamIdentifierPrefix)group.com.freshwarden.shared"]`
- `keychain-access-groups = ["$(AppIdentifierPrefix)com.freshwarden.shared"]`

On macOS, App Group identifiers must carry the Team ID prefix (`<TEAMID>.group.com.freshwarden.shared`).

> **Important (`Info.plist` & `codesign` prefix expansion):**
> Xcode does **not** automatically expand `$(TeamIdentifierPrefix)` or `$(AppIdentifierPrefix)` in custom `Info.plist` keys (`FWAppGroupIdentifier`, `FWKeychainAccessGroup`) unless `INFOPLIST_PREPROCESS = YES` is enabled or you supply a concrete build setting (e.g. `FW_TEAM_ID = ABCDE12345` referenced as `$(FW_TEAM_ID).group.com.freshwarden.shared` and `$(FW_TEAM_ID).com.freshwarden.shared`). `KeychainGroupStore` fails closed with `KeychainGroupStoreError.invalidConfiguration` if any `$(...)` placeholder remains unexpanded. Similarly, `codesign --entitlements` does not substitute `$(TeamIdentifierPrefix)` / `$(AppIdentifierPrefix)` — pass `--team-id <ID>` (or `TEAM_ID`) to `packaging/macos/build-appex.sh` so it preprocesses `AutoFillExtension.entitlements` into a temporary expanded plist before signing.

The main direct-distribution desktop app (`app/macos/Runner/*.entitlements`) remains non-sandboxed to talk to `fw-agent` over Unix-domain sockets; when embedding `AutoFillExtension.appex` inside `freshwarden_app.app`, **both** `Runner` and `AutoFillExtension` must be signed with the same Apple Developer Team ID and provisioning profiles, and `Runner`'s release entitlements must also declare `com.apple.developer.authentication-services.autofill-credential-provider = true` alongside the matching App Group and Keychain Access Group entries (tracked for Task 7 / release signing; `Runner/*.entitlements` is intentionally untouched in Task 6).

## Passkey `clientDataHash` Support

`Info.plist` enables `ProvidesPasskeys = true` because `fw_ffi_passkey_assert_client_data_hash` is now wired end-to-end in `FwFfiBridge.swift` and `CredentialProviderViewController.swift`.

- `FwFfiBridge.passkeyAssert(request:)` matches `fw_ffi_passkey_assert` (`rp_id`, `challenge`, `origin`, `credential_id`, `user_verification`, `uv_verified`, all binary fields base64url without padding).
- `FwFfiBridge.passkeyAssertClientDataHash(request:)` matches `fw_ffi_passkey_assert_client_data_hash` (`rp_id`, `client_data_hash`, `credential_id`, `user_verification`, `uv_verified`), validating `clientDataHash` is exactly 32 bytes before crossing FFI and wiping the transient JSON buffer via `resetBytes(in:)`.
- `CredentialProviderViewController` completes `ASPasskeyCredentialRequest` via `extensionContext.completeAssertionRequest(using: ASPasskeyAssertionCredential(...))`. `uvVerified` is set to `true` strictly when `LAContext.evaluatePolicy` succeeded; silent requests (`provideCredentialWithoutUserInteraction`) always pass `uvVerified = false` and immediately cancel with `ASExtensionError.userInteractionRequired` when `userVerificationPreference == .required`.

## `com.freshwarden/biometrics` Flutter Method Channel

`app/macos/Runner/AppDelegate.swift` sets `applicationShouldTerminateAfterLastWindowClosed` to `false` (extra Cmd+W close-to-tray guard) and exposes the `com.freshwarden/biometrics` `FlutterMethodChannel` backed by `LocalAuthentication` (`LAContext`):

- `isAvailable` → `Bool` (`canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)`)
- `authenticate` (`{ "reason": String?, "allowDevicePasscode": Bool? }`) → `Bool` (`true` on success, `false` on user/system/app cancellation, `FlutterError` on unavailable/other errors)

Note: Rust's `SystemBiometricProvider` remains honestly unavailable until connected end-to-end to this channel and tested on macOS hardware.

## Building & Xcode Integration

Run `packaging/macos/build-appex.sh` on macOS to build the universal `libfw_ffi.a` static library (`aarch64-apple-darwin` + `x86_64-apple-darwin`) and copy `freshwarden_ffi.h`.

When adding the `AutoFillExtension` App Extension target to `app/macos/Runner.xcodeproj` on macOS:

1. Add all Swift files, `Info.plist`, and `AutoFillExtension.entitlements` from this directory to the `AutoFillExtension` target (`PRODUCT_BUNDLE_IDENTIFIER = com.freshwarden.freshwardenApp.AutoFillExtension`).
2. Set `SWIFT_OBJC_BRIDGING_HEADER = AutoFillExtension/AutoFillExtension-Bridging-Header.h`.
3. Set `HEADER_SEARCH_PATHS` to include `$(SRCROOT)/../../core/crates/fw-ffi/include`.
4. Set `LIBRARY_SEARCH_PATHS` to include `$(SRCROOT)/../../target/macos-appex` and link `-lfw_ffi` (plus `AuthenticationServices.framework`, `LocalAuthentication.framework`, `Security.framework`, and `Cocoa.framework`).
5. Embed `AutoFillExtension.appex` inside `freshwarden_app.app/Contents/PlugIns/`.
6. Run `packaging/macos/build-appex.sh --help` for optional embedding and code-signing flags.

Full Swift/Xcode compilation is executed on `macos-latest` CI (Task 7). On Linux hosts, verification covers XML plist parsing, `bash -n packaging/macos/build-appex.sh`, and symbol alignment against `freshwarden_ffi.h`.
