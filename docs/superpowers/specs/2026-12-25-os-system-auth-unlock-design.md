# OS System Authentication Unlock Design

**Date:** 2026-12-25
**Status:** Approved

## Intent & Why

Users who have already logged in to FreshWarden and whose vault is currently **locked** should be able to unlock using the operating system's native authentication dialog (system password, PIN, fingerprint, or face unlock) as an **opt-in** configuration, instead of typing their master password every time.

Previously, biometric unlock had several gaps across platforms:
- Linux only invoked `fprintd-verify`, making it unavailable on machines without fingerprint hardware and never showing a Polkit system-password prompt.
- macOS had an `LAContext` channel stub in `AppDelegate.swift` that was not wired into `FrbFreshWardenBridge`.
- Android and iOS only allowed pure biometrics (no lock-screen credential fallback) and did not have a host-verified unlock path in `fw-frb` / `FrbFreshWardenBridge`.
- `LockScreen` only displayed a manual button and could not optionally auto-prompt when entering the locked state.

## Goals, Non-Goals, and Anti-Goals

### Goals
- Unify opt-in biometric unlock across Linux, macOS, Windows, Android, and iOS into **OS System Authentication Unlock** (native OS dialog supporting system password/PIN and biometrics).
- Reuse `fw-core`'s existing per-account `SecretStore` wrapped-key mechanism (`set_biometric_unlock` / `unlock_with_biometrics`, disabled by default, wiped on logout).
- Provide an optional sub-toggle (`autoPromptSystemAuthOnLock`, default `false`) to automatically trigger the OS prompt once when entering the locked state (startup lock, idle auto-lock, foreground resume, or external unlock request).
- Keep manual master-password unlock immediately available and focused on `LockScreen`.

### Non-Goals
- Do not change the logged-out login flow (`LoginScreen`); system auth never triggers when logged out.
- Do not persist the master password or alter `fw-core`'s `SecretStore` envelope format / key names.
- Do not alter Android `AutofillService` or `CredentialProviderService`'s strong-biometric `CryptoObject` paths.

### Anti-Goals
- Never bypass OS verification or unlock on cancel/failure/unavailable states (strictly fail-closed).
- Never execute root commands via `pkexec` on Linux.
- Never trigger an infinite prompt loop after cancelling or dismissing the OS auth dialog.
- Never log passwords, tokens, keys, or secret blobs.

## Constraints
- License: `GPL-3.0-only`, no new Rust or Dart dependencies.
- Keep exact 7-method parity on `com.freshwarden/mobile_platform` (`biometricCapability`, `authenticateBiometrics`, `copySensitiveClipboard`, `scanQrCode`, `keystoreSet`, `keystoreGet`, `keystoreDelete`) per `packaging/scripts/validate-mobile.sh`.
- Preserve existing widget keys (`settings_biometric_toggle`, `settings_biometric_software_warning`, `biometric_unlock_button`, `biometric_software_gated_notice`, `lock_password_field`, `lock_unlock_button`).
- Keep `SafeArea` on `LockScreen` and `GlobalMaterialLocalizations.delegates`.

## Approaches Considered

- **Approach A (Selected): Unified cross-platform OS system authentication unlock.** Reuse `fw-core`'s existing `SecretStore` opt-in mechanism, upgrade Linux to Polkit `pkcheck --allow-user-interaction`, add host-verified unlock for Android/iOS/macOS, enable system credential fallback on Android (`BiometricPrompt`) and iOS/macOS (`LAContext`), add an optional auto-prompt sub-setting, and localize UI copy.
  - *Trade-off:* Consistent UX across all 5 platforms while fixing existing Linux/macOS/mobile gaps. On Linux without the packaged `com.freshwarden.unlock` policy file, fallback to `org.freedesktop.policykit.exec` prompts with the admin/user password dialog.
- **Approach B (Rejected): Desktop-only system auth.** Keep Android/iOS strictly biometric-only. Leaves mobile users without system-password fallback and diverges UX.
- **Approach C (Rejected): Separate toggles for biometric-only vs system-password auth.** Redundant because Windows Hello and Linux Polkit already combine both in one OS prompt.

## Per-Platform Design

| Platform | OS Mechanism | Implementation |
| --- | --- | --- |
| **Linux** | Polkit desktop dialog (`pkcheck --allow-user-interaction`, supports system password and configured `fprintd` fingerprint) | `fw-frb/src/platform/biometrics.rs`: probe `pkcheck` (no longer requires `fprintd-verify`). Prefer `com.freshwarden.unlock` (`auth_self`, shipped in `packaging/linux/com.freshwarden.unlock.policy` and installed by `build-deb.sh`); fall back to `org.freedesktop.policykit.exec`. Never pass `--enable-internal-agent`. Remains `BiometricAssurance::SoftwareGated` with opt-in disabled by default. |
| **macOS** | `LAContext` (`.deviceOwnerAuthentication`) | `app/macos/Runner/AppDelegate.swift`: add `capability` method and default `allowDevicePasscode` to `true` on `isAvailable` and `authenticate`. Wired via `MacOsBiometricChannel` in `FrbFreshWardenBridge`. |
| **Windows** | Windows Hello `UserConsentVerifier` | Keep existing Rust implementation (natively supports biometrics and PIN). |
| **Android** | `BiometricPrompt` (`BIOMETRIC_STRONG \| DEVICE_CREDENTIAL` on API 30+, `BIOMETRIC_WEAK \| DEVICE_CREDENTIAL` on API 26–29) | `MobilePlatformChannel.kt`: omit `setNegativeButtonText` (illegal with `DEVICE_CREDENTIAL`). Reports `hardwareBound` when strong biometrics + TEE/StrongBox are available, `softwareGated` when only device credential is available, or `unavailable`. |
| **iOS** | `LAContext` (`.deviceOwnerAuthentication`) | `app/ios/Runner/AppDelegate.swift`: probe biometrics for `hardwareBound` vs passcode fallback for `softwareGated`; evaluate `.deviceOwnerAuthentication`. |

### Rust `fw-frb` Host-Verified Unlock Contract
- Linux/Windows continue using `unlock_with_biometrics(account_id)` (OS verification inside Rust).
- Android/iOS/macOS use `unlock_with_host_verified_biometrics(account_id)` (compiled as fail-closed `PlatformUnavailable` on Linux/Windows). Inside Rust it still enforces `client.biometric_status()` is `available && enabled_by_user`; Dart `FrbFreshWardenBridge` calls it only after the native `MethodChannel` returns `true`.

## Configuration & Lock-Screen Auto-Prompt Lifecycle

- **Master toggle (`settings_biometric_toggle`):** Persisted in `SecretStore` (default off). Controls opt-in wrapped `UserKey`.
- **Sub-toggle (`settings_biometric_auto_prompt_toggle`):** Non-secret preference `autoPromptSystemAuthOnLock` stored in `settings.json` (extended to Android/iOS paths too; secrets and `biometricUnlockEnabled` remain strictly excluded from `settings.json`). Enabled only when master toggle is enabled; defaults to `false`.
- **Loop-safe auto-prompt rules:**
  - Triggers only when `authState == SessionAuthState.locked`, master toggle & sub-toggle are both enabled, capability is available, lifecycle state is `resumed`, and no prompt is already in flight.
  - Triggers at most once per lock cycle (startup lock, idle auto-lock, `paused`/`hidden` → `resumed` foreground return, or external `DesktopUnlockRequestedEvent`).
  - Manual lock (`lock(manual: true)`) suppresses the immediate auto-prompt so locking doesn't instantly re-prompt; returning from background or clicking the manual button works immediately.
  - `inactive` → `resumed` transitions (caused by dismissing a system auth sheet) do NOT re-trigger auto-prompt.

## Default Decisions Made
1. `autoPromptSystemAuthOnLock` is a separate sub-toggle defaulting to `false` (preserves existing lock-screen default UX and tests).
2. Manual Lock suppresses immediate auto-prompt; startup lock, idle auto-lock, background-to-foreground resume, and external unlock requests trigger it.
3. Linux prefers `com.freshwarden.unlock` (`auth_self`) when installed and falls back to `org.freedesktop.policykit.exec` without executing any root command.
