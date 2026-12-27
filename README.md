<p align="center">
  <img src="./app/assets/icons/app_icon_256.png" width="96" alt="FreshWarden Icon" />
</p>

<h1 align="center">FreshWarden</h1>

<p align="center">
  A pure open-source (<code>GPL-3.0-only</code>) cross-platform <strong>Bitwarden / Vaultwarden</strong> password manager.<br />
  Unified Rust security core + native Flutter UI, supporting both official Bitwarden v2 encryption and self-hosted Vaultwarden v1.
</p>

<p align="center">
  <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="#screenshots">Screenshots</a> ·
  <a href="#key-features">Key Features</a> ·
  <a href="#platform-support">Platform Support</a> ·
  <a href="./docs/compatibility-matrix.md">Compatibility Matrix</a> ·
  <a href="#security--privacy">Security &amp; Privacy</a> ·
  <a href="./PRIVACY.md">Privacy Policy</a> ·
  <a href="./docs/DEVELOPMENT.md">Development Guide</a>
</p>

---

## Screenshots

### Desktop Main View (Dark 3-Pane Layout)
Navigation sidebar, item list, and detail inspector side by side, featuring `v1` / `v2` encryption badges, signature verification indicators, live TOTP countdowns, and Passkeys.

![FreshWarden desktop dark 3-pane main view](./docs/screenshots/desktop-vault-dark.png)

### Light Theme & Password Generator
Built-in random password, passphrase, and username generator with customizable length, character sets, and ambiguous-character avoidance.

![FreshWarden light theme and password generator](./docs/screenshots/desktop-generator-light.png)

### Sign In (Official Cloud & Self-Hosted)
Quickly switch between US / EU official clouds or self-hosted Vaultwarden servers, with custom CA certificate, master password, and API key sign-in support.

![FreshWarden sign-in screen](./docs/screenshots/desktop-login.png)

### Settings & Mobile View

| Desktop Settings | Mobile Vault |
| :---: | :---: |
| ![FreshWarden settings](./docs/screenshots/desktop-settings.png) | ![FreshWarden mobile view](./docs/screenshots/mobile-vault.png) |

---

## Key Features

### Full Bitwarden v1 / v2 & Self-Hosted Vaultwarden Compatibility
- Supports both **official Bitwarden (including v2 encryption)** and **self-hosted Vaultwarden**, strictly preserving per-cipher keys and unknown JSON fields without silent downgrade.
- Supports **custom CA certificates (PEM)**, master password sign-in, and **API Key** sign-in.
- Supports two-step login (2FA): **TOTP authenticator**, **Email OTP**, **Duo**, **YubiKey OTP**, and new-device email verification (WebAuthn / FIDO2 interactive login prompts are not yet supported).

### Complete Vault Management
- Full support for all 8 cipher types: **Login**, **Secure Note**, **Card**, **Identity**, **SSH Key**, **Bank Account**, **Driver's License**, and **Passport** (compatible with both Legacy and `SealedCipherBlob` formats), plus custom fields, URI match rules, and Passkey inspection.
- Built-in **live TOTP codes** with countdown ring and QR code import (`otpauth://`).
- Built-in **password, passphrase, and username generator**.
- Supports **Folders**, **Organizations & Collections** (read-only collections fail closed on writes), **search (`Ctrl+K`)**, **Favorites**, **Trash**, and **encrypted attachments** upload/download.

### Offline Read-Only Mode & Automatic Reconnect
- Previously synced accounts can still unlock offline to browse items, view TOTP codes, and access cached attachments; writes are blocked offline to prevent conflicts.
- Automatically attempts to resume online sync when unlocked with network connectivity and gracefully falls back to offline read-only mode when unreachable.

### Deep Desktop Integration
- **System tray residency** and **global Quick Access hotkey**; closing the main window can hide to tray, while quitting completely locks the vault and shuts down the background daemon.
- **Optional biometric unlock** backed by the OS keychain / biometric authenticator.
- **Built-in SSH Agent** with interactive per-use approval dialogs.
- **Auto-Type** for rapid username/password entry.

### Browser Extension Integration
- Supports **Chromium, Google Chrome, Brave, Microsoft Edge, and Firefox**.
- Communicates exclusively over local **Native Messaging** and **never persists passwords, keys, or vault items in browser storage**.
- Open **Settings → Browser Extension (Native Messaging)** in the desktop app, enter the Extension ID, and install the host manifest in one click.
- Official store Extension IDs:
  - **Chrome Web Store:** `mklhjhmjolnhbfimjnnicbgejncfgjjk`
  - **Microsoft Edge Add-ons:** `hcjnikmmbnbbaocapgdkcclhmboccelp`
  - **Firefox Add-ons (AMO):** `freshwarden@yswtrue.github.io`
- See [Privacy Policy (PRIVACY.md)](./PRIVACY.md) and the [Browser Extension Store Publishing Guide](./docs/browser-store-publishing.md).

### Native Mobile Experience
- **Android**: Secrets stay native inside **Android Keystore** (never crossing the Dart isolate), with system **AutofillService**, **CredentialProviderService** (Passkeys), and camera QR scanning.
- **iOS**: Adaptive UI and architecture are ready; native Swift Keystore binding still needs to be wired on macOS / Xcode.

### Account Ownership & Everyday Polish
- Supports **vault export** (plaintext JSON / CSV / password-protected encrypted JSON), **master password change**, and **secure account deletion** (all require master password verification and are blocked over the browser bridge).
- **Auto-lock**, **clipboard auto-clear**, and **always require unlock on restart**.
- Full **English / 简体中文** localization and **Light / Dark / System** themes.
- Built-in **Logs & Debug Mode** toggle to inspect, copy, or clear sanitized diagnostic logs without exposing secrets.

---

## Platform Support

| Platform | Status | Capabilities |
| --- | --- | --- |
| **Linux** | Available | 3-pane desktop UI, tray, global hotkey, Secret Service, Auto-Type, SSH Agent, browser bridge |
| **macOS** | Build-ready | Desktop UI, Keychain, tray/hotkey, bundled `fw-agent` & `fw` |
| **Windows** | Build-ready | Desktop UI, Credential Manager, tray/hotkey, bundled `fw-agent` & `fw` |
| **Android** | Available | Mobile UI, Keystore native storage, AutofillService, CredentialProviderService, QR scan |
| **iOS** | Hardware pending | Mobile UI & architecture ready; Swift Keystore wiring pending on macOS / Xcode |
| **Browser Extension** | Available | Local Native Messaging bridge, zero browser persistence |

> For Linux Flatpak packaging, see [Linux Flatpak Sandbox Guide](./docs/linux-flatpak-sandbox.md) for cross-sandbox browser registration.
>
> NixOS users can install directly via Flake with Cachix binary caching; see [NixOS Flake & Cachix Cache](./docs/nixos-flake-and-cache.md).

---

## Security & Privacy

- **Pure open source**: Strictly licensed under `GPL-3.0-only`, fully auditable.
- **Zero telemetry & no third-party relay**: Connects directly to your chosen Bitwarden / Vaultwarden server.
- **Zero browser persistence**: Vault items and unlock state are never written to `localStorage`, `chrome.storage`, or `browser.storage`.
- **No secret logging**: Even with Debug Mode enabled, passwords, tokens, request bodies, and query parameters are never logged.
- **Fail-closed guards**: Read-only collections reject writes, invalid signatures block overwrites, and offline mode prevents mutations.
- See [PRIVACY.md](./PRIVACY.md) for the complete browser extension permission disclosure and zero-data-collection policy.

---

## Quick Start

1. Launch FreshWarden and pick **US / EU official cloud**, or switch to **Self-Hosted** and enter your server URL (for example `https://vault.example.com`).
2. Sign in with your email and master password (or API Key). Complete 2FA (TOTP / Email / Duo / YubiKey) if enabled.
3. To connect the browser extension, open **Settings → Browser Extension (Native Messaging)**, select your browser, enter its Extension ID, click install, and reload the extension.

---

## Development & Documentation

Build instructions, toolchain setup (Rust / Flutter / mise / devenv / Android NDK), dual-Docker interop tests, and troubleshooting live in:

- **[Development Guide (docs/DEVELOPMENT.md)](./docs/DEVELOPMENT.md)**
- [Bitwarden / Vaultwarden Compatibility Matrix](./docs/compatibility-matrix.md)
- [Browser Extension Store Publishing Guide](./docs/browser-store-publishing.md)
- [Privacy Policy (PRIVACY.md)](./PRIVACY.md)
- [Architecture Design Spec](./docs/superpowers/specs/2026-12-24-freshwarden-architecture-design.md)
- [Vaultwarden / Bitwarden Interop Verification](./docs/testing/m1-interop-verification.md)
- [Mobile Architecture & Signing](./docs/mobile-architecture-and-signing.md)
- [Release & Update Policy](./docs/release-and-updates.md)
- [Linux Flatpak Sandbox Guide](./docs/linux-flatpak-sandbox.md)

## License

This project is licensed under [GPL-3.0-only](./Cargo.toml).
