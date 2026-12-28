# Release Process, Verification & Update Policy

This document describes FreshWarden's SemVer release cadence, artifact verification steps, per-platform update channels, CI/release secrets, and macOS signing entitlement requirements.

## 1. Versioning & Release Cadence

FreshWarden follows **Semantic Versioning (`MAJOR.MINOR.PATCH`)**:

- **Pre-1.0 (`0.x.y`)**: Minor bumps align with milestones or breaking IPC/storage migrations; patch bumps carry fixes and security updates.
- **Pre-releases**: Annotated Git tags use `vX.Y.Z-alpha.N`, `vX.Y.Z-beta.N`, or `vX.Y.Z-rc.N`.
- **Single version source**: Keep versions synchronized before tagging:
  - `Cargo.toml` (`[workspace.package].version`)
  - `app/pubspec.yaml` (`version: X.Y.Z+BUILD`)
  - `browser/package.json`, `browser/manifest.chrome.json`, `browser/manifest.firefox.json`
  - `packaging/windows/AppxManifest.xml` (`Identity/@Version="X.Y.Z.0"`)
  - `docs/compatibility-matrix.md` (`版本兼容演进记录` table row for `vX.Y.Z`)
- **Release trigger**: Pushing a tag matching `v*` triggers `.github/workflows/release.yml`, which validates packaging, builds all platform artifacts, publishes checksums, and creates the GitHub Release.

### Pre-Release Compatibility Matrix & Test Checklist

Before pushing any release tag `vX.Y.Z`:

1. Check upstream Bitwarden / Vaultwarden releases for new encryption versions, `SealedCipherBlob` `format_version` updates, org key formats, `CipherType` additions, or sync schema changes (`python3 scripts/sync-bitwarden-sdk.py --check` and `python3 scripts/audit-bitwarden-protocols.py`).
2. Update [compatibility-matrix.md](compatibility-matrix.md): adjust the Mermaid architecture diagram if data flows changed, update matrix rows/statuses, and append a `vX.Y.Z` row in the release compatibility history table.
3. Ensure every matrix row has paired unit tests (`fw-crypto`) and integration tests (`fw-core` / `app/test`). When server protocol behavior changed, run live Docker interop tests (`cargo test -p fw-core --test interop_v1_v2 -- --ignored`).
4. Run `bash packaging/scripts/validate-packaging.sh` (also enforced automatically in CI and `.github/workflows/release.yml`) to confirm `Cargo.toml` version parity and 100% test-name traceability.

## 2. Checksum & Signature Verification

Every release publishes a consolidated `SHA256SUMS.txt` alongside per-artifact `.sha256` files.

### Linux (`.deb`, `.AppImage`)

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

Release signing with Sigstore `cosign` / detached GPG signatures is planned once release signing keys are provisioned.

### macOS (`.dmg` and `.app`, Apple Silicon `arm64`)

```bash
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
codesign --verify --deep --strict --verbose=2 /Applications/freshwarden_app.app
spctl --assess --type exec --verbose=4 /Applications/freshwarden_app.app
xcrun stapler validate FreshWarden-*-macos-arm64.dmg
```

> Release CI builds macOS for Apple Silicon (`arm64` / `aarch64-apple-darwin`) only (`FreshWarden-*-macos-arm64.dmg`). Builds produced without Developer ID secrets in CI are clearly warned as ad-hoc / unsigned and un-notarized. Do not distribute ad-hoc builds to end users.

### Windows (`.msi`, `.msix`)

```powershell
Get-FileHash .\FreshWarden-*-x64.msi -Algorithm SHA256
Get-AuthenticodeSignature .\FreshWarden-*-x64.msi
```

## 3. Update Channel Strategy per Platform

FreshWarden defines three logical channels (`stable`, `beta`, `nightly`) and intentionally avoids an unverified silent self-updater in `0.x`:

| Platform / Package | Distribution & Upgrade Mechanism | Channel Cadence |
| --- | --- | --- |
| **Linux `.deb`** | Primary full-feature Linux package (GitHub Releases initially; APT repository planned for `apt upgrade`) | `stable` / `beta` tags |
| **Linux AppImage** | Portable full-feature image (manual replacement initially; AppImageUpdate `.zsync` planned) | `stable` / `beta` tags |
| **Linux Flatpak** | Best-effort standalone GUI bundle (see [linux-flatpak-sandbox.md](linux-flatpak-sandbox.md); Flathub submission deferred) | `stable` only (best-effort) |
| **macOS `.dmg`** | Signed & notarized drag-to-Applications image (Homebrew Cask / Sparkle feed planned) | `stable` / `beta` tags |
| **Windows MSI** | WiX v4 `MajorUpgrade` in-place installer (WinGet manifest planned) | `stable` / `beta` tags |
| **Windows MSIX** | Packaged Windows 10/11 identity using `packaging/windows/AppxManifest.xml` (App Installer `.appinstaller` / Store feed planned) | `stable` tags |
| **Browser Extension** | `browser/dist/{chrome,firefox}` via Chrome Web Store, Edge Add-ons, and Firefox AMO (see [browser-store-publishing.md](browser-store-publishing.md)) | Tracks desktop `BROWSER_PROTOCOL_VERSION = 1` |

When the browser extension and desktop `fw-agent` evolve, `BROWSER_PROTOCOL_VERSION` is strictly negotiated at connection time so mismatched clients fail closed rather than silently corrupting requests.

## 4. macOS Signing, `.appex` Embedding & Entitlement Parity Notes

1. **`Runner` Release Entitlements (`app/macos/Runner/Release.entitlements`)**:
   - Currently kept non-sandboxed (`com.apple.security.app-sandbox = false`) for direct-distribution Unix-domain socket IPC to `fw-agent`.
   - When embedding a signed `AutoFillExtension.appex` inside `freshwarden_app.app/Contents/PlugIns/` for production distribution, **both** `Runner` and `AutoFillExtension` must be signed with the **same Apple Developer Team ID** and matching provisioning profiles.
   - Before shipping a signed `.appex` release, update `app/macos/Runner/Release.entitlements` to also declare:
     - `com.apple.developer.authentication-services.autofill-credential-provider = true`
     - `com.apple.security.application-groups = ["<TEAMID>.group.com.freshwarden.shared"]`
     - `keychain-access-groups = ["<TEAMID>.com.freshwarden.shared"]`
   - `packaging/macos/build-appex.sh` handles Team ID prefix expansion via `--team-id <TEAM_ID>` and `--expand-entitlements <OUT_PLIST>` because `codesign --entitlements` does not substitute `$(TeamIdentifierPrefix)` or `$(AppIdentifierPrefix)`.

2. **Passkeys Capability Flag (`ProvidesPasskeys = true`)**:
   - `app/macos/AutoFillExtension/Info.plist` enables `ProvidesPasskeys = true`, wired end-to-end to `fw_ffi_passkey_assert_client_data_hash` in `core/crates/fw-ffi` and `app/macos/AutoFillExtension/FwFfiBridge.swift`.
   - Apple's `ASPasskeyCredentialRequest` supplies `clientDataHash` (SHA-256 of `clientDataJSON`) instead of raw `challenge` / `origin`; `CredentialProviderViewController` enforces honest `LAContext` user verification and passes `uv_verified = false` for silent requests.

## 5. CI/Release Signing Secrets

All signing and notarization steps in `.github/workflows/release.yml` and `packaging/` scripts are guarded so missing secrets fall back cleanly to unsigned/ad-hoc artifacts rather than breaking tag dry-runs or forks:

| Secret | Purpose |
| --- | --- |
| `APPLE_CODESIGN_IDENTITY` | Developer ID Application identity string |
| `APPLE_TEAM_ID` | 10-character Apple Developer Team ID (passed to `build-appex.sh --team-id`) |
| `APPLE_CERTIFICATE_P12_BASE64` | Base64-encoded Developer ID `.p12` certificate |
| `APPLE_CERTIFICATE_PASSWORD` | Password for the `.p12` certificate |
| `APPLE_NOTARY_KEYCHAIN_PROFILE` | Optional pre-stored `notarytool` keychain profile (`APPLE_KEYCHAIN_PROFILE` is accepted as fallback) |
| `APPLE_ID` / `APPLE_APP_SPECIFIC_PASSWORD` | Alternative `xcrun notarytool` credentials |
| `APPLE_ASC_KEY_PATH` / `APPLE_ASC_KEY_ID` / `APPLE_ASC_ISSUER_ID` | Alternative App Store Connect API key credentials for `xcrun notarytool` |
| `WINDOWS_SIGN_CERT_BASE64` | Base64-encoded Authenticode `.pfx` certificate |
| `WINDOWS_SIGN_CERT_PASSWORD` | Password for the `.pfx` certificate |
| `APPIMAGETOOL_URL` / `APPIMAGETOOL_SHA256` (repo vars) | Optional pinned `appimagetool` release URL and required SHA-256 digest when `appimagetool` is not preinstalled |
| `APPLE_RUNNER` (repo var) | Optional GitHub-hosted macOS runner label for `build-apple` (default: `macos-15`) |
| `CACHIX_AUTH_TOKEN` | Optional Cachix write token used by `.github/workflows/nix-cache.yml` to push built Nix store paths (read-only when unset) |
| `CHROME_EXTENSION_ID` / `CHROME_CLIENT_ID` / `CHROME_CLIENT_SECRET` / `CHROME_REFRESH_TOKEN` | Optional Chrome Web Store API v1.1 OAuth2 credentials used by `publish-browser` on stable tags (skipped when unset) |
| `CHROME_PUBLISH_TARGET` (repo var) | Optional Chrome Web Store publish target (`default` or `trustedTesters`; default: `default`) |
| `EDGE_PRODUCT_ID` / `EDGE_CLIENT_ID` / `EDGE_API_KEY` | Optional Microsoft Edge Add-ons Publish API v1.1 credentials used by `publish-browser` on stable tags (skipped when unset) |
| `AMO_JWT_ISSUER` / `AMO_JWT_SECRET` | Optional Firefox AMO API v5 JWT credentials passed to `web-ext@8 sign` by `publish-browser` (skipped when unset) |
| `AMO_CHANNEL` (repo var) | Optional Firefox AMO channel (`listed` or `unlisted`; default: `listed`, passes `--approval-timeout 0`) |

### Configuring `APPIMAGETOOL_URL` and `APPIMAGETOOL_SHA256`

Set both as GitHub repository **Variables** (not Secrets) under **Settings → Secrets and variables → Actions → Variables** using a pinned versioned release (avoid `continuous`, whose SHA-256 changes on every rebuild):

- `APPIMAGETOOL_URL`: `https://github.com/AppImage/appimagetool/releases/download/1.9.1/appimagetool-x86_64.AppImage`
- `APPIMAGETOOL_SHA256`: `ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0`

Or configure them via the GitHub CLI:

```bash
gh variable set APPIMAGETOOL_URL --body "https://github.com/AppImage/appimagetool/releases/download/1.9.1/appimagetool-x86_64.AppImage"
gh variable set APPIMAGETOOL_SHA256 --body "ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0"
```

## 6. Non-Blocking Apple Builds & Manual Backfill

`.github/workflows/release.yml` uses GitHub-hosted runners only and decouples release publication from GitHub's macOS queue:

1. **`build-apple` (`macos-15` by default, override via `APPLE_RUNNER`)**: Merges macOS (`arm64` only, producing `FreshWarden-*-macos-arm64.dmg`) and iOS checks/bundling into a single job with `Swatinem/rust-cache@v2`, `actions/cache@v4` (Pub + CocoaPods), and Flutter SDK caching, plus a single unified `cargo build --release --target aarch64-apple-darwin` invocation.
2. **Non-blocking `publish-release`**: Publishes Linux, Windows, Android, and Browser artifacts immediately without waiting on `build-apple`. Release notes are generated automatically from Conventional Commits since the previous reachable tag via `scripts/generate-release-notes.py` (written to `release-notes.md` and passed as `body_path`). Preview locally before tagging with `python3 scripts/generate-release-notes.py --tag vX.Y.Z --repo yswtrue/freshwarden`.
3. **Automatic attach (`publish-apple`)**: If `build-apple` finishes successfully during the release run, `publish-apple` automatically merges its SHA-256 entries into `SHA256SUMS.txt` and uploads the Apple assets to the existing GitHub Release via `gh release upload --clobber`.
4. **Manual backfill when GitHub macOS is unavailable**: If `build-apple` times out, fails, or is skipped (`skip_apple: true`), trigger a backfill anytime:
   - **GitHub UI**: **Actions → Release → Run workflow**, set `dry_run: false` and `backfill_tag: latest-missing` (or an explicit tag such as `v0.3.1`).
   - **GitHub CLI**:
     ```bash
     gh workflow run release.yml -f dry_run=false -f backfill_tag=latest-missing
     ```
   In backfill mode, non-Apple jobs are skipped and only `build-apple` + `publish-apple` run.
