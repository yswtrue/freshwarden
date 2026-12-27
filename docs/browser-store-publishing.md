# Browser Extension Store Publishing Guide / 浏览器扩展商店发布指南

This guide covers building, reviewing, manually submitting (first release), binding Native Messaging IDs, and configuring automated CI publishing for the FreshWarden MV3 browser extension across:

- **Chrome Web Store** (Chrome, Brave, Chromium)
- **Microsoft Edge Add-ons**
- **Firefox Add-ons (AMO)** (`browser_specific_settings.gecko.id`: `freshwarden@yswtrue.github.io`)

---

## 1. Pre-Publish Checklist

### Version Parity

Keep all versions synchronized before tagging `vX.Y.Z`:

- `Cargo.toml` (`[workspace.package].version`)
- `app/pubspec.yaml` (`version: X.Y.Z+BUILD`)
- `browser/package.json`
- `browser/manifest.chrome.json`
- `browser/manifest.firefox.json`
- `packaging/windows/AppxManifest.xml` (`Identity/@Version="X.Y.Z.0"`)
- `docs/compatibility-matrix.md` (`vX.Y.Z` row)

### Local Build, Test & ZIP Packaging

Build and test from `browser/` (requires `Node.js >= 24`, zero npm dependencies):

```bash
cd browser
node scripts/build.mjs
node --test
```

Package from **inside** each `dist/<target>` directory so `manifest.json` sits at the archive root:

```bash
VERSION="$(node -p "require('./browser/package.json').version")"
mkdir -p dist/browser
(cd browser/dist/chrome && zip -r "../../dist/browser/freshwarden-browser-chrome-${VERSION}.zip" .)
(cd browser/dist/firefox && zip -r "../../dist/browser/freshwarden-browser-firefox-${VERSION}.zip" .)
```

Validate ZIP root layout before uploading:

```bash
python3 scripts/publish-browser-extension.py chrome --zip "dist/browser/freshwarden-browser-chrome-${VERSION}.zip" --dry-run
```

### Store Assets Checklist

| Asset | Requirement | Location / Value |
| --- | --- | --- |
| Icon (128×128 PNG) | Required by all 3 stores | `browser/src/icons/icon-128.png` |
| Additional icons | 16 / 32 / 48 PNG | `browser/src/icons/icon-{16,32,48}.png` |
| Store screenshots | At least 1 (`1280×800` or `640×400`) showing popup / autofill | Capture manually before first submission |
| Privacy Policy URL | Required by Chrome Web Store, Edge, and recommended for AMO | `https://github.com/yswtrue/freshwarden/blob/main/PRIVACY.md` |
| Homepage / Support URL | Public repo & issue tracker | `https://github.com/yswtrue/freshwarden` / `https://github.com/yswtrue/freshwarden/issues` |

---

## 2. Store Listing Copy (English & 中文)

### English

- **Name:** `FreshWarden`
- **Category:** Productivity
- **Short Summary (≤132 chars):**  
  `Stateless MV3 companion extension for FreshWarden desktop vault. Zero browser storage, autofill, TOTP, and Passkey support.`
- **Detailed Description:**
  > FreshWarden is a free, open-source (`GPL-3.0-only`), Bitwarden- and Vaultwarden-compatible password manager built with a Rust core and Flutter UI.
  >
  > This browser extension is a **strictly stateless Manifest V3 companion** for the FreshWarden desktop application (`fw-agent` / `fw native-messaging`):
  > - **Zero browser persistence:** Declares zero storage permissions (`storage`, `cookies`, `history`, etc. are forbidden) and stores no credentials, keys, or vault items inside the browser.
  > - **Zero client-side decryption:** All cryptographic operations remain inside the local desktop `fw-agent` process.
  > - **Autofill & TOTP:** Match logins by URL, fill credentials on demand, copy TOTP codes, and generate strong passwords.
  > - **Passkey (WebAuthn) bridge:** Routes WebAuthn create/assert requests to your local FreshWarden vault with user verification.
  > - **Desktop handoff:** Opens draft edits and unlock prompts directly in the FreshWarden desktop client.
  >
  > **Prerequisite:** Install the FreshWarden desktop application from https://github.com/yswtrue/freshwarden/releases and register the Native Messaging host (`fw native-messaging install-manifest`).

### 中文

- **名称：** `FreshWarden`
- **分类：** 效率工具（Productivity）
- **一句话简介（≤132 字符）：**  
  `FreshWarden 桌面端密码库的无状态 MV3 伴侣扩展：浏览器零存储、按需自动填充、TOTP 与 Passkey 桥接。`
- **详细介绍：**
  > FreshWarden 是一款基于 `GPL-3.0-only` 协议开源、兼容 Bitwarden / Vaultwarden 的跨平台密码管理器（Rust 核心 + Flutter 界面）。
  >
  > 本浏览器扩展是 FreshWarden 桌面端的**严格无状态 Manifest V3 伴侣扩展**，通过本机 `fw native-messaging` 管道连接 `fw-agent`：
  > - **浏览器零持久化：** 不声明任何存储权限（禁止 `storage`、`cookies`、`history` 等），不在浏览器内保存任何凭据、密钥或保险库数据。
  > - **浏览器零解密：** 所有加解密与密钥托管均仅在本地桌面端 `fw-agent` 进程内完成。
  > - **自动填充与 TOTP：** 根据当前页面 URL 匹配登录项，按需填充账号密码、复制 TOTP 验证码并生成强密码。
  > - **Passkey（WebAuthn）桥接：** 将网页 Passkey 创建/认证请求转发至本地 FreshWarden 桌面端进行用户验证。
  > - **桌面端联动：** 支持直接唤起桌面端解锁及在桌面端编辑条目。
  >
  > **使用前提：** 请先从 https://github.com/yswtrue/freshwarden/releases 安装 FreshWarden 桌面客户端，并执行 `fw native-messaging install-manifest` 注册本机宿主清单。

---

## 3. Permission Justifications & Reviewer Notes

### Permission Justifications (Ready to Paste — English)

- **`nativeMessaging`:** Required to communicate strictly with the user-installed local FreshWarden desktop host (`com.freshwarden.nm`, implemented by `fw native-messaging` in the open-source desktop app) for credential lookup, TOTP generation, password generation, Passkey operations, and desktop edit handoff.
- **`activeTab`:** Required to read the active tab URL when the user opens the extension popup or invokes autofill, so matching vault entries can be retrieved from the local desktop agent.
- **`clipboardWrite`:** Required solely to copy a username, password, generated password, or TOTP code to the system clipboard when the user explicitly clicks a copy button.
- **`contextMenus`:** Required to provide right-click menu shortcuts for autofilling credentials and generating passwords.
- **`privacy`:** Required to coordinate browser built-in autofill/password-save prompts so they do not conflict with FreshWarden.
- **Content scripts (`https://*/*`, `http://localhost/*`, `http://127.0.0.1/*`):**
  - `content.js` (`document_idle`): Detects login forms on HTTPS and localhost pages for user-triggered autofill and save prompts.
  - `webauthn_page.js` (`MAIN` world, `document_start`): Bridges `navigator.credentials` WebAuthn/Passkey calls to the content script so Passkeys stored in the local FreshWarden vault can be created and asserted. All data stays strictly in memory and local IPC; nothing is transmitted to external servers.

### Reviewer Testing Notes (Ready to Paste — English)

> FreshWarden is a free, open-source (`GPL-3.0-only`) desktop companion extension: https://github.com/yswtrue/freshwarden.  
> It is completely stateless (zero storage permissions, zero analytics, zero remote network requests).
>
> **How to test:**
> 1. Install the FreshWarden desktop release (or build `fw` / `fw-agent` from source) from https://github.com/yswtrue/freshwarden/releases.
> 2. Register the Native Messaging host for the browser being reviewed:
>    - Chromium/Chrome/Edge: `fw native-messaging install-manifest --browser chrome --extension-id <EXTENSION_ID>`
>    - Firefox: `fw native-messaging install-manifest --browser firefox --extension-id freshwarden@yswtrue.github.io`
> 3. Launch/unlock FreshWarden desktop with a test Bitwarden/Vaultwarden vault (or local offline test vault).
> 4. Open the FreshWarden extension popup on any `https://` or `http://localhost` login page to verify connection status, URL matching, autofill, password generation, and TOTP copy.
>
> Without the desktop companion installed, the popup intentionally displays a clear disconnected/unavailable message and performs no fallback storage or network activity.

### AMO Source-Code Verification Notes (Firefox)

Although `browser/package.json` has **zero runtime and zero dev dependencies**, `browser/scripts/build.mjs` strips `export` statements and wraps `content.mjs` / `webauthn_page.mjs` in an IIFE so they run as classic MV3 content scripts. If AMO requests the original source archive:

- Upload a ZIP of the `browser/` directory (excluding `browser/dist/`).
- Environment: `Node.js >= 24` (no `npm install` needed).
- Build command: `cd browser && node scripts/build.mjs`
- Outputs: `browser/dist/firefox/` (matches the submitted XPI/ZIP byte-for-byte).

---

## 4. Store-by-Store First-Time Submission Steps

> **Important:** Chrome Web Store and Firefox AMO (`listed` channel) both require the **very first version** to be created manually in the developer dashboard. Subsequent updates are automated via CI.

### A. Chrome Web Store (Chrome / Brave / Chromium)

1. Register at the [Chrome Web Store Developer Console](https://chrome.google.com/webstore/devconsole) (one-time \$5 fee).
2. Click **New Item** and upload `freshwarden-browser-chrome-<version>.zip`.
3. Fill in the Store Listing copy, Privacy Policy URL (`https://github.com/yswtrue/freshwarden/blob/main/PRIVACY.md`), screenshots, and permission justifications above.
4. Under **Privacy practices**, certify zero data collection and paste the single-purpose description (`Connects to the local FreshWarden desktop password manager via Native Messaging for stateless autofill, TOTP, password generation, and Passkeys.`).
5. Submit for review and record the **32-character Extension ID** assigned by Google.
6. To enable CI updates, open [Google Cloud Console](https://console.cloud.google.com/), enable **Chrome Web Store API**, create an OAuth2 client with scope `https://www.googleapis.com/auth/chromewebstore`, obtain a refresh token, and configure the GitHub Secrets listed in Section 6.

### B. Microsoft Edge Add-ons

1. Register at [Microsoft Partner Center — Edge](https://partner.microsoft.com/dashboard/microsoftedge) (free).
2. Create a new extension and upload the **same** `freshwarden-browser-chrome-<version>.zip`.
3. Fill in store listing copy, Privacy Policy URL, screenshots, and reviewer notes, then submit.
4. Record both:
   - **Edge 32-character Extension ID** (distinct from Chrome Web Store's ID).
   - **Product ID** (GUID from the extension overview page, used for API uploads).
5. Under **Partner Center → Publish API (v1.1)**, generate a `Client ID` and `API Key` and configure the GitHub Secrets listed in Section 6.

### C. Firefox Add-ons (AMO)

1. Sign in at [Mozilla Add-on Developer Hub](https://addons.mozilla.org/developers/) (free).
2. Confirm `browser/manifest.firefox.json` uses:
   - `browser_specific_settings.gecko.id`: `"freshwarden@yswtrue.github.io"`
   - `browser_specific_settings.gecko.strict_min_version`: `"142.0"` (satisfies both Firefox Desktop 140+ and Firefox for Android 142+ `data_collection_permissions` linter checks; when choosing compatible platforms in AMO, select **Firefox (Desktop)** only because `nativeMessaging` is desktop-only).
   - `browser_specific_settings.gecko.data_collection_permissions.required`: `["none"]`
3. Choose the distribution channel:
   - **`listed` (recommended):** Publicly listed on addons.mozilla.org (submit first version manually).
   - **`unlisted`:** Self-distributed signed `.xpi` returned by AMO (can be attached to GitHub Releases; automated from the start via `web-ext sign`).
4. Upload `freshwarden-browser-firefox-<version>.zip`, attach source ZIP if requested (Section 3), and submit.
5. Under **Manage API Credentials**, generate a **JWT issuer** (`user:...`) and **JWT secret** (shown only once) and store them in GitHub Secrets.

---

## 5. Post-Publish Native Messaging Binding

Official store identifiers assigned to FreshWarden:

| Store | Identifiers |
| --- | --- |
| **Chrome Web Store** | Extension ID: `mklhjhmjolnhbfimjnnicbgejncfgjjk` |
| **Microsoft Edge Add-ons** | Extension ID (CRX ID): `hcjnikmmbnbbaocapgdkcclhmboccelp` · Product ID: `9c965a41-96b0-4905-b4c7-af447d7e2d65` · Store ID: `0RDCKGMDJJ4M` |
| **Firefox AMO** | Gecko ID: `freshwarden@yswtrue.github.io` |

After installation from a store, users bind the official Extension ID to the local FreshWarden host (`com.freshwarden.nm`):

```bash
# Chrome / Brave / Chromium (Chrome Web Store)
fw native-messaging install-manifest --browser chrome --extension-id mklhjhmjolnhbfimjnnicbgejncfgjjk

# Microsoft Edge (Edge Add-ons)
fw native-messaging install-manifest --browser edge --extension-id hcjnikmmbnbbaocapgdkcclhmboccelp

# Firefox (AMO)
fw native-messaging install-manifest --browser firefox --extension-id freshwarden@yswtrue.github.io
```

Consider documenting these permanent store IDs in `README.md` and exposing them as convenience defaults in `fw-cli`.

---

## 6. Automated CI Publishing Setup

`.github/workflows/release.yml` includes a non-blocking `publish-browser` job that runs on **stable release tags** (`vX.Y.Z`, excluding pre-release tags containing `-`) after `publish-release` and `build-browser` succeed. It invokes:

- `scripts/publish-browser-extension.py chrome` (Chrome Web Store API v1.1 + OAuth2)
- `scripts/publish-browser-extension.py edge` (Microsoft Edge Publish API v1.1)
- `npx --yes web-ext@8 sign` (Firefox AMO API v5)

Each store is **independently secret-guarded**: if a store's secrets are not configured, that step prints `SKIP: ...` and exits `0` without failing the release.

### GitHub Secrets & Variables

Set under **Settings → Secrets and variables → Actions**:

| Name | Type | Store | Description |
| --- | --- | --- | --- |
| `CHROME_EXTENSION_ID` | Secret | Chrome Web Store | 32-character Extension ID from Developer Console |
| `CHROME_CLIENT_ID` | Secret | Chrome Web Store | Google Cloud OAuth2 Client ID |
| `CHROME_CLIENT_SECRET` | Secret | Chrome Web Store | Google Cloud OAuth2 Client Secret |
| `CHROME_REFRESH_TOKEN` | Secret | Chrome Web Store | OAuth2 refresh token with `chromewebstore` scope |
| `CHROME_PUBLISH_TARGET` | Variable | Chrome Web Store | Optional: `default` (default) or `trustedTesters` |
| `EDGE_PRODUCT_ID` | Secret | Edge Add-ons | Product ID GUID from Partner Center |
| `EDGE_CLIENT_ID` | Secret | Edge Add-ons | Partner Center Publish API v1.1 `Client ID` |
| `EDGE_API_KEY` | Secret | Edge Add-ons | Partner Center Publish API v1.1 `API Key` |
| `AMO_JWT_ISSUER` | Secret | Firefox AMO | AMO API JWT issuer (`user:...`) |
| `AMO_JWT_SECRET` | Secret | Firefox AMO | AMO API JWT secret (64-char hex) |
| `AMO_CHANNEL` | Variable | Firefox AMO | Optional: `listed` (default, passes `--approval-timeout 0`) or `unlisted` |

### Local Dry-Run Verification

```bash
# Test Chrome & Edge CLI validation (no network calls with --dry-run)
python3 scripts/publish-browser-extension.py chrome --zip dist/browser/freshwarden-browser-chrome-0.4.0.zip --dry-run
python3 scripts/publish-browser-extension.py edge --zip dist/browser/freshwarden-browser-chrome-0.4.0.zip --dry-run

# Run unit tests for publisher script
python3 -m unittest scripts/test_publish_browser_extension.py
```
