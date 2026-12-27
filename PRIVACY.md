# FreshWarden Browser Extension — Privacy Policy / 隐私政策

**Last updated / 最后更新:** 2026-12-27  
**Applies to / 适用范围:** FreshWarden Manifest V3 Browser Extension (`browser/`) for Chrome, Microsoft Edge, Brave, Chromium, and Firefox.  
**License / 开源协议:** GPL-3.0-only  
**Repository / 项目仓库:** https://github.com/yswtrue/freshwarden  
**Contact / 问题反馈:** https://github.com/yswtrue/freshwarden/issues

---

## English

### 1. Zero Data Collection

The FreshWarden browser extension **does not collect, store, track, sell, or transmit any personal data, browsing history, credentials, telemetry, analytics, or crash reports** to the FreshWarden maintainers or to any third party.

There are no external analytics SDKs, advertising identifiers, remote scripts, or tracking pixels anywhere in the extension.

### 2. Zero Browser Persistence & Stateless Design

The extension is strictly stateless by architecture:

- It declares **no storage permissions** (`storage`, `unlimitedStorage`, `cookies`, `history`, `bookmarks`, `downloads`, and `browsingData` are explicitly forbidden).
- It never writes vault entries, passwords, TOTP secrets, Passkey private keys, or session tokens to `localStorage`, `sessionStorage`, `indexedDB`, `caches`, `chrome.storage`, or `browser.storage`.
- It performs **no client-side cryptographic decryption** (`crypto.subtle` / `SubtleCrypto` are forbidden).
- These invariants are automatically verified in CI by `browser/test/stateless_audit.test.mjs` and `ast-grep` security rules.

### 3. Local-Only Native Messaging Architecture

All vault lookups, credential autofill, TOTP code generation, password generation, Passkey (`WebAuthn`) operations, and desktop edit requests happen strictly on the user's own device through the browser's operating-system **Native Messaging** pipe:

```text
FreshWarden Extension ──(Native Messaging: com.freshwarden.nm)──► fw native-messaging ──► fw-agent (local IPC)
```

The browser extension itself never initiates network requests to any server. Synchronization with the user's chosen Bitwarden or Vaultwarden server is performed exclusively by the separate user-installed FreshWarden desktop or mobile application.

### 4. Permissions & Host Access Disclosure

| Permission / Host Access | Purpose |
| --- | --- |
| `nativeMessaging` | Connects strictly to the local user-installed FreshWarden host (`com.freshwarden.nm`) to request credentials, TOTP codes, generated passwords, and Passkey operations on demand. |
| `activeTab` | Reads the active tab's URL to match vault items and trigger autofill when the user interacts with the extension popup or action. |
| `clipboardWrite` | Copies a username, password, generated password, or TOTP code to the clipboard only when explicitly requested by the user. |
| `contextMenus` | Adds right-click menu entries for quick autofill and password generation. |
| `privacy` | Manages browser built-in autofill/password-saving interference while using FreshWarden. |
| Content scripts (`https://*/*`, `http://localhost/*`, `http://127.0.0.1/*`) | Detects login forms for autofill (`content.js`, `document_idle`) and bridges WebAuthn / Passkey requests to the local FreshWarden agent (`webauthn_page.js`, `MAIN` world, `document_start`). Matching URLs are processed locally in memory and never transmitted externally. |

### 5. Firefox Data Collection Declaration

In accordance with Mozilla's add-on data collection framework, `browser/manifest.firefox.json` explicitly declares:

```json
"data_collection_permissions": {
  "required": ["none"]
}
```

### 6. Open Source & Transparency

FreshWarden is free, open-source software licensed under `GPL-3.0-only`. You may audit the complete extension source code, build scripts, and automated statelessness tests in the public GitHub repository.

### 7. Changes to This Policy

Any future change to this privacy policy will be committed to this file in the public repository with an updated "Last updated" date.

---

## 中文

### 1. 零数据收集

FreshWarden 浏览器扩展**不会收集、存储、追踪、出售或向开发者及任何第三方传输**任何个人数据、浏览记录、登录凭据、遥测信息、统计分析或崩溃报告。

本扩展不包含任何第三方分析 SDK、广告标识符、远程动态脚本或追踪代码。

### 2. 零浏览器持久化与无状态设计

本扩展在架构上保持严格无状态：

- **不声明任何存储类权限**（明确禁止 `storage`、`unlimitedStorage`、`cookies`、`history`、`bookmarks`、`downloads`、`browsingData`）。
- 绝不向 `localStorage`、`sessionStorage`、`indexedDB`、`caches`、`chrome.storage` 或 `browser.storage` 写入任何保险库数据、密码、TOTP 密钥、Passkey 私钥或会话令牌。
- **不在浏览器端执行加密解密操作**（禁止使用 `crypto.subtle` / `SubtleCrypto`）。
- 上述约束由 CI 中的 `browser/test/stateless_audit.test.mjs` 与 `ast-grep` 安全规则强制审计。

### 3. 仅限本机的 Native Messaging 通信

所有凭据匹配、自动填充、TOTP 验证码生成、密码生成、Passkey（WebAuthn）操作及“在桌面端编辑”请求，均仅通过操作系统本机的 **Native Messaging** 管道与用户自行安装的桌面端交互：

```text
FreshWarden 扩展 ──(Native Messaging: com.freshwarden.nm)──► fw native-messaging ──► fw-agent（本机 IPC）
```

浏览器扩展本身不向任何远程服务器发起网络请求；与用户自选的 Bitwarden / Vaultwarden 服务器同步仅由独立的 FreshWarden 桌面端或移动端应用完成。

### 4. 权限与网站访问说明

| 权限 / 主机匹配 | 用途说明 |
| --- | --- |
| `nativeMessaging` | 仅用于连接本机已安装的 FreshWarden 宿主程序（`com.freshwarden.nm`），按需获取匹配凭据、TOTP、生成密码及 Passkey 响应。 |
| `activeTab` | 在用户主动点击扩展弹窗或执行操作时读取当前标签页 URL，用于匹配对应网站的登录项并执行填充。 |
| `clipboardWrite` | 仅在用户主动点击复制时，将用户名、密码、生成密码或 TOTP 验证码写入系统剪贴板。 |
| `contextMenus` | 提供右键快捷菜单（自动填充、生成密码等）。 |
| `privacy` | 协调浏览器内置密码保存/自动填充提示，避免与 FreshWarden 冲突。 |
| 内容脚本（`https://*/*`、`http://localhost/*`、`http://127.0.0.1/*`） | 用于检测登录表单并完成自动填充（`content.js`，`document_idle`），以及拦截并转发 WebAuthn / Passkey 请求至本机桌面端（`webauthn_page.js`，`MAIN` world，`document_start`）。所有页面信息仅在本地内存中即时处理，绝不外传。 |

### 5. Firefox 数据收集声明

按照 Mozilla 扩展数据收集规范，`browser/manifest.firefox.json` 明确声明：

```json
"data_collection_permissions": {
  "required": ["none"]
}
```

### 6. 开源透明

FreshWarden 为基于 `GPL-3.0-only` 协议的开源软件，您可以在公开仓库中审计扩展源码、构建脚本与无状态审计测试。

### 7. 政策变更

本隐私政策的任何更新均会直接提交至公开仓库本文件，并同步更新顶部的“最后更新”日期。
