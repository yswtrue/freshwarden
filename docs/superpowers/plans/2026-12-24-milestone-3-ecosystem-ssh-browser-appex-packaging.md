# Milestone 3: 桌面生态闭环与系统级集成 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Complete FreshWarden's desktop ecosystem with a stateless Manifest V3 browser extension (Chrome/Edge/Firefox) + Passkey UV & desktop-edit linkage, an `fw-agent` built-in SSH Agent server with Flutter per-use approval dialogs, the `fw-ffi` C ABI static library + macOS Swift `.appex` AutoFill/Passkey extension, and cross-platform packaging (`.deb`, AppImage, Flatpak best-effort + manual sandbox docs, `.dmg`, MSI/MSIX) with M3 CI/Release workflows.

**Architecture:** `fw-agent` remains the sole desktop owner of unlocked keys, serving `browser/` strictly through `RestrictedNativeMessaging` + `fw native-messaging` and serving `ssh`/`git` through its built-in SSH Agent with interactive `PrimaryUser` approval. macOS `.appex` links `fw-ffi` (`staticlib`) over a read-only WAL SQLite mirror and Keychain Access Group wrapped `UserKey` (zero Argon2id or SQLite writes inside `.appex`).

**Tech Stack:** Rust (`fw-core`, `fw-agent`, `fw-cli`, `fw-frb`, `fw-storage`, new `fw-ffi`, RustCrypto `ssh-key` 0.6), Flutter 3.50.4 (`material_ui: ^1.14.0`, `flutter_riverpod: ^3.5.0`, FRB v2), zero-dependency ES2022 Manifest V3 (`browser/`, Node 24 `node --test`), Swift (`AuthenticationServices` / `LocalAuthentication` `.appex`), Linux `.deb` / AppImage / Flatpak, macOS `.dmg`, Windows WiX v4 MSI / MSIX.

**Spec:** [2026-12-24-freshwarden-architecture-design.md](file:///home/yswtrue/Codes/freshwarden/docs/superpowers/specs/2026-12-24-freshwarden-architecture-design.md)

## Global Constraints

- License is strictly `GPL-3.0-only`; every new Rust dependency must pass `mise exec -- cargo deny check licenses` and `core/crates/fw-crypto/tests/workspace_boundary.rs`.
- `bitwarden/sdk-internal` stays isolated strictly inside `fw-crypto`; `fw-ffi` may depend only on `fw-core`, `fw-storage`, and `fw-crypto` (never `bitwarden-*`, `fw-agent`, `fw-cli`, or `fw-frb`).
- `browser/` is strictly stateless: zero vault/plaintext persistence (`chrome.storage`, `localStorage`, `indexedDB`), zero cryptographic decryption logic, independent `BROWSER_PROTOCOL_VERSION = 1`.
- `RestrictedNativeMessaging` remains default-deny; `RespondSshApproval`, `RespondPasskeyUv`, `SshAgentStatus`, and vault-mutating operations remain forbidden on `RestrictedNativeMessaging`.
- WebAuthn Passkey: locked vault returns `LOCKED` immediately without stealing browser focus; `userVerification: "required"` requires genuine user verification (never fakes `UV=1`).
- SSH Agent defaults to per-use interactive approval (`grace_seconds = 0`) and fails closed (`SSH_AGENT_FAILURE`) on lock, denial, disconnect, or timeout; Windows probes `\\.\pipe\openssh-ssh-agent` and falls back to `\\.\pipe\freshwarden-ssh-agent-<SID>` when occupied.
- Linux native `.deb` / AppImage are full-featured primary packages; Flatpak is best-effort standalone GUI with manual sandbox override documentation (`docs/linux-flatpak-sandbox.md`).
- No plaintext secrets or private keys written to disk, logs, `Debug` output, or `SettingsStorage`.
- Follow repo conventions established in M2: Flutter uses `package:material_ui/material_ui.dart` and `NotifierProvider`; macOS entitlements keep `com.apple.security.app-sandbox = false` for the main desktop app communicating over Unix-socket IPC with `fw-agent`.

## Review Focus

1. **Passkey UV bypass or locked focus-stealing** — `PasskeyCreate`/`PasskeyAssert` with `userVerification: "required"` must block on explicit desktop approval (never forge `UV=1`), and when locked must return `LOCKED` immediately without stealing focus. Pinned by Task 1 (`test_passkey_uv_required_blocks_without_approval_and_locked_returns_immediately`) and Task 2 (`test_webauthn_locked_no_focus_steal_and_uv_required`).
2. **Browser extension state/secret leakage or protocol version drift** — extension code must never touch persistent storage APIs or crypto decryption, and must surface clear UI compatibility guidance on `BROWSER_VERSION_MISMATCH`. Pinned by Task 2 (`test_extension_is_strictly_stateless_and_handles_version_mismatch`).
3. **SSH Agent signing after vault lock / approval timeout / Windows pipe conflict** — locking the vault must immediately deny pending requests and clear grace approvals; timeout/denial/disconnect must return `SSH_AGENT_FAILURE`; Windows pipe collision must fall back cleanly without failing startup. Pinned by Task 3 (`test_ssh_agent_fails_closed_on_lock_denial_timeout_and_pipe_fallback`).
4. **`fw-ffi` C ABI panic/UB or accidental write to WAL SQLite from `.appex`** — every `extern "C"` entrypoint must catch panics, reject null pointers safely, zeroize freed secret strings, and open SQLite strictly read-only (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`). Pinned by Task 5 (`test_ffi_readonly_wal_concurrent_read_and_null_safety`).
5. **Broken packaging scripts, invalid manifests, or undocumented Flatpak host bridge** — shell scripts, desktop files, plists, XML manifests, Flatpak YAML, and docs links must be syntactically valid and consistent. Pinned by Task 7 (`packaging/scripts/validate-packaging.sh`).

## Parallel Execution Waves

| Wave | Track A | Track B | File Overlap |
| --- | --- | --- | --- |
| **Wave 1** | Task 1: Passkey UV + NM host/installer (`core/crates/fw-{core,agent,cli}`) | Task 2: Stateless MV3 extension (`browser/`) | None |
| **Wave 2** | Task 3: `fw-agent` SSH Agent + `fw ssh-agent` CLI (`core/crates/fw-{agent,cli}`) | Task 5: Read-only WAL + `fw-ffi` C ABI (`core/crates/fw-{storage,core/readonly_unlock,ffi}`) | None (except `workspace_boundary.rs` in Task 5 only) |
| **Wave 3** | Task 4: `fw-frb` + Flutter SSH/Passkey UV UI + M2 polish (`core/crates/fw-frb`, `app/lib/**`, `app/test/**`) | Task 6: macOS Swift `.appex` + `LAContext` (`app/macos/AutoFillExtension/`, `app/macos/Runner/AppDelegate.swift`, `packaging/macos/build-appex.sh`) | None |
| **Wave 4** | Task 7: Packaging, Flatpak docs, update policy & M3 CI/Release (`packaging/`, `docs/`, `.github/workflows/`) | — | Sequential gate |

> **Note:** In Wave 2, Task 3 touches `fw-agent`/`fw-cli` while Task 5 touches `fw-storage`, new `core/crates/fw-core/src/readonly_unlock.rs` (plus one `pub mod` line in `fw-core/src/lib.rs`), new `core/crates/fw-ffi`, and `fw-crypto/tests/workspace_boundary.rs` — zero conflicting files.

---

### Task 1: Passkey UV Verification, `fw-agent` Approval Broker & `fw-cli` Native Messaging Host / Manifest Installer

**Files:**
- Modify: `core/crates/fw-core/src/passkey.rs`
- Modify: `core/crates/fw-agent/src/{protocol.rs,nm_scope.rs,server.rs}`
- Modify: `core/crates/fw-cli/src/{native_messaging.rs,commands.rs,lib.rs}`
- Create: `core/crates/fw-cli/src/nm_manifest.rs`
- Test: `core/crates/fw-agent/tests/passkey_uv_and_nm_tests.rs`, `core/crates/fw-cli/tests/cli_e2e_tests.rs`

**Interfaces:**
- Consumes: existing `fw_core::{PasskeyCreateRequest, PasskeyAssertionRequest, create_passkey, sign_assertion}`, `fw_agent::{AgentRequest, AgentResponse, AgentEvent, EndpointKind}`, `fw_cli::native_messaging::run_stdio_bridge`.
- Produces:
  - `PasskeyCreateRequest.uv_verified: bool` and `PasskeyAssertionRequest.uv_verified: bool` (defaults `false` via `#[serde(default)]` where deserialized; dynamic flags `FLAGS_UP = 0x01`, `FLAGS_UV = 0x04`, `FLAGS_AT = 0x40` so `UV` bit is set **only** when `uv_verified == true`).
  - `AgentRequest::RequestDesktopUnlock { reason: String }` (allowed on `RestrictedNativeMessaging`).
  - `AgentRequest::RespondPasskeyUv { request_id: String, approved: bool, uv_verified: bool }` (`PrimaryUser` only).
  - `AgentEvent::PasskeyUvRequested { request_id: String, rp_id: String, origin: String, action: String }` and `AgentEvent::DesktopUnlockRequested { reason: String }` (filtered OUT of `RestrictedNativeMessaging`).
  - Pending `DesktopEditRequested` bounded queue (TTL-expiring, e.g. 120s, max 16) replayed once to the first `PrimaryUser` subscriber; optional launcher hook env `FW_DESKTOP_APP_BIN` (never executed during unit tests unless explicitly set).
  - `fw native-messaging install-manifest --browser <chrome|chromium|edge|brave|firefox|all> --extension-id <ID> [--output-dir <DIR>] [--dry-run]`.
  - Auto-spawn `fw-agent` in `fw native-messaging` when the default NM socket is unreachable.
  - `--ca-cert <PATH>` flag on `fw login` forwarding PEM contents into `custom_ca_pem`.

- [ ] **Step 1: Write failing Passkey UV, approval broker, and NM manifest tests**
  In `core/crates/fw-agent/tests/passkey_uv_and_nm_tests.rs` and `core/crates/fw-cli/tests/cli_e2e_tests.rs`:
  - `test_passkey_uv_required_blocks_without_approval_and_locked_returns_immediately`:
    - When locked: `PasskeyCreate` / `PasskeyAssert` returns `Err { code: "LOCKED" }` within < 200ms without emitting `PasskeyUvRequested`.
    - When unlocked and `user_verification == "required"`: emits `PasskeyUvRequested` to `PrimaryUser` (NOT to NM subscriber); stays pending until `RespondPasskeyUv { approved: true, uv_verified: true }` arrives, then returns authenticator data with `FLAGS_UV` (`0x04`) set; `approved: false` returns `Err { code: "USER_CANCELLED" }`; `uv_verified: false` returns `Err { code: "UV_REQUIRED" }`.
    - `RestrictedNativeMessaging` calling `RespondPasskeyUv` receives `FORBIDDEN_SCOPE`.
  - `test_pending_desktop_edit_replayed_to_first_primary_subscriber`: sends `RequestDesktopEdit` before any primary subscriber connects, then verifies the first primary subscriber receives it once (and a second subscriber does not).
  - `test_nm_manifest_install_chrome_and_firefox_dry_run_and_write`: verifies Chrome `allowed_origins` (`chrome-extension://<id>/`) and Firefox `allowed_extensions` (`<id>`) JSON schemas in a temp dir.
  - `test_fw_login_ca_cert_flag_rejects_missing_file`: verifies `--ca-cert /nonexistent.pem` returns a clear error.

- [ ] **Step 2: Run tests to verify they fail**
  Run: `cargo test -p fw-agent --test passkey_uv_and_nm_tests && cargo test -p fw-cli --test cli_e2e_tests`
  Expected: FAIL (missing `uv_verified`, `RespondPasskeyUv`, `nm_manifest`).

- [ ] **Step 3: Implement `fw-core` UV flag, `fw-agent` approval broker & replay queue, and `fw-cli` NM auto-spawn + installer + `--ca-cert`**
  - Update `passkey.rs` to set `FLAGS_UV` strictly from `req.uv_verified`.
  - Add `PasskeyUvRequested` / `DesktopUnlockRequested` / `RespondPasskeyUv` / `RequestDesktopUnlock` to `protocol.rs`, enforce scope in `nm_scope.rs`, and wire bounded pending-approval map (`Mutex<HashMap<String, oneshot::Sender<...>>>`, 60s timeout, cleared on `Lock`) plus bounded `DesktopEditRequested` replay buffer in `server.rs`.
  - In `fw-cli/src/native_messaging.rs`, connect with auto-spawn fallback for the default NM socket (respecting explicit `--socket`).
  - Create `fw-cli/src/nm_manifest.rs` with per-OS manifest directories (Linux/macOS/Windows) and wire `install-manifest` + `fw login --ca-cert` in `commands.rs`.

- [ ] **Step 4: Run tests and clippy**
  Run: `cargo fmt --check && cargo clippy -p fw-core -p fw-agent -p fw-cli --all-targets -- -D warnings && cargo test -p fw-core -p fw-agent -p fw-cli`
  Expected: PASS (0 warnings).

- [ ] **Step 5: Commit**
  ```bash
  git add core/crates/fw-core/src/passkey.rs core/crates/fw-agent/ core/crates/fw-cli/
  git commit -m "feat(core,agent,cli): add Passkey UV approval broker, desktop-edit replay, NM installer, and --ca-cert"
  ```

---

### Task 2: Stateless Manifest V3 Browser Extension (`browser/` — Chrome / Edge / Firefox)

**Files:**
- Create: `browser/package.json`
- Create: `browser/scripts/build.mjs`
- Create: `browser/manifest.chrome.json`
- Create: `browser/manifest.firefox.json`
- Create: `browser/src/{protocol.mjs,background.mjs,content.mjs,webauthn_page.mjs,popup.html,popup.css,popup.mjs}`
- Test: `browser/test/{protocol.test.mjs,stateless_audit.test.mjs,webauthn_and_autofill.test.mjs}`

**Interfaces:**
- Consumes: `fw native-messaging` stdio envelope (`{ version: 1, request_id, request }`) and `BROWSER_PROTOCOL_VERSION = 1`.
- Produces:
  - Built bundles `browser/dist/chrome/` (MV3 `service_worker`, Edge/Brave compatible) and `browser/dist/firefox/` (MV3 `background.scripts` + `browser_specific_settings.gecko.id`).
  - `protocol.mjs`: `BROWSER_PROTOCOL_VERSION = 1`, `buildRequest(requestId, request)`, `parseResponse(msg)`, `classifyError(err)` (explicitly mapping `BROWSER_VERSION_MISMATCH`, `AGENT_VERSION_MISMATCH`, `LOCKED`, `FORBIDDEN_SCOPE`, `UV_REQUIRED`, `USER_CANCELLED`).
  - `content.mjs` / `webauthn_page.mjs`: login autofill, TOTP copy helper, save/update/`"在桌面端编辑"` prompt bar (sending `RequestDesktopEdit`), and WebAuthn `navigator.credentials.{create,get}` interception forwarding `userVerification` and rendering an inline non-focus-stealing `"解锁 FreshWarden"` button when `LOCKED` is returned.
  - `popup.{html,css,mjs}`: current-tab matches, fill/copy, live TOTP copy, password generator, version-mismatch banner, unlock trigger (`RequestDesktopUnlock`).
  - Zero external npm dependencies; runs on Node 24 (`node --test`).

- [ ] **Step 1: Write failing protocol, stateless audit, and WebAuthn/autofill tests**
  - `browser/test/protocol.test.mjs`: envelope formatting, `BROWSER_VERSION_MISMATCH` & `AGENT_VERSION_MISMATCH` handling, `LOCKED` / `UV_REQUIRED` / `USER_CANCELLED` classification.
  - `browser/test/stateless_audit.test.mjs` (`test_extension_is_strictly_stateless_and_handles_version_mismatch`): scans every file in `browser/src/` and fails on any reference to `chrome.storage`, `browser.storage`, `localStorage`, `sessionStorage`, `indexedDB`, `caches.`, `crypto.subtle`, `SubtleCrypto`, or hardcoded secrets; verifies both Chrome and Firefox manifests have valid MV3 fields, `nativeMessaging` permission, and no broad vault-caching permissions.
  - `browser/test/webauthn_and_autofill.test.mjs` (`test_webauthn_locked_no_focus_steal_and_uv_required`): mocks native port and DOM hooks to verify:
    1. `LOCKED` returns immediately without calling `RequestDesktopUnlock` or `window.focus()`; user clicking `"解锁 FreshWarden"` sends `RequestDesktopUnlock`.
    2. `userVerification: "required"` is forwarded verbatim and `UV_REQUIRED` never retries silently without UV.
    3. Save/update bar emits `RequestDesktopEdit` with draft metadata only (never persisting credentials in extension storage).

- [ ] **Step 2: Run tests to verify they fail**
  Run: `cd browser && node --test`
  Expected: FAIL (missing `src/*.mjs` / manifests).

- [ ] **Step 3: Implement `browser/` sources, MV3 manifests, and zero-dependency `build.mjs`**
  Implement cleanly with ES2022 modules, injectable `runtime` / `port` adapters in `background.mjs` for Node unit testing, and `browser/scripts/build.mjs` outputting `dist/chrome/` and `dist/firefox/` (copying assets and validating manifest JSON).

- [ ] **Step 4: Build and run tests**
  Run: `cd browser && node scripts/build.mjs && node --test`
  Expected: PASS (both `dist/chrome` and `dist/firefox` produced; all Node tests pass).

- [ ] **Step 5: Commit**
  ```bash
  git add browser/
  git commit -m "feat(browser): add stateless MV3 extension for Chrome/Edge/Firefox with Passkey UV and desktop edit"
  ```

---

### Task 3: `fw-agent` Built-in SSH Agent Server (Unix Socket + Windows Named Pipe Fallback + Per-Use Approval) & `fw ssh-agent` CLI

**Files:**
- Modify: `core/crates/fw-agent/Cargo.toml`
- Create: `core/crates/fw-agent/src/{ssh_agent.rs,ssh_transport.rs}`
- Modify: `core/crates/fw-agent/src/{protocol.rs,nm_scope.rs,server.rs,main.rs,lib.rs}`
- Modify: `core/crates/fw-cli/src/{commands.rs,output.rs}`
- Test: `core/crates/fw-agent/tests/ssh_agent_tests.rs`

**Interfaces:**
- Consumes: `fw_core::SshKeyData` items in unlocked `VaultCore`, `AgentEvent::SshApprovalRequested { request_id, key_name, host }`, existing `fw_agent::transport` UID/SID helpers.
- Produces:
  - OpenSSH agent wire server supporting `SSH_AGENTC_REQUEST_IDENTITIES (11)` → `SSH_AGENT_IDENTITIES_ANSWER (12)` and `SSH_AGENTC_SIGN_REQUEST (13)` → `SSH_AGENT_SIGN_RESPONSE (14)` for Ed25519, ECDSA (P-256 / P-384), and RSA (SHA-2-256 / SHA-2-512 flags); rejects mutating ops (`ADD_IDENTITY`, `REMOVE_IDENTITY`, `LOCK`, `UNLOCK`, etc.) with `SSH_AGENT_FAILURE (5)`.
  - `AgentRequest::RespondSshApproval { request_id: String, approved: bool, grace_seconds: u64 }` and `AgentRequest::SshAgentStatus` (`PrimaryUser` only; denied on `RestrictedNativeMessaging`).
  - Default `grace_seconds = 0` (per-use approval); approval wait bounded to 60s; `Lock` immediately rejects all pending approvals and clears the in-memory grace map.
  - Unix socket at `$XDG_RUNTIME_DIR/freshwarden/ssh-agent.sock` (`0700` dir, `0600` socket, peer UID check).
  - Windows pipe probing `\\.\pipe\openssh-ssh-agent` first and automatically falling back to `\\.\pipe\freshwarden-ssh-agent-<SID>` when occupied, recording `using_fallback: bool` and `socket_path` in `SshAgentStatus`.
  - `fw-agent --ssh-socket <PATH>` / `--disable-ssh-agent` flags.
  - `fw ssh-agent status | env | list` CLI subcommands.

- [ ] **Step 1: Add RustCrypto `ssh-key` dependency and check license gate**
  Add `ssh-key = { version = "0.6", features = ["ed25519", "p256", "p384", "rsa", "std"] }` to `core/crates/fw-agent/Cargo.toml` (check `Cargo.lock` compatibility with existing `ed25519-dalek` / `p256` / `p384` / `rsa` crates and run `mise exec -- cargo deny check licenses`).

- [ ] **Step 2: Write failing SSH Agent integration test**
  In `core/crates/fw-agent/tests/ssh_agent_tests.rs`:
  - `test_ssh_agent_fails_closed_on_lock_denial_timeout_and_pipe_fallback`:
    - Vault locked → `REQUEST_IDENTITIES` returns 0 keys, `SIGN_REQUEST` returns `SSH_AGENT_FAILURE`.
    - Vault unlocked with generated Ed25519 key → `REQUEST_IDENTITIES` lists public key blob + comment.
    - `SIGN_REQUEST` emits `AgentEvent::SshApprovalRequested`; denial returns `SSH_AGENT_FAILURE`; approval with `grace_seconds = 0` signs and verifies validly and prompts again on second call; `grace_seconds = 30` allows second sign without prompt, then `Lock` clears grace cache and rejects immediately.
    - Pending approval times out / fails closed when vault locks mid-wait.
    - `RestrictedNativeMessaging` calling `RespondSshApproval` or `SshAgentStatus` receives `FORBIDDEN_SCOPE`.
    - Pipe/socket fallback helper unit test verifying occupied primary returns fallback path and `using_fallback = true`.
  - `test_ssh_agent_real_openssh_tools_ed25519` (`#[cfg(unix)]`, skips cleanly if `ssh-add`/`ssh-keygen` absent): runs `SSH_AUTH_SOCK=<sock> ssh-add -L` and `ssh-keygen -Y sign` against the live agent.

- [ ] **Step 3: Run test to verify it fails**
  Run: `cargo test -p fw-agent --test ssh_agent_tests`
  Expected: FAIL (missing `ssh_agent` module / IPC variants).

- [ ] **Step 4: Implement `ssh_agent.rs`, `ssh_transport.rs`, IPC wiring, and `fw ssh-agent` CLI**
  Keep key material strictly in `Zeroizing` buffers; never log private keys or signatures; extract optional host hint from OpenSSH session/userauth payload safely when parseable (default `"unknown"`).

- [ ] **Step 5: Run tests, clippy, and license audit**
  Run: `cargo fmt --check && cargo clippy -p fw-agent -p fw-cli --all-targets -- -D warnings && cargo test -p fw-agent -p fw-cli && mise exec -- cargo deny check licenses`
  Expected: PASS (`licenses ok`, 0 warnings).

- [ ] **Step 6: Commit**
  ```bash
  git add Cargo.lock core/crates/fw-agent/ core/crates/fw-cli/
  git commit -m "feat(agent,cli): add built-in SSH Agent with per-use approval, pipe fallback, and fw ssh-agent CLI"
  ```

---

### Task 4: `fw-frb` & Flutter Desktop Integration for SSH Approval, Passkey UV Prompt & M2 Deferred Polish

**Files:**
- Modify: `core/crates/fw-frb/src/{client.rs,desktop_agent.rs,dto.rs,events.rs,ffi_types.rs,api.rs}` (+ regenerated `frb_generated.rs` & `app/lib/bridge/generated/**`)
- Modify: `app/lib/bridge/{bridge.dart,models.dart,fake_bridge.dart,frb_bridge.dart}`
- Create: `app/lib/features/desktop/{ssh_approval_dialog.dart,passkey_uv_dialog.dart}`
- Modify: `app/lib/features/desktop/settings_screen.dart`, `app/lib/features/vault/sidebar_nav.dart`, `app/lib/app.dart`
- Test: `core/crates/fw-frb/tests/frb_bridge_tests.rs`, `app/test/desktop_ecosystem_test.dart`

**Interfaces:**
- Consumes: Task 1 `PasskeyUvRequested` / `DesktopUnlockRequested` / `RespondPasskeyUv`, Task 3 `SshApprovalRequested` / `RespondSshApproval` / `SshAgentStatus`.
- Produces:
  - `SshAgentStatusDto { running, socket_path, using_fallback, key_count, notice }`.
  - `CoreClient` / `FreshWardenBridge` methods: `sshAgentStatus()`, `respondSshApproval(requestId, approved, graceSeconds)`, `respondPasskeyUv(requestId, approved, uvVerified)`.
  - `VaultUiEvent::PasskeyUvRequested { request_id, rp_id, origin, action }` and `VaultUiEvent::DesktopUnlockRequested { reason }`.
  - `From<CoreError>` / `from_agent_error_code` mapping `Unauthorized` cleanly to `FrbError::AuthRequired` / `Unauthorized` (closing M2 deferred minor for 2FA/OTP dialog reopening).
  - `SshApprovalDialog` (shows key name, host, Allow once / Allow 5 min / Deny) and `PasskeyUvDialog` (shows RP ID, origin, action, explicit user confirmation / biometric or password UV check).
  - `SettingsScreen` SSH Agent status & `SSH_AUTH_SOCK` copy card; `sidebar_nav.dart` tooltip fix for `EncryptionProfile.unknown` (`"Unknown encryption profile"` instead of `"Legacy v1 encryption"`).

- [ ] **Step 1: Write failing FRB & Flutter ecosystem tests**
  - In `core/crates/fw-frb/tests/frb_bridge_tests.rs`: verify `ssh_agent_status`, `respond_ssh_approval`, `respond_passkey_uv`, `PasskeyUvRequested` / `DesktopUnlockRequested` event forwarding, and `Unauthorized` error mapping.
  - In `app/test/desktop_ecosystem_test.dart`:
    - `test_ssh_approval_dialog_allows_once_grace_and_denies` (also verifies vault lock auto-dismisses open approval dialog).
    - `test_passkey_uv_dialog_forwards_approval_and_blocks_without_uv`.
    - `test_desktop_unlock_requested_shows_window_and_prompts_unlock`.
    - `test_settings_shows_ssh_agent_status_and_fallback_notice`.
    - `test_unknown_encryption_profile_tooltip_is_not_legacy_v1`.

- [ ] **Step 2: Run tests to verify they fail**
  Run: `cargo test -p fw-frb && (cd app && mise exec -- flutter test test/desktop_ecosystem_test.dart)`
  Expected: FAIL.

- [ ] **Step 3: Implement `fw-frb` bindings, regenerate FRB v2 code, and implement Flutter dialogs + polish**
  Run `mise exec -- flutter_rust_bridge_codegen generate` after updating `fw-frb`. Ensure `app/lib/app.dart` brings the window forward on `SshApprovalRequestedEvent`, `PasskeyUvRequestedEvent`, and `DesktopUnlockRequestedEvent`, and dismisses approval dialogs immediately on lock transition.

- [ ] **Step 4: Run Rust, license, and Flutter verification**
  Run: `cargo fmt --check && cargo clippy -p fw-frb --all-targets -- -D warnings && cargo test -p fw-frb && (cd app && mise exec -- flutter analyze && mise exec -- flutter test)`
  Expected: PASS (0 warnings / 0 analyzer issues).

- [ ] **Step 5: Commit**
  ```bash
  git add core/crates/fw-frb/ app/
  git commit -m "feat(frb,app): add SSH approval, Passkey UV dialogs, desktop unlock handler, and M2 polish"
  ```

---

### Task 5: Read-Only WAL `VaultStore` & `fw-ffi` C ABI Static Library

**Files:**
- Modify: `core/crates/fw-storage/src/db.rs`
- Create: `core/crates/fw-core/src/readonly_unlock.rs`
- Modify: `core/crates/fw-core/src/lib.rs`
- Create: `core/crates/fw-ffi/{Cargo.toml,include/freshwarden_ffi.h,src/lib.rs}`
- Modify: `core/crates/fw-crypto/tests/workspace_boundary.rs`
- Test: `core/crates/fw-ffi/tests/ffi_c_abi_tests.rs`

**Interfaces:**
- Consumes: `fw_storage::VaultStore`, `fw_core::{VaultItemSummary, match_uris, sign_assertion, PasskeyAssertionRequest}`, `fw_crypto::{CryptoEngine, EncryptionProfile}`.
- Produces:
  - `VaultStore::open_read_only(path: &Path) -> Result<Self, StorageError>` (opens with `OpenFlags::SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX`, executes `PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;`, never runs migrations or `chmod`).
  - `core/crates/fw-core/src/readonly_unlock.rs`: lightweight read-only session unlocked via Keychain-wrapped `UserKey` (zero Argon2id, zero network, zero writes).
  - `fw-ffi` (`crate-type = ["staticlib", "rlib"]`) exporting `freshwarden_ffi.h` with opaque `FwFfiHandle*`, `FwFfiResult` enum (`FW_FFI_OK`, `FW_FFI_LOCKED`, `FW_FFI_INVALID_ARG`, `FW_FFI_NOT_FOUND`, `FW_FFI_SIGNATURE_INVALID`, `FW_FFI_STORAGE_ERROR`, `FW_FFI_INTERNAL_ERROR`), and functions:
    - `fw_ffi_open_readonly(const char* db_path, FwFfiHandle** out_handle)`
    - `fw_ffi_unlock_with_wrapped_key(FwFfiHandle* handle, const char* account_id, const uint8_t* user_key, size_t user_key_len)`
    - `fw_ffi_session_status(FwFfiHandle* handle, char** out_json)`
    - `fw_ffi_match_domain(FwFfiHandle* handle, const char* url, char** out_json)`
    - `fw_ffi_get_credential(FwFfiHandle* handle, const char* cipher_id, char** out_json)`
    - `fw_ffi_passkey_assert(FwFfiHandle* handle, const char* req_json, char** out_json)`
    - `fw_ffi_lock_and_free(FwFfiHandle* handle)`
    - `fw_ffi_string_free(char* ptr)` (zeroizes bytes before freeing `CString`!).
  - Updated `workspace_boundary.rs` enforcing `fw-ffi` ∈ `WORKSPACE_CRATES` and blocking `bitwarden-*`, `fw-agent`, `fw-cli`, `fw-frb`, `fw-api`? (Allow `fw-core`/`fw-storage`/`fw-crypto` only as direct deps; confirm `fw-core` already pulls `fw-api` transitively.)

- [ ] **Step 1: Write failing read-only WAL & C ABI safety tests**
  In `core/crates/fw-ffi/tests/ffi_c_abi_tests.rs`:
  - `test_ffi_readonly_wal_concurrent_read_and_null_safety`:
    - Opens a writable `VaultStore` (WAL mode) seeded with encrypted login + passkey items alongside a concurrent `fw_ffi_open_readonly` handle.
    - Verifies `fw_ffi_match_domain` and `fw_ffi_get_credential` succeed concurrently while writer holds open WAL connection.
    - Verifies `PRAGMA query_only` prevents writes through read-only store.
    - Verifies null pointers return `FW_FFI_INVALID_ARG` without panicking/crashing, locked handle returns `FW_FFI_LOCKED`, and `fw_ffi_string_free(null)` is a safe no-op.
    - Verifies `fw_ffi_passkey_assert` produces a valid ES256 assertion without invoking Argon2id or mutating SQLite.

- [ ] **Step 2: Run test to verify it fails**
  Run: `cargo test -p fw-ffi --test ffi_c_abi_tests`
  Expected: FAIL (crate missing).

- [ ] **Step 3: Implement `VaultStore::open_read_only`, `readonly_unlock.rs`, `fw-ffi`, C header, and `workspace_boundary.rs` update**
  Wrap every `extern "C"` body in `std::panic::catch_unwind`; zeroize copied secret buffers on drop and inside `fw_ffi_string_free`.

- [ ] **Step 4: Run workspace boundary, clippy, license, and FFI tests**
  Run: `cargo fmt --check && cargo clippy -p fw-storage -p fw-core -p fw-ffi --all-targets -- -D warnings && cargo test -p fw-storage -p fw-core -p fw-ffi && cargo test -p fw-crypto --test workspace_boundary && mise exec -- cargo deny check licenses`
  Expected: PASS (0 warnings, `licenses ok`).

- [ ] **Step 5: Commit**
  ```bash
  git add Cargo.lock core/crates/fw-storage/ core/crates/fw-core/ core/crates/fw-ffi/ core/crates/fw-crypto/tests/workspace_boundary.rs
  git commit -m "feat(storage,core,ffi): add read-only WAL store and fw-ffi C ABI static library"
  ```

---

### Task 6: macOS Native Swift `.appex` AutoFill & Passkey Extension (`app/macos/AutoFillExtension/`) + `LAContext` Bridge

**Files:**
- Create: `app/macos/AutoFillExtension/{CredentialProviderViewController.swift,FwFfiBridge.swift,KeychainGroupStore.swift,AutoFillExtension-Bridging-Header.h,Info.plist,AutoFillExtension.entitlements,README.md}`
- Create: `packaging/macos/build-appex.sh`
- Modify: `app/macos/Runner/AppDelegate.swift`

**Interfaces:**
- Consumes: `core/crates/fw-ffi/include/freshwarden_ffi.h`, App Group shared container `group.com.freshwarden.shared`, Keychain Access Group `$(AppIdentifierPrefix)com.freshwarden.shared`.
- Produces:
  - `CredentialProviderViewController` (`ASCredentialProviderViewController`) supporting AutoFill password selection, quick-fill `provideCredentialWithoutUserInteraction`, and Passkey assertion (`prepareInterfaceForExtensionConfiguration` / `provideCredentialWithoutUserInteraction(for:)`) via `FwFfiBridge`.
  - `KeychainGroupStore`: reads hardware/biometric-protected wrapped `UserKey` (zero Argon2id in `.appex`).
  - `FwFfiBridge`: Swift wrapper calling `fw_ffi_*` and always releasing returned strings via `fw_ffi_string_free`.
  - `AppDelegate.swift`: sets `applicationShouldTerminateAfterLastWindowClosed` to `false` (extra Cmd+W close-to-tray guard) and exposes a `com.freshwarden/biometrics` `LAContext` Touch ID method channel ready for macOS CI/device testing (documented clearly; Rust `SystemBiometricProvider` remains honestly unavailable until connected end-to-end on macOS hardware).
  - `packaging/macos/build-appex.sh`: builds `libfw_ffi.a` (`aarch64-apple-darwin` / `x86_64-apple-darwin` lipo universal) and documents/runs Xcode embedding + codesign.

- [ ] **Step 1: Author Swift `.appex` source files, entitlements, Info.plist, and `build-appex.sh`**
  Keep `AutoFillExtension.entitlements` properly scoped (`com.apple.security.app-sandbox = true`, `com.apple.security.application-groups`, `keychain-access-groups`), matching Apple's requirement for `.appex` extensions while the main non-sandboxed desktop app shares the group container.

- [ ] **Step 2: Update `app/macos/Runner/AppDelegate.swift`**
  Return `false` from `applicationShouldTerminateAfterLastWindowClosed` and add the `LAContext` `FlutterMethodChannel` handler (`isAvailable`, `authenticate`).

- [ ] **Step 3: Validate XML plists, bash syntax, and `fw-ffi` header symbol alignment**
  Run: `python3 -c "import plistlib; [plistlib.load(open(p,'rb')) for p in ['app/macos/AutoFillExtension/Info.plist','app/macos/AutoFillExtension/AutoFillExtension.entitlements']]" && bash -n packaging/macos/build-appex.sh`
  Expected: exit 0 (full Swift/Xcode compilation executes on `macos-latest` in Task 7's `m3-ci.yml`).

- [ ] **Step 4: Commit**
  ```bash
  git add app/macos/AutoFillExtension/ app/macos/Runner/AppDelegate.swift packaging/macos/build-appex.sh
  git commit -m "feat(macos): add Swift AutoFill/Passkey .appex extension over fw-ffi and LAContext channel"
  ```

---

### Task 7: Cross-Platform Desktop Packaging, Flatpak Manual Sandbox Docs, Update Policy & M3 CI/Release Pipelines

**Files:**
- Create: `packaging/linux/deb/{build-deb.sh,freshwarden.desktop,fw-agent.service}`
- Create: `packaging/linux/appimage/build-appimage.sh`
- Create: `packaging/linux/flatpak/com.freshwarden.FreshWarden.yml`
- Create: `packaging/macos/build-dmg.sh`
- Create: `packaging/windows/{freshwarden.wxs,build-msi.ps1,AppxManifest.xml}`
- Create: `packaging/scripts/validate-packaging.sh`
- Create: `docs/linux-flatpak-sandbox.md`, `docs/release-and-updates.md`
- Create: `.github/workflows/m3-ci.yml`, `.github/workflows/release.yml`
- Modify: `.github/workflows/m2-ci.yml` (remove unused `fw_frb_artifact` field and duplicate Linux `fw-frb` release build)

**Interfaces:**
- Consumes: built binaries `freshwarden_app`, `fw-agent`, `fw`, `libfw_frb.{so,dylib}` / `fw_frb.dll`, `browser/dist/{chrome,firefox}`, `packaging/macos/build-appex.sh`.
- Produces:
  - `.deb` & AppImage build scripts bundling `freshwarden_app`, `fw-agent`, `fw`, `libfw_frb.so`, `.desktop` entry, icon, systemd user unit (`fw-agent.service`), and post-install notes for `fw native-messaging install-manifest`.
  - Best-effort Flatpak manifest + `docs/linux-flatpak-sandbox.md` detailing manual `flatpak override --filesystem=...` steps for Native Messaging, SSH Agent socket, and Wayland Auto-Type caveats.
  - macOS `.dmg` script (codesign + `xcrun notarytool` hooks driven by secrets, graceful unsigned dry-run).
  - Windows WiX v4 `.wxs` MSI script + MSIX `AppxManifest.xml` (bundling `fw-agent.exe`, `fw.exe`, `fw_frb.dll`, `freshwarden_app.exe`).
  - `docs/release-and-updates.md` documenting semver release cadence, checksum/signature verification, and update channel strategy per platform.
  - `.github/workflows/m3-ci.yml` (Linux/macOS/Windows Rust + `fw-ffi` + `browser/` Node 24 build/test + Flutter + `validate-packaging.sh` + macOS `.appex` syntax check).
  - `.github/workflows/release.yml` (tag-triggered `v*` release builds & artifact uploads with signing/notarization secret guards).

- [ ] **Step 1: Write `packaging/scripts/validate-packaging.sh` first**
  Validate: `bash -n` on every `.sh`, `python3` XML/plist parsing on every `.plist`/`.entitlements`/`.wxs`/`AppxManifest.xml`, JSON parsing on `browser/manifest.*.json`, required keys in `freshwarden.desktop` / `fw-agent.service` / `com.freshwarden.FreshWarden.yml`, non-empty `docs/linux-flatpak-sandbox.md` & `docs/release-and-updates.md`, and clean `.github/workflows/*.yml` structure check.

- [ ] **Step 2: Run validator to verify it fails**
  Run: `bash packaging/scripts/validate-packaging.sh`
  Expected: FAIL (packaging files missing).

- [ ] **Step 3: Create packaging scripts, manifests, docs, and CI/Release workflows; clean up `m2-ci.yml`**
  Ensure every script uses `set -euo pipefail`, quotes paths safely, avoids hardcoded developer paths, and marks executables `+x`.

- [ ] **Step 4: Run full Milestone 3 local verification**
  Run:
  ```bash
  bash packaging/scripts/validate-packaging.sh && \
  cargo fmt --check && \
  cargo clippy --workspace --all-targets -- -D warnings && \
  cargo test --workspace --quiet && \
  mise exec -- cargo deny check licenses && \
  (cd browser && node scripts/build.mjs && node --test) && \
  (cd app && mise exec -- flutter analyze && mise exec -- flutter test) && \
  devenv shell -- bash -c 'cd app && mise exec -- flutter build linux --debug'
  ```
  Expected: All gates PASS (0 errors / 0 warnings; `licenses ok`).

- [ ] **Step 5: Commit**
  ```bash
  git add packaging/ docs/ .github/workflows/
  git commit -m "feat(packaging,ci): add deb/AppImage/Flatpak/dmg/MSI/MSIX packaging, docs, and M3 CI/release workflows"
  ```

---

## Self-Review Checklist

- [x] **Spec coverage:** Covers every Milestone 3 deliverable in spec §8 (`browser/` MV3 Chrome/Edge/Firefox + Passkey WebAuthn + desktop edit, `fw native-messaging` auto-spawn + installer, `fw-agent` built-in SSH Agent + Windows pipe fallback + Flutter single-use approval, `fw-ffi` C ABI + read-only WAL SQLite, macOS Swift `.appex`, Linux `.deb`/AppImage/Flatpak best-effort + manual docs, macOS `.dmg`, Windows MSI/MSIX, update policy, release pipelines).
- [x] **Review Focus:** All 5 high-risk failure modes are named and pinned to concrete tests/validators in Tasks 1, 2, 3, 5, and 7.
- [x] **M2 deferred items closed cleanly:** `fw login --ca-cert` (Task 1), `Unauthorized` error mapping in `fw-frb` (Task 4), `EncryptionProfile.unknown` tooltip (Task 4), `AppDelegate.swift` close guard (Task 6), and `m2-ci.yml` cleanup (Task 7).
- [x] **Type consistency:** `PasskeyUvRequested`, `DesktopUnlockRequested`, `RespondPasskeyUv`, `RespondSshApproval`, `SshAgentStatus`, `fw_ffi_*`, and `BROWSER_PROTOCOL_VERSION = 1` match across Rust, Dart, JS, C, and Swift interfaces.
- [x] **Host reality acknowledged:** Linux host executes Rust, `fw-ffi`, `browser/` Node 24, Flutter analyze/test/Linux debug build, and `validate-packaging.sh` locally; macOS Xcode `.appex`/`.dmg` and Windows WiX/MSIX builds are validated structurally locally and executed natively in `m3-ci.yml` / `release.yml`.
