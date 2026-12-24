# Milestone 2: Flutter Desktop App (Linux / macOS / Windows) & `fw-frb` Bridge Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在 Milestone 1 已合入 `main` 的 Rust 内核之上，补齐 `fw-agent` / `fw-cli` 认证与管理 IPC，新增 `fw-frb`（`flutter_rust_bridge` v2 桥接 + 平台原生适配器 + 纯 Rust 二维码解码），并交付跨 **Linux / macOS / Windows** 的 Flutter 桌面三栏主应用（登录/2FA/新设备 OTP、离线只读、五类条目全编辑、v2/组织写入守卫、附件、屏幕扫码 TOTP、生物识别、剪贴板自动清空、系统托盘、Quick Access 全局浮窗、全局热键与 Auto-Type）。

**Architecture:** 桌面 UI 与密码学内核保持严格进程隔离：Flutter 应用（`app/`）**绝不**直接持有主密钥或打开 SQLite，所有业务操作与事件订阅均经 `fw-frb` 的 `DesktopAgentClient` 通过本地用户私有 IPC 连接常驻 `fw-agent`。`fw-frb` 同步暴露统一 `CoreClient` trait，为 Milestone 4 移动端进程内直连（`EmbeddedCoreClient`）预留零 UI 改动接口。Flutter 层将桥接抽象为 `FreshWardenBridge` 并提供 `FakeFreshWardenBridge`，确保全部组件与状态测试可通过 `flutter test` 在无 GUI/硬件环境下快速确定性运行。

**Tech Stack:** Rust 2021 (`fw-agent`, `fw-cli`, `fw-frb`, `flutter_rust_bridge = 2.13`, `rqrr`, `image` PNG-only), Flutter 3.50+ / Dart 3.14+ (`flutter_riverpod`, `window_manager`, `tray_manager`, `hotkey_manager`, `file_picker`), Nix devShell（本地 NixOS Linux 桌面构建）, GitHub Actions 三端矩阵 CI。

**Spec:** [2026-12-24-freshwarden-architecture-design.md](file:///home/yswtrue/Codes/freshwarden/docs/superpowers/specs/2026-12-24-freshwarden-architecture-design.md)

## Global Constraints

- 开源协议严格为 `GPL-3.0-only`；`fw-frb` 与 Flutter 依赖必须兼容 GPL-3.0-only，CI 保持 `cargo deny check licenses` 与 `workspace_boundary` 绿灯。
- `bitwarden/sdk-internal` 仍仅允许 `fw-crypto` 直接依赖；Crate 单向 DAG 扩展为：`fw-crypto`/`fw-api`/`fw-storage` → `fw-core` → `fw-agent` → `fw-cli` / `fw-frb`（`fw-frb` 可依赖 `fw-core` + `fw-agent` 以共享 DTO 与 `CoreClient` 双模式，禁止依赖 `bitwarden-*` 或 `fw-cli`）。
- 桌面端明文秘密永不落盘；Flutter 进程不直接访问 SQLite，不持有主密码/私钥副本（主密码输入提交后即清理）。
- **关闭窗口 vs 彻底退出界面**：点击主窗口关闭 `[X]` 默认**隐藏 Flutter 窗口至系统托盘**（保住托盘图标、全局热键、Quick Access 与 X11/Wayland 剪贴板所有权及自动清空计时器）；托盘菜单显式提供 **“退出界面（仅留 `fw-agent`）”**，释放 Flutter 进程但绝不终止 `fw-agent`。
- **离线只读**：离线解锁时显示离线只读横幅，浏览/搜索/复制/TOTP 正常可用，所有写入操作在 UI 层禁用并清晰提示需联网（后端仍兜底返回 `NetworkRequired`）。
- **v2 安全守卫**：`SignatureStatus::Invalid` 条目醒目红色告警且禁止编辑保存；`readOnly: true` 组织集合禁止编辑；从 `V2` 个人 Vault 移入 `V1` 组织必须弹出显式降级确认对话框（用户确认后才传 `confirm_v1_downgrade: true`）。
- **重启与生物识别**：重启 `fw-agent` 或应用后默认要求主密码解锁一次；跨重启生物识别快速解锁为可选开关（Linux `fprintd`/Polkit **默认关闭**，并明确标注“软件门控，安全强度低于硬件绑定”）。
- **桌面交互标准**：必须是三栏键盘优先桌面应用（禁止放大版手机 UI）。
- **本地 NixOS 构建说明**：当前主机已安装 `Flutter 3.50.4` 与 `Dart 3.14.4`（`flutter analyze` / `flutter test` 可直接运行）；原生 Linux 桌面编译链接（`clang`、`cmake`、`ninja`、`pkg-config`、`gtk3`、`libayatana-appindicator`）通过新增的 `nix/desktop-shell.nix` 或 GitHub Actions `ubuntu-latest` 验证。

## Review Focus

1. **关窗与退出界面语义混淆**：点击 `[X]` 误退出 Flutter（丢失托盘/热键/剪贴板），或点击“退出界面（仅留 `fw-agent`）”误杀 `fw-agent` → 由 Task 8 `test_close_hides_to_tray_and_quit_ui_preserves_agent` 锁定。
2. **UI 放行 `SignatureStatus::Invalid` 编辑或静默确认 `V2 -> V1` 组织降级** → 由 Task 7 `test_invalid_signature_blocks_edit_and_v2_to_v1_requires_dialog` 锁定。
3. **离线只读态下浏览异常或点击写按钮崩溃** → 由 Task 5 `test_offline_readonly_banner_and_write_guard` 与 Task 7 编辑器守卫测试锁定。
4. **闲置/休眠触发 `VaultUiEvent::Locked` 后 Dart 内存仍残留明文条目/详情 Widget** → 由 Task 5 `test_locked_event_clears_state_and_returns_to_lock_screen` 锁定。
5. **剪贴板自动清空误删用户后续复制的新内容，或受限 Wayland 环境下 Auto-Type 崩溃** → 由 Task 3 与 Task 8 `test_clipboard_autoclear_skips_changed_content_and_wayland_autotype_degrades` 锁定。

---

## File Structure

- `core/crates/fw-agent/`（扩展 Task 1）
  - Modify: `src/protocol.rs`, `src/nm_scope.rs`, `src/server.rs`, `tests/agent_ipc_tests.rs` — 补齐认证（`LoginPassword`/`LoginApiKey`/`Logout`）、文件夹/集合/组织、附件与生物识别 IPC。
- `core/crates/fw-cli/`（扩展 Task 1）
  - Modify: `src/commands.rs`, `tests/cli_e2e_tests.rs` — 将 `fw login` / `fw logout` 接通真实 `fw-agent` IPC。
- `core/crates/fw-frb/`（新增 Task 2 & Task 3）
  - `Cargo.toml`, `src/lib.rs` — Crate 配置与 FRB v2 入口导出。
  - `src/dto.rs` — 面向 Dart 桥接的强类型 DTO 与 `FrbError`。
  - `src/events.rs` — `VaultUiEvent` 事件枚举（`Locked`/`Unlocked`/`SyncCompleted`/`DesktopEditRequested`/`SshApprovalRequested`/`Error`）。
  - `src/client.rs` — 统一 `CoreClient` trait（预留 M4 `EmbeddedCoreClient`）。
  - `src/desktop_agent.rs` — `DesktopAgentClient`（连接/按需拉起 `fw-agent` + 转发事件流）。
  - `src/qr.rs` — 纯 Rust `rqrr` + `image`（仅 PNG）二维码解码并复用 `fw-core::parse_otpauth_uri`。
  - `src/api.rs` — `flutter_rust_bridge` v2 导出函数。
  - `src/platform/{mod.rs,biometrics.rs,clipboard.rs,screenshot.rs,autotype.rs}` — 桌面原生能力 trait 与平台实现。
  - `tests/frb_bridge_tests.rs` — 桥接、事件流与 QR PNG 解码测试。
- `core/crates/fw-crypto/tests/workspace_boundary.rs` — 扩展 DAG 校验覆盖 `fw-frb`。
- `nix/desktop-shell.nix` — NixOS 本地 Linux 桌面编译 devShell（`clang`、`cmake`、`ninja`、`pkg-config`、`gtk3`、`libayatana-appindicator`）。
- `app/`（新增 Tasks 4–8）
  - `pubspec.yaml`, `lib/main.dart`, `lib/app.dart`, `lib/theme/desktop_theme.dart`
  - `lib/bridge/{bridge.dart,models.dart,frb_bridge.dart,fake_bridge.dart}` — `FreshWardenBridge` 抽象、FRB 实接与测试桩。
  - `lib/state/{providers.dart,session_notifier.dart,vault_notifier.dart,settings_notifier.dart}` — Riverpod 状态管理。
  - `lib/widgets/offline_banner.dart`
  - `lib/features/auth/{login_screen.dart,lock_screen.dart,two_factor_dialog.dart,new_device_otp_dialog.dart}`
  - `lib/features/vault/{desktop_shell.dart,sidebar_nav.dart,item_list_pane.dart,item_detail_pane.dart,totp_tile.dart,generator_dialog.dart}`
  - `lib/features/editor/{item_editor_pane.dart,login_fields.dart,card_fields.dart,identity_fields.dart,ssh_key_fields.dart,attachments_section.dart,move_to_org_dialog.dart,folder_dialog.dart}`
  - `lib/features/desktop/{tray_controller.dart,window_lifecycle.dart,quick_access_overlay.dart,settings_screen.dart}`
  - `test/{auth_and_lock_test.dart,vault_shell_test.dart,editor_and_safety_test.dart,desktop_lifecycle_test.dart}`
- `.github/workflows/m2-ci.yml` — 三端桌面 CI（Rust + `flutter analyze` + `flutter test` + 桌面构建）。

---

### Task 1: Extend `fw-agent` IPC Surface & Wire `fw-cli` Login/Logout

**Files:**
- Modify: `core/crates/fw-agent/src/protocol.rs`
- Modify: `core/crates/fw-agent/src/nm_scope.rs`
- Modify: `core/crates/fw-agent/src/server.rs`
- Modify: `core/crates/fw-agent/tests/agent_ipc_tests.rs`
- Modify: `core/crates/fw-cli/src/commands.rs`
- Modify: `core/crates/fw-cli/tests/cli_e2e_tests.rs`

**Interfaces:**
- Consumes: `VaultCore`（`login_password`, `login_api_key`, `logout`, `sync`, 文件夹/集合/组织与附件接口）、`SecretStore`。
- Produces:
  - 新增 `AgentRequest` 变体（全部在 `nm_scope.rs` 默认拒绝返回 `FORBIDDEN_SCOPE`）：
    - `LoginPassword { server_url: String, custom_ca_pem: Option<String>, email: String, password: Zeroizing<String>, two_factor: Option<TwoFactorDto>, new_device_otp: Option<String> }`（自定义 `Debug` 脱敏 `password`、`Drop` 清零）
    - `LoginApiKey { server_url: String, custom_ca_pem: Option<String>, client_id: String, client_secret: Zeroizing<String> }`（脱敏 + 清零）
    - `Logout`
    - `ListFolders` / `CreateFolder { name: String }` / `UpdateFolder { id: String, name: String }` / `DeleteFolder { id: String }`
    - `ListCollections` / `ListOrganizations`
    - `UploadAttachment { cipher_id: String, file_name: String, bytes_base64: String }`
    - `DownloadAttachment { cipher_id: String, attachment_id: String }`
    - `BiometricStatus` / `SetBiometricUnlock { enabled: bool }` / `UnlockWithBiometrics { account_id: String }`
  - `fw login`（密码 / `--api-key` / `--two-factor` / `--new-device-otp` / `--server-url`）与 `fw logout` 完整打通 IPC。

- [ ] **Step 1: Write failing IPC & CLI tests**
  In `agent_ipc_tests.rs` and `cli_e2e_tests.rs`, add:
  - `test_agent_login_logout_folder_and_attachment_ipc`（通过 `wiremock` 驱动登录、2FA/OTP 错误透传、文件夹 CRUD、附件上传下载与登出）
  - `test_restricted_nm_endpoint_rejects_all_new_privileged_requests`（断言 `nm_endpoint` 对 `LoginPassword`、`LoginApiKey`、`Logout`、`CreateFolder`、`UploadAttachment`、`SetBiometricUnlock` 等全部返回 `FORBIDDEN_SCOPE`）
  - `test_cli_login_and_logout_via_agent`（替代原 `NOT_IMPLEMENTED` 断言，验证 `fw login` / `fw logout` 端到端行为，且无回显/stdin 密码输入仍受保护）
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p fw-agent --test agent_ipc_tests && cargo test -p fw-cli --test cli_e2e_tests`
  Expected: FAIL（新 `AgentRequest` 变体未定义）。
- [ ] **Step 3: Implement IPC extensions in `fw-agent` and wire `fw-cli`**
  同步补充 `fw-core` 缺失的 `list_folders`/`create_folder`/`update_folder`/`delete_folder`/`list_collections`/`list_organizations` 薄封装（若尚未导出）；`LoginPassword` 的 `password` 与 `LoginApiKey` 的 `client_secret` 必须在 `Debug` 脱敏并在 `Drop` 清零；`fw login` 若返回 `TWO_FACTOR_REQUIRED` / `NEW_DEVICE_OTP_REQUIRED` 应输出清晰提示与退出码；同时修复 M1 遗留的 `fw-cli` `logout` 在锁定态清理 token 的一致性。
- [ ] **Step 4: Run tests and clippy**
  Run: `cargo test -p fw-core -p fw-agent -p fw-cli && cargo clippy -p fw-core -p fw-agent -p fw-cli --all-targets -- -D warnings`
  Expected: PASS（0 warnings）。
- [ ] **Step 5: Commit**
  ```bash
  git add core/crates/fw-core/ core/crates/fw-agent/ core/crates/fw-cli/
  git commit -m "feat(fw-agent,fw-cli): add auth, folder, attachment, and biometric IPC and wire fw login/logout"
  ```

---

### Task 2: `fw-frb` Bridge Crate (`CoreClient`, `DesktopAgentClient`, Events & `rqrr` QR Decoder)

**Files:**
- Modify: `Cargo.toml`（若需 workspace 成员配置，已匹配 `core/crates/*`）
- Create: `core/crates/fw-frb/Cargo.toml`
- Create: `core/crates/fw-frb/src/{lib.rs,dto.rs,events.rs,client.rs,desktop_agent.rs,qr.rs,api.rs}`
- Modify: `core/crates/fw-crypto/tests/workspace_boundary.rs`
- Test: `core/crates/fw-frb/tests/frb_bridge_tests.rs`

**Interfaces:**
- Consumes: `fw-core`（DTO、TOTP、生成器、`parse_otpauth_uri`）、`fw-agent`（`AgentClient`, `AgentRequest`, `AgentResponse`, `AgentEvent`）。
- Produces:
  - `pub enum FrbError`（映射 `code` + `message`，覆盖 `Locked`/`NetworkRequired`/`DowngradeConfirmationRequired`/`ReadOnlyCollection`/`SignatureInvalid`/`TwoFactorRequired`/`NewDeviceVerificationRequired`/`VersionMismatch`/`PlatformUnavailable`/`InvalidInput`/`Internal`）
  - `pub enum VaultUiEvent`（`Locked`, `Unlocked`, `SyncCompleted`, `DesktopEditRequested { draft_json: String }`, `SshApprovalRequested { request_id: String, key_name: String, host: String }`, `Disconnected`）
  - `#[async_trait] pub trait CoreClient: Send + Sync`（涵盖状态、登录/登出、解锁/锁定、同步、条目 CRUD、组织移动、回收站/恢复/删除、文件夹/集合/组织列表、附件、TOTP、生成器、Passkey、事件订阅）
  - `pub struct DesktopAgentClient`（实现 `CoreClient`，支持连接指定或默认用户私有端点、自动拉起 `fw-agent` 退避重试、订阅 `AgentEvent` 转 `VaultUiEvent`）
  - `pub fn decode_otpauth_qr_png(png_bytes: &[u8]) -> Result<OtpAuthSpecDto, FrbError>`（纯 Rust `rqrr` + `image` PNG-only + `fw-core::parse_otpauth_uri`）
  - `api.rs` 提供 `flutter_rust_bridge` v2 可直接 codegen 的简洁顶层函数集。

- [ ] **Step 1: Write failing bridge & QR tests**
  In `core/crates/fw-frb/tests/frb_bridge_tests.rs`, add:
  - `test_desktop_agent_client_unlock_sync_crud_and_events`（连接真实临时 `AgentServer`，断言 `Unlock`、`Create`/`Update`、`Locked` 事件推送完整打通）
  - `test_decode_otpauth_qr_png_valid_and_invalid`（在测试内生成含 `otpauth://totp/...` 的真实 QR PNG 字节，验证解码出正确 `issuer`/`account`/`secret`/`period`；传入损坏 PNG 或非 `otpauth://` 二维码返回 `FrbError::InvalidInput`）
- [ ] **Step 2: Run test to verify failure**
  Run: `cargo test -p fw-frb --test frb_bridge_tests`
  Expected: FAIL（crate 尚未创建）。
- [ ] **Step 3: Implement `fw-frb` core modules & extend `workspace_boundary.rs`**
  新增 `core/crates/fw-frb`；引入 `flutter_rust_bridge = "2.13"`（若与 crates.io 精确最新 2.13.x 匹配）、`async-trait`、`rqrr`、`image`（`default-features = false, features = ["png"]`）；在 `workspace_boundary.rs` 中将 `fw-frb` 纳入成员断言与 DAG 检查（不允许 `fw-frb` 依赖 `bitwarden-*` 或 `fw-cli`）。
- [ ] **Step 4: Run tests, license boundary & clippy**
  Run: `cargo test -p fw-frb && cargo test -p fw-crypto --test workspace_boundary && cargo clippy -p fw-frb --all-targets -- -D warnings`
  Expected: PASS（0 warnings，许可证白名单全绿）。
- [ ] **Step 5: Commit**
  ```bash
  git add Cargo.lock core/crates/fw-frb/ core/crates/fw-crypto/tests/workspace_boundary.rs
  git commit -m "feat(fw-frb): add CoreClient, DesktopAgentClient, event bridge, and PNG QR decoder"
  ```

---

### Task 3: Desktop OS Native Adapters (`fw-frb/src/platform/`)

**Files:**
- Create: `core/crates/fw-frb/src/platform/{mod.rs,biometrics.rs,clipboard.rs,screenshot.rs,autotype.rs}`
- Modify: `core/crates/fw-frb/src/lib.rs`, `core/crates/fw-frb/src/api.rs`
- Test: `core/crates/fw-frb/tests/platform_adapters_tests.rs`

**Interfaces:**
- Consumes: Task 2 `FrbError`、`decode_otpauth_qr_png`。
- Produces:
  - `pub enum BiometricAssurance { HardwareBound, SoftwareGated, Unavailable }`
  - `pub struct BiometricCapability { pub available: bool, pub enabled_by_user: bool, pub assurance: BiometricAssurance, pub notice: Option<String> }`
  - `pub trait BiometricProvider: Send + Sync`
  - `pub trait ClipboardProvider: Send + Sync`（`copy_sensitive(&self, text: &str)` + `get_text(&self)` + `clear(&self)`）
  - `pub struct ClipboardGuard`（记录复制内容的 SHA-256 摘要，到期执行清空时仅当当前剪贴板内容摘要仍匹配才清空！）
  - `pub trait ScreenshotProvider: Send + Sync`（`capture_region_png(&self) -> Result<Vec<u8>, FrbError>`）
  - `pub trait AutoTypeProvider: Send + Sync`（`type_sequence(&self, username: &str, password: &str, submit: bool) -> Result<(), AutoTypeError>`）
  - `pub enum AutoTypeError { WaylandRestricted(String), PermissionDenied(String), Unavailable(String) }`

- [ ] **Step 1: Write failing platform adapter unit tests**
  In `core/crates/fw-frb/tests/platform_adapters_tests.rs`, add:
  - `test_clipboard_autoclear_skips_changed_content`（复制秘密 A 后模拟用户改写剪贴板为 B，触发到期清空断言剪贴板仍保留 B；未改写时断言被清空）
  - `test_linux_biometric_defaults_off_and_marks_software_gated`（断言 Linux `fprintd`/Polkit 默认 `enabled_by_user == false`、`assurance == SoftwareGated` 且含提示文案）
  - `test_wayland_autotype_returns_structured_degradation_error`（模拟 Wayland 受限环境断言返回 `AutoTypeError::WaylandRestricted`）
  - `test_scan_qr_from_mock_screenshot_provider`（注入返回合成 QR PNG 的 mock 截图器，端到端解码出 `OtpAuthSpecDto`）
- [ ] **Step 2: Run test to verify failure**
  Run: `cargo test -p fw-frb --test platform_adapters_tests`
  Expected: FAIL（`platform` 模块未实现）。
- [ ] **Step 3: Implement `platform/{mod,biometrics,clipboard,screenshot,autotype}.rs`**
  剪贴板使用 SHA-256 摘要比较避免在 Rust 内存长期留存明文密码副本；平台原生命令/API 用 `#[cfg(target_os = ...)]` 清晰隔离（Linux 区分 `WAYLAND_DISPLAY` 与 `DISPLAY`，受限 Wayland 明确返回 `AutoTypeError::WaylandRestricted`）；导出给 `api.rs` 供 Flutter 调用。
- [ ] **Step 4: Run tests and clippy**
  Run: `cargo test -p fw-frb && cargo clippy -p fw-frb --all-targets -- -D warnings`
  Expected: PASS（0 warnings）。
- [ ] **Step 5: Commit**
  ```bash
  git add core/crates/fw-frb/
  git commit -m "feat(fw-frb): add desktop platform adapters for biometrics, guarded clipboard, screenshot, and Auto-Type"
  ```

---

### Task 4: Flutter Desktop App Scaffold (`app/`), FRB Bindings, Riverpod State & NixOS DevShell

**Files:**
- Create: `nix/desktop-shell.nix`
- Create: `app/pubspec.yaml`, `app/analysis_options.yaml`
- Create: `app/lib/main.dart`, `app/lib/app.dart`, `app/lib/theme/desktop_theme.dart`
- Create: `app/lib/bridge/{models.dart,bridge.dart,frb_bridge.dart,fake_bridge.dart}`
- Create: `app/lib/state/{providers.dart,session_notifier.dart,vault_notifier.dart,settings_notifier.dart}`
- Create: `app/test/state_notifiers_test.dart`

**Interfaces:**
- Consumes: `fw-frb` API 契约（DTO 与事件语义 1:1 映射至 `app/lib/bridge/models.dart`）。
- Produces:
  - `abstract class FreshWardenBridge`（认证、解锁/锁定、同步、五类条目 CRUD、组织移动、附件、文件夹、TOTP、生成器、QR 扫码、生物识别、剪贴板保护复制、Auto-Type、`Stream<VaultUiEvent> get events`）
  - `class FrbFreshWardenBridge implements FreshWardenBridge`（对接 `flutter_rust_bridge` v2 生成绑定）
  - `class FakeFreshWardenBridge implements FreshWardenBridge`（内存确定性桩，供全部 widget test 复用）
  - Riverpod providers：`bridgeProvider`、`sessionProvider`、`vaultProvider`、`settingsProvider`。

- [ ] **Step 1: Scaffold `app/` and write failing state notifier tests**
  创建 `app/` 基础结构与 `test/state_notifiers_test.dart`，断言：
  - `test_session_notifier_tracks_login_unlock_offline_and_lock_wipe`
  - `test_vault_notifier_filters_by_search_folder_type_and_trash`
- [ ] **Step 2: Run tests to verify failure**
  Run: `cd app && flutter pub get && flutter test test/state_notifiers_test.dart`
  Expected: FAIL（notifiers 尚未实现）。
- [ ] **Step 3: Implement `nix/desktop-shell.nix`, theme, bridge interfaces, and Riverpod state**
  `nix/desktop-shell.nix` 提供 `clang`, `cmake`, `ninja`, `pkg-config`, `gtk3`, `libayatana-appindicator`, `libsecret`；`desktop_theme.dart` 采用克制的桌面深/浅双主题、等宽 TOTP 字体与紧凑桌面信息密度；`session_notifier` 监听 `bridge.events`，收到 `VaultUiEvent.locked` 立刻清空 `vaultProvider` 并切换至锁定状态。
- [ ] **Step 4: Run `flutter analyze` and `flutter test`**
  Run: `cd app && flutter analyze && flutter test`
  Expected: 0 issues, PASS。
- [ ] **Step 5: Commit**
  ```bash
  git add app/ nix/desktop-shell.nix
  git commit -m "feat(app): scaffold Flutter desktop app, FreshWardenBridge, Riverpod state, and NixOS devShell"
  ```

---

### Task 5: Auth, Lock Screen, 2FA / New-Device OTP, Biometrics & Offline Read-Only Banner

**Files:**
- Create: `app/lib/features/auth/{login_screen.dart,lock_screen.dart,two_factor_dialog.dart,new_device_otp_dialog.dart}`
- Create: `app/lib/widgets/offline_banner.dart`
- Modify: `app/lib/app.dart`
- Test: `app/test/auth_and_lock_test.dart`

**Interfaces:**
- Consumes: `sessionProvider`, `vaultProvider`, `settingsProvider`, `FreshWardenBridge`。
- Produces: 完整登录/解锁/锁定路由、US/EU/自托管 Vaultwarden 地址与自定义 CA PEM 选择、API Key 登录切换、2FA 与新设备邮件 OTP 弹窗、可选生物识别解锁按钮（Linux 软件门控显式告警）、离线只读横幅组件。

- [ ] **Step 1: Write failing widget tests**
  In `app/test/auth_and_lock_test.dart`, add:
  - `test_login_supports_self_hosted_2fa_and_new_device_otp`
  - `test_offline_readonly_banner_and_write_guard`
  - `test_locked_event_clears_state_and_returns_to_lock_screen`（先在已解锁态渲染条目密码详情，再向 `FakeFreshWardenBridge` 发送 `VaultUiEvent.locked`，断言详情秘密从 Widget 树消失并回到 `LockScreen`）
  - `test_linux_biometric_shows_software_gated_notice`
- [ ] **Step 2: Run tests to verify failure**
  Run: `cd app && flutter test test/auth_and_lock_test.dart`
  Expected: FAIL。
- [ ] **Step 3: Implement auth screens, challenge dialogs, offline banner, and root router**
  主密码输入框禁用自动更正与建议、提交后立即 `controller.clear()`；重启默认聚焦主密码框，仅在用户开启生物识别且平台可用时显示生物识别按钮。
- [ ] **Step 4: Run `flutter analyze && flutter test`**
  Run: `cd app && flutter analyze && flutter test test/auth_and_lock_test.dart`
  Expected: 0 issues, PASS。
- [ ] **Step 5: Commit**
  ```bash
  git add app/lib/ app/test/auth_and_lock_test.dart
  git commit -m "feat(app): add login, 2FA/new-device OTP, lock screen, biometrics, and offline banner"
  ```

---

### Task 6: Three-Pane Desktop Shell, Fuzzy Search, Live TOTP & Generator

**Files:**
- Create: `app/lib/features/vault/{desktop_shell.dart,sidebar_nav.dart,item_list_pane.dart,item_detail_pane.dart,totp_tile.dart,generator_dialog.dart}`
- Modify: `app/lib/app.dart`
- Test: `app/test/vault_shell_test.dart`

**Interfaces:**
- Consumes: `vaultProvider`, `sessionProvider`, `bridgeProvider`, `OfflineBanner`。
- Produces: 可拖拽调节宽度的三栏桌面布局、快捷键映射（`Ctrl/Cmd+K` 搜索、`↑`/`↓` 切换条目、`Ctrl/Cmd+L` 锁定、`Ctrl/Cmd+N` 新建）、虚拟滚动列表、实时 TOTP 倒计时组件、v1/v2 加密标识与 `SignatureInvalid` 红色警告横幅、密码/短语/用户名生成器弹窗。

- [ ] **Step 1: Write failing widget tests**
  In `app/test/vault_shell_test.dart`, add:
  - `test_three_pane_layout_and_keyboard_navigation`（验证三栏同时渲染、`Ctrl+K` 聚焦搜索、`ArrowDown` 切换详情）
  - `test_sidebar_filters_types_folders_orgs_favorites_and_trash`
  - `test_live_totp_updates_and_copy_triggers_guarded_clipboard`
  - `test_generator_dialog_switches_password_passphrase_username`
- [ ] **Step 2: Run tests to verify failure**
  Run: `cd app && flutter test test/vault_shell_test.dart`
  Expected: FAIL。
- [ ] **Step 3: Implement three-pane shell, sidebar, list, detail, TOTP tile, and generator dialog**
  列表使用 `ListView.builder` 保证上千条目流畅滚动；密码与 TOTP 种子默认遮蔽，支持显隐切换与受保护剪贴板复制提示；在 `item_detail_pane.dart` 顶部明确展示 v1/v2 标签与 `SignatureInvalid` 告警。
- [ ] **Step 4: Run `flutter analyze && flutter test`**
  Run: `cd app && flutter analyze && flutter test test/vault_shell_test.dart`
  Expected: 0 issues, PASS。
- [ ] **Step 5: Commit**
  ```bash
  git add app/lib/ app/test/vault_shell_test.dart
  git commit -m "feat(app): add three-pane desktop vault shell, keyboard shortcuts, live TOTP, and generator"
  ```

---

### Task 7: Full 5-Type Item CRUD, v2/Org Editing, `V2→V1` Downgrade Dialog, Attachments, Folders & Screen QR Scan

**Files:**
- Create: `app/lib/features/editor/{item_editor_pane.dart,login_fields.dart,card_fields.dart,identity_fields.dart,ssh_key_fields.dart,attachments_section.dart,move_to_org_dialog.dart,folder_dialog.dart}`
- Modify: `app/lib/features/vault/{desktop_shell.dart,item_detail_pane.dart,sidebar_nav.dart}`
- Test: `app/test/editor_and_safety_test.dart`

**Interfaces:**
- Consumes: `vaultProvider`, `sessionProvider`, `bridgeProvider`, `VaultUiEvent.desktopEditRequested`。
- Produces: Login / Card / Identity / SecureNote / SSHKey 五类完整编辑器、自定义字段与 URI 匹配规则增删、屏幕扫码 TOTP 填入、附件上传/下载、文件夹增删改、移入回收站/恢复/彻底删除、浏览器 `DesktopEditRequested` 自动打开预填编辑表单、`SignatureInvalid`/`readOnly`/离线守卫与 `V2 -> V1` 降级确认框。

- [ ] **Step 1: Write failing editor & safety guard widget tests**
  In `app/test/editor_and_safety_test.dart`, add:
  - `test_five_item_types_create_and_edit_roundtrip`
  - `test_invalid_signature_blocks_edit_and_v2_to_v1_requires_dialog`（`SignatureInvalid` 条目编辑按钮禁用；将 `V2` 个人条目移入 `V1` 组织先弹出明确降级确认弹窗，取消不发送写请求、点击确认后才以 `confirmV1Downgrade: true` 提交）
  - `test_readonly_collection_and_offline_block_mutations`
  - `test_attachments_folders_and_screen_qr_scan_fill_totp`
  - `test_desktop_edit_requested_event_opens_prefilled_editor`
- [ ] **Step 2: Run tests to verify failure**
  Run: `cd app && flutter test test/editor_and_safety_test.dart`
  Expected: FAIL。
- [ ] **Step 3: Implement editor panes, attachments, org move dialog, folder dialog, and event wiring**
  `item_editor_pane.dart` 仅在在线、非 `readOnly` 且签名非 `Invalid` 时允许保存；遇到 `FrbError::DowngradeConfirmationRequired` 时自动拉起 `move_to_org_dialog` 二次确认。
- [ ] **Step 4: Run `flutter analyze && flutter test`**
  Run: `cd app && flutter analyze && flutter test test/editor_and_safety_test.dart`
  Expected: 0 issues, PASS。
- [ ] **Step 5: Commit**
  ```bash
  git add app/lib/ app/test/editor_and_safety_test.dart
  git commit -m "feat(app): add 5-type item editor, v2/org safety dialogs, attachments, folders, and screen QR scan"
  ```

---

### Task 8: System Tray, Close-to-Tray vs Quit-UI, Quick Access Overlay, Global Hotkey, Auto-Type, Settings & M2 CI

**Files:**
- Create: `app/lib/features/desktop/{tray_controller.dart,window_lifecycle.dart,quick_access_overlay.dart,settings_screen.dart}`
- Create: `.github/workflows/m2-ci.yml`
- Modify: `app/lib/main.dart`, `app/lib/app.dart`, `app/lib/features/vault/sidebar_nav.dart`
- Test: `app/test/desktop_lifecycle_test.dart`

**Interfaces:**
- Consumes: `window_manager`, `tray_manager`, `hotkey_manager`（均通过极薄 `DesktopWindowHost` / `TrayHost` / `HotkeyHost` 抽象注入便于测试）, `FreshWardenBridge`, `settingsProvider`。
- Produces:
  - 默认关窗 `[X]` 隐藏窗口至系统托盘（保留托盘、全局热键、Quick Access 与剪贴板所有权）；
  - 托盘菜单含：“打开 FreshWarden”、“Quick Access”、“立即锁定”、**“退出界面（仅留 `fw-agent`）”**（调用进程退出但不发 `agent stop`）；
  - Quick Access 搜索浮窗（模糊搜索、`Enter` 复制/触发 Auto-Type、复制 TOTP、`Esc` 隐藏）；
  - 设置页（自动锁定超时、剪贴板自动清空秒数、重启默认主密码说明、可选生物识别开关及 Linux 软件门控警示、全局热键配置与 Wayland Auto-Type 状态提示）；
  - `.github/workflows/m2-ci.yml`（`ubuntu-latest` / `macos-latest` / `windows-latest`：Rust fmt/clippy/test + `flutter analyze` + `flutter test` + 桌面端构建）。

- [ ] **Step 1: Write failing lifecycle, Quick Access & Wayland Auto-Type tests**
  In `app/test/desktop_lifecycle_test.dart`, add:
  - `test_close_hides_to_tray_and_quit_ui_preserves_agent`（模拟点击 `[X]` 断言仅调用 `hideWindow()` 且未退出进程；模拟托盘点击“退出界面（仅留 `fw-agent`）”断言触发 `exitUiProcess()` 且未调用 `stopAgent()`）
  - `test_quick_access_search_and_esc_hide`
  - `test_clipboard_autoclear_skips_changed_content_and_wayland_autotype_degrades`（触发 Wayland 受限 Auto-Type 时断言显示降级提示并提供一键复制按钮）
  - `test_settings_screen_persists_timeout_and_biometric_opt_in`
- [ ] **Step 2: Run tests to verify failure**
  Run: `cd app && flutter test test/desktop_lifecycle_test.dart`
  Expected: FAIL。
- [ ] **Step 3: Implement tray, window lifecycle, Quick Access, settings, and `.github/workflows/m2-ci.yml`**
  `m2-ci.yml` 在 `ubuntu-latest` 安装 `clang cmake ninja-build pkg-config libgtk-3-dev libayatana-appindicator3-dev libsecret-1-dev libxdo-dev` 后构建 `flutter build linux --release`（macOS / Windows 对应 `flutter build macos` / `flutter build windows`）。
- [ ] **Step 4: Run full Milestone 2 verification**
  Run:
  ```bash
  cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && (cd app && flutter analyze && flutter test)
  ```
  Expected: Rust 与 Flutter 全部检查与测试 PASS（0 errors / 0 warnings）。
- [ ] **Step 5: Commit**
  ```bash
  git add app/ .github/workflows/m2-ci.yml
  git commit -m "feat(app): add tray close-to-hide/quit-UI lifecycle, Quick Access, Auto-Type, settings, and M2 CI"
  ```

---

## Self-Review Checklist

- [x] **Spec coverage**: 覆盖规范 Milestone 2 全部要求（`fw-frb` `DesktopAgentClient`、Flutter 三栏桌面 UI、登录/2FA/OTP、五类条目 CRUD、v2/组织/降级弹窗/签名阻断、附件/文件夹/回收站、生成器、实时 TOTP、屏幕 QR 扫码、生物识别与重启默认主密码、系统托盘关窗隐藏与手动退出 UI、Quick Access、剪贴板自动清空、Auto-Type 与 Wayland 降级、三端 CI）。
- [x] **Review Focus**: 5 条高风险失败模式全部在对应 Task 中有具名测试覆盖。
- [x] **M1 follow-up closed**: Task 1 顺手闭环 M1 遗留的 `fw-cli` `fw login` / `fw logout` IPC 缺口。
- [x] **Type consistency**: `CoreClient`/`DesktopAgentClient`/`FrbError`/`VaultUiEvent`/`FreshWardenBridge`/`BiometricProvider`/`ClipboardProvider`/`ScreenshotProvider`/`AutoTypeProvider` 跨任务命名与签名一致。
- [x] **Host reality acknowledged**: 明确列出 NixOS 本机缺失 Linux 原生编译链的解法（`nix/desktop-shell.nix` + CI `ubuntu-latest`），`flutter test`/`flutter analyze` 本地可直接执行。
