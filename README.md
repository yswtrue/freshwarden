# FreshWarden

纯开源（`GPL-3.0-only`）跨平台 Bitwarden / Vaultwarden 客户端：统一 Rust 核心（`bitwarden/sdk-internal` 严格隔离在 `fw-crypto`）+ Flutter 界面（`flutter_rust_bridge` v2），覆盖 v1 与 Bitwarden v2 加密读写、离线只读、桌面驻留与系统集成、浏览器扩展 Native Messaging 与移动端 Autofill / Credential Provider / Keystore。

> 协议：[`GPL-3.0-only`](./Cargo.toml) · 编码代理规范：[AGENTS.md](./AGENTS.md) · 架构设计：[docs/superpowers/specs/2026-12-24-freshwarden-architecture-design.md](./docs/superpowers/specs/2026-12-24-freshwarden-architecture-design.md)

## 核心特性

- **双版本加密核心（Rust）**：支持 Vaultwarden v1 与官方 Bitwarden v2（`7.` COSE_Encrypt0、per-cipher key、组织只读集合拦截、未知 JSON 字段无损保留、签名校验 fail-closed）。
- **账户与密码库数据管理**：支持 `ExportVault`（明文 JSON / RFC 4180 CSV / 密码保护加密 JSON）、`ChangeMasterPassword`（保持外层 `2.`/`7.` 封装与内层 V1/V2 `UserKey` 不降级，轮换后自动锁定）与 `DeleteAccount`（主密码二次校验、云端删除并原子清空本地 SQLite + `SecretStore`），均严格拒绝 Native Messaging 浏览器端调用。
- **离线只读模式**：已同步账户断网可解锁查看条目、TOTP 与缓存附件，写操作 fail-closed 返回 `CoreError::NetworkRequired`。
- **桌面端（Linux / macOS / Windows）**：系统托盘驻留、全局快捷键 Quick Access、Secret Service/系统钥匙串、自动锁定、内置 SSH Agent、Auto-Type；桌面端启动时自动拉起同级 `fw-agent`，完全退出（托盘退出、关闭「最小化到托盘」后点 `[X]`、或 `SIGINT`/`SIGTERM`）时会先锁定并优雅关闭 `fw-agent`。
- **CLI 与浏览器扩展**：`fw` CLI + `fw-agent` 守护进程，支持 4 字节小端序 Native Messaging 协议连接 [`browser/`](./browser/) 扩展。
- **移动端（Android / iOS）**：Android Keystore 经 JNI 同步桥接（秘密不跨 Dart isolate）、AutofillService（兼容 API 26–32 与 API 33+ `Field.Builder`）、CredentialProviderService 与二维码扫描。iOS 侧仍需在 macOS/Xcode 环境补齐对应 Swift `register_mobile_secret_store` 绑定。
- **多语言与 5 平台文案**：完整支持英文 / 简体中文（`en` / `zh`），并按 `linux` / `macOS` / `windows` / `android` / `iOS` 动态适配平台文案。

## 目录结构

| 路径 | 说明 |
| --- | --- |
| `core/crates/fw-crypto` | 唯一允许直接依赖 `bitwarden/sdk-internal` 的加密隔离层 |
| `core/crates/fw-api` | Bitwarden / Vaultwarden HTTP 与 Identity API 客户端 |
| `core/crates/fw-storage` | SQLite 加密镜像与离线缓存层 |
| `core/crates/fw-core` | 业务编排（同步、CRUD、v1/v2 路由、TOTP、附件、离线只读） |
| `core/crates/fw-agent` | 本地后台守护进程与 IPC 服务端 |
| `core/crates/fw-cli` | `fw` 命令行工具与 Native Messaging stdio 桥 |
| `core/crates/fw-ffi` | 严格只读的 C ABI（供系统扩展 / Autofill / AppEx 使用） |
| `core/crates/fw-frb` | `flutter_rust_bridge` v2 桥接层（含 Android JNI Keystore 绑定） |
| `app/` | Flutter 跨平台客户端（`lib/l10n`、`lib/features`、`android/`、`ios/`、`linux/`） |
| `browser/` | 浏览器扩展源码与 Node.js 单测 |
| `packaging/` | 打包配置与 `validate-packaging.sh` / `validate-mobile.sh` 校验脚本 |
| `rules/ast-grep/` | 跨语言（Rust / Dart / Kotlin / JS）`ast-grep` 规则与测试用例 |
| `docs/` | 架构、签名、发布、Flatpak 沙箱与 M1 互操作验证文档 |

## 工具链与环境准备

- **Rust 工具链**：由 [rust-toolchain.toml](./rust-toolchain.toml) 唯一维护（`channel = "1.100.1"`，组件 `rustfmt`、`clippy`）。Android 交叉编译需额外安装目标：
  ```bash
  rustup target add aarch64-linux-android
  ```
- **跨平台 CLI 工具**：由 [mise.toml](./mise.toml) 管理并锁定在 [mise.lock](./mise.lock)（`flutter = "3.50.4"`、`ast-grep = "0.51.4"`、`cargo-deny = "0.22.3"`、`flutter_rust_bridge_codegen = "2.13.0"`）。`mise.toml` 开启了 `idiomatic_version_file_enable_tools = ["rust"]`，会自动读取 `rust-toolchain.toml`，无需在 `mise.toml` 中重复写 Rust 版本。
  ```bash
  mise install
  ```
- **Linux 桌面编译依赖（NixOS / devenv）**：由 [devenv.nix](./devenv.nix) 提供 `clang`、`cmake`、`ninja`、`libclang`、`gtk3`、`libepoxy`、`libayatana-appindicator`、`keybinder3`、`libsecret`、`xdotool` 等。Linux 桌面 GUI 构建和运行必须在 `devenv shell` 中执行。

## 本地测试指南

### 1. 静态检查与离线单元测试（日常必跑）

在仓库根目录执行：

```bash
# 代码规范与 AST 规则
mise exec -- ast-grep test
mise exec -- ast-grep scan --error

# 打包与移动端配置校验
bash packaging/scripts/validate-packaging.sh
bash packaging/scripts/validate-mobile.sh

# Rust 格式化、Clippy、单元测试与许可证检查
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --quiet
mise exec -- cargo-deny check licenses

# 浏览器扩展单元测试
(cd browser && node --test)

# Flutter 静态分析与单元测试
(cd app && mise exec -- dart analyze --fatal-infos && mise exec -- flutter analyze && mise exec -- flutter test)
```

若本机已安装 Android NDK `28.2.13676358`，可同时检查 Android 交叉编译 Clippy：

```bash
export ANDROID_NDK_HOME="$HOME/Android/Sdk/ndk/28.2.13676358"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
export CC_aarch64_linux_android="$CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"
export AR_aarch64_linux_android="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-ar"
cargo clippy --target aarch64-linux-android -p fw-frb -p fw-ffi -- -D warnings
```

### 2. 双 Docker 端到端集成测试（Vaultwarden 最新版 + 官方 Bitwarden Lite 最新版）

仓库内置了 `tests/docker-interop/` 一键脚本，会同时拉起 `vaultwarden/server:latest` 和官方 `ghcr.io/bitwarden/lite:latest`（SQLite 模式），自动注册临时测试账户并跑通 CRUD、附件、离线只读、`ExportVault`、`ChangeMasterPassword`、`DeleteAccount` 以及隔离 `fw-agent`/`fw` CLI 冒烟测试，结束后自动销毁容器与临时卷：

```bash
bash tests/docker-interop/run-interop.sh --pull
```

若本机已缓存镜像，可直接运行 `bash tests/docker-interop/run-interop.sh`。

手动启动单台 Vaultwarden 实例的说明如下：

> **注意**：Vaultwarden `2026.6.0` 已移除旧版 `/api/accounts/register`，注册测试账户需走 `/identity/accounts/register/send-verification-email` → `/identity/accounts/register/finish`。

```bash
# 启动临时 Vaultwarden 2026.6.0 实例（数据仅放在 /tmp，测完删除）
mkdir -p /tmp/fw-vw-e2e-data
docker run -d --name fw-vw-e2e \
  -p 127.0.0.1:8222:80 \
  -e SIGNUPS_ALLOWED=true \
  -e ROCKET_PORT=80 \
  -v /tmp/fw-vw-e2e-data:/data \
  vaultwarden/server:2026.6.0

# 等待服务就绪
curl -fsS http://127.0.0.1:8222/api/alive
```

用 `fw-core` 跑线上互操作测试（在 Web UI 或注册接口建好测试账号后执行）：

```bash
export FW_TEST_VW_URL="http://127.0.0.1:8222"
export FW_TEST_VW_EMAIL="e2e@example.com"
export FW_TEST_VW_PASSWORD="YourStrongTestPassword!"
cargo test -p fw-core --test interop_v1_v2 test_vaultwarden_v1_full_crud_and_offline_readonly -- --ignored --nocapture
```

手动验证 `fw-agent` + `fw` CLI（CRUD / TOTP / 锁库解锁）：

```bash
cargo build -p fw-agent -p fw-cli
# 使用临时目录与 --primary socket，避免污染真实配置
export XDG_DATA_HOME="/tmp/fw-e2e-xdg/data"
export XDG_CONFIG_HOME="/tmp/fw-e2e-xdg/config"
mkdir -p /tmp/fw-e2e-desktop "$XDG_DATA_HOME" "$XDG_CONFIG_HOME"

./target/debug/fw-agent --server-url http://127.0.0.1:8222 --primary /tmp/fw-e2e-desktop/agent.sock &
FW_AGENT_PID=$!

./target/debug/fw --socket /tmp/fw-e2e-desktop/agent.sock status
./target/debug/fw --socket /tmp/fw-e2e-desktop/agent.sock login --email e2e@example.com --server-url http://127.0.0.1:8222
./target/debug/fw --socket /tmp/fw-e2e-desktop/agent.sock list
# 添加安全笔记需使用 --item-type note（不是 secure-note）
./target/debug/fw --socket /tmp/fw-e2e-desktop/agent.sock add --item-type note --name "CLI Smoke Note" --notes "hello"
# 解锁已同步账户需显式传 --account <ID>
./target/debug/fw --socket /tmp/fw-e2e-desktop/agent.sock lock
./target/debug/fw --socket /tmp/fw-e2e-desktop/agent.sock unlock --account "<ACCOUNT_ID>"
```

验证完毕后清理临时进程、容器与目录：

```bash
kill "$FW_AGENT_PID" 2>/dev/null || true
docker rm -f fw-vw-e2e
rm -rf /tmp/fw-vw-e2e-data /tmp/fw-e2e-desktop /tmp/fw-e2e-xdg
```

官方 Bitwarden v2 与 Vaultwarden v1 的完整双向互操作清单见 [docs/testing/m1-interop-verification.md](./docs/testing/m1-interop-verification.md)。

### 3. 各平台 `flutter run / build` 自动编译 Rust 说明

`flutter run` / `flutter build` 已在四个平台自动触发匹配 `Debug` / `Release` 的 Rust 编译（如需跳过并复用预编译产物，可设环境变量 `FW_SKIP_CARGO_BUILD=1`）：

- **Linux**（[app/linux/CMakeLists.txt](./app/linux/CMakeLists.txt)）：自动编译并打包 `libfw_frb.so` 与 `fw-agent`。
- **Windows**（[app/windows/CMakeLists.txt](./app/windows/CMakeLists.txt)）：自动编译并打包 `fw_frb.dll` 与 `fw-agent.exe`。
- **macOS**（[app/macos/Runner/build_rust.sh](./app/macos/Runner/build_rust.sh)）：Xcode 构建阶段自动编译并嵌入 `libfw_frb.dylib` 与 `fw-agent`。
- **Android**（[app/android/app/build.gradle.kts](./app/android/app/build.gradle.kts)）：Gradle `buildRustLibs<Variant>` 任务自动交叉编译并暂存 `libfw_frb.so` 与 `libfw_ffi.a`（需安装 NDK `28.2.13676358`）。

### 4. Linux 桌面端 GUI 运行（NixOS）

Linux 桌面端依赖 `libepoxy.so.0`、GTK3、`appindicator`、`keybinder3` 与 `libsecret`，请务必在 `devenv shell` 内运行：

```bash
devenv shell -- bash -c 'cd app && mise exec -- flutter run -d linux'
```

如需构建 release 版本：

```bash
devenv shell -- bash -c 'cd app && mise exec -- flutter build linux --release'
```

> **排错提示（`invalid_client_version`）**：若登录 Vaultwarden 报 `invalid_client_version` / `"Please update your app to continue using Bitwarden"`，通常是后台残留了旧版 `fw-agent` 进程或服务端要求更高的 `Bitwarden-Client-Version` 请求头（默认已设为 `2026.12.0`，也可用环境变量 `FW_BITWARDEN_CLIENT_VERSION` 临时覆盖）。执行 `pkill -x fw-agent` 后重新启动应用即可。

### 5. Android 真机测试（arm64）

现在可直接让 Gradle 自动编译并打包对应的 Rust 库：

```bash
export ANDROID_NDK_HOME="$HOME/Android/Sdk/ndk/28.2.13676358"
(cd app && mise exec -- flutter build apk --debug --target-platform android-arm64)
adb reverse tcp:8222 tcp:8222
adb install -r app/build/app/outputs/flutter-apk/app-debug.apk
```

如需手动预编译并跳过 Gradle 内置 Cargo 构建，可将 `libfw_frb.so` 放入 `app/android/app/src/main/jniLibs/arm64-v8a/`、`libfw_ffi.a` 放入 `app/android/app/src/main/rust-libs/arm64-v8a/`（均已在 `.gitignore` 忽略），再加 `FW_SKIP_CARGO_BUILD=1`。

测试完毕后清理端口转发与暂存的预编译产物：

```bash
adb reverse --remove tcp:8222
rm -rf app/android/app/src/main/jniLibs app/android/app/src/main/rust-libs
```

## 相关文档

- [AGENTS.md](./AGENTS.md)：仓库边界、安全红线、验证门禁与常见陷阱
- [docs/testing/m1-interop-verification.md](./docs/testing/m1-interop-verification.md)：Vaultwarden v1 / 官方 Bitwarden v2 双向互操作验证清单
- [docs/linux-flatpak-sandbox.md](./docs/linux-flatpak-sandbox.md)：Linux Flatpak 跨沙箱手工配置说明
- [docs/mobile-architecture-and-signing.md](./docs/mobile-architecture-and-signing.md)：移动端架构、Autofill / Credential Provider 与签名说明
- [docs/release-and-updates.md](./docs/release-and-updates.md)：发布流程与更新机制
