# FreshWarden 开发文档

本文档面向参与 FreshWarden 开发、构建、测试与排错的开发者。面向普通用户的产品介绍与截图请返回 [README.md](../README.md)。

> 协议：[`GPL-3.0-only`](../Cargo.toml) · 编码代理规范：[AGENTS.md](../AGENTS.md) · 架构设计：[docs/superpowers/specs/2026-12-24-freshwarden-architecture-design.md](./superpowers/specs/2026-12-24-freshwarden-architecture-design.md)

## 1. 项目架构与目录结构

FreshWarden 采用 **统一 Rust 核心 + Flutter 跨平台 UI（`flutter_rust_bridge` v2）** 架构，`bitwarden/sdk-internal` 严格隔离在 `fw-crypto` 内：

| 路径 | 说明 |
| --- | --- |
| `core/crates/fw-crypto` | 唯一允许直接依赖 `bitwarden/sdk-internal` 的加密隔离层 |
| `core/crates/fw-api` | Bitwarden / Vaultwarden HTTP 与 Identity API 客户端（含 `Bitwarden-Client-Version: 2026.12.0` 与可选 `FW_BITWARDEN_CLIENT_VERSION` 覆盖） |
| `core/crates/fw-storage` | SQLite 加密镜像与离线缓存层 |
| `core/crates/fw-core` | 业务编排（同步、CRUD、v1/v2 路由、TOTP、附件、离线只读、自动重连、`ExportVault`/`ChangeMasterPassword`/`DeleteAccount`） |
| `core/crates/fw-agent` | 本地后台守护进程与 IPC 服务端（含无密文 `tracing` 日志与实时调试开关） |
| `core/crates/fw-cli` | `fw` 命令行工具与 4 字节小端序 Native Messaging stdio 桥 |
| `core/crates/fw-ffi` | 严格只读的 C ABI（供系统扩展 / Autofill / AppEx 使用，禁止 `.unwrap()`/panic） |
| `core/crates/fw-frb` | `flutter_rust_bridge` v2 桥接层（含 Android JNI Keystore 绑定与桌面端 Native Messaging 安装辅助） |
| `app/` | Flutter 跨平台客户端（`lib/l10n`、`lib/features`、`lib/state`、`android/`、`ios/`、`linux/`、`macos/`、`windows/`） |
| `browser/` | 浏览器扩展源码（`.mjs`，禁止任何本地持久化存储）与 Node.js 单测 |
| `packaging/` | 打包配置与 `validate-packaging.sh` / `validate-mobile.sh` 校验脚本 |
| `rules/ast-grep/` | 跨语言（Rust / Dart / Kotlin / JS）`ast-grep` 规则与测试用例 |
| `tests/docker-interop/` | 双 Docker（Vaultwarden 最新版 + 官方 Bitwarden Lite 最新版）端到端集成测试 |
| `docs/` | 架构、签名、发布、Flatpak 沙箱、互操作验证与产品截图 |

## 2. 工具链与环境准备

- **Rust 工具链**：由 [rust-toolchain.toml](../rust-toolchain.toml) 唯一维护（`channel = "1.100.1"`，组件 `rustfmt`、`clippy`）。Android 交叉编译需额外安装目标：
  ```bash
  rustup target add aarch64-linux-android
  ```
- **跨平台 CLI 工具**：由 [mise.toml](../mise.toml) 管理并锁定在 [mise.lock](../mise.lock)（`flutter = "3.50.4"`、`ast-grep = "0.51.4"`、`cargo-deny = "0.22.3"`、`flutter_rust_bridge_codegen = "2.13.0"`）。`mise.toml` 开启了 `idiomatic_version_file_enable_tools = ["rust"]`，会自动读取 `rust-toolchain.toml`，无需在 `mise.toml` 中重复写 Rust 版本。
  ```bash
  mise install
  ```
  修改 `mise.toml` 或 `rust-toolchain.toml` 后请执行 `mise lock`。
- **Linux 桌面编译依赖（NixOS / devenv）**：由 [devenv.nix](../devenv.nix) 提供 `clang`、`cmake`、`ninja`、`libclang`、`gtk3`、`libepoxy`、`libayatana-appindicator`、`keybinder3`、`libsecret`、`xdotool` 等。Linux 桌面 GUI 构建和运行必须在 `devenv shell` 中执行。
- **Android NDK**：交叉编译固定使用 NDK `28.2.13676358`，并附加 `-C link-arg=-Wl,-z,max-page-size=16384`。

## 3. 各平台自动编译 Rust 与运行

`flutter run` / `flutter build` 已在四个平台自动触发匹配 `Debug` / `Release` 的 Rust 编译（如需跳过并复用预编译产物，可设环境变量 `FW_SKIP_CARGO_BUILD=1`）：

- **Linux**（[app/linux/CMakeLists.txt](../app/linux/CMakeLists.txt)）：自动编译并打包 `libfw_frb.so`、`fw-agent` 与 `fw` CLI。
- **Windows**（[app/windows/CMakeLists.txt](../app/windows/CMakeLists.txt)）：自动编译并打包 `fw_frb.dll`、`fw-agent.exe` 与 `fw.exe`。
- **macOS**（[app/macos/Runner/build_rust.sh](../app/macos/Runner/build_rust.sh)）：Xcode 构建阶段自动编译并嵌入 `libfw_frb.dylib`、`fw-agent` 与 `fw`。
- **Android**（[app/android/app/build.gradle.kts](../app/android/app/build.gradle.kts)）：Gradle `buildRustLibs<Variant>` 任务自动交叉编译并暂存 `libfw_frb.so` 与 `libfw_ffi.a`（需安装 NDK `28.2.13676358`）。

修改 `core/crates/fw-frb/src/api.rs` 或 `dto.rs` 后重新生成绑定：

```bash
devenv shell -- bash -c 'mise exec -- flutter_rust_bridge_codegen generate'
```

### Linux 桌面端 GUI 运行（NixOS）

```bash
devenv shell -- bash -c 'cd app && mise exec -- flutter run -d linux'
```

构建 Release 版本：

```bash
devenv shell -- bash -c 'cd app && mise exec -- flutter build linux --release'
```

### Android 真机测试（arm64）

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

## 4. 本地测试与验证门禁

### Git Pre-Commit Hook（Lefthook）与 Mise 任务

仓库通过 [mise.toml](../mise.toml) 固定 `lefthook = "2.3.3"`，并使用 [lefthook.yml](../lefthook.yml) 并行执行按改动文件过滤的提交前静态检查（首次执行 `mise install` 时 `postinstall` 会自动运行 `lefthook install`）：

```bash
# 手动安装或更新 Git hook
mise run install-hooks

# 对全部文件运行 Lefthook pre-commit 静态检查
mise run pre-commit

# 跑与 GitHub CI 对齐的完整本地静态检查 + 单元测试
mise run check
```

> 本地 Git hook 可被未安装者或 `--no-verify` 跳过，强制门禁依赖 GitHub 分支保护规则要求 `CI (Static Checks & Unit Tests)` 全部通过。

### 静态检查与离线单元测试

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

若本机已安装 Android NDK `28.2.13676358`，同时检查 Android 交叉编译 Clippy：

```bash
export ANDROID_NDK_HOME="$HOME/Android/Sdk/ndk/28.2.13676358"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
export CC_aarch64_linux_android="$CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"
export AR_aarch64_linux_android="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-ar"
cargo clippy --target aarch64-linux-android -p fw-frb -p fw-ffi -- -D warnings
```

### 双 Docker 端到端集成测试（Vaultwarden 最新版 + 官方 Bitwarden Lite 最新版）

仓库内置了 `tests/docker-interop/` 一键脚本，会同时拉起 `vaultwarden/server:latest` 和官方 `ghcr.io/bitwarden/lite:latest`（SQLite 模式），自动注册临时测试账户并跑通全部 4 项 `interop_v1_v2` 实时联调用例（Vaultwarden v1 CRUD/离线只读、Vaultwarden `1.38+` blob cipher 往返、Bitwarden Lite 个人完整生命周期、Vaultwarden `1.38+` V2 个人/组织每条目密钥 + 只读集合守卫），以及 `ExportVault`、`ChangeMasterPassword`、`DeleteAccount` 和隔离 `fw-agent`/`fw` CLI 冒烟测试，结束后自动销毁容器与临时卷：

```bash
bash tests/docker-interop/run-interop.sh --pull
```

若本机已缓存镜像，可直接运行 `bash tests/docker-interop/run-interop.sh`。

### 手动单台 Vaultwarden 实例与 CLI 冒烟测试

> **注意**：Vaultwarden `2026.6.0` 已移除旧版 `/api/accounts/register`，注册测试账户需走 `/identity/accounts/register/send-verification-email` → `/identity/accounts/register/finish`。

```bash
# 启动临时 Vaultwarden 实例（数据仅放在 /tmp，测完删除）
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

用 `fw-core` 跑线上互操作测试（建好测试账号后执行）：

```bash
export FW_TEST_VW_URL="http://127.0.0.1:8222"
export FW_TEST_VW_EMAIL="e2e@example.com"
export FW_TEST_VW_PASSWORD="YourStrongTestPassword!"
cargo test -p fw-core --test interop_v1_v2 test_vaultwarden_v1_full_crud_and_offline_readonly -- --ignored --nocapture
```

手动验证 `fw-agent` + `fw` CLI（CRUD / TOTP / 锁库解锁）：

```bash
cargo build -p fw-agent -p fw-cli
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

## 5. 日志、调试与常见排错

- **结构化无密文日志**：
  - Rust 端（`fw-api` / `fw-core` / `fw-agent` / `fw-cli` / `fw-frb`）使用 `tracing`，严禁记录密码、令牌、查询参数或请求体。
  - 日志文件以 `0600` 权限写入 `$XDG_STATE_HOME/freshwarden/logs/`（默认 `~/.local/state/freshwarden/logs/`）下的 `fw-agent.log` 和 `fw-nm.log`。
  - 可通过客户端「设置 → 日志与调试模式」实时切换，或通过 `FW_DEBUG=1`、`fw-agent --debug`、`fw --debug` 开启详细日志。
- **`invalid_client_version` 登录报错**：
  - 若登录 Vaultwarden 报 `invalid_client_version` / `"Please update your app to continue using Bitwarden"`，通常是后台残留了旧版 `fw-agent` 进程或服务端要求更高的 `Bitwarden-Client-Version` 请求头（默认已设为 `2026.12.0`，支持通过 `FW_BITWARDEN_CLIENT_VERSION` 覆盖）。执行 `pkill -x fw-agent` 后重启应用即可。
- **浏览器扩展提示 `Specified native messaging host not found.`**：
  - 可在客户端「设置 → 浏览器扩展（Native Messaging）」填写 32 位扩展 ID 一键安装 manifest，或手动执行：
    ```bash
    ./app/build/linux/x64/debug/bundle/fw native-messaging install-manifest \
      --browser chromium \
      --extension-id <你的32位扩展ID>
    ```
  - 安装后在浏览器扩展管理页重新加载扩展。

## 6. 相关文档

- [AGENTS.md](../AGENTS.md)：仓库边界、安全红线、验证门禁与常见陷阱
- [docs/superpowers/specs/2026-12-24-freshwarden-architecture-design.md](./superpowers/specs/2026-12-24-freshwarden-architecture-design.md)：整体架构设计
- [docs/testing/m1-interop-verification.md](./testing/m1-interop-verification.md)：Vaultwarden v1 / 官方 Bitwarden v2 双向互操作验证清单
- [docs/mobile-architecture-and-signing.md](./mobile-architecture-and-signing.md)：移动端架构、Autofill / Credential Provider 与签名说明
- [docs/release-and-updates.md](./release-and-updates.md)：发布流程与更新机制
- [docs/linux-flatpak-sandbox.md](./linux-flatpak-sandbox.md)：Linux Flatpak 跨沙箱手工配置说明
