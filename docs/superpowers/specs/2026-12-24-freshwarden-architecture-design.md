# FreshWarden 架构设计规范

> **状态**：待最终批准（已完成独立架构审阅与关键决策确认）  
> **日期**：2026-12-24  
> **许可协议**：`GPL-3.0-only`  
> **定位**：基于统一 Rust 内核 + Flutter 跨平台 UI 的纯开源 Bitwarden / Vaultwarden 客户端生态

---

## 1. 项目意图与背景（Intent & Why）

**FreshWarden** 旨在用现代、纯开源的架构重写 Bitwarden 桌面与移动端客户端生态，解决现有方案的两个核心痛点：

1. **官方客户端资源占用高且扩展偏重**：官方 Bitwarden 桌面端基于 Electron，常驻内存较高；官方浏览器扩展在浏览器进程内嵌入完整解密与同步逻辑，增加了页面与扩展的内存和性能开销。
2. **社区标杆 NativeWarden 的结构性局限**：`hronro/nativewarden` 已验证了「Rust 内核 + 本地后台 Agent + 无状态浏览器扩展 + CLI + SSH Agent」这一优秀架构，但它为 macOS（AppKit）和 Windows（WinUI 3）分别维护原生壳，目前**缺少 Linux 桌面 GUI**、**无法复用到移动端**，且对 Bitwarden 新版 **v2 加密格式**账户目前保持**只读**（避免写回时降级损坏数据）。

**目标平台演进**：
- **桌面优先**：完整覆盖 **Linux（X11 & Wayland）**、**macOS（Apple Silicon & Intel）**、**Windows（10/11）**。
- **后续移动**：在复用同一套 Rust 内核与 Flutter UI 的前提下扩展 **Android** 与 **iOS**。

---

## 2. 目标、非目标与反目标（Goals / Non-Goals / Anti-Goals）

### 2.1 目标（Goals）
- **服务端兼容性**：完整兼容官方 Bitwarden（US / EU 云服务）与自托管 **Vaultwarden**。
- **v1 + v2 全读写支持**：完整支持 Bitwarden **v1（Classic AES-256-CBC-HMAC / RSA-OAEP）** 与 **v2 加密格式（COSE `CoseEncrypt0`、`XAES-256-GCM`、`XChaCha20-Poly1305`、签名校验与签发）** 的读取、创建、编辑、删除与附件操作，覆盖个人 Vault 与组织/集合（Organizations & Collections）条目。
- **对标 NativeWarden 全功能集**：
  - 五类条目完整 CRUD：Login、Card、Identity、Secure Note、SSH Key；
  - 收藏夹、回收站（移入/恢复/彻底删除）、文件夹、组织与集合、自定义字段、加密附件上传/下载；
  - 密码 / 助记词短语 / 用户名生成器；
  - 实时 TOTP 验证码计算、`otpauth://` 解析与屏幕二维码扫描；
  - Passkeys（WebAuthn 凭证生成、存储、断言签名与管理）；
  - 无状态浏览器扩展（Chrome / Edge / Firefox 及 Chromium 系浏览器）；
  - 完整命令行客户端 `fw`；
  - 内置本地 SSH Agent（带单次使用审批弹窗）；
  - 全局 Auto-Type（模拟键入）与全局快速访问浮窗（Quick Access）；
  - 生物识别解锁与平台系统级自动填充集成。
- **极低后台常驻开销**：关闭主窗口默认隐藏 Flutter 至系统托盘（保住托盘图标、全局热键、Quick Access 与 X11/Wayland 剪贴板所有权及自动清空计时器，无需额外维护三端原生托盘 helper）；托盘菜单显式提供**“退出界面（仅留 `fw-agent`）”**，释放 Flutter 进程后仅留纯 Rust `fw-agent` 在后台常驻（目标 RSS ≤ 25 MB），持续支撑浏览器扩展、CLI、SSH Agent 与定时锁定。
- **离线只读解锁**：断网时支持基于本地加密 SQLite 镜像与缓存 KDF/profile 完成离线解锁、浏览、搜索、复制与 TOTP 计算。

### 2.2 非目标（Non-Goals）
- 不实现 Bitwarden 服务端（仅客户端）。
- 一期不做**离线写入队列**与离线冲突合并（断网时支持离线解锁与只读查阅，新增/编辑/删除操作明确提示需联网）。
- 不包含 Bitwarden 商业专有功能（Enterprise SSO / Directory Connector、Secrets Manager 等）；严禁引入 `bitwarden/sdk-internal` 中的 `commercial` 或非 GPLv3 兼容 crate。
- 桌面一期不包含 Windows 系统级第三方 Passkey Provider API 深度集成（Web Passkeys 由无状态浏览器扩展完整覆盖，系统级集成留作后续增强）。
- Linux Flatpak 一期不内置自动化跨沙箱桥接（浏览器 Native Messaging、宿主 `SSH_AUTH_SOCK`、`ydotool` 等先由 `.deb` / AppImage 原生包完整覆盖；Flatpak 提供独立 GUI 与手工配置文档，自动化穿透延后至后续版本）。
- 不在单个发布周期内同时交付五端，按第 8 节的 4 个独立里程碑渐进落地。

### 2.3 反目标（Anti-Goals）
- **绝不静默降级或损坏 v2 账户数据**：禁止将 v2 账户条目降级为 v1 格式写回；遇到未识别的新版本加密封装时必须 fail-closed 阻断写入。
- **绝不在 Flutter UI 或浏览器扩展中持有明文密钥**，也不允许 UI/扩展直接依赖 `bitwarden/sdk-internal` 内部类型。
- **绝不做“放大版手机 App”桌面端**：桌面端必须提供三栏布局、键盘优先导航、全局快捷呼出、系统托盘与原生上下文菜单。
- **绝不引入许可证污染**：CI 强制运行 `cargo-deny` 校验所有依赖许可证与 `GPL-3.0-only` 兼容。

---

## 3. 核心约束与许可边界（Constraints & Licensing）

1. **开源协议**：整体采用 `GPL-3.0-only`，可合法兼容：
   - `bitwarden/sdk-internal` 中开源 crate 的 `GPL-3.0-only OR LicenseRef-Bitwarden-SDK` 双许可（按 GPL-3.0-only 选用）；
   - `hronro/nativewarden`（`GPL-3.0-only`）的设计参考与按需复用。
2. **上游 SDK 隔离约束**：Bitwarden 官方明确声明 `bitwarden/sdk-internal` 不承诺对外 API 稳定，可能随时出现破坏性改动。因此：
   - 必须在 `Cargo.toml` 中将 `bitwarden/sdk-internal` 锁定到**精确的 git commit SHA**（或官方 release tag）；
   - 整个 Rust Workspace 中**仅允许 `fw-crypto` 一个 crate 直接依赖**锁定版本的 `bitwarden/sdk-internal` 开源 crate（以 `bitwarden-crypto` 为主，如 v2 COSE/信封封装需要，可一并引入该锁定 commit 中其他 GPL-3.0-only 兼容的开源密码学/编码 crate，**严禁**引入任何 `commercial` crate）；
   - `fw-crypto` 向仓库内部暴露稳定的自研类型与 trait，屏蔽上游重构影响。
3. **平台原生硬约束**：
   - **macOS & iOS 系统级 AutoFill / Passkey**（Safari 与原生 App 填充）必须由独立签名打包的原生 Swift `.appex`（`ASCredentialProviderViewController`）实现，通过 App Group 与主 App 共享加密 SQLite 镜像（WAL 模式：主 App / `fw-agent` 独占写入与同步，`.appex` 只读打开）并静态链接 `fw-ffi`。
   - **扩展解锁与内存限制**：为避免高内存 Argon2id KDF 在 iOS/macOS 扩展进程内触发 OOM，并避免 fragile 的跨沙盒 XPC 依赖，允许主 App 在启用生物识别/系统填充时通过 Keychain Access Group（hardware-bound / biometric 保护）安全持久化**被封装的 `UserKey`**（绝非主密码明文）供 `.appex` 按需解锁；macOS 上 `.appex` 仅在执行系统级自动填充时按需解封，桌面后台长期常驻密钥仍仅由 `fw-agent` 持有。
   - **Android 系统级自动填充与 Passkey** 必须由 Kotlin `AutofillService` + Android 14+ `CredentialProviderService` 实现（链接 `fw-ffi` 或共享安全进程通道）。
   - **Linux 桌面碎片化**：必须显式区分 **X11** 与 **Wayland** 在剪贴板清空、全局快捷键、Auto-Type 键入与屏幕截图选区上的不同实现与降级路径。

---

## 4. 候选方案对比与选型结论（Approaches）

### 4.1 UI 与跨平台桥接方案对比

| 方案 | 桌面三端（Linux/macOS/Windows） | 后续移动端（Android/iOS） | 工具链与生态成本 | 决策 |
| --- | --- | --- | --- | --- |
| **Flutter + `flutter_rust_bridge` v2** | 统一自绘渲染，彻底避开 Linux WebKitGTK 在 Wayland / HiDPI / 输入法上的兼容性坑；默认关窗隐藏至托盘，也可手动退出 UI 仅留 Rust Agent | 唯一能用同一套 UI 达到高流畅度、原生手势与完整生态的跨平台方案 | 中等（Rust + Dart，FRB v2 对 async / Stream 支撑成熟） | **已选定** |
| **Tauri v2（Web 前端 + Rust）** | 桌面开发快、包小，但 Linux 强依赖系统 WebKitGTK，在 Wayland / Nvidia / 输入法场景下问题多 | 仅 WebView 套壳，难以满足密码管理器在移动端的填充、键盘与生物识别体验预期 | 低（Rust + TS） | 弃用 |
| **Qt 6（QML）+ `cxx-qt`** | Linux（尤其 KDE）原生质感最好，GPLv3 下可用 Qt 开源版 | 移动端现代交互质感与插件生态明显弱于 Flutter | 高（需同时维护 Cargo + CMake + Qt SDK + C++，`cxx-qt` 生态小） | 弃用 |

### 4.2 内核方案选型

- **已选定**：自建分层 Rust Workspace，底层密码学封装锁定版本的 `bitwarden/sdk-internal` 开源 crate（不自行手搓 v2 COSE/AEAD/签名算法），上层本地 Agent、IPC 协议、CLI、SSH Agent 与无状态浏览器扩展架构参考 `hronro/nativewarden`。
- **放弃纯手搓 v2 加密**：v2 涉及 COSE 信封、密钥层级、AEAD 扩展 nonce 与签名绑定，手搓风险高且难以跟随官方协议演进。
- **放弃直接把 `sdk-internal` 全量当作客户端内核**：它不包含本地后台守护进程、IPC、无状态浏览器扩展通信、SSH Agent、CLI、离线 SQLite 缓存与各平台生物识别/钥匙串封装。

---

## 5. 总体架构与模块拓扑（System Architecture & Crate Topology）

### 5.1 进程与通信拓扑

```text
=========================== 桌面模式（Linux / macOS / Windows） ===========================

  ┌──────────────────┐   ┌────────────────┐   ┌─────────────────────────┐   ┌────────────┐
  │   Flutter GUI    │   │   fw-cli (fw)  │   │  Browser Ext (MV3)      │   │ ssh / git  │
  │  (关窗隐藏托盘 / │   │   终端命令行    │   │  (零密文 / 零解密逻辑)   │   │  客户端    │
  │   可手动彻底退出)│   │                │   │                         │   │            │
  └────────┬─────────┘   └───────┬────────┘   └────────────┬────────────┘   └─────┬──────┘
           │ fw-frb              │                         │ Native Messaging     │ SSH Agent
           │ (DesktopAgentClient)│                         ▼                      │ Socket/Pipe
           │                     │              ┌─────────────────────┐           │
           │                     │              │ fw native-messaging │           │
           │                     │              └──────────┬──────────┘           │
           └─────────────────────┴─────────────────────────┴──────────────────────┘
                                           │
                     Local IPC（Unix Socket 0600 + peer UID / Windows SID ACL Pipe）
                                           ▼
                 ┌──────────────────────────────────────────────────────────┐
                 │                 fw-agent（常驻 Rust 守护进程）            │
                 │  · 唯一持有解锁态内存密钥（Zeroizing）                     │
                 │  · 内置 SSH Agent Server（带单次审批请求事件流）           │
                 │  · Native Messaging Relay & 版本协商                     │
                 │  · 单调时钟 + 墙钟双重闲置/休眠超时锁定                    │
                 └─────────────────────────┬────────────────────────────────┘
                                           ▼
                 ┌──────────────────────────────────────────────────────────┐
                 │                fw-core（共享领域与业务引擎）               │
                 └───────┬─────────────────┼─────────────────┬──────────────┘
                         ▼                 ▼                 ▼
                   ┌──────────┐      ┌──────────┐     ┌────────────┐
                   │fw-crypto │      │  fw-api  │     │ fw-storage │
                   │(隔离SDK) │      │ (HTTP/WS)│     │ (SQLite密文)│
                   └──────────┘      └──────────┘     └────────────┘

  * macOS 可选独立进程：Swift AutoFill/Passkey .appex ──► fw-ffi (静态库) + App Group 共享密文缓存

============================== 移动端模式（Android / iOS） ===============================

  ┌────────────────────────────────────┐      ┌─────────────────────────────────────┐
  │            Flutter GUI             │      │  Native AutoFill / Passkey Extension │
  │  fw-frb (EmbeddedCoreClient)       │      │  iOS .appex / Android AutofillService│
  └─────────────────┬──────────────────┘      └──────────────────┬──────────────────┘
                    │ 进程内直接调用                              │ C ABI / FFI
                    ▼                                            ▼
           ┌─────────────────┐                          ┌─────────────────┐
           │     fw-core     │◄─────────────────────────┤     fw-ffi      │
           └─────────────────┘                          └─────────────────┘
```

### 5.2 Rust Workspace（`core/`）Crate 职责与单向依赖

严格保持无循环单向依赖：

```text
fw-crypto   (leaf: 唯一依赖锁定版 bitwarden/sdk-internal 开源 crate)
fw-api      (leaf: HTTP REST / Identity / SignalR-WebSocket)
fw-storage  (leaf: bundled rusqlite 密文镜像 + SecretStore trait)
   │
   ▼
fw-core     (聚合领域层：依赖 fw-crypto + fw-api + fw-storage)
   ├──► fw-agent  (桌面常驻进程：IPC Server + SSH Agent + NM Relay + 锁定调度)
   │       └──► fw-cli  (二进制 fw：CLI + fw native-messaging + 按需拉起 fw-agent)
   ├──► fw-frb    (flutter_rust_bridge v2：CoreClient trait + 双端实现)
   └──► fw-ffi    (极薄 C ABI 静态库：供 macOS/iOS .appex 与 Android Kotlin 服务调用)
```

各 crate 职责边界：

1. **`fw-crypto`**
   - 唯一允许引入锁定 commit 的 `bitwarden-crypto`（开源 GPLv3 部分）的 crate。
   - 封装 `CryptoEngine` trait：KDF（PBKDF2-SHA256 / Argon2id）、密钥衍生与包装、内存密钥（全部使用 `Zeroizing` 并在锁定时主动清零）。
   - 提供 v1 与 v2 统一加解密接口、签名校验/签发接口，以及 **Fail-closed 版本写入守卫**。
   - 对外只暴露 `fw-crypto` 自有类型，禁止透出任何 `bitwarden_crypto::*` 类型。

2. **`fw-api`**
   - 基于 `reqwest` + `rustls` 实现 Bitwarden REST 与 Identity API 客户端。
   - 支持官方 US / EU 及任意自托管 Vaultwarden URL（含自定义 CA 证书支持，便于内网自托管）。
   - 覆盖 OAuth2 登录/令牌刷新、**官方云端新设备邮件验证（New-Device Verification）**、API Key 登录（`client_id` / `client_secret`，便于 `fw-cli` 与无头环境）、两步验证（TOTP / Email / WebAuthn / YubiKey）、全量/增量 Sync、Cipher / Folder / Collection / Attachment CRUD、版本 revision 检查（Login with Device 审批流留作 M3 之后增强）。
   - 集成 SignalR / WebSocket 推送通道，断线自动降级为指数退避轮询。

3. **`fw-storage`**
   - 使用 bundled `rusqlite`（静态链接）持久化**密文态** Vault 镜像、同步游标、缓存的 KDF/profile 元数据（用于离线解锁只读）与加密附件缓存（明文永不落盘）。
   - 数据表自 Day 1 按 `AccountId` 分区，为未来多账户切换预留结构（一期 UI 先交付单账户完整体验）。
   - 定义 `SecretStore` trait，抽象各平台系统钥匙串（macOS/iOS Keychain、Windows Credential Manager / DPAPI、Linux Secret Service、Android Keystore），用于安全保存生物识别解锁封装密钥与刷新令牌。

4. **`fw-core`**
   - 五端 100% 共享的领域引擎：
     - `VaultSession`：解锁态内存明文索引、增量模糊搜索、分组与排序；
     - URI 匹配引擎：支持 Bitwarden 标准匹配规则（Base Domain / Host / Starts With / Exact / Regular Expression / Never）与等价域名规则；
     - 五类条目 CRUD 与**未知字段透传（passthrough）**，确保编辑写回不丢弃服务端新增字段；离线态下所有写操作返回明确的 `NetworkRequired` 错误（只读查阅/复制/TOTP 正常可用）；
     - 生成器：密码、助记词短语、用户名（含 email subaddressing / 随机词）；
     - TOTP 引擎：`otpauth://` / `otpauth-migration://` 解析、RFC 6238 实时计算；
     - Passkey 引擎：WebAuthn credential 创建、CBOR/COSE 编码、断言签名与 RP ID 验证；
     - **双重超时锁定策略**：同时记录单调时钟（monotonic）与系统墙钟（wall-clock），确保设备休眠唤醒后按真实流逝时间立即锁定并清零内存密钥。

5. **`fw-agent`**（仅桌面端）
   - 独立轻量的纯 Rust 守护进程，桌面端唯一持有解锁态密钥的进程。
   - **IPC 传输安全与角色隔离**：
     - 威胁模型以**同 OS 用户 UID / Windows 当前用户 SID 为信任边界**（与 ssh-agent / gpg-agent / NativeWarden 一致）；
     - Linux / macOS：用户私有运行时目录下的 Unix Domain Socket（目录 `0700`、Socket `0600`），服务端校验 Peer UID 等于当前用户 UID；
     - Windows：Named Pipe，配置仅允许当前用户 SID 访问的独占 DACL，拒绝远程与低完整性连接；
     - 在此基础上额外提供**独立受限的 Native Messaging 端点**（纵深防御），仅开放浏览器所需的最小能力集（匹配、填充、Passkey、保存/更新提示），屏蔽导出全库、删除账户与修改主密码等高危操作，避免扩展缺陷放大风险。
   - **IPC 协议**：长度前缀 + 结构化帧（JSON 或 CBOR），显式携带 `AGENT_PROTOCOL_VERSION`，支持请求/响应与服务端事件流推送（Vault 锁定/解锁、同步完成、SSH 签名单次审批请求、浏览器“保存/在桌面端编辑”唤起事件）。
   - **内置 SSH Agent Server**：
     - 支持从 Vault 的 SSH Key 条目提供密钥枚举与签名，默认**每次使用弹窗审批**（可按会话/时间窗配置宽限）；
     - macOS / Linux 暴露独立 Socket 路径并提供 `SSH_AUTH_SOCK` 配置指引；
     - Windows 智能检测系统自带 `openssh-ssh-agent` 管道状态，空闲时可绑定默认 `\\.\pipe\openssh-ssh-agent`，被占用时自动避让至自有管道并提示用户。
   - **Native Messaging Relay Endpoint**：运行在上述独立受限端点上，对接 `fw native-messaging` 并维护与浏览器扩展的协议版本协商。

6. **`fw-cli`**（二进制：`fw`）
   - 完整 CLI 命令集：`login`、`logout`、`unlock`、`lock`、`status`、`sync`、`list`、`search`、`get`、`add`、`edit`、`delete`、`restore`、`totp`、`gen`、`ssh-agent`、`agent (start/stop/status)`。
   - 提供 `fw native-messaging` 子命令作为 Chrome / Edge / Firefox 的 Native Messaging 宿主桥接器。
   - 若检测到 `fw-agent` 未运行，按需静默拉起。

7. **`fw-frb`**
   - 基于 `flutter_rust_bridge` v2 生成 Dart ↔ Rust 强类型异步与 Stream 绑定。
   - 定义统一 `CoreClient` trait，提供两种实现：
     - `DesktopAgentClient`：通过本地 IPC 连接 `fw-agent`（UI 本身不持有密钥）；
     - `EmbeddedCoreClient`：移动端进程内直连 `fw-core`。
   - 对 Flutter 业务层完全透明，切换平台无需改动页面状态逻辑。

8. **`fw-ffi`**
   - 极薄 C ABI 静态库（搭配自动生成 C 头文件），仅暴露原生自动填充与 Passkey 扩展所需的最小安全接口（会话状态检查、按域名/App ID 匹配、单项解密、Passkey 断言）。
   - 供 macOS / iOS Swift `.appex` 与 Android Kotlin AutoFill 服务链接使用。

---

## 6. Bitwarden v2 加密读写与防损坏设计（v2 Editing & Data Safety）

v2 加密读写是 FreshWarden 相对 NativeWarden 的核心突破点，必须以**“零静默损坏、零降级”**为最高原则。

### 6.1 加密版本识别与混合 Vault
- 同步时根据 `profile.key`、服务端 `userDecryptionOptions`、加密字符串/信封头部格式，为**个人 Vault** 以及**每个组织（Organization）** 独立判定 `EncryptionProfile`：
  - `V1`（Classic：`AES-256-CBC-HMAC` + `RSA-OAEP`）
  - `V2`（COSE `CoseEncrypt0`、`XAES-256-GCM` / `XChaCha20-Poly1305` + 签名）
  - `Unknown(tag)`（未识别的未来格式）
- 支持**混合 Vault**：同一账户内历史 v1 条目与新建/迁移的 v2 条目共存；按条目自身信封格式路由解密，新建条目严格遵循所属容器（个人或对应组织）的当前策略。

### 6.2 读取与签名校验路径
- 解密前自动识别信封格式并分派给 `fw-crypto`。
- 若条目或密钥携带有 v2 数字签名：执行验证并将校验状态（`Verified` / `Missing` / `Invalid`）附加到内存模型；若出现 `Invalid`，UI 显著告警且禁止盲目覆盖写回。

### 6.3 写入路径与安全守卫
1. **Fail-closed 版本守卫**：在构造写入请求前检查容器与原条目的 `EncryptionProfile`。若为 `Unknown`，或当前 `fw-crypto` 未支持其加密版本，**立即返回明确错误并阻断写入**，绝不回退为 v1。
2. **字段透传（Unknown Field Passthrough）**：反序列化服务端 Cipher JSON 时保留所有未知字段与未编辑子字段，写回时原样带回，防止误删官方新版本引入的扩展数据。
3. **v2 封装与签名**：
   - 使用条目所属容器（个人 UserKey 或对应 OrgKey）经 `fw-crypto` 调用锁定版 `bitwarden-crypto` 生成 `CoseEncrypt0` 密文（按策略选用 `XAES-256-GCM` 或 `XChaCha20-Poly1305`）；
   - 处理条目级密钥（per-cipher key，若账户启用）与对应签名签发；
   - 携带原条目 `revisionDate` 进行乐观并发检查，冲突时拉取最新远端版本并提示用户合并/重试。
4. **组织条目编辑与跨版本移动**：写操作前校验用户对目标 Collection 的写权限（排除 `readOnly` / `hidePasswords` 限制冲突）；移动或共享条目时按目标组织的 `OrgKey` 与其 `EncryptionProfile` 重新加密。若从 `V2` 个人 Vault 移入 `V1` 组织，允许按协议重加密为 `V1`，但**必须向用户弹出明确的降级确认提示**，严禁静默降级。
5. **附件加密**：上传/下载附件按所属条目的密钥与加密格式执行流式/分块加解密，本地临时缓存严格加密。

### 6.4 双向互通验证矩阵
Milestone 1 完成的硬性验收标准：
- **单元测试**：覆盖 `bitwarden/sdk-internal` 官方加密测试向量与边界用例（v1/v2 混合、多组织、空字段、Unicode、大附件、Unknown 版本拒绝写入）。
- **互通测试**：
  1. 本地 **Vaultwarden** 实例（覆盖经典 v1 全量 CRUD、附件、组织、TOTP、Passkey）；
  2. 官方 **Bitwarden v2 测试账户（全量覆盖）**：
     - 覆盖**个人 v2 条目、组织 v2 条目、条目级密钥（per-cipher key）与签名校验/签发**；
     - FreshWarden 新建/编辑 → 官方 Web/Desktop/Mobile 正确解密、校验签名通过且可继续编辑；
     - 官方客户端新建/编辑（含组织 v2 条目与附件）→ FreshWarden 正确解密 → FreshWarden 修改字段写回 → 官方客户端再次验证无损坏、无未知字段丢失、无版本降级。

---

## 7. Flutter 跨平台 UI 与生态集成（UI & Platform Integration）

### 7.1 Flutter 响应式 UI 与桌面交互规范
- **桌面端（宽屏）**：经典三栏布局（侧栏分类/文件夹/集合/状态 + 中栏搜索与虚拟滚动列表 + 右栏详情/实时 TOTP/编辑表单）。
  - 键盘优先：全局快捷键导航、搜索聚焦、回车复制/填充、Esc 关闭弹窗；
  - **Quick Access 浮窗**：全局热键唤出轻量搜索浮窗，毫秒级搜索复制或触发 Auto-Type；
  - **系统托盘与进程生命周期**：
    - 点击窗口关闭按钮默认**隐藏 Flutter 窗口到系统托盘**，保持托盘图标、Quick Access 全局热键与 X11/Wayland 剪贴板所有权及自动清空计时器持续有效（无需额外维护三端原生托盘 helper）；
    - 托盘菜单提供**“退出界面（仅留 `fw-agent`）”**，用于极致省内存时手动释放 Flutter 进程，后台仅保留 `fw-agent`（≤ 25 MB RSS）支撑浏览器扩展、CLI 与 SSH Agent（此时无常驻托盘与全局热键）；
    - 后续点击桌面快捷方式、CLI 唤起命令或收到浏览器“在桌面端编辑”事件时，若 Flutter 已退出则重新拉起窗口并直连现有解锁会话。
- **移动端（窄屏）**：自适应切换为单栏视图 + 底部导航栏 + 移动端手势与表单布局。
- **屏幕扫码 TOTP**：
  - 桌面端：调用平台截屏/选区能力获取图像，在 Rust 侧使用 `rqrr` / `rxing` 解码 `otpauth://` URI 并直接填入编辑器；
  - 移动端：调用相机扫码插件解码。

### 7.2 无状态浏览器扩展（`browser/`）
- 采用 **Manifest V3**，统一支持 Chrome、Edge、Firefox 及 Chromium 系浏览器。
- **严格无状态**：扩展自身不保存任何 Vault 数据、不缓存明文密码、不含密码学解密代码；仅向宿主上报当前标签页 URL、表单字段元数据与用户触发的动作。
- **通信链路**：Content Script ↔ Background Service Worker ↔ Native Messaging ↔ `fw native-messaging` ↔ `fw-agent`。
- **独立协议版本**：维护 `BROWSER_PROTOCOL_VERSION`（独立于 `AGENT_PROTOCOL_VERSION`），扩展与桌面 App 错位升级时能给出清晰兼容提示而非静默失败。
- **核心交互**：
  - 当前站点登录项匹配与一键/右键填充；
  - 实时 TOTP 复制/悬浮提示；
  - WebAuthn **Passkey 拦截**（创建与登录断言由 `fw-agent` 完成）：
    - Vault 处于锁定状态时，`fw-agent` 立即返回 `locked` 状态而不抢占浏览器焦点，由扩展展示“解锁 FreshWarden”按钮供用户主动唤起；
    - Vault 已解锁但站点要求 `userVerification: "required"` 时，触发一次显式的生物识别验证（未配置生物识别时弹显式主密码/确认框），保持 WebAuthn UV 语义真实。
  - 检测到新登录或密码变更时弹出“保存 / 更新 / 在桌面端编辑”提示（点击“在桌面端编辑”经 `fw-agent` 事件流唤起 Flutter 编辑器并预填表单）。

### 7.3 平台原生集成矩阵

| 能力 | Linux（X11 / Wayland） | macOS | Windows（10 / 11） | Android / iOS |
| --- | --- | --- | --- | --- |
| **系统安全存储** | Secret Service（libsecret / KWallet） | Keychain Services | Credential Manager / DPAPI | Android Keystore / iOS Keychain |
| **生物识别解锁** | `fprintd` / Polkit（默认关闭，需用户显式开启并标注为软件门控；无硬件自动降级主密码） | Touch ID / Apple Watch | Windows Hello | BiometricPrompt / Face ID & Touch ID |
| **剪贴板自动清空** | X11 原生；Wayland 按合成器适配（wl-clipboard / fallback） | NSPasteboard（标记敏感） | Win32 Clipboard（排除历史/云同步） | 系统剪贴板（标记敏感 + 过期清空） |
| **全局 Auto-Type** | X11：`xdo` / XTest；Wayland：Portal / `ydotool`（受限环境明确提示） | Accessibility API (`CGEvent`) | `SendInput` | 不适用（由系统填充替代） |
| **全局热键 / Quick Access** | X11 原生；Wayland 优先 GlobalShortcuts Portal，否则提供 CLI 唤起命令供 DE 绑定 | Carbon / CGEvent Hotkey | `RegisterHotKey` | 不适用 |
| **系统级 AutoFill & Passkey** | 无系统统一协议（依赖浏览器扩展 + Auto-Type） | Swift `.appex`（`ASCredentialProviderViewController` + `fw-ffi`） | 浏览器扩展覆盖 Web（原生 Passkey Provider 留作后续增强） | Android：`AutofillService` + `CredentialProviderService`；iOS：Swift `.appex` |
| **SSH Agent** | Unix Socket（`SSH_AUTH_SOCK`） | Unix Socket（`SSH_AUTH_SOCK`） | Named Pipe（智能避让 `openssh-ssh-agent`） | 不适用 |
| **桌面常驻进程** | `fw-agent`（可选 systemd user unit 或按需启动） | `fw-agent`（LaunchAgent 或按需启动） | `fw-agent`（随登录启动或按需启动） | 不使用 Daemon（进程内 `EmbeddedCoreClient`） |

---

## 8. 项目规模与四阶段里程碑（Sizing & Roadmap）

本项目属于**多阶段大型跨平台客户端工程**，拆分为 4 个独立、可验证、可交付的里程碑：

### Milestone 1：Rust 内核、v1/v2 全读写、`fw-agent` 与 `fw-cli`
- 搭建 `core/` Rust Workspace 与 `cargo-deny` GPLv3 许可证检查；
- 锁定 `bitwarden/sdk-internal` commit，完成 `fw-crypto` 隔离封装（v1 + v2 读写、签名校验、fail-closed 守卫）；
- 完成 `fw-api`、`fw-storage`（按 `AccountId` 分区）、`fw-core`（CRUD、未知字段透传、TOTP、生成器、URI 匹配、Passkey 基础、双时钟锁定）；
- 完成 `fw-agent` 本地 IPC 与 `fw-cli`（`fw`）；
- **出口门禁**：通过第 6.4 节的全部测试向量、Vaultwarden v1 集成测试，以及官方 Bitwarden v2 全量双向互通编辑验证（覆盖个人 v2、组织 v2、per-cipher key 与签名校验/签发）。

### Milestone 2：Flutter 桌面三端主应用（Linux / macOS / Windows）
- 搭建 `fw-frb`（`DesktopAgentClient`）与 Flutter 三栏桌面 UI；
- 交付完整登录/2FA、五类条目 CRUD（含 v2 与组织条目）、附件、文件夹/集合、回收站、生成器、实时 TOTP、设置；
- 交付系统托盘（默认关窗隐藏到托盘 + 菜单提供“退出界面仅留 `fw-agent`”）、Quick Access 全局浮窗、生物识别解锁、屏幕 QR 扫码 TOTP、剪贴板自动清空与全局 Auto-Type（含 Wayland 降级提示）。

### Milestone 3：桌面生态闭环与系统级集成
- 交付 `browser/` 无状态 Manifest V3 浏览器扩展（Chrome / Edge / Firefox）与 `fw native-messaging` 桥接（含 Passkey Web 拦截与“在桌面端编辑”联动）；
- 交付 `fw-agent` 内置 SSH Agent Server 与 Flutter 单次授权审批弹窗（含 Windows 管道冲突避让）；
- 交付 macOS 原生 Swift `.appex` AutoFill & Passkey 扩展（经 `fw-ffi` 静态库）；
- 完成三端桌面安装打包、自动更新策略与签名/公证发布流水线：
  - Linux：**`.deb` / AppImage** 作为全功能主推原生包（完整支持 Native Messaging、SSH Agent 与 Auto-Type）；**Flatpak** 仅提供独立 GUI 包（best-effort），附带手工配置沙箱权限的说明文档，自动化跨沙箱桥接留作后续增强；
  - macOS：`.dmg`（签名与公证）；
  - Windows：MSI / MSIX。

### Milestone 4：Android & iOS 移动端
- 实现 `fw-frb` 的 `EmbeddedCoreClient`（移动端进程内直连 `fw-core`）；
- 适配 Flutter 移动端单栏/底部导航 UI、生物识别与相机扫码 TOTP；
- 交付 Android Kotlin `AutofillService` + Android 14+ `CredentialProviderService`；
- 交付 iOS 原生 Swift `.appex` AutoFill & Passkey 扩展。

---

## 9. 留给后续规划/实现的事项（Left to Builder）与默认决策清单（Our Calls）

### 9.1 留给实现阶段的细节（Left to Builder）
- Flutter 内部状态管理选型（如 Riverpod / Bloc）与组件库视觉细节；
- `rusqlite` schema migration 具体方案与索引调优；
- IPC 帧序列化最终选用 CBOR 还是 JSON（须满足带长度前缀与版本协商）；
- SignalR/WebSocket 推送帧解析 crate 与重连参数；
- Linux 各发行版具体分发格式优先级与桌面端 CI 矩阵细节。

### 9.2 已拍板决策与默认工程决策清单

#### 用户已拍板的核心决策
1. **技术栈选型**：Rust 统一内核（封装锁定版 `bitwarden/sdk-internal` 开源密码学 crate，不手搓 v2 加密；上层参考 `hronro/nativewarden`）+ Flutter 跨平台 UI（`flutter_rust_bridge` v2），覆盖 Linux / macOS / Windows 并为 Android / iOS 预留统一 UI。
2. **开源协议锁定 `GPL-3.0-only`**：纯开源，兼容 `bitwarden/sdk-internal` 开源部分与 `hronro/nativewarden`。
3. **桌面关闭窗口驻留策略（A）**：关闭主窗口默认隐藏 Flutter 到系统托盘（保留托盘图标、全局热键、Quick Access 与剪贴板所有权）；托盘菜单另提供“退出界面（仅留 `fw-agent`）”供手动释放 Flutter 进程。
4. **离线模式边界（A）**：支持基于加密 SQLite 镜像与缓存 KDF/profile 的离线解锁与**只读查阅/复制/TOTP**；一期不做离线写入队列与冲突合并。
5. **M1 Bitwarden v2 验证范围（全量覆盖）**：Milestone 1 硬性出口门禁包含官方 Bitwarden v2 测试账户的双向编辑互通，覆盖个人 v2、组织 v2、per-cipher key 与签名校验/签发。
6. **Linux Flatpak 支持定位（A）**：M3 以 `.deb` / AppImage 等原生包保证浏览器扩展、SSH Agent 与 Auto-Type 全功能可用；Flatpak 仅作为独立 GUI（best-effort）并附手工沙箱配置文档，自动化跨沙箱穿透后续补齐。

#### 默认工程决策清单（Our Calls — 请审阅时核对）
1. **双运行模式架构**：桌面端使用独立常驻 `fw-agent` 进程（支撑浏览器/CLI/SSH 与手动退出 UI 后的极低内存常驻）；移动端使用进程内直连 `EmbeddedCoreClient`。
2. **数据层 Day 1 预留多账户，一期 UI 先做单账户**：避免后期重构 SQLite schema 和 `SecretStore` key 命名空间。
3. **严格依赖隔离与许可证审计**：仅 `fw-crypto` 允许直接依赖锁定 commit 的 `bitwarden/sdk-internal` 开源 crate，CI 强制 `cargo-deny`。
4. **四阶段交付顺序**：先用 Milestone 1 在无 UI 干扰下彻底验证 v2 加密写入与官方互通，再推进 Flutter 桌面 UI、桌面生态（扩展/SSH/`.appex`），最后做 Android/iOS。
5. **SSH Agent 默认单次使用确认**：安全性优先，后续可在会话内提供临时免确认宽限选项。
6. **macOS 与 Windows 桌面一期先以无状态扩展覆盖 Web Passkey**：macOS 紧随 Milestone 3 落地 Swift `.appex` 系统级填充与 Passkey；Windows 系统级第三方 Passkey Provider 列入后续增强。
7. **重启后默认要求输入主密码**：`fw-agent` / App 重启或系统重启后默认需主密码解锁一次；同时提供可选开关，允许用户在系统钥匙串支持下显式开启跨重启生物识别快速解锁（Linux 软件门控方案明确提示安全差异）。
8. **Login Flows 边界**：官方云端强制的新设备邮件验证与 `fw-cli` 常用的 API Key 登录纳入 M1；Login with Device 审批流延后至 M3 之后。
9. **扩展 `.appex` 与 `fw-agent` 协作**：macOS/iOS `.appex` 通过 App Group 只读访问 SQLite 镜像（WAL 模式，主 App/`fw-agent` 独占写入与同步），启用生物识别时使用 Keychain Access Group 持久化硬件/生物保护的封装 `UserKey`，避免在扩展进程内执行 Argon2id。
10. **IPC 信任边界**：以同 OS 用户 UID / Windows 用户 SID 为信任边界，并额外拆分受限 Native Messaging 端点做纵深防御（不引入繁琐的扩展手动配对流程）。
11. **WebAuthn Passkey 交互**：锁定时返回 `locked` 不抢焦点；已解锁但要求 `userVerification: "required"` 时触发显式 OS/密码二次确认。
12. **跨版本组织移动**：从 `V2` 个人 Vault 移入 `V1` 组织时允许按目标组织协议重加密为 `V1`，但必须弹出明确的降级确认提示，禁止静默降级。
