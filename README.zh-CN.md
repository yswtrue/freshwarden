<p align="center">
  <img src="./app/assets/icons/app_icon_256.png" width="96" alt="FreshWarden 图标" />
</p>

<h1 align="center">FreshWarden</h1>

<p align="center">
  纯开源（<code>GPL-3.0-only</code>）跨平台 <strong>Bitwarden / Vaultwarden</strong> 密码管理客户端。<br />
  统一 Rust 安全核心 + Flutter 原生体验，同时支持官方 Bitwarden v2 加密与自托管 Vaultwarden v1。
</p>

<p align="center">
  <a href="./README.md">English</a> · <strong>简体中文</strong>
</p>

<p align="center">
  <a href="#应用截图">应用截图</a> ·
  <a href="#核心功能">核心功能</a> ·
  <a href="#平台支持">平台支持</a> ·
  <a href="./docs/compatibility-matrix.md">兼容矩阵</a> ·
  <a href="#安全与隐私">安全与隐私</a> ·
  <a href="./PRIVACY.md">隐私政策</a> ·
  <a href="./docs/DEVELOPMENT.md">开发文档</a>
</p>

---

## 应用截图

### 桌面端主界面（深色三栏）
导航栏、条目列表与详情面板同屏展示，支持 `v1` / `v2` 加密标识、签名校验徽章、实时 TOTP 动态口令倒计时与通行密钥（Passkeys）。

![FreshWarden 桌面端深色三栏主界面](./docs/screenshots/desktop-vault-dark.png)

### 浅色模式与密码生成器
内置随机密码、密码短语与用户名生成器，支持自定义长度、字符集与避混淆字符。

![FreshWarden 浅色模式与密码生成器](./docs/screenshots/desktop-generator-light.png)

### 登录页（支持官方云与自托管）
可快速切换 US / EU 官方云或自托管 Vaultwarden 地址，支持自定义 CA 证书、主密码与 API 密钥登录。

![FreshWarden 登录页](./docs/screenshots/desktop-login.png)

### 设置中心与移动端视图

| 桌面端设置中心 | 移动端密码库 |
| :---: | :---: |
| ![FreshWarden 设置中心](./docs/screenshots/desktop-settings.png) | ![FreshWarden 移动端视图](./docs/screenshots/mobile-vault.png) |

---

## 核心功能

### 全面兼容 Bitwarden v1 / v2 与自托管 Vaultwarden
- 同时支持 **官方 Bitwarden（含 v2 加密格式）** 与 **自托管 Vaultwarden**，严格保留条目密钥与未知字段，杜绝静默降级。
- 支持 **自定义 CA 证书（PEM）**、主密码或 **API Key** 登录。
- 支持两步登录（2FA）：**TOTP 验证器**、**Email 验证码**、**Duo**、**YubiKey OTP** 及新设备邮箱验证（WebAuthn / FIDO2 登录交互弹窗尚未支持）。

### 完整的密码库管理
- 完整支持 8 类条目：**登录凭证**、**安全笔记**、**卡片**、**身份信息**、**SSH 密钥**、**银行账户**、**驾驶证**、**护照**（兼容 Legacy 与最新 `SealedCipherBlob` 格式），以及自定义字段、URI 匹配规则与通行密钥（Passkeys）查看。
- 内置 **实时 TOTP 动态口令** 与倒计时环，支持扫码导入 `otpauth://`。
- 内置 **密码 / 密码短语 / 用户名生成器**。
- 支持 **文件夹**、**组织与集合**（只读集合自动拦截修改）、**搜索（`Ctrl+K`）**、**收藏**、**回收站** 与 **加密附件** 上传/下载。

### 离线只读与自动在线重连
- 已同步账户在断网时仍可解锁浏览条目、查看 TOTP 与已缓存附件；离线状态下自动禁止写入以防数据冲突。
- 重新打开应用并解锁时会自动尝试恢复在线同步，网络不可达时平滑回退到离线只读模式。

### 桌面端深度集成
- **系统托盘驻留** 与 **全局快捷键 Quick Access**，关闭主窗口后可隐藏至托盘继续工作；完全退出时自动锁定密码库并关闭后台服务。
- **可选生物识别解锁**（对接系统钥匙串 / 生物识别认证）。
- **内置 SSH Agent** 与交互式授权审批弹窗。
- **Auto-Type 自动输入**，快速填充用户名与密码。

### 浏览器扩展联动
- 支持连接 **Chromium、Google Chrome、Brave、Microsoft Edge、Firefox**。
- 通过本地 **Native Messaging** 安全通信，**不在浏览器存储中持久化任何密码或主密钥**。
- 在客户端 **「设置 → 浏览器扩展（Native Messaging）」** 中填写扩展 ID 即可一键安装宿主配置。
- 官方商店扩展 ID：
  - **Chrome Web Store：** `mklhjhmjolnhbfimjnnicbgejncfgjjk`
  - **Microsoft Edge Add-ons：** `hcjnikmmbnbbaocapgdkcclhmboccelp`
  - **Firefox Add-ons (AMO)：** `freshwarden@yswtrue.github.io`
- 详见 [隐私政策（PRIVACY.md）](./PRIVACY.md) 与 [浏览器扩展商店发布指南](./docs/browser-store-publishing.md)。

### 移动端原生体验
- **Android**：密钥通过系统 **Android Keystore** 原生安全托管（秘密不经过 UI 隔离层），支持系统 **自动填充（AutofillService）**、**Passkey 凭证提供者（CredentialProviderService）** 与二维码扫码。
- **iOS**：已完成界面与架构预留，原生 Keystore 绑定仍需在 macOS / Xcode 环境下补齐。

### 账户自主与日常体验
- 支持 **导出密码库**（明文 JSON / CSV / 密码保护加密 JSON）、**修改主密码** 与 **安全删除账户**（均需主密码校验，且禁止浏览器扩展发起）。
- **自动锁定**、**剪贴板自动清空**、**重启后始终要求重新解锁**。
- 完整支持 **简体中文 / English** 与 **浅色 / 深色 / 跟随系统** 主题。
- 内置 **日志与调试模式** 开关，可随时查看、复制或清空不含任何敏感信息的诊断日志。

---

## 平台支持

| 平台 | 当前状态 | 主要能力 |
| --- | --- | --- |
| **Linux** | 已可用 | 三栏界面、托盘驻留、全局快捷键、Secret Service、Auto-Type、SSH Agent、浏览器联动 |
| **macOS** | 已构建支持 | 桌面界面、系统钥匙串、托盘/快捷键、自动打包 `fw-agent` 与 `fw` |
| **Windows** | 已构建支持 | 桌面界面、系统凭据库、托盘/快捷键、自动打包 `fw-agent` 与 `fw` |
| **Android** | 已可用 | 移动端界面、Keystore 原生存储、AutofillService、CredentialProviderService、扫码 |
| **iOS** | 待真机收尾 | 移动端界面与架构已就绪，Swift Keystore 绑定需在 macOS / Xcode 补齐 |
| **浏览器扩展** | 已可用 | Native Messaging 安全通信、零浏览器本地持久化 |

> 使用 Linux Flatpak 打包环境时，浏览器跨沙箱配置请参考 [Linux Flatpak 沙箱说明](./docs/linux-flatpak-sandbox.md)。
>
> NixOS 用户可直接通过 Flake 安装并启用 Cachix 二进制缓存，详见 [NixOS Flake 安装与 Cachix 缓存配置](./docs/nixos-flake-and-cache.md)。

---

## 安全与隐私

- **纯开源协议**：严格遵循 `GPL-3.0-only`，透明可审计。
- **零遥测与零第三方云中转**：客户端仅直接连接你指定的 Bitwarden / Vaultwarden 服务器。
- **无浏览器本地持久化**：密码与解锁状态绝不写入 `localStorage` / `chrome.storage` 等扩展存储。
- **无密文日志**：即使开启调试模式，也不记录密码、令牌、请求体或查询参数。
- **fail-closed 防护**：只读集合禁止写入、签名校验失败禁止覆盖、离线状态下禁止变更。
- 浏览器扩展的完整权限说明与零数据收集声明见 [PRIVACY.md](./PRIVACY.md)。

---

## 快速上手

1. 启动 FreshWarden，选择 **US / EU 官方云** 或切换到 **自托管** 并填入服务器地址（如 `https://vault.example.com`）。
2. 输入邮箱与主密码（或切换为 API 密钥）登录；如开启两步验证，按提示完成 TOTP / 邮箱 / Duo / YubiKey 验证。
3. 如需搭配浏览器扩展使用，进入 **设置 → 浏览器扩展（Native Messaging）**，选择浏览器并填入扩展 ID 点击安装，随后重载扩展。

---

## 开发与贡献

构建步骤、工具链配置（Rust / Flutter / mise / devenv / Android NDK）、双 Docker 集成测试与调试排错均已独立整理至：

- **[开发文档（docs/DEVELOPMENT.md）](./docs/DEVELOPMENT.md)**
- [Bitwarden / Vaultwarden 兼容矩阵](./docs/compatibility-matrix.md)
- [浏览器扩展商店发布指南](./docs/browser-store-publishing.md)
- [隐私政策（PRIVACY.md）](./PRIVACY.md)
- [架构设计文档](./docs/superpowers/specs/2026-12-24-freshwarden-architecture-design.md)
- [Vaultwarden / Bitwarden 互操作验证清单](./docs/testing/m1-interop-verification.md)
- [移动端架构与签名说明](./docs/mobile-architecture-and-signing.md)
- [发布与更新说明](./docs/release-and-updates.md)
- [Linux Flatpak 跨沙箱说明](./docs/linux-flatpak-sandbox.md)

## 许可证

本项目基于 [GPL-3.0-only](./Cargo.toml) 开源。
