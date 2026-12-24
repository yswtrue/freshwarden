# Milestone 1: Rust Core, v1/v2 Editing, Agent & CLI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 构建并验证 FreshWarden Milestone 1：一个纯 `GPL-3.0-only` 的分层 Rust Workspace（`fw-crypto`、`fw-storage`、`fw-api`、`fw-core`、`fw-agent`、`fw-cli`），完整支持 Bitwarden v1 与 v2 加密读写（个人 v2、组织 v2、条目级密钥与签名校验/签发）、Vaultwarden 兼容、离线只读解锁、headless 本地 IPC 守护进程以及 CLI / Native Messaging 桥接。

**Architecture:** 采用严格无循环单向依赖的分层 Rust Workspace：唯一由 `fw-crypto` 依赖锁定 commit SHA 的开源 `bitwarden/sdk-internal` 密码学 crate；`fw-core` 聚合密码学、加密 SQLite 镜像与 HTTP/WS API 并实现领域逻辑；桌面端解锁态内存密钥仅驻留于无头 `fw-agent` 进程（暴露主用户私有 IPC 端点与独立受限 Native Messaging 端点）；`fw-cli` 提供完整 `fw` 命令集与浏览器 Native Messaging 宿主桥接。

**Tech Stack:** Rust (2021 edition), Cargo Workspace, pinned `bitwarden/sdk-internal` (`bitwarden-crypto` 等 GPL-3.0-only 开源 crate), `zeroize`, `reqwest` + `rustls`, `rusqlite` (bundled, WAL), `tokio`, `serde` / `serde_json`, `clap`, `cargo-deny`, `wiremock`。

**Spec:** [2026-12-24-freshwarden-architecture-design.md](file:///home/yswtrue/Codes/freshwarden/docs/superpowers/specs/2026-12-24-freshwarden-architecture-design.md)

## Global Constraints

- 开源协议严格为 `GPL-3.0-only`；CI 强制执行 `cargo deny check licenses`，严禁引入 `bitwarden/sdk-internal` 中任何 `commercial` 或 GPL-3.0 不兼容依赖。
- `bitwarden/sdk-internal` 必须在 `Cargo.toml` 中锁定精确 git commit SHA，且整个 workspace **仅允许 `fw-crypto`** 直接依赖；禁止任何 `bitwarden_*` 类型透出 `fw-crypto`。
- Crate 依赖保持单向无环：`fw-crypto`、`fw-api`、`fw-storage`（叶子层）→ `fw-core` → `fw-agent` → `fw-cli`。
- 明文密码/密钥/笔记**永不落盘**；`fw-storage` 仅持久化密文镜像与 KDF/profile 元数据，自 Day 1 按 `AccountId` 分区，并启用 SQLite WAL 模式（Unix 文件权限 `0600`）。
- 所有内存密钥必须由 `Zeroizing` 托管并在锁定/Drop 时清零；闲置锁定同时校验单调时钟（monotonic）与系统墙钟（wall-clock），确保休眠唤醒后立即锁定。
- v2 安全守卫遵循 **fail-closed**：绝不静默将 `V2` 数据降级为 `V1`；遇到 `Unknown(tag)` 加密版本必须阻断写入；写回时无损保留所有服务端未知/未编辑 JSON 字段；从 `V2` 个人 Vault 移入 `V1` 组织必须显式传入 `confirm_v1_downgrade: true`。
- 离线模式为**只读**：支持基于本地加密 SQLite 与缓存 KDF/profile 离线解锁、浏览、搜索、复制与 TOTP；所有写操作返回 `CoreError::NetworkRequired`。
- 本地 IPC 以同 OS 用户 UID（Linux/macOS：目录 `0700`、Socket `0600`、校验 Peer UID）或 Windows 当前用户 SID 独占 DACL Named Pipe 为信任边界，并额外拆分独立受限的 Native Messaging 端点（屏蔽导出全库、删除账户、修改主密码等高危请求）；协议显式校验 `AGENT_PROTOCOL_VERSION` 与 `BROWSER_PROTOCOL_VERSION`。
- Milestone 1 出口门禁必须同时通过：官方测试向量、本地 Vaultwarden v1 集成测试，以及官方 Bitwarden v2 双向互通编辑验证（覆盖个人 v2、组织 v2、per-cipher key 与签名校验/签发）。

## Review Focus

1. **混合 Vault 或未知加密版本下发生静默 `V2 -> V1` 降级或损坏写入**：编辑 v2 条目或遇未来版本信封（如 `99.`）时不得降级或覆盖 → 由 Task 3 `test_v2_fail_closed_and_no_silent_downgrade` 与 Task 6 `test_v2_to_v1_org_move_requires_explicit_confirm` 锁定。
2. **v2 数字签名被篡改却被静默接受或覆盖写回**：签名校验失败时必须标记 `SignatureStatus::Invalid` 并阻断覆盖写回 → 由 Task 3 `test_v2_invalid_signature_flags_and_blocks_overwrite` 与 Task 6 `test_invalid_signature_blocks_update` 锁定。
3. **笔记本休眠/挂起导致单调时钟暂停、唤醒后未及时锁定**：墙钟跨越超时阈值后必须立即触发锁定并清零内存密钥 → 由 Task 6 `test_dual_clock_locks_immediately_after_wall_clock_sleep_jump` 锁定。
4. **编辑写回时丢弃官方新增的未知 JSON 字段**（如未来新字段或未触碰的 `fido2Credentials`/`sshKey` 子字段）→ 由 Task 5 `test_raw_cipher_json_preserves_extra_fields` 与 Task 6 `test_cipher_edit_preserves_unknown_json_fields` 锁定。
5. **受限 Native Messaging 端点越权调用高危接口，或明文秘密泄漏到 SQLite 磁盘文件**：NM 端点必须拒绝导出/改密/删库请求，磁盘文件原始字节中不得出现明文秘密 → 由 Task 7 `test_restricted_nm_endpoint_rejects_privileged_requests` 与 Task 4 `test_storage_file_contains_zero_plaintext_secrets` 锁定。

---

## File Structure

- `Cargo.toml` — Workspace 定义、统一依赖版本、`[workspace.package]` (`license = "GPL-3.0-only"`) 与 `sdk-internal` 精确 commit 锁定声明。
- `deny.toml` — `cargo-deny` 许可证白名单配置（强制 GPL-3.0-only 兼容，禁绝 commercial 依赖）。
- `.github/workflows/m1-ci.yml` — M1 CI：fmt、clippy、test、cargo-deny。
- `core/crates/fw-crypto/`
  - `Cargo.toml` — 唯一依赖锁定版 `bitwarden-crypto`（及其他必要 GPL-3.0-only 开源子 crate）的 crate。
  - `src/lib.rs` — 公共导出与 `CryptoEngine` trait。
  - `src/error.rs` — `CryptoError` 枚举。
  - `src/types.rs` — `EncryptionProfile`、`SignatureStatus`、`KdfConfig`、`MasterKey`、`UserKey`、`OrgKey`、`CipherKey`、`SigningKeyHandle`、`VerifyingKeyHandle`、`EncryptedBlob`、`DecryptedPayload`、`EncryptContext`、`DecryptContext`。
  - `src/kdf.rs` — PBKDF2-SHA256 与 Argon2id 密钥衍生及 master password hash。
  - `src/v1.rs` — Classic AES-256-CBC-HMAC 与 RSA-OAEP 加解密及附件加解密。
  - `src/v2.rs` — v2 `CoseEncrypt0`（`XAES-256-GCM` / `XChaCha20-Poly1305`）、per-cipher key、org v2 key 解包与附件封装。
  - `src/signing.rs` — v2 数字签名签发与校验。
  - `src/router.rs` — `detect_profile`、统一加解密路由与 fail-closed 版本守卫。
  - `tests/workspace_boundary.rs` — 通过 `cargo metadata` 校验依赖隔离与零 commercial crate。
  - `tests/v1_vectors.rs` — 官方 v1 KDF / CBC-HMAC / RSA 测试向量。
  - `tests/v2_roundtrip.rs` — v2 COSE / AEAD / per-cipher key / org v2 / 签名 / fail-closed 测试。
- `core/crates/fw-storage/`
  - `Cargo.toml` — `rusqlite`（bundled）等依赖。
  - `src/lib.rs` — 公共导出。
  - `src/error.rs` — `StorageError`。
  - `src/models.rs` — `AccountId`、`StoredAccountProfile`、`SyncSnapshot`。
  - `src/migrations.rs` — 按 `account_id` 分区的 SQLite schema 初始化与迁移。
  - `src/db.rs` — `VaultStore`（WAL、`0600`、密文镜像 CRUD 与加密附件缓存）。
  - `src/secret_store.rs` — `SecretStore` trait、`InMemorySecretStore`、`OsSecretStore`。
  - `tests/storage_tests.rs` — 多账户隔离、WAL、离线重开、零明文扫描测试。
- `core/crates/fw-api/`
  - `Cargo.toml` — `reqwest`（rustls）、`serde`、`tokio-tungstenite` 等。
  - `src/lib.rs` — 公共导出。
  - `src/error.rs` — `ApiError`、`TwoFactorProvider`。
  - `src/config.rs` — `ServerEndpoints`（US / EU / self-hosted + custom CA PEM）。
  - `src/auth.rs` — prelogin、OAuth2 密码登录、新设备邮件 OTP、API Key 登录、2FA 与 token 自动刷新。
  - `src/sync.rs` — `SyncResponse` 与 `RawCipherJson`（含 `#[serde(flatten)] extra` 未知字段透传）。
  - `src/ciphers.rs` — Cipher CRUD、soft delete、restore、permanent delete 与 `409` revision 检查。
  - `src/folders.rs` — Folder CRUD。
  - `src/attachments.rs` — 附件上传/下载接口。
  - `src/realtime.rs` — SignalR / WebSocket 推送订阅（断线降级轮询）。
  - `tests/api_mock_tests.rs` — 基于 `wiremock` 的全接口 mock 测试。
- `core/crates/fw-core/`
  - `Cargo.toml` — 依赖 `fw-crypto`、`fw-storage`、`fw-api`。
  - `src/lib.rs` — 公共导出 `VaultCore`。
  - `src/error.rs` — `CoreError`。
  - `src/clock.rs` — `Clock` trait、`SystemClock`、`MockClock`。
  - `src/models.rs` — 五类条目领域模型（Login / Card / Identity / SecureNote / SshKey）、Folder、Collection、Organization、AttachmentMeta、Passkey 摘要。
  - `src/uri_match.rs` — Bitwarden 标准 URI 匹配规则与等价域名规则。
  - `src/totp.rs` — RFC 6238 计算与 `otpauth://` / `otpauth-migration://` 解析。
  - `src/generator.rs` — 密码、助记词短语与用户名生成器。
  - `src/passkey.rs` — WebAuthn credential 创建、CBOR/COSE 编码、断言签名与 RP ID 校验。
  - `src/lock_policy.rs` — 单调时钟 + 墙钟双重闲置/休眠超时锁定策略。
  - `src/session.rs` — `VaultSession` 内存明文索引、模糊搜索、登录与离线/在线解锁。
  - `src/crud.rs` — 混合 v1/v2 读写、组织 Collection 写权限校验、跨版本移动确认、附件加解密与未知字段透传。
  - `tests/core_tests.rs` — 领域全功能与 Review Focus 单测。
  - `tests/interop_v1_v2.rs` — `#[ignore]` 实机互通测试（Vaultwarden v1 + 官方 Bitwarden v2 全量）。
- `core/crates/fw-agent/`
  - `Cargo.toml` — 依赖 `fw-core`、`tokio`。
  - `src/lib.rs` / `src/main.rs` — `fw-agent` 库与独立守护进程二进制入口。
  - `src/protocol.rs` — `AGENT_PROTOCOL_VERSION`、长度前缀帧、`AgentRequest`、`AgentResponse`、`AgentEvent`。
  - `src/transport.rs` — Unix Socket（`0700`/`0600` + Peer UID 校验）与 Windows 当前用户 SID DACL Named Pipe。
  - `src/nm_scope.rs` — `EndpointKind` 与受限 Native Messaging 白名单能力守卫。
  - `src/server.rs` — `AgentServer`（双端点监听、后台双时钟锁定监控、事件广播）与 `AgentClient`。
  - `tests/agent_ipc_tests.rs` — 版本协商、事件流、权限位/UID、受限 NM 端点拒绝测试。
- `core/crates/fw-cli/`
  - `Cargo.toml` — 依赖 `fw-agent`、`clap`。
  - `src/lib.rs` / `src/main.rs` — 二进制 `fw` 入口与按需拉起 `fw-agent`。
  - `src/commands.rs` — `login`/`logout`/`unlock`/`lock`/`status`/`sync`/`list`/`search`/`get`/`add`/`edit`/`delete`/`restore`/`totp`/`gen`/`agent`。
  - `src/native_messaging.rs` — `fw native-messaging`（4 字节小端序 stdio 帧、`BROWSER_PROTOCOL_VERSION`、仅连受限 NM 端点）。
  - `src/output.rs` — 人类可读表格与 `--json` 输出格式化。
  - `tests/cli_e2e_tests.rs` — 端到端 CLI 与 Native Messaging 帧测试。
- `docs/testing/m1-interop-verification.md` — 可复现的 Vaultwarden v1 与官方 Bitwarden v2 双向互通人工/自动验收清单。

---

### Task 1: Workspace Skeleton, License Gate & Pinned SDK Boundary

**Files:**
- Create: `Cargo.toml`
- Create: `deny.toml`
- Create: `core/crates/fw-crypto/Cargo.toml`, `core/crates/fw-crypto/src/lib.rs`
- Create: `core/crates/fw-storage/Cargo.toml`, `core/crates/fw-storage/src/lib.rs`
- Create: `core/crates/fw-api/Cargo.toml`, `core/crates/fw-api/src/lib.rs`
- Create: `core/crates/fw-core/Cargo.toml`, `core/crates/fw-core/src/lib.rs`
- Create: `core/crates/fw-agent/Cargo.toml`, `core/crates/fw-agent/src/lib.rs`, `core/crates/fw-agent/src/main.rs`
- Create: `core/crates/fw-cli/Cargo.toml`, `core/crates/fw-cli/src/lib.rs`, `core/crates/fw-cli/src/main.rs`
- Test: `core/crates/fw-crypto/tests/workspace_boundary.rs`

**Interfaces:**
- Consumes: 无（初始骨架）。
- Produces: 6 个可编译 crate 的 Cargo Workspace、`GPL-3.0-only` 许可证门禁，以及仅在 `fw-crypto` 中锁定的 `bitwarden/sdk-internal` git SHA 依赖。

- [ ] **Step 1: Write the failing workspace boundary test**

Create `core/crates/fw-crypto/tests/workspace_boundary.rs` invoking `cargo metadata --format-version 1 --no-deps` (and full graph without `--no-deps`) to assert:
- `test_sdk_internal_isolated_to_fw_crypto`: 除 `fw-crypto` 外，其余 5 个 crate 的直接依赖均不得包含任何 `bitwarden-*` 包名；
- `test_no_commercial_bitwarden_crates_in_graph`: 全量依赖图中不得出现包名含 `commercial` 或 `license` 的 `bitwarden` crate，且 `fw-crypto` 中引用的 `bitwarden/sdk-internal` 必须包含精确 `rev=<40-char-sha>`；
- `test_unidirectional_crate_dag`: `fw-crypto`、`fw-api`、`fw-storage` 彼此零依赖，且不依赖上层 crate。

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p fw-crypto --test workspace_boundary`
Expected: FAIL（`Cargo.toml` 尚未创建）。

- [ ] **Step 3: Create workspace `Cargo.toml`, `deny.toml`, and 6 minimal crates**

- 在 `Cargo.toml` 中设置 `resolver = "2"`、`members = ["core/crates/*"]`、`[workspace.package]`（`edition = "2021"`、`license = "GPL-3.0-only"`）；
- 核实并选定 `https://github.com/bitwarden/sdk-internal` 最新稳定开源 commit SHA（40 位），仅在 `core/crates/fw-crypto/Cargo.toml` 中以 `git = "...", rev = "<SHA>"` 引入 `bitwarden-crypto`（按需仅增加该 commit 下的 GPL-3.0-only 开源编码 crate，绝不引入 `bitwarden_license/*`）；
- 创建 `deny.toml` 允许 `GPL-3.0-only`、`MIT`、`Apache-2.0`、`BSD-2-Clause`、`BSD-3-Clause`、`ISC`、`Zlib`、`Unicode-3.0`、`MPL-2.0`，默认拒绝 `copyleft` 冲突与未知许可证；
- 为 `fw-storage`、`fw-api`、`fw-core`、`fw-agent`、`fw-cli` 创建最小 `Cargo.toml` 与空 `lib.rs` / `main.rs` 占位。

- [ ] **Step 4: Run verification**

Run: `cargo test -p fw-crypto --test workspace_boundary && cargo deny check licenses`
Expected: 3 个边界测试全部 PASS，`cargo deny` 报告 `licenses ok`。

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml deny.toml core/crates/
git commit -m "chore: scaffold GPL-3.0-only workspace and isolate pinned sdk-internal in fw-crypto"
```

---

### Task 2: `fw-crypto` — Key Hierarchy, KDF & v1 Classic Crypto

**Files:**
- Create: `core/crates/fw-crypto/src/error.rs`
- Create: `core/crates/fw-crypto/src/types.rs`
- Create: `core/crates/fw-crypto/src/kdf.rs`
- Create: `core/crates/fw-crypto/src/v1.rs`
- Modify: `core/crates/fw-crypto/src/lib.rs`
- Test: `core/crates/fw-crypto/tests/v1_vectors.rs`

**Interfaces:**
- Consumes: 锁定版 `bitwarden-crypto`（仅限本 crate 内部）。
- Produces:
  - `pub enum CryptoError { InvalidKey, DecryptionFailed, InvalidMac, UnsupportedEncryptionVersion(String), InvalidSignature(String), DowngradeBlocked, KdfError(String) }`
  - `pub enum EncryptionProfile { V1, V2, Unknown(String) }`
  - `pub enum SignatureStatus { Verified, Missing, Invalid(String) }`
  - `pub enum KdfConfig { Pbkdf2Sha256 { iterations: u32 }, Argon2id { iterations: u32, memory_mb: u32, parallelism: u32 } }`
  - `pub struct MasterKey(Zeroizing<Vec<u8>>)`, `UserKey(Zeroizing<Vec<u8>>)`, `OrgKey(Zeroizing<Vec<u8>>)`, `CipherKey(Zeroizing<Vec<u8>>)`（自定义 `Debug` 输出 `"[REDACTED]"`，实现 `Drop`/zeroize）
  - `pub struct EncryptedBlob(pub String)`
  - `pub struct DecryptedPayload { pub plaintext: Zeroizing<Vec<u8>>, pub profile: EncryptionProfile, pub signature: SignatureStatus }`
  - `pub trait CryptoEngine: Send + Sync`:
    - `fn derive_master_key(&self, email: &str, password: &str, kdf: &KdfConfig) -> Result<MasterKey, CryptoError>`
    - `fn hash_master_password(&self, password: &str, master_key: &MasterKey) -> Result<String, CryptoError>`
    - `fn unwrap_user_key(&self, master_key: &MasterKey, encrypted_key: &EncryptedBlob) -> Result<UserKey, CryptoError>`
    - `fn unwrap_org_key_rsa(&self, private_key_der: &[u8], encrypted_org_key: &EncryptedBlob) -> Result<OrgKey, CryptoError>`
    - `fn encrypt_v1(&self, plaintext: &[u8], key: &[u8]) -> Result<EncryptedBlob, CryptoError>`
    - `fn decrypt_v1(&self, blob: &EncryptedBlob, key: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError>`
    - `fn encrypt_attachment_v1(&self, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError>`
    - `fn decrypt_attachment_v1(&self, data: &[u8], key: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError>`
  - `pub struct DefaultCryptoEngine;`

- [ ] **Step 1: Write failing v1 vector & key-redaction tests**

In `core/crates/fw-crypto/tests/v1_vectors.rs`, add:
- `test_pbkdf2_sha256_and_master_password_hash_vector`（校验 Bitwarden 官方 PBKDF2-SHA256 衍生结果与 Base64 hash）
- `test_argon2id_master_key_vector`（校验官方 Argon2id 衍生参数与输出长度 32 bytes）
- `test_v1_aes256_cbc_hmac_roundtrip_and_tampered_mac_rejected`（校验 `2.<iv>|<ct>|<mac>` 格式加解密与篡改 MAC 返回 `CryptoError::InvalidMac`）
- `test_v1_unwrap_org_key_rsa_oaep`（校验 RSA-OAEP `4.` 解包组织密钥）
- `test_v1_attachment_roundtrip`（校验附件密文与解密一致）
- `test_key_debug_output_redacted`（断言 `format!("{master_key:?}")` 等不包含密钥十六进制或原始字节）

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p fw-crypto --test v1_vectors`
Expected: FAIL（模块与类型未定义）。

- [ ] **Step 3: Implement `error.rs`, `types.rs`, `kdf.rs`, `v1.rs`, and `lib.rs`**

在内部调用 `bitwarden-crypto` 原语完成 PBKDF2/Argon2id、`MasterKey`→`UserKey` 解包、AES-256-CBC-HMAC（Type 2）与 RSA-OAEP（Type 4）及附件流加解密；所有对外返回类型均为 `fw-crypto` 自有类型，禁止 `pub use bitwarden_crypto::*`。

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test -p fw-crypto --test v1_vectors`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add core/crates/fw-crypto/
git commit -m "feat(fw-crypto): add key hierarchy, KDF, and Bitwarden v1 classic crypto"
```

---

### Task 3: `fw-crypto` — Bitwarden v2 Crypto (`CoseEncrypt0`, AEAD, Per-Cipher Keys, Signatures & Fail-Closed Guards)

**Files:**
- Create: `core/crates/fw-crypto/src/v2.rs`
- Create: `core/crates/fw-crypto/src/signing.rs`
- Create: `core/crates/fw-crypto/src/router.rs`
- Modify: `core/crates/fw-crypto/src/types.rs`
- Modify: `core/crates/fw-crypto/src/lib.rs`
- Test: `core/crates/fw-crypto/tests/v2_roundtrip.rs`

**Interfaces:**
- Consumes: Task 2 的 `CryptoError`、`EncryptionProfile`、`SignatureStatus`、`MasterKey`、`UserKey`、`OrgKey`、`CipherKey`、`EncryptedBlob`、`DecryptedPayload` 与 `DefaultCryptoEngine`。
- Produces（扩展 `types.rs` 与 `CryptoEngine` trait）:
  - `pub struct SigningKeyHandle(Zeroizing<Vec<u8>>)`, `pub struct VerifyingKeyHandle(Vec<u8>)`
  - `pub enum ContainerKey<'a> { User(&'a UserKey), Org(&'a OrgKey) }`
  - `pub struct EncryptContext<'a> { pub container_profile: EncryptionProfile, pub container_key: ContainerKey<'a>, pub existing_item_profile: Option<EncryptionProfile>, pub cipher_key: Option<&'a CipherKey>, pub signing_key: Option<&'a SigningKeyHandle>, pub allow_explicit_org_v1_downgrade: bool }`
  - `pub struct DecryptContext<'a> { pub container_key: ContainerKey<'a>, pub cipher_key: Option<&'a CipherKey>, pub verifying_key: Option<&'a VerifyingKeyHandle>, pub require_signature_if_present: bool }`
  - `pub fn detect_profile(raw: &str) -> EncryptionProfile`
  - `CryptoEngine` 新增方法：
    - `unwrap_user_key_v2(&self, master_key: &MasterKey, encrypted_key: &EncryptedBlob, verifying_key: Option<&VerifyingKeyHandle>) -> Result<(UserKey, SignatureStatus), CryptoError>`
    - `unwrap_org_key_v2(&self, user_key: &UserKey, private_key_bytes: &[u8], encrypted_org_key: &EncryptedBlob, verifying_key: Option<&VerifyingKeyHandle>) -> Result<(OrgKey, SignatureStatus), CryptoError>`
    - `generate_cipher_key(&self, profile: &EncryptionProfile) -> Result<CipherKey, CryptoError>`
    - `encrypt_for_container(&self, plaintext: &[u8], ctx: &EncryptContext<'_>) -> Result<EncryptedBlob, CryptoError>`
    - `decrypt_auto(&self, blob: &EncryptedBlob, ctx: &DecryptContext<'_>) -> Result<DecryptedPayload, CryptoError>`
    - `encrypt_attachment_auto(&self, data: &[u8], ctx: &EncryptContext<'_>) -> Result<Vec<u8>, CryptoError>`
    - `decrypt_attachment_auto(&self, data: &[u8], profile: &EncryptionProfile, ctx: &DecryptContext<'_>) -> Result<Zeroizing<Vec<u8>>, CryptoError>`

- [ ] **Step 1: Write failing v2 roundtrip, signature & fail-closed tests**

In `core/crates/fw-crypto/tests/v2_roundtrip.rs`, add:
- `test_detect_profile_classifies_v1_v2_and_unknown`（断言 `2.` → `V1`、COSE v2 头部 → `V2`、`99.foo` → `Unknown("99.")`）
- `test_v2_cose_xaes256gcm_and_xchacha20poly1305_roundtrip`（断言 `XAES-256-GCM` 与 `XChaCha20-Poly1305` COSE `CoseEncrypt0` 加解密往返一致且密文格式被 `detect_profile` 识别为 `V2`）
- `test_v2_per_cipher_key_and_org_v2_key_roundtrip`（校验条目级密钥生成/封装/解包以及组织 v2 密钥解包往返）
- `test_v2_attachment_roundtrip`（校验 v2 附件加密/解密一致）
- `test_v2_fail_closed_and_no_silent_downgrade`（断言：① `container_profile = Unknown("99.")` 写入返回 `UnsupportedEncryptionVersion`；② `existing_item_profile = Some(V2)` 且 `container_profile = V1`、`allow_explicit_org_v1_downgrade = false` 返回 `DowngradeBlocked`；③ 设为 `true` 时允许显式重加密为 `V1`）
- `test_v2_invalid_signature_flags_and_blocks_overwrite`（篡改签名字节后，断言 `decrypt_auto` 返回 `SignatureStatus::Invalid(_)`；并验证带严格签名的 `unwrap_user_key_v2` 返回 `Invalid` 状态）

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p fw-crypto --test v2_roundtrip`
Expected: FAIL（`v2`/`signing`/`router` 模块未定义）。

- [ ] **Step 3: Implement `v2.rs`, `signing.rs`, `router.rs`, and wire into `lib.rs`**

在 `v2.rs` 与 `signing.rs` 中复用锁定版 `bitwarden-crypto` 的 `CoseEncrypt0`、`XAes256Gcm`、`XChaCha20Poly1305`、`SigningKey`/`VerifyingKey` 原语实现封装与验签；在 `router.rs` 中严格实施 fail-closed 守卫与 `existing_item_profile -> container_profile` 降级检查。

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test -p fw-crypto`
Expected: `workspace_boundary`、`v1_vectors`、`v2_roundtrip` 全部 PASS。

- [ ] **Step 5: Commit**

```bash
git add core/crates/fw-crypto/
git commit -m "feat(fw-crypto): add Bitwarden v2 COSE/AEAD encryption, signatures, and fail-closed guards"
```

---

### Task 4: `fw-storage` — `AccountId`-Partitioned Encrypted SQLite Mirror & `SecretStore` Trait

**Files:**
- Create: `core/crates/fw-storage/src/error.rs`
- Create: `core/crates/fw-storage/src/models.rs`
- Create: `core/crates/fw-storage/src/migrations.rs`
- Create: `core/crates/fw-storage/src/db.rs`
- Create: `core/crates/fw-storage/src/secret_store.rs`
- Modify: `core/crates/fw-storage/src/lib.rs`
- Modify: `core/crates/fw-storage/Cargo.toml`
- Test: `core/crates/fw-storage/tests/storage_tests.rs`

**Interfaces:**
- Consumes: 独立叶子 crate（不依赖 `fw-crypto`/`fw-api`）。
- Produces:
  - `pub struct AccountId(pub String);`
  - `pub enum StorageError { Sqlite(String), Io(String), NotFound, SecretStore(String) }`
  - `pub struct StoredAccountProfile { pub account_id: AccountId, pub server_url: String, pub identity_url: String, pub email: String, pub kdf_json: String, pub encrypted_profile_key: String, pub encrypted_private_key: Option<String>, pub user_decryption_options_json: Option<String>, pub account_revision: Option<String>, pub encryption_profile_hint: String, pub last_sync_utc: Option<i64> }`
  - `pub struct SyncSnapshot { pub profile: StoredAccountProfile, pub ciphers: Vec<(String, String)>, pub folders: Vec<(String, String)>, pub collections: Vec<(String, String)>, pub organizations: Vec<(String, String)> }`（值均为原始密文 JSON 字符串）
  - `pub struct VaultStore`:
    - `pub fn open(path: &Path) -> Result<Self, StorageError>`（强制 `PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;`，Unix 创建/打开后强制 `chmod 0600`）
    - `upsert_account_profile(&self, profile: &StoredAccountProfile) -> Result<(), StorageError>`
    - `get_account_profile(&self, account_id: &AccountId) -> Result<Option<StoredAccountProfile>, StorageError>`
    - `replace_sync_snapshot(&mut self, snapshot: &SyncSnapshot) -> Result<(), StorageError>`（单事务原子替换）
    - `list_raw_ciphers(&self, account_id: &AccountId) -> Result<Vec<String>, StorageError>`
    - `upsert_raw_cipher(&self, account_id: &AccountId, cipher_id: &str, raw_json: &str) -> Result<(), StorageError>`
    - `delete_raw_cipher(&self, account_id: &AccountId, cipher_id: &str) -> Result<(), StorageError>`
    - `list_raw_folders(&self, account_id: &AccountId) -> Result<Vec<String>, StorageError>`
    - `list_raw_collections(&self, account_id: &AccountId) -> Result<Vec<String>, StorageError>`
    - `list_raw_organizations(&self, account_id: &AccountId) -> Result<Vec<String>, StorageError>`
    - `put_encrypted_attachment(&self, account_id: &AccountId, cipher_id: &str, attachment_id: &str, encrypted_bytes: &[u8]) -> Result<(), StorageError>`
    - `get_encrypted_attachment(&self, account_id: &AccountId, cipher_id: &str, attachment_id: &str) -> Result<Option<Vec<u8>>, StorageError>`
  - `pub trait SecretStore: Send + Sync`: `set_secret(&self, account_id: &AccountId, key: &str, value: &[u8]) -> Result<(), StorageError>`, `get_secret(&self, account_id: &AccountId, key: &str) -> Result<Option<Vec<u8>>, StorageError>`, `delete_secret(&self, account_id: &AccountId, key: &str) -> Result<(), StorageError>`
  - `pub struct InMemorySecretStore;` 与 `pub struct OsSecretStore;`（桌面钥匙串适配，无可用后端时返回清晰 `StorageError::SecretStore`）。

- [ ] **Step 1: Write failing storage & zero-plaintext tests**

In `core/crates/fw-storage/tests/storage_tests.rs`, add:
- `test_account_id_isolation_and_wal_mode`（写入两个 `AccountId` 快照，断言互不可见且 `PRAGMA journal_mode` 为 `wal`）
- `test_offline_reopen_preserves_kdf_and_ciphertext`（关闭并重新打开 SQLite 文件，断言 KDF、profile_key 与密文条目完整保留）
- `test_storage_file_contains_zero_plaintext_secrets`（插入仅包含密文占位符的 JSON，扫描 `.db` 与 `-wal` 原始字节，断言不含明文密码/笔记哨兵字符串；Unix 下同时断言文件权限为 `0600`）
- `test_in_memory_secret_store_account_scoping`（同名 key 在不同 `AccountId` 下隔离存储与删除）

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p fw-storage --test storage_tests`
Expected: FAIL（`VaultStore` 等未实现）。

- [ ] **Step 3: Implement `error.rs`, `models.rs`, `migrations.rs`, `db.rs`, `secret_store.rs`, and `lib.rs`**

使用 `rusqlite`（`bundled` feature）建表：`accounts`、`ciphers`、`folders`、`collections`、`organizations`、`encrypted_attachments`，主键均以 `account_id` 为前导列；`replace_sync_snapshot` 在单个 `Transaction` 内完成清理与写入以防断电损坏。

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test -p fw-storage`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add core/crates/fw-storage/
git commit -m "feat(fw-storage): add AccountId-partitioned WAL SQLite mirror and SecretStore trait"
```

---

### Task 5: `fw-api` — Bitwarden / Vaultwarden HTTP, Identity, New-Device OTP, API Key, 2FA & Realtime Client

**Files:**
- Create: `core/crates/fw-api/src/error.rs`
- Create: `core/crates/fw-api/src/config.rs`
- Create: `core/crates/fw-api/src/auth.rs`
- Create: `core/crates/fw-api/src/sync.rs`
- Create: `core/crates/fw-api/src/ciphers.rs`
- Create: `core/crates/fw-api/src/folders.rs`
- Create: `core/crates/fw-api/src/attachments.rs`
- Create: `core/crates/fw-api/src/realtime.rs`
- Modify: `core/crates/fw-api/src/lib.rs`
- Modify: `core/crates/fw-api/Cargo.toml`
- Test: `core/crates/fw-api/tests/api_mock_tests.rs`

**Interfaces:**
- Consumes: 独立叶子 crate（`reqwest` + `rustls`）。
- Produces:
  - `pub enum ApiError { NetworkUnavailable(String), Unauthorized, TwoFactorRequired(Vec<TwoFactorProvider>), NewDeviceVerificationRequired, RevisionConflict, Forbidden, HttpStatus(u16, String), Decode(String) }`
  - `pub enum TwoFactorProvider { Authenticator = 0, Email = 1, Duo = 2, YubiKey = 3, U2f = 4, Remember = 5, OrganizationDuo = 6, WebAuthn = 7 }`
  - `pub struct ServerEndpoints`：`official_us()`, `official_eu()`, `self_hosted(base_url: &str, custom_ca_pem: Option<&[u8]>) -> Result<Self, ApiError>`
  - `pub struct RawCipherJson { pub id: Option<String>, pub organization_id: Option<String>, pub folder_id: Option<String>, pub cipher_type: u8, pub name: Option<String>, pub key: Option<String>, pub revision_date: Option<String>, pub deleted_date: Option<String>, pub favorite: bool, pub reprompt: Option<u8>, pub collection_ids: Vec<String>, #[serde(flatten)] pub extra: serde_json::Map<String, serde_json::Value> }`
  - `pub struct AuthTokens { pub access_token: String, pub refresh_token: Option<String>, pub expires_in_secs: u64, pub encrypted_key: Option<String>, pub private_key: Option<String>, pub kdf_json: Option<String> }`
  - `pub struct PreloginResponse { pub kdf: u8, pub kdf_iterations: u32, pub kdf_memory: Option<u32>, pub kdf_parallelism: Option<u32> }`
  - `pub struct SyncResponse { pub profile: serde_json::Value, pub ciphers: Vec<RawCipherJson>, pub folders: Vec<serde_json::Value>, pub collections: Vec<serde_json::Value>, pub organizations: Vec<serde_json::Value> }`
  - `pub struct BitwardenApiClient`:
    - `pub fn new(endpoints: ServerEndpoints, device_id: String, device_name: String) -> Result<Self, ApiError>`
    - `pub async fn prelogin(&self, email: &str) -> Result<PreloginResponse, ApiError>`
    - `pub async fn login_password(&self, email: &str, password_hash: &str, two_factor: Option<TwoFactorSubmission>, new_device_otp: Option<&str>) -> Result<AuthTokens, ApiError>`
    - `pub async fn login_api_key(&self, client_id: &str, client_secret: &str) -> Result<AuthTokens, ApiError>`
    - `pub async fn refresh_token(&self, refresh_token: &str) -> Result<AuthTokens, ApiError>`
    - `pub async fn sync(&self, access_token: &str) -> Result<SyncResponse, ApiError>`
    - `pub async fn create_cipher(&self, access_token: &str, body: &RawCipherJson) -> Result<RawCipherJson, ApiError>`
    - `pub async fn update_cipher(&self, access_token: &str, id: &str, body: &RawCipherJson) -> Result<RawCipherJson, ApiError>`
    - `pub async fn soft_delete_cipher(&self, access_token: &str, id: &str) -> Result<(), ApiError>`
    - `pub async fn restore_cipher(&self, access_token: &str, id: &str) -> Result<RawCipherJson, ApiError>`
    - `pub async fn delete_cipher_permanent(&self, access_token: &str, id: &str) -> Result<(), ApiError>`
    - `pub async fn create_folder(&self, access_token: &str, name_enc: &str) -> Result<serde_json::Value, ApiError>`
    - `pub async fn update_folder(&self, access_token: &str, id: &str, name_enc: &str) -> Result<serde_json::Value, ApiError>`
    - `pub async fn delete_folder(&self, access_token: &str, id: &str) -> Result<(), ApiError>`
    - `pub async fn upload_attachment(&self, access_token: &str, cipher_id: &str, file_name_enc: &str, key_enc: &str, encrypted_bytes: Vec<u8>) -> Result<RawCipherJson, ApiError>`
    - `pub async fn download_attachment(&self, access_token: &str, cipher_id: &str, attachment_id: &str) -> Result<Vec<u8>, ApiError>`
    - `pub async fn subscribe_notifications(&self, access_token: &str) -> Result<NotificationStream, ApiError>`（SignalR negotiate + WebSocket，失败时返回 fallback 枚举供上层退避轮询）。

- [ ] **Step 1: Write failing `wiremock` API tests**

In `core/crates/fw-api/tests/api_mock_tests.rs`, add:
- `test_prelogin_and_password_login_success`
- `test_login_new_device_otp_required_and_retry`（首次返回官方新设备 OTP 挑战 → `ApiError::NewDeviceVerificationRequired`；带 `new_device_otp` 重试成功）
- `test_login_api_key_and_2fa_challenge`（覆盖 `client_credentials` 与 `TwoFactorRequired`）
- `test_update_cipher_409_maps_to_revision_conflict`
- `test_raw_cipher_json_preserves_extra_fields`（包含未知字段 `"futureCustomField": {"nested": [1, 2]}` 反序列化后再序列化原样存在）
- `test_realtime_falls_back_to_polling_when_ws_unavailable`

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p fw-api --test api_mock_tests`
Expected: FAIL（`fw-api` 类型与方法未定义）。

- [ ] **Step 3: Implement `error.rs`, `config.rs`, `auth.rs`, `sync.rs`, `ciphers.rs`, `folders.rs`, `attachments.rs`, `realtime.rs`, and `lib.rs`**

`reqwest::Client` 使用 `rustls-tls` 避免 Linux OpenSSL 依赖问题；`ServerEndpoints::self_hosted` 正确解析自定义 CA PEM；`ciphers.rs` 对 HTTP `409` 返回 `RevisionConflict`、HTTP `401` 返回 `Unauthorized`、HTTP `403` 返回 `Forbidden`。

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test -p fw-api`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add core/crates/fw-api/
git commit -m "feat(fw-api): add Bitwarden/Vaultwarden REST, Identity, OTP, API key, and realtime client"
```

---

### Task 6: `fw-core` — Domain Session, Mixed v1/v2 CRUD, URI Matcher, TOTP, Generator, Passkey & Dual-Clock Lock

**Files:**
- Create: `core/crates/fw-core/src/error.rs`
- Create: `core/crates/fw-core/src/clock.rs`
- Create: `core/crates/fw-core/src/models.rs`
- Create: `core/crates/fw-core/src/uri_match.rs`
- Create: `core/crates/fw-core/src/totp.rs`
- Create: `core/crates/fw-core/src/generator.rs`
- Create: `core/crates/fw-core/src/passkey.rs`
- Create: `core/crates/fw-core/src/lock_policy.rs`
- Create: `core/crates/fw-core/src/session.rs`
- Create: `core/crates/fw-core/src/crud.rs`
- Modify: `core/crates/fw-core/src/lib.rs`
- Modify: `core/crates/fw-core/Cargo.toml`
- Test: `core/crates/fw-core/tests/core_tests.rs`

**Interfaces:**
- Consumes: `fw-crypto`（`CryptoEngine`, `EncryptionProfile`, `SignatureStatus`, `EncryptContext`, `DecryptContext`, key types）、`fw-storage`（`VaultStore`, `SecretStore`, `AccountId`, `StoredAccountProfile`, `SyncSnapshot`）、`fw-api`（`BitwardenApiClient`, `RawCipherJson`, `ServerEndpoints`, `ApiError`）。
- Produces:
  - `pub trait Clock: Send + Sync`: `fn monotonic_now(&self) -> std::time::Instant; fn wall_now(&self) -> i64;`（unix 秒），附 `SystemClock` 与 `MockClock`。
  - `pub enum CoreError { Locked, NetworkRequired, DowngradeConfirmationRequired { from: EncryptionProfile, to: EncryptionProfile }, ReadOnlyCollection, SignatureInvalid, Conflict, NotFound, Crypto(CryptoError), Api(ApiError), Storage(StorageError), InvalidInput(String) }`
  - `pub struct VaultItem`（覆盖 `Login` / `Card` / `Identity` / `SecureNote` / `SshKey` 五类数据、附件元数据、`profile: EncryptionProfile`、`signature: SignatureStatus`、`organization_id: Option<String>`、`collection_ids: Vec<String>`、`favorite: bool`、`deleted_date: Option<String>`）
  - `pub struct VaultCore`:
    - `new(crypto: Arc<dyn CryptoEngine>, store: VaultStore, secrets: Arc<dyn SecretStore>, api: BitwardenApiClient, clock: Arc<dyn Clock>, idle_timeout_secs: u64) -> Self`
    - `login_password(...)`, `login_api_key(...)`, `logout(&mut self)`
    - `unlock_with_password(&mut self, account_id: &AccountId, master_password: &str) -> Result<(), CoreError>`（**支持纯离线解锁**）
    - `lock(&mut self)`、`is_unlocked(&self) -> bool`、`check_idle_timeout(&mut self) -> bool`
    - `sync(&mut self) -> Result<(), CoreError>`
    - `list_items(&self) -> Result<Vec<VaultItemSummary>, CoreError>`、`search_items(&self, query: &str) -> Result<Vec<VaultItemSummary>, CoreError>`、`match_uris(&self, url: &str) -> Result<Vec<VaultItemSummary>, CoreError>`、`get_item(&self, id: &str) -> Result<VaultItem, CoreError>`
    - `create_item(&mut self, item: NewVaultItem) -> Result<VaultItem, CoreError>`
    - `update_item(&mut self, id: &str, patch: VaultItem) -> Result<VaultItem, CoreError>`
    - `move_item_to_org(&mut self, id: &str, org_id: &str, collection_ids: Vec<String>, confirm_v1_downgrade: bool) -> Result<VaultItem, CoreError>`
    - `trash_item`, `restore_item`, `delete_item`, `upload_attachment`, `download_attachment`
    - `compute_totp(&self, secret_or_uri: &str, unix_time: i64) -> Result<TotpCode, CoreError>`、`parse_otpauth_uri(&self, uri: &str) -> Result<OtpAuthSpec, CoreError>`
    - `generate_password(&self, opts: &PasswordGenOptions) -> String`、`generate_passphrase(&self, opts: &PassphraseGenOptions) -> String`、`generate_username(&self, opts: &UsernameGenOptions) -> String`
    - `passkey_create(&mut self, req: PasskeyCreateRequest) -> Result<PasskeyCreateResponse, CoreError>`、`passkey_get_assertion(&self, req: PasskeyAssertionRequest) -> Result<PasskeyAssertionResponse, CoreError>`

- [ ] **Step 1: Write failing `fw-core` unit & Review Focus tests**

In `core/crates/fw-core/tests/core_tests.rs`, add:
- `test_offline_unlock_readonly_and_writes_return_network_required`（断网 mock 下离线解锁成功，可读/搜索/TOTP；调用 `create_item`/`update_item`/`trash_item` 均返回 `CoreError::NetworkRequired`）
- `test_dual_clock_locks_immediately_after_wall_clock_sleep_jump`（使用 `MockClock` 保持 `monotonic` 不变、将 `wall_now` 前推超过 `idle_timeout_secs`，断言 `check_idle_timeout()` 返回 `true` 且 `is_unlocked()` 为 `false`）
- `test_cipher_edit_preserves_unknown_json_fields`（远端 `RawCipherJson` 含未知字段，编辑密码写回后断言发送的 JSON 完整保留该未知字段且未降级加密版本）
- `test_v2_to_v1_org_move_requires_explicit_confirm`（将 `V2` 个人条目移入 `V1` 组织：`confirm_v1_downgrade = false` 返回 `CoreError::DowngradeConfirmationRequired { from: V2, to: V1 }`；设为 `true` 时成功重加密为 `V1` 并提交）
- `test_invalid_signature_blocks_update`（签名状态为 `SignatureStatus::Invalid` 时调用 `update_item` 返回 `CoreError::SignatureInvalid`）
- `test_readonly_collection_blocks_edit`（组织 Collection 标记 `readOnly: true` 时写操作返回 `CoreError::ReadOnlyCollection`）
- `test_uri_matcher_rules_and_equivalent_domains`（覆盖 BaseDomain / Host / StartsWith / Exact / Regex / Never 与等价域名）
- `test_totp_rfc6238_and_otpauth_parsing`（校验 RFC 6238 标准向量与 `otpauth://` / `otpauth-migration://`）
- `test_generators_produce_expected_constraints`（密码长度/字符集、短语分隔符/词数）
- `test_passkey_create_and_assertion_signature_verifies`（生成的 ES256 公钥能验签 `passkey_get_assertion` 返回的断言签名）

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p fw-core --test core_tests`
Expected: FAIL（`fw-core` 模块未实现）。

- [ ] **Step 3: Implement all `fw-core` modules**

按职责拆分文件实现：`lock_policy.rs` 同时比对 `monotonic_elapsed` 与 `wall_elapsed` 取最大值判定超时；`session.rs` 解锁时解析个人与各组织 `EncryptionProfile` 并维护 `Zeroizing` 密钥；`crud.rs` 修改前合并原始 `RawCipherJson.extra` 字段并携带 `revision_date`，经 `fw-crypto` 执行 fail-closed 加密；所有写操作在无网络/离线态下统一返回 `CoreError::NetworkRequired`。

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test -p fw-core --test core_tests`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add core/crates/fw-core/
git commit -m "feat(fw-core): add offline-readonly VaultCore, mixed v1/v2 CRUD, TOTP, URI matcher, passkeys, and dual-clock lock"
```

---

### Task 7: `fw-agent` — Headless Local IPC Daemon, Dual Endpoints & Event Stream

**Files:**
- Create: `core/crates/fw-agent/src/protocol.rs`
- Create: `core/crates/fw-agent/src/transport.rs`
- Create: `core/crates/fw-agent/src/nm_scope.rs`
- Create: `core/crates/fw-agent/src/server.rs`
- Modify: `core/crates/fw-agent/src/lib.rs`
- Modify: `core/crates/fw-agent/src/main.rs`
- Modify: `core/crates/fw-agent/Cargo.toml`
- Test: `core/crates/fw-agent/tests/agent_ipc_tests.rs`

**Interfaces:**
- Consumes: `fw-core`（`VaultCore`, `CoreError`, 领域 DTO）。
- Produces:
  - `pub const AGENT_PROTOCOL_VERSION: u32 = 1;`
  - `pub enum EndpointKind { PrimaryUser, RestrictedNativeMessaging }`
  - `pub struct AgentFrame<T> { pub protocol_version: u32, pub request_id: u64, pub payload: T }`（4 字节大端长度前缀 + JSON 帧，单帧上限 16 MiB）
  - `pub enum AgentRequest`：`Status`、`Unlock { account_id, password }`、`Lock`、`Sync`、`List`、`Search { query }`、`MatchUris { url }`、`Get { id }`、`Create { item }`、`Update { id, item }`、`MoveToOrg { id, org_id, collection_ids, confirm_v1_downgrade }`、`Trash { id }`、`Restore { id }`、`Delete { id }`、`Totp { secret_or_uri }`、`GeneratePassword { opts }`、`PasskeyCreate { req }`、`PasskeyAssert { req }`、`RequestDesktopEdit { draft }`、`ExportVault`、`ChangeMasterPassword`、`DeleteAccount`、`SubscribeEvents`
  - `pub enum AgentResponse`：`Ok(serde_json::Value)`、`Err { code: String, message: String }`、`VersionMismatch { expected: u32, got: u32 }`、`Event(AgentEvent)`
  - `pub enum AgentEvent`：`Locked`、`Unlocked`、`SyncCompleted`、`SshApprovalRequested { request_id: String, key_name: String, host: String }`、`DesktopEditRequested { draft: serde_json::Value }`
  - `pub struct AgentConfig { pub primary_endpoint: PathBuf, pub nm_endpoint: PathBuf, pub lock_check_interval_ms: u64 }`
  - `pub struct AgentServer`（`bind(config, core)`、`run()`、`shutdown()`）
  - `pub struct AgentClient`（`connect(endpoint: &Path)`、`call(req: AgentRequest) -> Result<AgentResponse, AgentError>`、`subscribe_events() -> Result<EventStream, AgentError>`）

- [ ] **Step 1: Write failing IPC, permission & NM-scope tests**

In `core/crates/fw-agent/tests/agent_ipc_tests.rs`, add:
- `test_agent_protocol_version_mismatch_rejected`（发送 `protocol_version = 99` 返回 `AgentResponse::VersionMismatch { expected: 1, got: 99 }`）
- `test_agent_unlock_search_lock_and_event_stream`（主端点订阅事件流后执行 `Unlock` / `Lock`，断言收到 `AgentEvent::Unlocked` 与 `AgentEvent::Locked`）
- `test_restricted_nm_endpoint_rejects_privileged_requests`（通过 `nm_endpoint` 发送 `ExportVault`、`ChangeMasterPassword`、`DeleteAccount`、`Delete`，均返回 `Err { code: "FORBIDDEN_SCOPE", .. }`；同时 `MatchUris` / `PasskeyAssert` / `RequestDesktopEdit` 放行）
- `test_unix_socket_permissions_0600_and_peer_uid_verified`（Unix 下断言父目录 `0700`、socket 文件 `0600` 且当前 UID 校验通过）

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p fw-agent --test agent_ipc_tests`
Expected: FAIL（`fw-agent` 未实现）。

- [ ] **Step 3: Implement `protocol.rs`, `transport.rs`, `nm_scope.rs`, `server.rs`, `lib.rs`, and `main.rs`**

`transport.rs` 实现平台条件编译：Unix 使用 `tokio::net::UnixListener` + `SO_PEERCRED`（Linux）/ `getpeereid`（macOS）；Windows 使用 `tokio::net::windows::named_pipe::ServerOptions` 配置当前用户 SID 独占 DACL。`server.rs` 后台周期调用 `core.check_idle_timeout()` 并在锁定时广播 `AgentEvent::Locked`。

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test -p fw-agent`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add core/crates/fw-agent/
git commit -m "feat(fw-agent): add headless dual-endpoint IPC daemon with peer checks and event stream"
```

---

### Task 8: `fw-cli` — `fw` CLI, Auto-Spawn Agent & `fw native-messaging` Bridge

**Files:**
- Create: `core/crates/fw-cli/src/commands.rs`
- Create: `core/crates/fw-cli/src/native_messaging.rs`
- Create: `core/crates/fw-cli/src/output.rs`
- Modify: `core/crates/fw-cli/src/lib.rs`
- Modify: `core/crates/fw-cli/src/main.rs`
- Modify: `core/crates/fw-cli/Cargo.toml`
- Test: `core/crates/fw-cli/tests/cli_e2e_tests.rs`

**Interfaces:**
- Consumes: `fw-agent`（`AgentClient`, `AgentRequest`, `AgentResponse`, `AGENT_PROTOCOL_VERSION`）。
- Produces:
  - 二进制 `fw`，子命令：`login`、`logout`、`unlock`、`lock`、`status`、`sync`、`list`、`search`、`get`、`add`、`edit`、`delete`、`restore`、`totp`、`gen`、`agent (start | stop | status)`、`native-messaging`；全局选项 `--json`、`--socket <path>`。
  - `pub const BROWSER_PROTOCOL_VERSION: u32 = 1;`
  - `native_messaging::run_stdio_bridge(reader: impl AsyncRead, writer: impl AsyncWrite, nm_endpoint: &Path) -> Result<(), CliError>`（Chrome/Firefox 标准 **4 字节小端序长度前缀 + JSON** stdio 帧，严格连接 `nm_endpoint` 受限端点，校验 `BROWSER_PROTOCOL_VERSION`）。

- [ ] **Step 1: Write failing CLI & Native Messaging tests**

In `core/crates/fw-cli/tests/cli_e2e_tests.rs`, add:
- `test_cli_agent_status_unlock_list_totp_gen_lock_json`（连接临时 `fw-agent` 验证完整命令行流程与 `--json` 结构化输出）
- `test_cli_native_messaging_stdio_framing_and_version_check`（用内存双工 pipe 按 4 字节 LE 写入 `BROWSER_PROTOCOL_VERSION = 1` 的匹配请求与 `version = 99` 的错误请求，断言正常转发至受限端点且版本错位返回明确错误 JSON）
- `test_cli_native_messaging_cannot_export_vault`（经 `native-messaging` 桥接发送 `ExportVault` 被受限端点拒绝）

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p fw-cli --test cli_e2e_tests`
Expected: FAIL（`fw-cli` 命令与桥接未实现）。

- [ ] **Step 3: Implement `commands.rs`, `native_messaging.rs`, `output.rs`, `lib.rs`, and `main.rs`**

使用 `clap` derive 解析子命令；当默认 socket 不存在时自动拉起后台 `fw-agent` 并短暂重试连接；敏感输出（主密码）通过无回显终端输入读取。

- [ ] **Step 4: Run tests to verify pass**

Run: `cargo test -p fw-cli`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add core/crates/fw-cli/
git commit -m "feat(fw-cli): add fw CLI commands, auto-spawn agent, and native-messaging stdio bridge"
```

---

### Task 9: M1 Exit Gate — Vaultwarden v1 & Official Bitwarden v2 Bidirectional Interop Suite + CI

**Files:**
- Create: `core/crates/fw-core/tests/interop_v1_v2.rs`
- Create: `docs/testing/m1-interop-verification.md`
- Create: `.github/workflows/m1-ci.yml`

**Interfaces:**
- Consumes: `fw-core`、`fw-agent`、`fw-cli`。
- Produces:
  - 环境变量驱动的实机互通集成测试（默认 `#[ignore]` 避免无外网 CI 误挂）：
    - `test_vaultwarden_v1_full_crud_and_offline_readonly`（读取 `FW_TEST_VW_URL`、`FW_TEST_VW_EMAIL`、`FW_TEST_VW_PASSWORD`）
    - `test_official_bitwarden_v2_personal_org_per_cipher_key_roundtrip`（读取 `FW_TEST_BW_URL`、`FW_TEST_BW_EMAIL`、`FW_TEST_BW_PASSWORD`、`FW_TEST_BW_ORG_ID`、`FW_TEST_BW_COLLECTION_ID`）
  - 双向互通人工/自动验证清单 `docs/testing/m1-interop-verification.md`：明确记录 FreshWarden 写 → 官方 Web/Desktop 读、官方写（含未知扩展字段、附件、组织 v2、per-cipher key）→ FreshWarden 读改写 → 官方再验无损坏/无降级/签名通过的逐项步骤。
  - `.github/workflows/m1-ci.yml`：覆盖 Linux / macOS / Windows 矩阵，运行 `cargo fmt --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`、`cargo deny check licenses`。

- [ ] **Step 1: Write `core/crates/fw-core/tests/interop_v1_v2.rs`, `docs/testing/m1-interop-verification.md`, and `.github/workflows/m1-ci.yml`**

确保两个 `#[ignore]` 测试严格覆盖：
- 个人 v2 条目新建/读取/修改/附件往返/删除；
- 组织 v2 条目创建/修改/权限校验；
- per-cipher key 解包与更新后仍保留条目级加密；
- 签名校验状态为 `SignatureStatus::Verified` 且未知 JSON 字段保留；
- 离线模式解锁只读、写入返回 `NetworkRequired`。

- [ ] **Step 2: Compile interop tests and verify full workspace checks**

Run: `cargo test --workspace --no-run && cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo deny check licenses`
Expected: 全部编译通过、零 clippy 警告、全部非 ignore 测试 PASS、`cargo deny` 通过。

- [ ] **Step 3: Run live interop gate (with real test credentials)**

Run:
```bash
cargo test -p fw-core --test interop_v1_v2 -- --ignored --nocapture
```
Expected: Vaultwarden v1 与官方 Bitwarden v2 全量互通测试 PASS，并按 `docs/testing/m1-interop-verification.md` 完成官方 Web/Desktop 客户端双向核验签名与字段完整性。

- [ ] **Step 4: Commit**

```bash
git add core/crates/fw-core/tests/interop_v1_v2.rs docs/testing/m1-interop-verification.md .github/workflows/m1-ci.yml
git commit -m "test(m1): add Vaultwarden v1 and official Bitwarden v2 interop gate and CI workflow"
```

---

## Self-Review Checklist

- [x] **Spec coverage**: 覆盖规范 Milestone 1 全部要求（`cargo-deny`、`sdk-internal` 隔离、v1+v2 读写、个人+组织 v2+per-cipher key+签名、fail-closed 守卫、未知字段透传、离线只读、`AccountId` 分区 SQLite WAL、新设备邮件 OTP、API Key 登录、2FA、双时钟锁定、TOTP/生成器/URI 匹配/Passkey、双端点 IPC、`fw` CLI、`fw native-messaging`）。
- [x] **Review Focus**: 5 条高风险失败模式全部在对应 Task 中有具名测试覆盖。
- [x] **Type consistency**: `CryptoError`/`EncryptionProfile`/`SignatureStatus`/`EncryptContext`/`DecryptContext`、`AccountId`/`VaultStore`/`SecretStore`、`RawCipherJson`/`ApiError`/`BitwardenApiClient`、`CoreError`/`VaultCore`/`Clock`、`AGENT_PROTOCOL_VERSION`/`AgentRequest`/`AgentResponse`/`AgentEvent`/`AgentClient`、`BROWSER_PROTOCOL_VERSION` 跨任务命名与签名完全一致。
- [x] **Proportion**: 聚焦接口契约、约束与测试断言，无冗余函数体代码抄写。
