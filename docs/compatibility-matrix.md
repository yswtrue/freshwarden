# Bitwarden / Vaultwarden 兼容矩阵

本文档记录 FreshWarden 当前版本对 **Bitwarden 官方云 / Lite** 与 **自托管 Vaultwarden** 的服务端协议、条目载体格式、加密/密钥算法、`CipherType 1..=8` 条目类型、认证方式与安全防护能力的兼容状态，并将每一行直接追溯到真实的单元测试、集成测试与 UI Widget 测试。

> [!IMPORTANT]
> 本矩阵由 `packaging/scripts/validate-packaging.sh` 在 CI 与 `.github/workflows/release.yml` 中自动校验：
> - 每次升级 `Cargo.toml` 的 `[workspace.package].version` 时，必须在「版本兼容演进记录」中新增对应的 `vX.Y.Z` 行。
> - 本文档中所有以反引号引用的 `test_*` 测试函数名必须真实存在于 `core/crates/` 或 `app/test/` 中，防止文档与测试漂移。

## 状态图例

| 标识 | 含义 |
| --- | --- |
| `✅ 完全支持` | 已打通读写/渲染/导出全链路，并有对应自动化测试覆盖 |
| `⚠️ 部分支持` | 仅支持历史兼容子集（例如仅允许旧版用户密钥解包，禁止新条目加密） |
| `🛡️ Fail-Closed 拒绝` | 按安全策略主动拒绝，返回明确错误（不静默降级、不返回空白条目） |
| `❌ 暂不支持` | 当前版本尚未实现 |

---

## 兼容架构总览图

```mermaid
flowchart LR
  subgraph Servers["服务端与同步源"]
    vwOld["Vaultwarden < 1.38 (Legacy)"]
    vwNew["Vaultwarden 1.38+ (Blob v1)"]
    bwCloud["Bitwarden Cloud (US/EU)"]
    bwLite["Bitwarden Lite"]
  end

  subgraph Carriers["条目载体格式 (Cipher Carriers)"]
    legacyJson["Legacy per-field JSON"]
    blobV1["SealedCipherBlob (format_version: 1)"]
    blobUnknown["Unknown format_version / inner version"]
    partialData["partialData (PAM 受限视图)"]
  end

  subgraph Crypto["加密与密钥格式 (fw-crypto)"]
    enc2["2. AES-256-CBC + HMAC-SHA256"]
    enc7["7. COSE_Encrypt0 (XAES/XChaCha/CBC)"]
    rsaOrg["3./4. RSA-2048 OAEP"]
    coseOrg["CoseEncrypt (ML-KEM-1024 + ECDH-P384)"]
    enc0["0. Legacy AES-CBC (仅 UserKey)"]
    enc56["5./6. Deprecated RSA+HMAC"]
  end

  subgraph Types["8 类条目 (CipherType 1..=8)"]
    t1["1 Login"]
    t2["2 SecureNote"]
    t3["3 Card"]
    t4["4 Identity"]
    t5["5 SshKey"]
    t6["6 BankAccount"]
    t7["7 DriversLicense"]
    t8["8 Passport"]
  end

  subgraph Layers["FreshWarden 客户端分层"]
    fwCrypto["fw-crypto (唯一 SDK 边界)"]
    fwCore["fw-core (CRUD/Sync/Export/ReadOnly)"]
    fwShell["fw-agent / fw-ffi / fw-frb"]
    flutterUi["Flutter Desktop & Mobile UI"]
  end

  vwOld --> legacyJson
  vwNew --> legacyJson
  vwNew --> blobV1
  bwCloud --> legacyJson
  bwCloud --> blobV1
  bwCloud --> partialData
  bwLite --> legacyJson
  bwLite --> blobV1

  legacyJson --> enc2
  legacyJson --> enc7
  legacyJson --> enc0
  blobV1 --> enc2
  blobV1 --> enc7
  blobV1 --> blobUnknown
  vwOld --> rsaOrg
  vwNew --> rsaOrg
  bwCloud --> rsaOrg
  bwCloud --> coseOrg
  bwCloud --> enc56

  enc2 --> Types
  enc7 --> Types
  rsaOrg --> fwCrypto
  coseOrg --> fwCrypto
  enc0 -. "UserKey 解包" .-> fwCrypto
  enc56 -. "Fail-Closed" .-> fwCrypto
  blobUnknown -. "Fail-Closed" .-> fwCore
  partialData -. "Fail-Closed" .-> fwCore

  Types --> fwCrypto
  fwCrypto --> fwCore --> fwShell --> flutterUi
```

---

## 表 1：服务端与同步协议兼容矩阵

| 服务端 / 特性 | 状态 | 支持说明 | 单元测试 (`fw-crypto`) | 集成测试 (`fw-core` / `interop_v1_v2`) | UI / Widget 测试 (`app/test`) |
| --- | --- | --- | --- | --- | --- |
| Vaultwarden `< 1.38` | `✅ 完全支持` | Legacy 逐字段加密 CRUD、附件、同步与离线只读 | `test_v1_aes256_cbc_hmac_roundtrip_and_tampered_mac_rejected` | `test_vaultwarden_v1_full_crud_and_offline_readonly` | `test_login_supports_self_hosted_2fa_and_new_device_otp` |
| Vaultwarden `1.38+` | `✅ 完全支持` | 支持 `SealedCipherBlob` (`format_version: 1`) 与 `Bitwarden-Client-Version: 2026.12.0` | `test_official_sealed_blob_test_vector` | `test_vaultwarden_blob_cipher_roundtrip` | `test_login_supports_self_hosted_2fa_and_new_device_otp` |
| Official Bitwarden Cloud (US/EU) | `✅ 完全支持` | 支持 V1 / V2 个人库、组织库、每条目密钥与双容器路由 | `test_v2_per_cipher_key_and_org_v2_key_roundtrip` | `test_official_bitwarden_personal_full_lifecycle` / `test_official_bitwarden_v2_personal_org_per_cipher_key_roundtrip` | `test_login_supports_self_hosted_2fa_and_new_device_otp` |
| Bitwarden Lite | `✅ 完全支持` | 复用标准自托管 URL 与 V1 / V2 / Blob 协议路径 | `test_detect_profile_classifies_v1_v2_and_unknown` | `test_configure_server_empty_preserves_self_hosted_endpoint` | `test_login_supports_self_hosted_2fa_and_new_device_otp` |
| 自定义 CA 证书 (PEM) | `✅ 完全支持` | 自托管 TLS 端点支持加载自定义 PEM 根证书 | — | `test_configure_server_empty_preserves_self_hosted_endpoint` | `test_login_supports_self_hosted_2fa_and_new_device_otp` |
| 组织列表同步 (`sync.organizations` + `profile.organizations`) | `✅ 完全支持` | 兼容 Vaultwarden 将组织置于 `profile.organizations` / `profile.Organizations` 并按 ID 去重 | — | `test_sync_reads_organizations_from_profile_organizations` | `test_readonly_collection_and_offline_block_mutations` |
| 离线只读镜像与自动在线重连 | `✅ 完全支持` | 断网可解锁浏览/TOTP，写操作返回 `NetworkRequired`；重连自动同步，登出清理本地库 | — | `test_offline_unlock_readonly_and_writes_return_network_required` / `test_unlock_reconnects_online_and_logout_purges_local_account` | `test_offline_readonly_banner_and_write_guard` |

---

## 表 2：条目载体格式矩阵 (Cipher Carrier Formats)

| 载体格式 | 状态 | 读 | 增 | 改 | 移至组织 | 附件 | 未知字段保留 | 单元测试 (`fw-crypto`) | 集成测试 (`fw-core`) |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: | --- | --- |
| Legacy per-field JSON | `✅ 完全支持` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | `test_v1_aes256_cbc_hmac_roundtrip_and_tampered_mac_rejected` | `test_legacy_all_eight_cipher_types_roundtrip` / `test_legacy_fido2_credentials_full_encstring_roundtrip_and_plaintext_compat` / `test_cipher_edit_preserves_unknown_json_fields` / `test_update_item_strips_stale_data_snapshot_fields` |
| `SealedCipherBlob` (`format_version: 1`, 含 `wrapped_cek` V1/V2) | `✅ 完全支持` | ✅ | — (沿用原载体更新) | ✅ | ✅ (重封装) | ✅ | ✅ (含 `passwordHistory`) | `test_is_cipher_blob` / `test_extract_blob_wrapped_cek_profile` / `test_seal_unseal_round_trip_v1_and_v2` / `test_unwrap_cipher_key_cose_and_legacy_and_octet_stream` | `test_blob_encrypted_ciphers_decrypt_all_types_and_readonly_unlock` / `test_blob_encrypted_cipher_update_preserves_blob_format_and_unknown_fields` / `test_blob_encrypted_cipher_move_to_org_reseals_under_org_key` / `test_blob_encrypted_cipher_with_attachments_and_move_to_org` |
| `SealedCipherBlob` (`format_version: 1`, keyless 无 `wrapped_cek`) | `✅ 完全支持` | ✅ | — | ✅ (支持类型切换) | ✅ | ✅ | ✅ | `test_seal_unseal_round_trip_v1_and_v2` / `test_unseal_wrong_key_fails_closed` | `test_blob_encrypted_cipher_keyless_and_type_switch_update` |
| `SealedCipherBlob` 未知 `format_version` 或内部 `version != "1"` | `🛡️ Fail-Closed 拒绝` | 🛡️ | 🛡️ | 🛡️ | 🛡️ | 🛡️ | — | `test_unseal_unsupported_format_version_fails_closed` / `test_unseal_unsupported_inner_version_fails_closed` | `test_blob_encrypted_cipher_unsupported_format_version_fails_closed` |
| `partialData` (Bitwarden 商业 PAM 受限视图) | `🛡️ Fail-Closed 拒绝` | 🛡️ | 🛡️ | 🛡️ | 🛡️ | 🛡️ | — | — | `test_partial_data_pam_cipher_fails_closed` |

---

## 表 3：加密、密钥、KDF 与附件格式矩阵

| 格式 / 前缀 / 算法 | 状态 | 说明 | 单元测试 (`fw-crypto`) | 集成测试 (`fw-core`) |
| --- | --- | --- | --- | --- |
| `2.` (`Aes256Cbc_HmacSha256_B64`) | `✅ 完全支持` | V1 字段、密钥、`wrapped_cek` 全支持；严格校验 HMAC-SHA256 | `test_v1_unwrap_user_key_type2_and_errors` / `test_v1_aes256_cbc_hmac_roundtrip_and_tampered_mac_rejected` | `test_legacy_all_eight_cipher_types_roundtrip` |
| `7.` (`COSE_Encrypt0`: XAES-256-GCM / XChaCha20-Poly1305 / AES-CBC-HMAC) | `✅ 完全支持` | V2 字段、密钥、`DataEnvelope`、`ContentFormat::CoseKey` / `BitwardenLegacyKey` / `OctetStream`（兼容 `Aes256CbcHmac` 解密） | `test_v2_cose_xaes256gcm_and_xchacha20poly1305_roundtrip` / `test_type7_cose_decrypt_accepts_aes256_cbc_hmac_key_while_encrypt_rejects_v1_key` / `test_classify_symmetric_key_distinguishes_v1_v2_and_invalid` / `test_unwrap_cipher_key_cose_and_legacy_and_octet_stream` | `test_official_bitwarden_v2_personal_org_per_cipher_key_roundtrip` / `test_mixed_v2_v1_cipher_update_stays_v2` |
| `3.` (`RSA-2048 OAEP-SHA256`) | `✅ 完全支持` | V1 组织密钥解包 | `test_v1_unwrap_org_key_rsa_oaep` | `test_v2_to_v1_org_move_requires_explicit_confirm` |
| `4.` (`RSA-2048 OAEP-SHA1`) | `✅ 完全支持` | V1 组织密钥解包 | `test_v1_unwrap_org_key_rsa_oaep` | `test_v2_to_v1_org_move_requires_explicit_confirm` |
| 无前缀 `CoseEncrypt` (ML-KEM-1024 + ECDH-P384) | `✅ 完全支持` | V2 组织密钥封装与解包（含分离签名），识别为 `EncryptionProfile::V2` | `test_detect_profile_classifies_v1_v2_and_unknown` / `test_detect_profile_recognizes_signed_v2_asymmetric_org_key` / `test_v2_per_cipher_key_and_org_v2_key_roundtrip` | `test_official_bitwarden_v2_personal_org_per_cipher_key_roundtrip` |
| `0.` (Legacy `Aes256Cbc_B64` 无 MAC) | `⚠️ 部分支持` | 仅允许旧版 `UserKey` 解包（匹配官方 SDK）；条目字段一律 fail-closed 拒绝 | `test_v1_type0_user_key_allowed_but_cipher_field_rejected` | `test_legacy_type0_cipher_field_and_deprecated_org_keys_fail_closed` |
| `5.` / `6.` (已废弃 RSA+HMAC) | `🛡️ Fail-Closed 拒绝` | 分类为 `EncryptionProfile::Unknown`，组织密钥不予解包 | `test_deprecated_rsa_hmac_types_5_and_6_rejected` | `test_legacy_type0_cipher_field_and_deprecated_org_keys_fail_closed` |
| 未知加密前缀 (`8.` / `99.` / 非法格式) | `🛡️ Fail-Closed 拒绝` | 不回退至 V1，返回 `UnsupportedEncryptionVersion` | `test_detect_profile_classifies_v1_v2_and_unknown` / `test_v2_fail_closed_and_no_silent_downgrade` | `test_blob_encrypted_cipher_unsupported_format_version_fails_closed` |
| 附件 V1 (`0x02` 流式加密) | `✅ 完全支持` | V1 附件流式加解密与篡改拦截 | `test_v1_attachment_roundtrip` | `test_move_item_rejects_legacy_keyless_attachment_and_matches_by_id` |
| 附件 V2 (`0x07` COSE) | `✅ 完全支持` | V2 附件加解密与随条目移至组织重加密 | `test_v2_attachment_roundtrip` | `test_blob_encrypted_cipher_with_attachments_and_move_to_org` |
| KDF: PBKDF2-SHA256 & Argon2id | `✅ 完全支持` | 严格匹配官方 Bitwarden SDK KDF 测试向量 | `test_pbkdf2_sha256_and_master_password_hash_vector` / `test_argon2id_master_key_vector` | `test_official_bitwarden_personal_full_lifecycle` |
| V2 分离签名校验 (Detached Signatures) | `✅ 完全支持` | 签名无效标记为 `Invalid` 并拦截写入/覆盖 | `test_v2_invalid_signature_flags_and_blocks_overwrite` | `test_invalid_signature_blocks_update` / `test_signed_v2_write_strips_detached_sig_into_metadata` / `test_tampered_user_or_org_key_signature_fails_closed` |

---

## 表 4：条目类型全栈兼容矩阵 (`CipherType 1..=8`)

| ID | 条目类型 | 状态 | Legacy CRUD | Blob 读写/移组织 | `ReadOnlyVaultSession` / `fw-ffi` | JSON / CSV 导出 | Flutter Desktop & Mobile UI | 单元测试 (`fw-crypto`) | 集成测试 (`fw-core`) | Widget 测试 (`app/test`) |
| :---: | --- | --- | :---: | :---: | :---: | :---: | :---: | --- | --- | --- |
| 1 | `Login` | `✅ 完全支持` | ✅ | ✅ | ✅ | ✅ | ✅ | `test_official_sdk_cbor_vectors_all_cipher_types` | `test_legacy_all_eight_cipher_types_roundtrip` / `test_blob_encrypted_ciphers_decrypt_all_types_and_readonly_unlock` | `test_five_item_types_create_and_edit_roundtrip` |
| 2 | `SecureNote` | `✅ 完全支持` | ✅ | ✅ | ✅ | ✅ | ✅ (单卡渲染，无重复 Notes) | `test_official_sdk_cbor_vectors_all_cipher_types` | `test_legacy_all_eight_cipher_types_roundtrip` / `test_blob_encrypted_ciphers_decrypt_all_types_and_readonly_unlock` | `test_five_item_types_create_and_edit_roundtrip` / `supports bank account, drivers license, passport, single-card secure note, and unnamed custom field` |
| 3 | `Card` | `✅ 完全支持` | ✅ | ✅ | ✅ | ✅ | ✅ | `test_official_sdk_cbor_vectors_all_cipher_types` | `test_legacy_all_eight_cipher_types_roundtrip` / `test_blob_encrypted_ciphers_decrypt_all_types_and_readonly_unlock` | `test_five_item_types_create_and_edit_roundtrip` |
| 4 | `Identity` | `✅ 完全支持` | ✅ | ✅ | ✅ | ✅ | ✅ | `test_official_sdk_cbor_vectors_all_cipher_types` | `test_legacy_all_eight_cipher_types_roundtrip` / `test_blob_encrypted_ciphers_decrypt_all_types_and_readonly_unlock` | `test_five_item_types_create_and_edit_roundtrip` |
| 5 | `SshKey` | `✅ 完全支持` | ✅ | ✅ | ✅ | ✅ | ✅ | `test_official_sdk_cbor_vectors_all_cipher_types` | `test_legacy_all_eight_cipher_types_roundtrip` / `test_blob_encrypted_ciphers_decrypt_all_types_and_readonly_unlock` | `test_five_item_types_create_and_edit_roundtrip` |
| 6 | `BankAccount` | `✅ 完全支持` | ✅ | ✅ | ✅ | ✅ | ✅ | `test_official_sdk_cbor_vectors_all_cipher_types` | `test_legacy_all_eight_cipher_types_roundtrip` / `test_legacy_bank_account_drivers_license_passport_crud_and_export` / `test_blob_encrypted_ciphers_decrypt_all_types_and_readonly_unlock` | `supports bank account, drivers license, passport, single-card secure note, and unnamed custom field` |
| 7 | `DriversLicense` | `✅ 完全支持` | ✅ | ✅ | ✅ | ✅ | ✅ | `test_official_sdk_cbor_vectors_all_cipher_types` | `test_legacy_all_eight_cipher_types_roundtrip` / `test_legacy_bank_account_drivers_license_passport_crud_and_export` / `test_blob_encrypted_ciphers_decrypt_all_types_and_readonly_unlock` | `supports bank account, drivers license, passport, single-card secure note, and unnamed custom field` |
| 8 | `Passport` | `✅ 完全支持` | ✅ | ✅ | ✅ | ✅ | ✅ | `test_official_sdk_cbor_vectors_all_cipher_types` | `test_legacy_all_eight_cipher_types_roundtrip` / `test_legacy_bank_account_drivers_license_passport_crud_and_export` / `test_blob_encrypted_ciphers_decrypt_all_types_and_readonly_unlock` | `supports bank account, drivers license, passport, single-card secure note, and unnamed custom field` |

---

## 表 5：认证、2FA 与安全防护矩阵

| 能力 / 防护 | 状态 | 说明 | 单元测试 (`fw-crypto`) | 集成测试 (`fw-core`) | Widget 测试 (`app/test`) |
| --- | --- | --- | --- | --- | --- |
| 主密码登录 (PBKDF2 / Argon2id) | `✅ 完全支持` | 登录、修改主密码、安全删除账户均校验主密码 | `test_pbkdf2_sha256_and_master_password_hash_vector` / `test_argon2id_master_key_vector` | `test_export_change_password_and_delete_account` | `test_login_supports_self_hosted_2fa_and_new_device_otp` |
| API Key 登录 | `✅ 完全支持` | 支持 `client_id` + `client_secret`，用后清零敏感输入 | — | `test_official_bitwarden_personal_full_lifecycle` | `test_login_supports_api_key_and_clears_secret` |
| 2FA (TOTP / Email / Duo / YubiKey / 新设备 OTP) | `✅ 完全支持` | 支持常见两步验证提供商与 RFC 6238 `otpauth://` | — | `test_totp_rfc6238_and_otpauth_parsing` | `test_login_supports_self_hosted_2fa_and_new_device_otp` |
| 2FA (WebAuthn / FIDO2 登录弹窗) | `❌ 暂不支持` | 登录时的交互式 FIDO2/WebAuthn 挑战尚未实现（Vault 内 Passkey 断言已支持） | — | `test_passkey_create_and_assertion_signature_verifies` | — |
| 只读组织集合写入拦截 | `✅ 完全支持` | 发起 HTTP 前返回 `CoreError::ReadOnlyCollection` | — | `test_readonly_collection_blocks_edit` | `test_readonly_collection_and_offline_block_mutations` |
| V2 → V1 静默降级防护 | `✅ 完全支持` | 移动或更新时禁止未确认降级，保留 V2 容器与每条目密钥 | `test_v2_fail_closed_and_no_silent_downgrade` | `test_v2_user_key_inside_v1_outer_envelope_and_downgrade_guard` / `test_v2_to_v1_org_move_requires_explicit_confirm` | `test_invalid_signature_blocks_edit_and_v2_to_v1_requires_dialog` |
| 签名失效写入拦截 | `✅ 完全支持` | 签名验证失败时阻断修改且不用个人密钥误签组织条目 | `test_v2_invalid_signature_flags_and_blocks_overwrite` | `test_invalid_signature_blocks_update` / `test_v2_org_item_write_not_signed_with_personal_key` | `test_invalid_signature_blocks_edit_and_v2_to_v1_requires_dialog` |
| 离线写操作拦截 | `✅ 完全支持` | 离线只读模式下所有变更返回 `CoreError::NetworkRequired` | — | `test_offline_unlock_readonly_and_writes_return_network_required` | `test_offline_readonly_banner_and_write_guard` |
| 内存清零与日志脱敏 | `✅ 完全支持` | `ZeroizeOnDrop` 与 `[REDACTED]` `Debug` 输出 | `test_key_debug_output_redacted` | `test_zeroize_on_drop_types_implemented` | — |
| SDK 隔离与 `GPL-3.0-only` 边界 | `✅ 完全支持` | `bitwarden/sdk-internal` 仅允许出现在 `fw-crypto`，禁止商业闭源 crate | `test_sdk_internal_isolated_to_fw_crypto` / `test_no_commercial_bitwarden_crates_in_graph` / `test_unidirectional_crate_dag` / `test_dependency_licenses_allowlist` | — | — |

---

## 表 6：版本兼容演进记录 (Release Compatibility History)

| FreshWarden 版本 | 发布日期 / 状态 | 兼容服务端基线 | 主要兼容变更摘要 |
| --- | --- | --- | --- |
| `v0.4.4` | `2027-01-02` | Vaultwarden `< 1.38` & `1.38+`、Bitwarden Cloud (US/EU)、Bitwarden Lite | 与 `v0.4.3` 服务端协议兼容基线一致（`AGENT_PROTOCOL_VERSION = 1` / `BROWSER_PROTOCOL_VERSION = 1` 向后兼容）；修复 Linux Polkit 系统解锁 fallback：`com.freshwarden.unlock` 未注册时回退到 `org.freedesktop.policykit.exec`，AppImage / dev / Nix profile 运行方式仍可系统解锁，保留 uid 0 拒绝且不传 `--enable-internal-agent`，pkcheck 的 no-agent 与未注册 action 错误归类为 `PlatformUnavailable`；修复 iOS `Build Rust Libraries` 的 `outputPaths` 声明 `libfw_frb.a`，保证干净的 CI 构建能过。 |
| `v0.4.3` | `2026-12-29` | Vaultwarden `< 1.38` & `1.38+`、Bitwarden Cloud (US/EU)、Bitwarden Lite | 与 `v0.4.2` 服务端协议兼容基线一致（`AGENT_PROTOCOL_VERSION = 1` / `BROWSER_PROTOCOL_VERSION = 1` 向后兼容）；全面安全审计加固与稳定性修复：升级 `zbus` 至 `5.19.1` 修复 `RUSTSEC-2026-0724`、`SecretStore::get_secret` 全仓升级为 `Zeroizing<Vec<u8>>`、拆分为 `VaultCore::get_item` fail-closed 与 `get_item_for_inspection` UI 检视接口；端到端打通 `PasskeyCancel` 与 `PasskeyUvCancelled` 自动关窗链路；强化 SignalR/附件 TLS 降级拦截、隔离 `http` 与 `external_http` 重定向、SQLite `secure_delete`/WAL 符号链接预检与全写路径权限复核、多租户公共后缀隔离、`fw-agent` 读超时、`fw-ffi` 精确容量零重分配写入；Android 新增纯开源 `CameraX 1.4.2 + ZXing 3.5.4` 应用内扫码器（移除隐式第三方 Intent）、补齐 Autofill APK 签名指纹 21/21 校验、Keystore 并发锁与 `FLAG_SECURE` 并默认开启 R8（通过 API 36 模拟器与 16KB 页对齐校验）；iOS/macOS 加固 Keychain CoW 擦除、隐私遮罩、Hardened Runtime 与 `Release` entitlements；浏览器扩展修复导航 TOCTOU 与 CSP/frameId/限流；固定全部 55 处 GitHub Actions Commit SHA，修复 `release.yml` `SHA256SUMS.txt` 保护，扩充 `ast-grep` 与 `deny.toml` 门禁并拆分 Flutter 超大文件。 |
| `v0.4.2` | `2026-12-28` | Vaultwarden `< 1.38` & `1.38+`、Bitwarden Cloud (US/EU)、Bitwarden Lite | 与 `v0.4.1` 服务端协议兼容基线一致；补齐免费 Apple ID（Personal Team）iOS 宿主工程、Xcode 自动静态库构建与 Keychain 同步 C 回调桥接；完善 macOS 原生敏感剪贴板（`NSPasteboard` 隐藏/瞬态标记）、`UNUserNotificationCenter` 通知、登录/锁屏/设置页下拉语言切换；修复 macOS Quick Access 触发 `enableMultiView` 闪退、修复 `MainFlutterWindow` 系统解锁注册竞态、加固 `settings.json` 串行原子写入与脏字段保护、将生物识别解锁改为快速本地解锁 + 后台静默重连；新增 macOS 辅助功能实时权限状态与通知栏/设置页一键跳转，并内置官方商店固定扩展 ID 支持一键配置全部浏览器 Native Messaging。 |
| `v0.4.1` | `2026-12-28` | Vaultwarden `< 1.38` & `1.38+`、Bitwarden Cloud (US/EU)、Bitwarden Lite | 新增浏览器 Passkey 完整支持（兼容 `EncString` 与主密码 UV）及扩展商店发布工作流；修复组织条目创建改走 `POST /api/ciphers/create`（解决 Vaultwarden/Bitwarden 剥离 `collectionIds` 导致的只读误报）；强化账户与组织级 V2 `encryptionProfile` / `encryptionProfileHint` fail-closed 与降级防护、隔离非 Web/opaque URI 协议匹配、补齐静默重认证空闲锁检查与 WebSocket 连接超时回退；修复 Windows 命名管道 accept 失败死循环与 `CREATE_NO_WINDOW`、iOS `$(CFBundleIdentifier)` entitlements 展开、Android 生物识别密钥重建清理旧 `wrapped_uk_*`、Flutter 生物识别/登出/查询竞态与 `safeDismissRoute` 弹窗回调；补齐全部 4 项 `interop_v1_v2` 双 Docker 与 Mock 集成测试（`provision.py`），并接入按 Conventional Commits 自动生成的 Release Notes（`scripts/generate-release-notes.py`）。 |
| `v0.4.0` | `2026-12-27` | Vaultwarden `< 1.38` & `1.38+`、Bitwarden Cloud (US/EU)、Bitwarden Lite | 与 `v0.3.0`–`v0.3.2` 协议兼容基线一致；本地 SQLite 升级至 schema v2 新增 `cipher_usage` 表（不修改服务端密文，支持只读打开 v1 库优雅降级），全端支持按最近使用记录与排序（Rust 核心 / `fw-agent` / `fw` CLI / `fw-frb` / `fw-ffi`、Flutter 桌面与移动端 / Quick Access、Android AutoFill 只读侧车同步、iOS/macOS FFI 对齐及浏览器扩展）；浏览器扩展新增无状态 `privacy.services.passwordSavingEnabled` 默认密码管理器接管开关；桌面端新增仅退出时锁定、SSH `until-lock` 授权、Quick Access 热键切换与无边框浮窗、原生 GTK3 Wayland 剪贴板、`Shift+Enter` Auto-Type 与复制提示；修复 `publish-apple` CI 参数。 |
| `v0.3.2` | `2026-12-25` | Vaultwarden `< 1.38` & `1.38+`、Bitwarden Cloud (US/EU)、Bitwarden Lite | 与 `v0.3.0` / `v0.3.1` 协议兼容基线一致；集成全平台可选系统鉴权解锁（Linux Polkit `pkcheck` + `com.freshwarden.unlock`、macOS `LAContext`、Windows Hello、Android `BiometricPrompt` 锁屏凭据回退、iOS `LAContext`）及锁屏自动弹窗子开关；修复锁定态触发 `ssh-agent` 自动拉起解锁与 Linux 通知自动消失；发布工作流支持 `skip_apple` 与 Apple 产物回填；Nix 缓存工作流改为 CI 全部通过后触发。 |
| `v0.3.1` | `2026-12-25` | Vaultwarden `< 1.38` & `1.38+`、Bitwarden Cloud (US/EU)、Bitwarden Lite | 与 `v0.3.0` 协议兼容基线一致；补齐 Nix 包与 `.deb` 的 Linux 剪贴板（`wl-clipboard` / `xclip`）、TOTP 二维码截图（`grim` / `slurp` / `maim`）与 Auto-Type 运行时依赖，补齐 Flatpak 256px 图标，修复 Android Release 工作流重复编译问题并启用 AppImage 构建。 |
| `v0.3.0` | `2026-12-25` | Vaultwarden `< 1.38` & `1.38+`、Bitwarden Cloud (US/EU)、Bitwarden Lite | 新增 `SealedCipherBlob` (`format_version: 1`) 读写/移组织/附件支持；全栈支持全部 8 类 `CipherType` (`Login` / `SecureNote` / `Card` / `Identity` / `SshKey` / `BankAccount` / `DriversLicense` / `Passport`)；支持 `profile.organizations` 同步；修复 `SecureNote` 重复卡片与未命名/关联字段显示；对 `partialData`、`0.` 条目字段、`5.`/`6.` 组织密钥及未知 `format_version`/内部版本强制 fail-closed；引入 `core/bitwarden-protocol.json`、编译期 CalVer `Bitwarden-Client-Version` 自动推导与 16 类 SDK 协议自动扫描/同步工具。 |
| `v0.2.0` | `2026-12-25` | Vaultwarden `< 1.38`（Legacy）、Bitwarden Cloud (US/EU) | 独立 Quick Access 窗口、原生通知、依赖升级与 CI 缓存；Legacy 5 类条目与 V1/V2 加密基线。 |

---

## 自动化 SDK 同步、协议扫描与版本推导

FreshWarden 通过 [core/bitwarden-protocol.json](../core/bitwarden-protocol.json) 统一管理 Bitwarden SDK 固定版本、协议清单与自动推导的客户端版本：

- **自动设置 `Bitwarden-Client-Version`**：[core/crates/fw-api/build.rs](../core/crates/fw-api/build.rs) 在编译期读取 `core/bitwarden-protocol.json` 的 `client_version`（按 `max(CalVer(sdk_commit_date), CalVer(desktop_release_tag))` 计算，而非 SDK crate SemVer `4.0.0`）、`sdk_crate_version` 与 `sdk_rev`，注入 `DEFAULT_BITWARDEN_CLIENT_VERSION`、`PINNED_BITWARDEN_SDK_VERSION`、`PINNED_BITWARDEN_SDK_REV`（仍支持 `FW_BITWARDEN_CLIENT_VERSION` 环境变量覆盖）。
- **协议漏项自动扫描**：运行 `python3 scripts/audit-bitwarden-protocols.py` 会自动扫描本地 `sdk-internal` checkout 的 16 类协议面（`CipherType`、`CipherBlobFormatVersion`、`CipherBlobSchemaVersion`、`CipherTypeDataV1`、`CipherResponseModelFields`、`EncString`、`UnsignedSharedKey`、`SymmetricKeyAlgorithm`、`DataEnvelopeNamespace`、`ContentFormat`、`FieldType`、`UriMatchType`、`SecureNoteType`、`CipherRepromptType`、`KdfType`、`TwoFactorProviderType`），发现上游新增或清单陈旧项时以非零状态码提示。
- **自动同步最新 SDK**：
  - 只读检查：`python3 scripts/sync-bitwarden-sdk.py --check`
  - 执行同步（更新 `fw-crypto/Cargo.toml`、`Cargo.lock`、`core/bitwarden-protocol.json`，并自动运行协议审计与验证；不会自动 commit/push）：`python3 scripts/sync-bitwarden-sdk.py --apply`

---

## 新版本发布更新规范 (Release Maintenance Policy)

每当准备发布新版本 `vX.Y.Z` 或新增/修改 Bitwarden / Vaultwarden 数据格式支持时，必须按以下清单同步更新：

1. **检查上游变更**：核对最新 Bitwarden SDK / 服务器与 Vaultwarden 版本是否引入新的 `EncString` 类型、Blob `format_version`、组织密钥格式、新 `CipherType` 或同步字段。
2. **更新本矩阵文档**：
   - 若架构或载体流程有变化，同步更新上方 Mermaid 总览图（含特殊字符的节点标签须加双引号）。
   - 更新表 1–5 中的状态、说明与测试函数映射。
   - 在表 6「版本兼容演进记录」中新增 `vX.Y.Z` 行（与 `Cargo.toml` 的 `[workspace.package].version` 保持一致）。
3. **补齐双层测试覆盖**：矩阵中每一行变更均须补齐对应的单元测试（`fw-crypto`）与集成测试（`fw-core` / `app/test`）；若涉及服务端协议变化，还应执行双 Docker / live interop 测试（`cargo test -p fw-core --test interop_v1_v2 -- --ignored`）。
4. **通过自动校验**：运行 `bash packaging/scripts/validate-packaging.sh`。该脚本会在 CI 与 Release 流水线中自动校验：
   - 本文档存在且包含 Mermaid 图表；
   - 包含全部 8 类 `CipherType` 与 `SealedCipherBlob` / `partialData` 标记；
   - 表 6 存在与 `Cargo.toml` 当前版本一致的 `vX.Y.Z` 行；
   - 文中引用的所有 `` `test_*` `` 函数名均真实存在于 `core/crates/` 或 `app/test/` 中。
