# Milestone 1 Bidirectional Interop Verification Checklist

This document defines the Milestone 1 exit gate for verifying bidirectional compatibility between **FreshWarden** (`fw-core`, `fw-agent`, `fw-cli`) and both **Vaultwarden (v1)** and **Official Bitwarden Web/Desktop (v2)**.

---

## 1. Automated Live Interop Suite

### Dual-Docker Automated Suite (Recommended — Vaultwarden latest + Bitwarden Lite latest)

To spin up **both** `vaultwarden/server:latest` and official `ghcr.io/bitwarden/lite:latest` (`BW_DB_PROVIDER=sqlite`) simultaneously in ephemeral containers, auto-register fresh test accounts, run full CRUD + attachment + offline read-only + `ExportVault` + `ChangeMasterPassword` + `DeleteAccount` tests (plus isolated `fw-agent`/`fw` CLI smoke tests), and automatically tear down all containers and volumes:

```bash
bash tests/docker-interop/run-interop.sh --pull
```

Pass no flags to reuse locally cached images (`bash tests/docker-interop/run-interop.sh`).

### Manual Single-Server Targets

Both live integration tests in `core/crates/fw-core/tests/interop_v1_v2.rs` are marked `#[ignore]` so offline CI runs stay deterministic. Run them locally against real test accounts (never production vaults — leave `FW_TEST_ALLOW_DESTRUCTIVE_ACCOUNT_OPS` unset unless testing ephemeral accounts!) with:

### Vaultwarden v1

```bash
export FW_TEST_VW_URL="https://vw-test.example.com"
export FW_TEST_VW_EMAIL="interop-v1@example.com"
export FW_TEST_VW_PASSWORD="..."

cargo test -p fw-core --test interop_v1_v2 test_vaultwarden_v1_full_crud_and_offline_readonly -- --ignored --nocapture
```

### Official Bitwarden v2

```bash
export FW_TEST_BW_URL="https://vault.bitwarden.com" # or "eu", or self-hosted Bitwarden URL
export FW_TEST_BW_EMAIL="interop-v2@example.com"
export FW_TEST_BW_PASSWORD="..."
export FW_TEST_BW_ORG_ID="<org-uuid>"
export FW_TEST_BW_COLLECTION_ID="<writable-collection-uuid>"
# Optional: verify read-only collection guard against a known read-only collection
export FW_TEST_BW_READONLY_COLLECTION_ID="<readonly-collection-uuid>"

cargo test -p fw-core --test interop_v1_v2 test_official_bitwarden_v2_personal_org_per_cipher_key_roundtrip -- --ignored --nocapture
```

Or run both together:

```bash
cargo test -p fw-core --test interop_v1_v2 -- --ignored --nocapture
```

---

## 2. Bidirectional Manual Verification Matrix

Complete every row below before declaring M1 live interop signed off.

### A. Vaultwarden v1 (FreshWarden ↔ Official Web/Desktop)

- [ ] **FreshWarden write → Official Web/Desktop read**
  1. Create a Login item (with username, password, TOTP seed, URI, custom field, and notes) via `fw` CLI or `VaultCore::create_item`.
  2. Attach a file (`fw` / `upload_attachment`).
  3. Open the Vaultwarden Web Vault and Official Bitwarden Desktop client; sync and verify all fields, TOTP 6-digit code, and downloaded attachment plaintext match byte-for-byte.
- [ ] **Official Web/Desktop write → FreshWarden read, edit, write → Official Web/Desktop re-verify**
  1. In Official Web/Desktop, create a Login item with multiple URIs, custom fields, an attachment, and any client/server metadata.
  2. Sync in FreshWarden, read the decrypted item, verify `EncryptionProfile::V1`, update password + notes, and upload/download an attachment.
  3. Re-sync Official Web/Desktop and verify no fields were truncated, corrupted, or lost, and attachment decrypts cleanly.
- [ ] **Offline read-only mode**
  1. Disconnect network (or construct `VaultCore` offline) and unlock via `unlock_with_password`.
  2. Verify `get_item`, `list_items`, `search_items`, `match_uris`, `compute_totp`, and cached `download_attachment` succeed.
  3. Verify `create_item`, `update_item`, and `delete_item` return `CoreError::NetworkRequired`.

### B. Official Bitwarden v2 (FreshWarden ↔ Official Web/Desktop)

- [ ] **Personal v2 item roundtrip**
  1. Create a personal v2 Login item in FreshWarden (`7.` COSE_Encrypt0, per-cipher `raw.key`).
  2. Sync Official Web/Desktop and verify the item decrypts cleanly with no format warnings.
  3. Edit the item and add an attachment in Official Web/Desktop; sync back into FreshWarden, read, update password/notes, and verify `profile == EncryptionProfile::V2` (no silent `V2 -> V1` downgrade).
  4. Re-sync Official Web/Desktop and confirm the edited fields and attachment remain valid and v2-encrypted.
- [ ] **Organization v2 item & collection permissions**
  1. Create an organization v2 cipher in a writable collection from FreshWarden; verify Official Web/Desktop reads it.
  2. Create/edit an organization v2 cipher in Official Web/Desktop; verify FreshWarden reads and updates it while preserving `EncryptionProfile::V2` and `collectionIds`.
  3. Attempt to write to a read-only collection in FreshWarden and confirm `CoreError::ReadOnlyCollection` is returned fail-closed before any HTTP request is sent.
- [ ] **Per-cipher key preservation**
  1. Inspect `RawCipherJson.key` before and after `update_item` (both personal and org v2 items).
  2. Verify the per-cipher key unwraps cleanly on read and remains `Some("7....")` after update without falling back to container-only encryption.
- [ ] **Unknown JSON fields & signature verification**
  1. Confirm unknown/future JSON fields (`extra`, e.g. `creationDate`, `edit`, `viewPassword`, `permissions`, custom server keys) survive FreshWarden read → update → sync unmodified.
  2. Confirm signed payloads report `SignatureStatus::Verified` and tampered signatures fail closed with `CoreError::SignatureInvalid`.
- [ ] **Offline read-only mode (v2)**
  1. Unlock the synced v2 SQLite mirror offline via `unlock_with_password`.
  2. Verify item + cached v2 attachment decryption succeeds and mutations return `CoreError::NetworkRequired`.

---

## 3. Upstream `bitwarden-crypto 4.0.0` Live Verification Watchlist

During live Official Bitwarden v2 testing, explicitly inspect and record behavior for the following four `bitwarden-crypto 4.0.0` integration points:

1. **`safe::PasswordProtectedKeyEnvelope` / `SymmetricKeyEnvelope` for real v2 server user-key login**
   - Upstream `bitwarden-crypto 4.0.0`'s `MasterKey::decrypt_user_key` rejects `7.` `COSE_Encrypt0` user keys.
   - `fw-crypto` currently derives an HKDF-SHA256 XAES-256-GCM wrapping key from `MasterKey` for `7.` user-key envelopes while still accepting upstream `0.`/`2.` envelopes.
   - **Check during live v2 test:** Capture the exact envelope prefix/format returned in Identity login (`Key`) and `/api/sync` (`profile.key`) for a real v2-migrated Bitwarden account, and verify whether `safe::PasswordProtectedKeyEnvelope` / `SymmetricKeyEnvelope` is required for real server login decryption.

2. **v2 attachment wire format (`0x07` + raw `COSE_Encrypt0` vs server streaming format)**
   - `fw-crypto` encodes v2 attachments via `EncString::to_buffer` (`0x07` discriminator byte followed by raw `COSE_Encrypt0` bytes) and decodes via `EncString::from_buffer`.
   - **Check during live v2 test:** Verify that Official Bitwarden Web/Desktop clients can download and decrypt attachments uploaded by FreshWarden (`POST /api/ciphers/{id}/attachment/v2`, including Azure Blob `fileUploadType = 1`), and that FreshWarden can download and decrypt v2 attachments uploaded by Official Web/Desktop.

3. **`SigningNamespace` compatibility**
   - `bitwarden-crypto 4.0.0` only exposes `SigningNamespace::SignedPublicKey` and `SigningNamespace::SecurityState`, so `fw-crypto` pairs `SigningNamespace::SecurityState` with explicit domain prefixes (`fw-crypto:v2:enc:`, `fw-crypto:v2:user-key:`, `fw-crypto:v2:org-key:`).
   - **Check during live v2 test:** Verify whether official Bitwarden clients/servers emit vault/cipher/key signatures under a newer upstream `SigningNamespace` variant and track upstream `bitwarden-crypto` upgrades when dedicated namespaces land.

4. **Local `|<b64(CoseSign1)>` stripping & `extra["fwSignatures"]` roundtrip against official servers**
   - Before sending `POST /api/ciphers` or `PUT /api/ciphers/{id}`, `fw-core` strips any local `|<b64(CoseSign1)>` suffix from encrypted cipher fields so official servers only receive canonical `EncString` values, and places detached signatures in `extra["fwSignatures"]`.
   - **Check during live v2 test:** Confirm that official Bitwarden servers accept every stripped `7.` field without HTTP 400 validation errors, and record whether the server preserves, normalizes, or drops `extra["fwSignatures"]` in `POST`/`PUT`/`GET /api/sync` responses.
