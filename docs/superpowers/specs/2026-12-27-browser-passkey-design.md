# FreshWarden Browser Extension Passkey Full Support Design (Approach A)

## 1. Intent & Context
FreshWarden already had a baseline end-to-end WebAuthn interceptor and ephemeral passkey flow, but several gaps prevented daily-usable Passkey workflows:
- Browser-created passkeys were restricted to ephemeral in-memory storage (`session.ephemeral_passkeys`) and lost on lock/restart.
- No fallback to native browser / OS / hardware security keys when no matching passkey existed, vault was locked, or the user declined.
- `allowCredentials` only read the first entry, and multiple matching passkeys lacked a picker.
- Desktop environments without biometrics (e.g. Linux) could not satisfy `userVerification: "required"` because `PasskeyUvDialog` had no master password fallback.
- `fw-core`'s legacy per-field JSON serializer in `crud.rs` only encrypted `keyValue`, `userName`, and `userDisplayName` in `fido2Credentials`, leaving other fields plaintext/raw JSON instead of Bitwarden/Vaultwarden's `EncString` wire format.

### Goals
1. **In-page browser overlay UX** for Passkey login (`credentials.get`), Passkey registration (`credentials.create`), locked-vault prompts, and one-click fallback to native browser / OS / hardware security keys.
2. **Persistent Passkey creation with desktop confirmation & atomic sync**: users choose "Create new Login item" or "Attach to existing writable Login item" in the browser overlay; `fw-agent` requires explicit desktop confirmation (via upgraded `PasskeyUvDialog`) and atomically encrypts + syncs to Bitwarden/Vaultwarden + SQLite via `create_item`/`update_item` before returning WebAuthn attestation to the page.
3. **Full Bitwarden/Vaultwarden `fido2Credentials` EncString wire-format compatibility**: encrypt all `fido2Credentials` fields except `creationDate` (with stringified `counter`/`discoverable`) on Legacy per-field JSON write, while remaining backward-compatible when reading legacy plaintext/int/bool fields. Update `docs/compatibility-matrix.md` and tests.
4. **Multi-Passkey picker & full `allowCredentials` / `excludeCredentials` support**.
5. **Desktop master-password UV fallback**: allow completing `userVerification: "required"` (and optional verification on write confirmation) via active-session master password verification in `PasskeyUvDialog`.
6. **WebAuthn compatibility essentials**: pass `mediation: "conditional"`, `authenticatorAttachment: "cross-platform"`, and non-ES256 `pubKeyCredParams` straight through to native WebAuthn; override `PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()` to return `true` on usable HTTP/HTTPS origins; show a Passkey badge in `popup.mjs` for items with `has_passkey`.

### Non-Goals & Anti-Goals
- **Non-Goals**: conditional mediation (`mediation: "conditional"`) UI inside input fields, non-ES256 algorithms, WebAuthn extensions (`prf`, `largeBlob`, `credProps`), mobile OS autofill / `CredentialProviderService` changes.
- **Anti-Goals**:
  - Zero vault/secret persistence in `browser/src/`.
  - Never return a WebAuthn attestation before persistence succeeds (prevents orphaned RP credentials).
  - Never forge `FLAGS_UV` or allow `RestrictedNativeMessaging` to mutate existing vault items silently without desktop confirmation.
  - Keep `bitwarden/sdk-internal` strictly isolated inside `fw-crypto`.

## 2. Approaches Considered

| Approach | Summary | Trade-off | Decision |
| --- | --- | --- | --- |
| **Approach A (Selected)** | In-page browser overlay for picking/targeting/fallback + desktop confirmation for persistent creation and atomic persistence | Preserves `RestrictedNativeMessaging` write-protection boundary; daily logins stay in-browser; only low-frequency creates and `UV=required` prompt desktop | **Selected** |
| Approach B | Auto-persist browser-created passkeys whenever vault is unlocked without desktop write confirmation | One fewer click on registration, but weakens existing `nm_scope.rs` boundary against silent vault mutation | Rejected |
| Approach C | Create ephemeral passkey first, return to page immediately, prompt desktop asynchronously to save | Risk of irreversible desync if user cancels or goes offline | Rejected |

## 3. Architecture & Layer Design (Protocol v1 Additive)

Both `AGENT_PROTOCOL_VERSION = 1` and `BROWSER_PROTOCOL_VERSION = 1` remain at `1` using additive request variants and `#[serde(default)]` fields.

### 3.1 `fw-core`
- **`CoreError::CredentialExcluded`**: returned when `exclude_credential_ids` matches an existing credential for `rp_id`.
- **`crud.rs` `fido2Credentials` EncString format**: encrypt every field except `creationDate` (`credentialId`, `keyType`, `keyAlgorithm`, `keyCurve`, `keyValue`, `rpId`, `rpName`, `userHandle`, `userName`, `userDisplayName`, stringified `counter`, stringified `discoverable`) on Legacy per-field JSON writes; keep `SealedCipherBlob` intact. On Legacy reads, use structural `looks_like_enc_string` to decrypt EncStrings while remaining backward-compatible with legacy plaintext/number/bool values (never misclassifying domains like `123.com`).
- **`crud::check_item_writable_for_update`**: shared guard enforcing existence, non-`partial-data`, valid signature, writable collections, known profile, and non-downgrade.
- **Query/context & verification APIs**:
  - `PasskeySummary`, `PasskeyCreateCandidate`, `PasskeyCreateContext`.
  - `list_matching_passkeys(rp_id, origin, allow_credential_ids)` with `SignatureInvalid` fail-closed guard.
  - `passkey_create_context(rp_id, origin, exclude_credential_ids)` returning `online`, `excluded_match`, and URI-matched Login candidates with authoritative `writable` & `reason`.
  - `verify_master_password(master_password)` delegating to `verify_master_password_for_active_session`.
  - `check_passkey_create_persist_preconditions(req, cipher_id)`.
  - `passkey_create_and_persist_new(req, item_name)` and `passkey_create_and_attach(req, cipher_id)` (never mutating `session.items` on failure).
- **Full credential ID lists**: `allow_credential_ids` on `PasskeyAssertionRequest`, `exclude_credential_ids` on `PasskeyCreateRequest`.

### 3.2 `fw-agent` & `fw-cli`
- Add read-only NM requests `PasskeyList` and `PasskeyCreateContext` (allowed on `RestrictedNativeMessaging`).
- Extend `PasskeyCreateRequestDto` with `persist_mode` (`"ephemeral"` | `"create_new"` | `"attach_existing"`), `item_name`, and `exclude_credential_ids`. Legacy/ephemeral requests with `cipher_id: Some(..)` continue returning `FORBIDDEN_SCOPE`.
- Persistent NM creates ALWAYS run preconditions first (online, `excludeCredentials`, target item guards) and ALWAYS invoke `await_passkey_uv` (`NO_APPROVER` if no primary subscriber). When `uv_required == false`, `approved: true, uv_verified: false` is accepted and honestly emits `FLAGS_UP` without `FLAGS_UV`.
- Extend `RespondPasskeyUv` with `master_password: Option<Zeroizing<String>>` (redacted in `Debug`). Wrong password returns `INVALID_MASTER_PASSWORD` without removing the pending approval so the user can retry.
- Timeout hierarchy: `PASSKEY_UV_TIMEOUT` (90s) < `background.mjs` (95s) < `webauthn_page.mjs` (180s).
- `fw native-messaging` dispatches long-running Passkey requests concurrently over dedicated `AgentClient` connections (bounded semaphore, serialized stdout writer) to prevent head-of-line blocking of popup/autofill.

### 3.3 `fw-frb` & Flutter Desktop (`app/lib/`)
- Extend `VaultUiEvent::PasskeyUvRequested` with `user_name`, `persist_mode`, `target_item_name`, `uv_required`.
- Extend `respond_passkey_uv` with `master_password: Option<String>` and map `INVALID_MASTER_PASSWORD` to `FrbError::Unauthorized`.
- Upgrade `PasskeyUvDialog` (`en`/`zh` l10n):
  - Show account name and create-new / attach-existing target.
  - `uvRequired == true`: biometric button + master password fallback toggle when biometrics exist; direct master password input when unavailable (removing dead-end `continueWithoutUv`).
  - `uvRequired == false`: confirm & save (sets `FLAGS_UP`) plus optional biometric verify when available.
  - Wrong master password keeps dialog open with inline error for retry.

### 3.4 Browser Extension (`browser/src/`)
- `protocol.mjs`: `passkeyList`, `passkeyCreateContext`, new error codes/classifications.
- `webauthn_page.mjs` (zero-import): full `allow_credential_ids`/`exclude_credential_ids`, passthrough for `mediation: "conditional"`, `authenticatorAttachment: "cross-platform"`, and non-ES256 `pubKeyCredParams`, `{ ok: false, fallback: true }` invoking native `originalGet`/`originalCreate`, `CREDENTIAL_EXCLUDED` -> `InvalidStateError`, `isUserVerifyingPlatformAuthenticatorAvailable()` returning `true` on usable HTTP/HTTPS origins (restored on uninstall).
- `content.mjs` (zero-import) & `background.mjs`: origin-checked handlers, Shadow DOM overlays for Passkey picker, locked unlock/retry/fallback, create target picker (`create_new` / `attach_existing` with read-only items disabled), `excluded_match` / offline notices with native fallback, and waiting/error states without silent UV retries.
- `popup.mjs` & `popup.css`: compact `Passkey` badge when `item.has_passkey` is true.

## 4. Settled Engineering Calls
1. Added second read-only NM request `PasskeyCreateContext` so `fw-core` runs authoritative writeability and `excludeCredentials` checks without leaking partial heuristics into JS or changing `VaultItemSummary`.
2. Timeout hierarchy `90s < 95s < 180s` plus concurrent NM dispatch in `fw-cli`.
3. Override `isUserVerifyingPlatformAuthenticatorAvailable()` to return `true` on HTTP/HTTPS origins; leave `isConditionalMediationAvailable()` untouched.
4. Keep legacy `PasskeyCreate { cipher_id: Some(..), persist_mode: None }` returning `FORBIDDEN_SCOPE`.

## 5. Verification Plan
- `fw-core`: EncString roundtrip + plaintext compat (incl. `123.com`) + unknown field preservation, `list_matching_passkeys`, `passkey_create_context`, atomic `create_new`/`attach_existing` & guards, `verify_master_password`, `docs/compatibility-matrix.md` update.
- `fw-agent` / `fw-cli`: NM scope & persistent approval, `NO_APPROVER`, master password retry & success, concurrent NM non-blocking test.
- `app`: `PasskeyUvDialog` widget tests + `en`/`zh` l10n + analyzer/tests.
- `browser`: protocol, interceptor passthrough/fallback, overlay flows, popup badge, stateless audit, rebuild `dist/{chrome,firefox}`.
- Full repo gates: `ast-grep`, `validate-packaging.sh`, `validate-mobile.sh`, `cargo fmt/clippy/test`, `cargo-deny`, `node --test`, `dart/flutter analyze` & `flutter test`.
