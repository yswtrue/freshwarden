import assert from "node:assert/strict";
import test from "node:test";

import {
  BROWSER_PROTOCOL_VERSION,
  ERROR_CODES,
  NATIVE_HOST_NAME,
  base64UrlToBytes,
  buildRequest,
  bytesToBase64Url,
  classifyError,
  formatVersionMismatchBanner,
  parseResponse,
  requests,
} from "../src/protocol.mjs";

test("buildRequest formats native messaging envelope with BROWSER_PROTOCOL_VERSION = 1", () => {
  assert.equal(NATIVE_HOST_NAME, "com.freshwarden.nm");
  assert.equal(BROWSER_PROTOCOL_VERSION, 1);

  assert.deepEqual(buildRequest(1, requests.status()), {
    version: 1,
    request_id: 1,
    request: "Status",
  });

  assert.deepEqual(buildRequest("req-2", requests.matchUris("https://example.com/login")), {
    version: 1,
    request_id: "req-2",
    request: { MatchUris: { url: "https://example.com/login" } },
  });

  assert.deepEqual(buildRequest(3, requests.requestDesktopUnlock("passkey_assert")), {
    version: 1,
    request_id: 3,
    request: { RequestDesktopUnlock: { reason: "passkey_assert" } },
  });

  assert.deepEqual(buildRequest(4, requests.requestDesktopEdit({ mode: "save", origin: "https://example.com" })), {
    version: 1,
    request_id: 4,
    request: { RequestDesktopEdit: { draft: { mode: "save", origin: "https://example.com" } } },
  });

  assert.deepEqual(buildRequest(5, requests.totp("JBSWY3DPEHPK3PXP")), {
    version: 1,
    request_id: 5,
    request: { Totp: { secret_or_uri: "JBSWY3DPEHPK3PXP" } },
  });

  assert.deepEqual(buildRequest(6, requests.generatePassword({ length: 24 })), {
    version: 1,
    request_id: 6,
    request: { GeneratePassword: { opts: { length: 24 } } },
  });

  assert.deepEqual(
    buildRequest(7, requests.getFillCredentials("item-1", "https://example.com/login")),
    {
      version: 1,
      request_id: 7,
      request: { GetFillCredentials: { id: "item-1", url: "https://example.com/login" } },
    },
  );

  assert.deepEqual(
    buildRequest(11, requests.getItemTotp("item-1", "https://example.com/login")),
    {
      version: 1,
      request_id: 11,
      request: { GetItemTotp: { id: "item-1", url: "https://example.com/login" } },
    },
  );

  assert.deepEqual(
    buildRequest(
      8,
      requests.checkCredentialSave("https://example.com/login", "alice", "new-pw"),
    ),
    {
      version: 1,
      request_id: 8,
      request: {
        CheckCredentialSave: {
          url: "https://example.com/login",
          username: "alice",
          password: "new-pw",
        },
      },
    },
  );

  assert.throws(() => buildRequest(null, "Status"));
  assert.throws(() => buildRequest(1, null));
  assert.throws(() => buildRequest(1, []));
});

test("parseResponse handles success, BROWSER_VERSION_MISMATCH, and AGENT_VERSION_MISMATCH", () => {
  const ok = parseResponse({
    version: 1,
    request_id: 1,
    ok: true,
    data: { unlocked: false, protocol_version: 1 },
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.requestId, 1);
  assert.deepEqual(ok.data, { unlocked: false, protocol_version: 1 });

  // Outer envelope version mismatch (server speaks a newer/older browser protocol)
  const outerMismatch = parseResponse({
    version: 2,
    request_id: 2,
    ok: true,
    data: {},
  });
  assert.equal(outerMismatch.ok, false);
  assert.equal(outerMismatch.error.code, ERROR_CODES.BROWSER_VERSION_MISMATCH);
  assert.equal(outerMismatch.error.kind, "version_mismatch");
  assert.equal(outerMismatch.error.scope, "browser");
  assert.equal(outerMismatch.error.expected, 1);
  assert.equal(outerMismatch.error.got, 2);
  assert.match(formatVersionMismatchBanner(outerMismatch.error), /1/);
  assert.match(formatVersionMismatchBanner(outerMismatch.error), /2/);

  // Bridge-returned BROWSER_VERSION_MISMATCH envelope (outer version stays 1)
  const hostBrowserMismatch = parseResponse({
    version: 1,
    request_id: 3,
    ok: false,
    error: {
      code: "BROWSER_VERSION_MISMATCH",
      message: "browser protocol version mismatch: expected 1, got 99",
      expected: 1,
      got: 99,
    },
  });
  assert.equal(hostBrowserMismatch.ok, false);
  assert.equal(hostBrowserMismatch.error.code, ERROR_CODES.BROWSER_VERSION_MISMATCH);
  assert.equal(hostBrowserMismatch.error.expected, 1);
  assert.equal(hostBrowserMismatch.error.got, 99);

  // AGENT_VERSION_MISMATCH envelope
  const agentMismatch = parseResponse({
    version: 1,
    request_id: 4,
    ok: false,
    error: {
      code: "AGENT_VERSION_MISMATCH",
      message: "agent protocol version mismatch: expected 2, got 1",
      expected: 2,
      got: 1,
    },
  });
  assert.equal(agentMismatch.ok, false);
  assert.equal(agentMismatch.error.code, ERROR_CODES.AGENT_VERSION_MISMATCH);
  assert.equal(agentMismatch.error.kind, "version_mismatch");
  assert.equal(agentMismatch.error.scope, "agent");
  assert.match(formatVersionMismatchBanner(agentMismatch.error), /AGENT_VERSION_MISMATCH|桌面|协议/);
});

test("classifyError explicitly maps LOCKED, FORBIDDEN_SCOPE, UV_REQUIRED, and USER_CANCELLED", () => {
  const locked = classifyError({ code: "LOCKED", message: "vault is locked" });
  assert.equal(locked.code, ERROR_CODES.LOCKED);
  assert.equal(locked.kind, "locked");
  assert.equal(locked.stealFocus, false);
  assert.equal(locked.userAction, "unlock_desktop");

  const forbidden = classifyError({ code: "FORBIDDEN_SCOPE", message: "denied" });
  assert.equal(forbidden.code, ERROR_CODES.FORBIDDEN_SCOPE);
  assert.equal(forbidden.kind, "forbidden_scope");
  assert.equal(forbidden.retryable, false);

  const uvRequired = classifyError({ code: "UV_REQUIRED", message: "user verification required" });
  assert.equal(uvRequired.code, ERROR_CODES.UV_REQUIRED);
  assert.equal(uvRequired.kind, "uv_required");
  assert.equal(uvRequired.silentRetryAllowed, false);

  const cancelled = classifyError({ code: "USER_CANCELLED", message: "cancelled by user" });
  assert.equal(cancelled.code, ERROR_CODES.USER_CANCELLED);
  assert.equal(cancelled.kind, "user_cancelled");
  assert.equal(cancelled.silentRetryAllowed, false);
});

test("parseResponse rejects missing or non-integer protocol version", () => {
  const missing = parseResponse({
    request_id: 10,
    ok: true,
    data: { unlocked: true },
  });
  assert.equal(missing.ok, false);
  assert.equal(missing.error.code, ERROR_CODES.INVALID_REQUEST);

  const nonInteger = parseResponse({
    version: "1",
    request_id: 11,
    ok: true,
    data: { unlocked: true },
  });
  assert.equal(nonInteger.ok, false);
  assert.equal(nonInteger.error.code, ERROR_CODES.INVALID_REQUEST);

  const floatVer = parseResponse({
    version: 1.5,
    request_id: 12,
    ok: true,
    data: {},
  });
  assert.equal(floatVer.ok, false);
  assert.equal(floatVer.error.code, ERROR_CODES.INVALID_REQUEST);
});

test("base64url round-trip matches unpadded RFC 4648 URL-safe encoding", () => {
  const sample = new Uint8Array([0, 251, 255, 16, 32, 64, 128, 254]);
  const encoded = bytesToBase64Url(sample);
  assert.equal(encoded.includes("="), false);
  assert.equal(encoded.includes("+"), false);
  assert.equal(encoded.includes("/"), false);
  assert.deepEqual(base64UrlToBytes(encoded), sample);
});

test("requests.recordItemUse formats RecordItemUse command", () => {
  assert.deepEqual(buildRequest(7, requests.recordItemUse("cipher-42")), {
    version: 1,
    request_id: 7,
    request: { RecordItemUse: { id: "cipher-42" } },
  });
});

test("passkeyList, passkeyCreateContext, and passkey error classifications", () => {
  assert.deepEqual(
    buildRequest(9, requests.passkeyList("example.com", "https://example.com", ["c1", "c2"])),
    {
      version: 1,
      request_id: 9,
      request: {
        PasskeyList: {
          rp_id: "example.com",
          origin: "https://example.com",
          allow_credential_ids: ["c1", "c2"],
        },
      },
    },
  );
  assert.deepEqual(
    buildRequest(
      10,
      requests.passkeyCreateContext("example.com", "https://example.com", ["ex-1"]),
    ),
    {
      version: 1,
      request_id: 10,
      request: {
        PasskeyCreateContext: {
          rp_id: "example.com",
          origin: "https://example.com",
          exclude_credential_ids: ["ex-1"],
        },
      },
    },
  );
  assert.equal(classifyError({ code: ERROR_CODES.CREDENTIAL_EXCLUDED }).kind, "credential_excluded");
  assert.equal(classifyError({ code: ERROR_CODES.NETWORK_REQUIRED }).kind, "network_required");
  assert.equal(classifyError({ code: ERROR_CODES.NO_APPROVER }).kind, "no_approver");
  assert.equal(classifyError({ code: ERROR_CODES.UV_TIMEOUT }).kind, "uv_timeout");
  assert.equal(classifyError({ code: ERROR_CODES.READ_ONLY_COLLECTION }).kind, "read_only_collection");
  assert.equal(classifyError({ code: ERROR_CODES.SIGNATURE_INVALID }).kind, "signature_invalid");
});

test("requests.passkeyCancel formats PasskeyCancel with optional origin", () => {
  assert.deepEqual(
    buildRequest(12, requests.passkeyCancel("5:https://example.com:r1", "https://example.com")),
    {
      version: 1,
      request_id: 12,
      request: {
        PasskeyCancel: {
          request_id: "5:https://example.com:r1",
          origin: "https://example.com",
        },
      },
    },
  );
  assert.deepEqual(buildRequest(13, requests.passkeyCancel("legacy-id")), {
    version: 1,
    request_id: 13,
    request: {
      PasskeyCancel: {
        request_id: "legacy-id",
      },
    },
  });
});
