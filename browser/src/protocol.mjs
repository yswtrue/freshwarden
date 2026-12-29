/**
 * Independent FreshWarden browser Native Messaging wire protocol helpers.
 * Mirrors `fw native-messaging` (`BROWSER_PROTOCOL_VERSION = 1`).
 */

export const NATIVE_HOST_NAME = "com.freshwarden.nm";
export const BROWSER_PROTOCOL_VERSION = 1;

export const ERROR_CODES = Object.freeze({
  BROWSER_VERSION_MISMATCH: "BROWSER_VERSION_MISMATCH",
  AGENT_VERSION_MISMATCH: "AGENT_VERSION_MISMATCH",
  LOCKED: "LOCKED",
  FORBIDDEN_SCOPE: "FORBIDDEN_SCOPE",
  UV_REQUIRED: "UV_REQUIRED",
  USER_CANCELLED: "USER_CANCELLED",
  RATE_LIMITED: "RATE_LIMITED",
  RESPONSE_TOO_LARGE: "RESPONSE_TOO_LARGE",
  INVALID_JSON: "INVALID_JSON",
  INVALID_REQUEST: "INVALID_REQUEST",
  REQUEST_TIMEOUT: "REQUEST_TIMEOUT",
  CREDENTIAL_EXCLUDED: "CREDENTIAL_EXCLUDED",
  NETWORK_REQUIRED: "NETWORK_REQUIRED",
  NO_APPROVER: "NO_APPROVER",
  UV_TIMEOUT: "UV_TIMEOUT",
  READ_ONLY_COLLECTION: "READ_ONLY_COLLECTION",
  SIGNATURE_INVALID: "SIGNATURE_INVALID",
  INVALID_MASTER_PASSWORD: "INVALID_MASTER_PASSWORD",
  UNSUPPORTED_OVER_STDIO_BRIDGE: "UNSUPPORTED_OVER_STDIO_BRIDGE",
  NATIVE_HOST_UNAVAILABLE: "NATIVE_HOST_UNAVAILABLE",
  UNKNOWN_ERROR: "UNKNOWN_ERROR",
});

export const requests = Object.freeze({
  status: () => "Status",
  matchUris: (url) => ({ MatchUris: { url } }),
  recordItemUse: (id) => ({ RecordItemUse: { id } }),
  getFillCredentials: (id, url) => ({ GetFillCredentials: { id, url } }),
  getItemTotp: (id, url) => ({ GetItemTotp: { id, url } }),
  checkCredentialSave: (url, username, password) => ({
    CheckCredentialSave: { url, username, password },
  }),
  totp: (secretOrUri) => ({ Totp: { secret_or_uri: secretOrUri } }),
  generatePassword: (opts = {}) => ({ GeneratePassword: { opts } }),
  passkeyList: (rpId, origin, allowCredentialIds = []) => ({
    PasskeyList: {
      rp_id: rpId,
      origin,
      allow_credential_ids: allowCredentialIds,
    },
  }),
  passkeyCreateContext: (rpId, origin, excludeCredentialIds = []) => ({
    PasskeyCreateContext: {
      rp_id: rpId,
      origin,
      exclude_credential_ids: excludeCredentialIds,
    },
  }),
  passkeyCreate: (req) => ({ PasskeyCreate: { req } }),
  passkeyAssert: (req) => ({ PasskeyAssert: { req } }),
  passkeyCancel: (requestId, origin = undefined) => ({
    PasskeyCancel:
      typeof origin === "string" && origin.length > 0
        ? { request_id: requestId, origin }
        : { request_id: requestId },
  }),
  requestDesktopEdit: (draft) => ({ RequestDesktopEdit: { draft } }),
  requestDesktopUnlock: (reason = "browser_user_request") => ({
    RequestDesktopUnlock: { reason },
  }),
});

export function buildRequest(requestId, request) {
  if (requestId === undefined || requestId === null) {
    throw new TypeError("requestId must be a non-null integer or string");
  }
  const isValidString = typeof request === "string" && request.length > 0;
  const isValidObject =
    typeof request === "object" && request !== null && !Array.isArray(request);
  if (!isValidString && !isValidObject) {
    throw new TypeError("request must be a non-empty string or plain object");
  }
  return {
    version: BROWSER_PROTOCOL_VERSION,
    request_id: requestId,
    request,
  };
}

export function classifyError(err) {
  const rawCode =
    typeof err === "string"
      ? err
      : typeof err?.code === "string"
        ? err.code
        : ERROR_CODES.UNKNOWN_ERROR;
  const message =
    typeof err === "string"
      ? err
      : typeof err?.message === "string" && err.message.length > 0
        ? err.message
        : rawCode;
  const expected = typeof err?.expected === "number" ? err.expected : undefined;
  const got = typeof err?.got === "number" ? err.got : undefined;

  switch (rawCode) {
    case ERROR_CODES.BROWSER_VERSION_MISMATCH:
      return {
        code: ERROR_CODES.BROWSER_VERSION_MISMATCH,
        kind: "version_mismatch",
        scope: "browser",
        expected,
        got,
        message,
        retryable: false,
        userAction: "update_extension_or_desktop",
      };
    case ERROR_CODES.AGENT_VERSION_MISMATCH:
      return {
        code: ERROR_CODES.AGENT_VERSION_MISMATCH,
        kind: "version_mismatch",
        scope: "agent",
        expected,
        got,
        message,
        retryable: false,
        userAction: "update_desktop_app",
      };
    case ERROR_CODES.LOCKED:
      return {
        code: ERROR_CODES.LOCKED,
        kind: "locked",
        message,
        retryable: false,
        stealFocus: false,
        userAction: "unlock_desktop",
      };
    case ERROR_CODES.FORBIDDEN_SCOPE:
      return {
        code: ERROR_CODES.FORBIDDEN_SCOPE,
        kind: "forbidden_scope",
        message,
        retryable: false,
        userAction: "open_desktop_app",
      };
    case ERROR_CODES.UV_REQUIRED:
      return {
        code: ERROR_CODES.UV_REQUIRED,
        kind: "uv_required",
        message,
        retryable: false,
        silentRetryAllowed: false,
        userAction: "verify_user",
      };
    case ERROR_CODES.USER_CANCELLED:
      return {
        code: ERROR_CODES.USER_CANCELLED,
        kind: "user_cancelled",
        message,
        retryable: false,
        silentRetryAllowed: false,
        userAction: "none",
      };
    case ERROR_CODES.RATE_LIMITED:
      return {
        code: ERROR_CODES.RATE_LIMITED,
        kind: "rate_limited",
        message,
        retryable: true,
        userAction: "wait",
      };
    case ERROR_CODES.RESPONSE_TOO_LARGE:
      return {
        code: ERROR_CODES.RESPONSE_TOO_LARGE,
        kind: "response_too_large",
        message,
        retryable: false,
        userAction: "open_desktop_app",
      };
    case ERROR_CODES.REQUEST_TIMEOUT:
      return {
        code: ERROR_CODES.REQUEST_TIMEOUT,
        kind: "timeout",
        message,
        retryable: true,
        userAction: "check_desktop_app",
      };
    case ERROR_CODES.CREDENTIAL_EXCLUDED:
      return {
        code: ERROR_CODES.CREDENTIAL_EXCLUDED,
        kind: "credential_excluded",
        message,
        retryable: false,
        userAction: "use_other_authenticator",
      };
    case ERROR_CODES.NETWORK_REQUIRED:
      return {
        code: ERROR_CODES.NETWORK_REQUIRED,
        kind: "network_required",
        message,
        retryable: false,
        userAction: "go_online",
      };
    case ERROR_CODES.NO_APPROVER:
      return {
        code: ERROR_CODES.NO_APPROVER,
        kind: "no_approver",
        message,
        retryable: true,
        userAction: "open_desktop_app",
      };
    case ERROR_CODES.UV_TIMEOUT:
      return {
        code: ERROR_CODES.UV_TIMEOUT,
        kind: "uv_timeout",
        message,
        retryable: true,
        userAction: "retry",
      };
    case ERROR_CODES.READ_ONLY_COLLECTION:
      return {
        code: ERROR_CODES.READ_ONLY_COLLECTION,
        kind: "read_only_collection",
        message,
        retryable: false,
        userAction: "choose_writable_item",
      };
    case ERROR_CODES.SIGNATURE_INVALID:
      return {
        code: ERROR_CODES.SIGNATURE_INVALID,
        kind: "signature_invalid",
        message,
        retryable: false,
        userAction: "inspect_desktop_app",
      };
    case ERROR_CODES.NATIVE_HOST_UNAVAILABLE:
      return {
        code: ERROR_CODES.NATIVE_HOST_UNAVAILABLE,
        kind: "host_unavailable",
        message,
        retryable: true,
        userAction: "install_or_start_desktop",
      };
    default:
      return {
        code: rawCode,
        kind: "unknown",
        message,
        retryable: false,
        userAction: "check_desktop_app",
      };
  }
}

export function parseResponse(msg) {
  if (typeof msg !== "object" || msg === null || Array.isArray(msg)) {
    return {
      ok: false,
      version: null,
      requestId: null,
      error: classifyError({
        code: ERROR_CODES.INVALID_JSON,
        message: "native messaging response must be a JSON object",
      }),
    };
  }

  const version = Number.isInteger(msg.version) ? msg.version : null;
  const requestId = msg.request_id ?? msg.requestId ?? null;

  if (version === null) {
    return {
      ok: false,
      version: null,
      requestId,
      error: classifyError({
        code: ERROR_CODES.INVALID_REQUEST,
        message: "missing or invalid integer protocol version",
      }),
    };
  }

  if (version !== BROWSER_PROTOCOL_VERSION) {
    return {
      ok: false,
      version,
      requestId,
      error: classifyError({
        code: ERROR_CODES.BROWSER_VERSION_MISMATCH,
        expected: BROWSER_PROTOCOL_VERSION,
        got: version,
        message: `browser protocol version mismatch: expected ${BROWSER_PROTOCOL_VERSION}, got ${version}`,
      }),
    };
  }

  if (msg.ok === true) {
    return {
      ok: true,
      version,
      requestId,
      data: msg.data,
    };
  }

  if (msg.ok === false) {
    return {
      ok: false,
      version,
      requestId,
      error: classifyError(msg.error),
    };
  }

  return {
    ok: false,
    version,
    requestId,
    error: classifyError({
      code: ERROR_CODES.INVALID_JSON,
      message: "malformed native messaging response envelope",
    }),
  };
}

export function formatVersionMismatchBanner(classifiedError) {
  if (!classifiedError || classifiedError.kind !== "version_mismatch") {
    return "";
  }
  const hasVersions =
    typeof classifiedError.expected === "number" &&
    typeof classifiedError.got === "number";
  const versionDetail = hasVersions
    ? `（期望 v${classifiedError.expected}，收到 v${classifiedError.got}）`
    : "";
  if (classifiedError.code === ERROR_CODES.AGENT_VERSION_MISMATCH) {
    return `桌面端代理协议版本不兼容${versionDetail}，请更新 FreshWarden 桌面端后重试。`;
  }
  return `浏览器扩展与桌面端协议版本不兼容${versionDetail}，请同步更新扩展或 FreshWarden 桌面端。`;
}

export function bytesToBase64Url(input) {
  const bytes =
    input instanceof Uint8Array
      ? input
      : input instanceof ArrayBuffer
        ? new Uint8Array(input)
        : ArrayBuffer.isView(input)
          ? new Uint8Array(input.buffer, input.byteOffset, input.byteLength)
          : null;
  if (!bytes) {
    throw new TypeError("bytesToBase64Url expects an ArrayBuffer or TypedArray");
  }
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return globalThis.btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlToBytes(input) {
  if (typeof input !== "string") {
    throw new TypeError("base64UrlToBytes expects a string");
  }
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const paddingLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(paddingLen);
  const binary = globalThis.atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}
