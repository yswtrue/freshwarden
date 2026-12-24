/**
 * Stateless MV3 background router (Chrome/Edge service worker & Firefox background script).
 * Holds only ephemeral in-flight Native Messaging request callbacks in memory.
 */

import {
  ERROR_CODES,
  NATIVE_HOST_NAME,
  buildRequest,
  classifyError,
  parseResponse,
  requests,
} from "./protocol.mjs";

const ALLOWED_PASSKEY_UV = new Set(["required", "preferred", "discouraged"]);

function sanitizeDraftMetadata(raw) {
  const mode = raw?.mode === "update" ? "update" : "save";
  return {
    mode,
    url: typeof raw?.url === "string" ? raw.url : "",
    origin: typeof raw?.origin === "string" ? raw.origin : "",
    title: typeof raw?.title === "string" ? raw.title : "",
    username: typeof raw?.username === "string" ? raw.username : "",
    has_password: Boolean(raw?.has_password ?? raw?.hasPassword),
  };
}

function sanitizePasskeyPayload(req) {
  if (typeof req !== "object" || req === null || Array.isArray(req)) {
    throw new TypeError("passkey request payload must be an object");
  }
  const out = { ...req };
  // Never permit the browser extension to attach a passkey directly to an existing item.
  delete out.cipher_id;
  if (
    typeof out.user_verification === "string" &&
    ALLOWED_PASSKEY_UV.has(out.user_verification)
  ) {
    out.user_verification = req.user_verification;
  }
  return out;
}

export function createNativeBridge({
  connectNative,
  hostName = NATIVE_HOST_NAME,
  getLastError = () => null,
}) {
  if (typeof connectNative !== "function") {
    throw new TypeError("connectNative must be a function");
  }

  let port = null;
  let nextRequestId = 1;
  const pending = new Map();

  function failAllPending(code, message) {
    const classified = classifyError({ code, message });
    for (const [, resolve] of pending) {
      resolve({ ok: false, version: null, requestId: null, error: classified });
    }
    pending.clear();
  }

  function ensurePort() {
    if (port !== null) {
      return port;
    }
    const connected = connectNative(hostName);
    connected.onMessage.addListener((rawMsg) => {
      const parsed = parseResponse(rawMsg);
      const resolve = pending.get(parsed.requestId);
      if (resolve) {
        pending.delete(parsed.requestId);
        resolve(parsed);
      }
    });
    connected.onDisconnect.addListener(() => {
      port = null;
      const reason =
        getLastError()?.message || "FreshWarden native messaging host disconnected";
      failAllPending(ERROR_CODES.NATIVE_HOST_UNAVAILABLE, reason);
    });
    port = connected;
    return connected;
  }

  function send(request) {
    let activePort;
    try {
      activePort = ensurePort();
    } catch (err) {
      return Promise.resolve({
        ok: false,
        version: null,
        requestId: null,
        error: classifyError({
          code: ERROR_CODES.NATIVE_HOST_UNAVAILABLE,
          message: err?.message || "unable to connect to FreshWarden native host",
        }),
      });
    }

    const requestId = nextRequestId;
    nextRequestId += 1;

    let envelope;
    try {
      envelope = buildRequest(requestId, request);
    } catch (err) {
      return Promise.resolve({
        ok: false,
        version: null,
        requestId,
        error: classifyError({
          code: ERROR_CODES.INVALID_REQUEST,
          message: err?.message || "invalid native messaging request",
        }),
      });
    }

    return new Promise((resolve) => {
      pending.set(requestId, resolve);
      try {
        activePort.postMessage(envelope);
      } catch (err) {
        pending.delete(requestId);
        resolve({
          ok: false,
          version: null,
          requestId,
          error: classifyError({
            code: ERROR_CODES.NATIVE_HOST_UNAVAILABLE,
            message: err?.message || "failed to post message to native host",
          }),
        });
      }
    });
  }

  function disconnect() {
    if (port !== null) {
      const current = port;
      port = null;
      current.disconnect();
    }
    failAllPending(ERROR_CODES.NATIVE_HOST_UNAVAILABLE, "native bridge closed");
  }

  return { send, disconnect };
}

export function createMessageRouter({ bridge }) {
  if (!bridge || typeof bridge.send !== "function") {
    throw new TypeError("bridge with send() is required");
  }

  async function handleMessage(message) {
    if (typeof message !== "object" || message === null) {
      return {
        ok: false,
        error: classifyError({
          code: ERROR_CODES.INVALID_REQUEST,
          message: "extension message must be an object",
        }),
      };
    }

    switch (message.type) {
      case "freshwarden:status":
        return bridge.send(requests.status());

      case "freshwarden:match-uris":
        if (typeof message.url !== "string" || message.url.length === 0) {
          return {
            ok: false,
            error: classifyError({
              code: ERROR_CODES.INVALID_REQUEST,
              message: "url must be a non-empty string",
            }),
          };
        }
        return bridge.send(requests.matchUris(message.url));

      case "freshwarden:totp":
        if (
          typeof message.secret_or_uri !== "string" ||
          message.secret_or_uri.length === 0
        ) {
          return {
            ok: false,
            error: classifyError({
              code: ERROR_CODES.INVALID_REQUEST,
              message: "secret_or_uri must be a non-empty string",
            }),
          };
        }
        return bridge.send(requests.totp(message.secret_or_uri));

      case "freshwarden:generate-password":
        return bridge.send(requests.generatePassword(message.opts ?? {}));

      case "freshwarden:passkey-create": {
        try {
          const payload = sanitizePasskeyPayload(message.req);
          // Returns LOCKED / UV_REQUIRED / USER_CANCELLED verbatim without auto-unlock or retry.
          return await bridge.send(requests.passkeyCreate(payload));
        } catch (err) {
          return {
            ok: false,
            error: classifyError({
              code: ERROR_CODES.INVALID_REQUEST,
              message: err?.message || "invalid passkey create payload",
            }),
          };
        }
      }

      case "freshwarden:passkey-assert": {
        try {
          const payload = sanitizePasskeyPayload(message.req);
          // Returns LOCKED / UV_REQUIRED / USER_CANCELLED verbatim without auto-unlock or retry.
          return await bridge.send(requests.passkeyAssert(payload));
        } catch (err) {
          return {
            ok: false,
            error: classifyError({
              code: ERROR_CODES.INVALID_REQUEST,
              message: err?.message || "invalid passkey assert payload",
            }),
          };
        }
      }

      case "freshwarden:request-desktop-edit":
        return bridge.send(
          requests.requestDesktopEdit(sanitizeDraftMetadata(message.draft)),
        );

      case "freshwarden:request-desktop-unlock":
        return bridge.send(
          requests.requestDesktopUnlock(
            typeof message.reason === "string" && message.reason.length > 0
              ? message.reason
              : "browser_user_request",
          ),
        );

      default:
        return {
          ok: false,
          error: classifyError({
            code: ERROR_CODES.INVALID_REQUEST,
            message: `unsupported message type: ${String(message.type)}`,
          }),
        };
    }
  }

  return { handleMessage };
}

export function registerContextMenus(runtime, router) {
  const menus = runtime?.contextMenus;
  if (!menus || typeof menus.create !== "function") {
    return;
  }
  menus.removeAll?.(() => {
    menus.create({
      id: "freshwarden-unlock",
      title: "解锁 FreshWarden",
      contexts: ["page", "editable"],
    });
    menus.create({
      id: "freshwarden-edit-desktop",
      title: "在桌面端编辑",
      contexts: ["page", "editable"],
    });
  });

  menus.onClicked?.addListener((info, tab) => {
    if (info.menuItemId === "freshwarden-unlock") {
      void router.handleMessage({
        type: "freshwarden:request-desktop-unlock",
        reason: "context_menu",
      });
      return;
    }
    if (info.menuItemId === "freshwarden-edit-desktop" && tab?.url) {
      let origin = "";
      try {
        origin = new URL(tab.url).origin;
      } catch {
        origin = "";
      }
      void router.handleMessage({
        type: "freshwarden:request-desktop-edit",
        draft: {
          mode: "save",
          url: tab.url,
          origin,
          title: tab.title ?? "",
          username: "",
          has_password: false,
        },
      });
    }
  });
}

export function initBackground(ext = globalThis.chrome ?? globalThis.browser) {
  if (!ext?.runtime || typeof ext.runtime.connectNative !== "function") {
    return null;
  }
  const bridge = createNativeBridge({
    connectNative: (name) => ext.runtime.connectNative(name),
    getLastError: () => ext.runtime.lastError ?? null,
  });
  const router = createMessageRouter({ bridge });

  ext.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (
      typeof message?.type !== "string" ||
      !message.type.startsWith("freshwarden:")
    ) {
      return false;
    }
    router.handleMessage(message).then(sendResponse);
    return true;
  });

  if (ext.runtime.onInstalled) {
    ext.runtime.onInstalled.addListener(() => {
      registerContextMenus(ext, router);
    });
  }

  return { bridge, router };
}

if (
  typeof globalThis !== "undefined" &&
  (globalThis.chrome?.runtime?.connectNative ||
    globalThis.browser?.runtime?.connectNative)
) {
  initBackground();
}
