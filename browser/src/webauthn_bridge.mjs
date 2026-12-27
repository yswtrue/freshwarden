/**
 * Isolated-world document_start WebAuthn bridge (zero imports for classic MV3 bundling).
 * Establishes a private, nonce-authenticated MessageChannel with `webauthn_page.js`
 * before page scripts execute, buffers early WebAuthn requests until `content.js`
 * attaches, and blocks page-script spoofing/eavesdropping.
 */

export const WEBAUTHN_CHANNEL = "freshwarden-webauthn";
export const WEBAUTHN_NONCE_ATTR = "data-fw-webauthn-nonce";
export const WEBAUTHN_BRIDGE_GLOBAL = "__freshwardenWebAuthnBridge";
export const WEBAUTHN_NONCE_CLEANUP_TIMEOUT_MS = 3000;

function isUsableHttpOrigin(origin) {
  if (typeof origin !== "string" || origin.length === 0 || origin === "null") {
    return false;
  }
  try {
    const parsed = new URL(origin);
    return (
      (parsed.protocol === "https:" || parsed.protocol === "http:") &&
      parsed.origin === origin
    );
  } catch {
    return false;
  }
}

function generateNonceHex(byteLen = 32) {
  const bytes = new Uint8Array(byteLen);
  globalThis.crypto.getRandomValues(bytes);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export function createWebAuthnBridge({
  win = globalThis.window,
  doc = globalThis.document,
  nonceCleanupTimeoutMs = WEBAUTHN_NONCE_CLEANUP_TIMEOUT_MS,
} = {}) {
  const pageOrigin = win?.location?.origin ?? "";
  const rootEl = doc?.documentElement ?? null;
  const nativeAddEventListener =
    typeof win?.addEventListener === "function"
      ? win.addEventListener.bind(win)
      : null;
  const nativeRemoveEventListener =
    typeof win?.removeEventListener === "function"
      ? win.removeEventListener.bind(win)
      : null;
  const nativePostMessage =
    typeof win?.postMessage === "function" ? win.postMessage.bind(win) : null;

  let port = null;
  let portConfirmed = false;
  let handler = null;
  let destroyed = false;
  let bridgeReadyTimer = null;
  let nonceCleanupTimer = null;
  let onDomContentLoaded = null;
  const pendingQueue = [];
  let nonce = "";

  function clearNonceAttrIfOwned() {
    if (
      nonce &&
      typeof rootEl?.getAttribute === "function" &&
      rootEl.getAttribute(WEBAUTHN_NONCE_ATTR) === nonce
    ) {
      rootEl.removeAttribute?.(WEBAUTHN_NONCE_ATTR);
    }
  }

  function cleanupNonceFallback() {
    if (nonceCleanupTimer !== null) {
      clearTimeout(nonceCleanupTimer);
      nonceCleanupTimer = null;
    }
    if (onDomContentLoaded && typeof doc?.removeEventListener === "function") {
      doc.removeEventListener("DOMContentLoaded", onDomContentLoaded);
      onDomContentLoaded = null;
    }
    clearNonceAttrIfOwned();
  }

  function sendOverPort(payload) {
    if (!port || typeof port.postMessage !== "function") {
      return false;
    }
    try {
      port.postMessage(payload);
      return true;
    } catch {
      return false;
    }
  }

  function sendResponse(requestId, response) {
    return sendOverPort({
      channel: WEBAUTHN_CHANNEL,
      direction: "content-to-page",
      kind: "response",
      requestId,
      response,
    });
  }

  function dispatchPortMessage(event) {
    if (destroyed) return;
    const data = event?.data;
    if (
      !data ||
      data.channel !== WEBAUTHN_CHANNEL ||
      data.direction !== "page-to-content"
    ) {
      return;
    }

    if (data.kind === "handshake-confirm") {
      if (data.nonce === nonce) {
        portConfirmed = true;
        nativeRemoveEventListener?.("message", onHandshakeMessage, true);
      }
      return;
    }

    if (data.kind === "cancel") {
      const requestId = typeof data.requestId === "string" ? data.requestId : "";
      const reason = typeof data.reason === "string" ? data.reason : "passkey request cancelled";
      if (!requestId) return;
      const queuedIdx = pendingQueue.findIndex((item) => item.requestId === requestId);
      if (queuedIdx !== -1) {
        pendingQueue.splice(queuedIdx, 1);
        sendResponse(requestId, {
          ok: false,
          error: {
            code: reason === "signal_aborted" ? "ABORTED" : "USER_CANCELLED",
            name: reason === "signal_aborted" ? "AbortError" : "NotAllowedError",
            message: reason,
          },
        });
        return;
      }
      handler?.onCancel?.(requestId, reason);
      return;
    }

    if (data.kind !== "request" && data.kind !== undefined) {
      return;
    }
    if (
      typeof data.requestId !== "string" ||
      data.requestId.length === 0 ||
      (data.action !== "create" && data.action !== "assert") ||
      typeof data.req !== "object" ||
      data.req === null ||
      Array.isArray(data.req)
    ) {
      return;
    }

    if (pendingQueue.some((item) => item.requestId === data.requestId)) {
      return;
    }

    const entry = {
      requestId: data.requestId,
      action: data.action,
      req: { ...data.req, origin: pageOrigin },
      origin: pageOrigin,
    };

    if (handler && typeof handler.onRequest === "function") {
      handler.onRequest(entry);
    } else {
      pendingQueue.push(entry);
    }
  }

  function onHandshakeMessage(event) {
    if (destroyed || portConfirmed) return;
    if (!isUsableHttpOrigin(pageOrigin)) return;
    if (event.source !== win || event.origin !== pageOrigin) {
      return;
    }
    const data = event.data;
    if (
      !data ||
      data.channel !== WEBAUTHN_CHANNEL ||
      data.direction !== "page-to-content" ||
      data.kind !== "handshake" ||
      typeof data.nonce !== "string" ||
      data.nonce !== nonce
    ) {
      return;
    }
    const transferred = event.ports?.[0];
    if (!transferred || typeof transferred.postMessage !== "function") {
      return;
    }

    if (bridgeReadyTimer !== null) {
      clearTimeout(bridgeReadyTimer);
      bridgeReadyTimer = null;
    }
    cleanupNonceFallback();
    event.stopImmediatePropagation?.();
    event.stopPropagation?.();

    // Keep onHandshakeMessage active until the page confirms receipt of handshake-ack
    // over the bound port, so a racing bridge-ready -> re-handshake cleanly rebinds port.
    if (port) {
      port.onmessage = null;
      port.close?.();
      port = null;
    }

    const boundPort = transferred;
    port = boundPort;
    port.onmessage = (portEvent) => {
      if (destroyed || port !== boundPort) return;
      dispatchPortMessage(portEvent);
    };
    if (typeof port.start === "function") {
      port.start();
    }
    sendOverPort({
      channel: WEBAUTHN_CHANNEL,
      direction: "content-to-page",
      kind: "handshake-ack",
      nonce,
    });
  }

  if (isUsableHttpOrigin(pageOrigin) && nativeAddEventListener) {
    const existingNonce =
      typeof rootEl?.getAttribute === "function"
        ? rootEl.getAttribute(WEBAUTHN_NONCE_ATTR)
        : null;

    if (typeof existingNonce === "string" && existingNonce.length > 0) {
      nonce = existingNonce;
      rootEl?.removeAttribute?.(WEBAUTHN_NONCE_ATTR);
      nativeAddEventListener("message", onHandshakeMessage, true);
      // Only request re-handshake if the initial MAIN-world handshake did not arrive first.
      bridgeReadyTimer = setTimeout(() => {
        bridgeReadyTimer = null;
        if (destroyed || port !== null) return;
        nativePostMessage?.(
          {
            channel: WEBAUTHN_CHANNEL,
            direction: "content-to-page",
            kind: "bridge-ready",
            nonce,
          },
          pageOrigin,
        );
      }, 0);
    } else {
      nonce = generateNonceHex(32);
      rootEl?.setAttribute?.(WEBAUTHN_NONCE_ATTR, nonce);
      nativeAddEventListener("message", onHandshakeMessage, true);
      // Do not clear in queueMicrotask: browsers drain microtasks between document_start scripts.
      // Rely on peer consumption or onHandshakeMessage, with DOMContentLoaded/macrotask fallback.
      if (typeof doc?.addEventListener === "function") {
        onDomContentLoaded = () => {
          cleanupNonceFallback();
        };
        doc.addEventListener("DOMContentLoaded", onDomContentLoaded, { once: true });
      }
      if (nonceCleanupTimeoutMs > 0) {
        nonceCleanupTimer = setTimeout(() => {
          nonceCleanupTimer = null;
          cleanupNonceFallback();
        }, nonceCleanupTimeoutMs);
        nonceCleanupTimer?.unref?.();
      }
    }
  }

  function registerHandler(nextHandler) {
    handler = nextHandler;
    if (handler && typeof handler.onRequest === "function" && pendingQueue.length > 0) {
      const queued = pendingQueue.splice(0, pendingQueue.length);
      for (const entry of queued) {
        handler.onRequest(entry);
      }
    }
  }

  function destroy() {
    destroyed = true;
    portConfirmed = false;
    if (bridgeReadyTimer !== null) {
      clearTimeout(bridgeReadyTimer);
      bridgeReadyTimer = null;
    }
    cleanupNonceFallback();
    nativeRemoveEventListener?.("message", onHandshakeMessage, true);
    if (port) {
      port.onmessage = null;
      port.close?.();
      port = null;
    }
    pendingQueue.length = 0;
    handler = null;
  }

  return {
    registerHandler,
    sendResponse,
    destroy,
    isConnected: () => port !== null,
    pendingCount: () => pendingQueue.length,
  };
}

if (
  typeof globalThis.window !== "undefined" &&
  typeof globalThis.document !== "undefined" &&
  !globalThis[WEBAUTHN_BRIDGE_GLOBAL]
) {
  globalThis[WEBAUTHN_BRIDGE_GLOBAL] = createWebAuthnBridge({
    win: globalThis.window,
    doc: globalThis.document,
  });
}
