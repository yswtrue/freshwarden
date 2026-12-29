/**
 * Ephemeral Native Messaging port bridge with request multiplexing, timeouts, and cancellation.
 */

import {
  ERROR_CODES,
  NATIVE_HOST_NAME,
  buildRequest,
  classifyError,
  parseResponse,
  requests,
} from "../protocol.mjs";

const DEFAULT_REQUEST_TIMEOUT_MS = 120000;

export function createNativeBridge({
  connectNative,
  hostName = NATIVE_HOST_NAME,
  getLastError = () => null,
  requestTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
  onCancel = null,
  setTimeoutFn = globalThis.setTimeout?.bind(globalThis),
  clearTimeoutFn = globalThis.clearTimeout?.bind(globalThis),
}) {
  if (typeof connectNative !== "function") {
    throw new TypeError("connectNative must be a function");
  }

  let port = null;
  let nextRequestId = 1;
  let inCancelNotify = false;
  const pending = new Map();

  function postPasskeyCancelFireAndForget(cancelReqId, origin) {
    if (port === null || inCancelNotify) {
      return false;
    }
    if (typeof cancelReqId !== "string" || cancelReqId.length === 0) {
      return false;
    }
    inCancelNotify = true;
    try {
      const cancelId = nextRequestId;
      nextRequestId += 1;
      const envelope = buildRequest(
        cancelId,
        requests.passkeyCancel(cancelReqId, origin || undefined),
      );
      port.postMessage(envelope);
      return true;
    } catch {
      // Disconnected port or serialization failure: agent EOF cleanup handles pending state.
      return false;
    } finally {
      inCancelNotify = false;
    }
  }

  function notifyCancel(entry, reqId, reason) {
    if (entry.cancelNotified || port === null || inCancelNotify) {
      return;
    }
    entry.cancelNotified = true;
    if (typeof onCancel === "function") {
      inCancelNotify = true;
      try {
        const result = onCancel({
          requestId: reqId,
          cancelKey: entry.cancelKey,
          clientRequestId: entry.clientRequestId,
          origin: entry.origin,
          isPasskey: entry.isPasskey,
          reason,
        });
        if (result && typeof result.catch === "function") {
          result.catch(() => {});
        }
      } catch {
        // Fire-and-forget: never throw from cancellation notifications.
      } finally {
        inCancelNotify = false;
      }
      return;
    }
    if (entry.isPasskey) {
      postPasskeyCancelFireAndForget(entry.clientRequestId || String(reqId), entry.origin);
    }
  }

  function failAllPending(code, message) {
    const classified = classifyError({ code, message });
    for (const [, entry] of pending) {
      if (entry.timer !== null && clearTimeoutFn) {
        clearTimeoutFn(entry.timer);
      }
      entry.resolve({ ok: false, version: null, requestId: null, error: classified });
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
      const entry = pending.get(parsed.requestId);
      if (entry) {
        pending.delete(parsed.requestId);
        if (entry.timer !== null && clearTimeoutFn) {
          clearTimeoutFn(entry.timer);
        }
        entry.resolve(parsed);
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

  function send(request, options = {}) {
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
    const cancelKey =
      typeof options?.cancelKey === "string" && options.cancelKey.length > 0
        ? options.cancelKey
        : null;
    const isPasskey =
      typeof request === "object" &&
      request !== null &&
      (Object.prototype.hasOwnProperty.call(request, "PasskeyCreate") ||
        Object.prototype.hasOwnProperty.call(request, "PasskeyAssert"));
    const passkeyInner = isPasskey
      ? request.PasskeyCreate?.req ?? request.PasskeyAssert?.req
      : null;
    const origin =
      typeof options?.origin === "string" && options.origin.length > 0
        ? options.origin
        : typeof passkeyInner?.origin === "string" && passkeyInner.origin.length > 0
          ? passkeyInner.origin
          : null;
    const clientRequestId =
      typeof options?.clientRequestId === "string" && options.clientRequestId.length > 0
        ? options.clientRequestId
        : typeof passkeyInner?.client_request_id === "string" &&
            passkeyInner.client_request_id.length > 0
          ? passkeyInner.client_request_id
          : cancelKey;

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
      let timer = null;
      if (requestTimeoutMs > 0 && setTimeoutFn) {
        timer = setTimeoutFn(() => {
          const entry = pending.get(requestId);
          if (!entry) return;
          pending.delete(requestId);
          notifyCancel(entry, requestId, "request_timeout");
          entry.resolve({
            ok: false,
            version: null,
            requestId,
            error: classifyError({
              code: ERROR_CODES.REQUEST_TIMEOUT,
              message: "native messaging request timed out",
            }),
          });
        }, requestTimeoutMs);
      }
      pending.set(requestId, {
        resolve,
        timer,
        cancelKey,
        origin,
        clientRequestId,
        isPasskey,
        cancelNotified: false,
      });
      try {
        activePort.postMessage(envelope);
      } catch (err) {
        pending.delete(requestId);
        if (timer !== null && clearTimeoutFn) {
          clearTimeoutFn(timer);
        }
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

  function cancelByMatch(predicate, message = "passkey request cancelled") {
    let cancelled = 0;
    const classified = classifyError({
      code: ERROR_CODES.USER_CANCELLED,
      message,
    });
    for (const [reqId, entry] of Array.from(pending.entries())) {
      if (!predicate(entry, reqId)) continue;
      pending.delete(reqId);
      if (entry.timer !== null && clearTimeoutFn) {
        clearTimeoutFn(entry.timer);
      }
      entry.timer = null;
      notifyCancel(entry, reqId, message);
      entry.resolve({ ok: false, version: null, requestId: reqId, error: classified });
      cancelled += 1;
    }
    return cancelled;
  }

  function notifyPasskeyCancel(cancelReqId, origin) {
    if (!origin) return false;
    return postPasskeyCancelFireAndForget(cancelReqId, origin);
  }

  function cancel(cancelKey, message) {
    if (typeof cancelKey !== "string" || cancelKey.length === 0) return 0;
    return cancelByMatch((entry) => entry.cancelKey === cancelKey, message);
  }

  function cancelPrefix(prefix, message) {
    if (typeof prefix !== "string" || prefix.length === 0) return 0;
    return cancelByMatch(
      (entry) => typeof entry.cancelKey === "string" && entry.cancelKey.startsWith(prefix),
      message,
    );
  }

  function disconnect() {
    if (port !== null) {
      const current = port;
      port = null;
      current.disconnect();
    }
    failAllPending(ERROR_CODES.NATIVE_HOST_UNAVAILABLE, "native bridge closed");
  }

  return {
    send,
    cancel,
    cancelPrefix,
    notifyPasskeyCancel,
    disconnect,
    pendingCount: () => pending.size,
  };
}
