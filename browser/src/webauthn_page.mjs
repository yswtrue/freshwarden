/**
 * MAIN-world WebAuthn Passkey interceptor (zero imports for direct MV3 content-script bundling).
 * Never caches credentials, never steals focus on LOCKED, and never silently retries UV_REQUIRED.
 */

export const WEBAUTHN_CHANNEL = "freshwarden-webauthn";
export const WEBAUTHN_NONCE_ATTR = "data-fw-webauthn-nonce";
export const WEBAUTHN_REQUEST_TIMEOUT_MS = 125000;
export const WEBAUTHN_HANDSHAKE_TIMEOUT_MS = 1000;
export const WEBAUTHN_NONCE_CLEANUP_TIMEOUT_MS = 3000;

// ASN.1 DER SubjectPublicKeyInfo header for ECDSA P-256 uncompressed 65-byte SEC1 public keys.
const P256_SPKI_HEADER = new Uint8Array([
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
  0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
  0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
  0x42, 0x00,
]);

const UUID_HYPHENATED_RE =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

function toBase64Url(input) {
  const bytes =
    input instanceof Uint8Array
      ? input
      : input instanceof ArrayBuffer
        ? new Uint8Array(input)
        : ArrayBuffer.isView(input)
          ? new Uint8Array(input.buffer, input.byteOffset, input.byteLength)
          : null;
  if (!bytes) {
    throw new TypeError("expected ArrayBuffer or TypedArray");
  }
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return globalThis.btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(input) {
  if (typeof input !== "string") {
    throw new TypeError("expected base64url string");
  }
  const stripped = input.trim().replace(/=+$/, "");
  const normalized = stripped.replace(/-/g, "+").replace(/_/g, "/");
  const paddingLen = (4 - (normalized.length % 4)) % 4;
  const binary = globalThis.atob(normalized + "=".repeat(paddingLen));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function normalizeCredentialIdBytes(credentialId) {
  if (typeof credentialId !== "string" || credentialId.trim().length === 0) {
    throw new TypeError("expected non-empty credential_id string");
  }
  const trimmed = credentialId.trim();
  if (trimmed.startsWith("b64.")) {
    return fromBase64Url(trimmed.slice(4));
  }
  if (UUID_HYPHENATED_RE.test(trimmed)) {
    const hex = trimmed.replace(/-/g, "");
    const out = new Uint8Array(16);
    for (let i = 0; i < 16; i += 1) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }
  return fromBase64Url(trimmed);
}

function resolvePublicKeySpki(data) {
  if (typeof data?.public_key_spki === "string" && data.public_key_spki.length > 0) {
    const spkiBytes = fromBase64Url(data.public_key_spki);
    return spkiBytes.buffer.slice(
      spkiBytes.byteOffset,
      spkiBytes.byteOffset + spkiBytes.byteLength,
    );
  }
  if (typeof data?.public_key_sec1 === "string" && data.public_key_sec1.length > 0) {
    const sec1 = fromBase64Url(data.public_key_sec1);
    if (sec1.length === 65 && sec1[0] === 0x04) {
      const spki = new Uint8Array(P256_SPKI_HEADER.length + sec1.length);
      spki.set(P256_SPKI_HEADER, 0);
      spki.set(sec1, P256_SPKI_HEADER.length);
      return spki.buffer;
    }
  }
  return null;
}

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

function generateRandomHex(byteLen = 16) {
  const bytes = new Uint8Array(byteLen);
  globalThis.crypto.getRandomValues(bytes);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

function generateRequestId() {
  return `fw-pk-${generateRandomHex(16)}`;
}

function hostnameFromOrigin(origin) {
  try {
    return new URL(origin).hostname;
  } catch {
    return "";
  }
}

export function normalizeUserVerification(value) {
  if (value === "required" || value === "preferred" || value === "discouraged") {
    return value;
  }
  return "preferred";
}

export function serializeCreateOptions(publicKey, origin) {
  const rpId = publicKey?.rp?.id || hostnameFromOrigin(origin);
  const rpName = publicKey?.rp?.name || rpId;
  const userName = publicKey?.user?.name || "";
  const userDisplayName = publicKey?.user?.displayName || userName;
  const userVerification = normalizeUserVerification(
    publicKey?.authenticatorSelection?.userVerification,
  );
  const excludeCredentialIds = Array.isArray(publicKey?.excludeCredentials)
    ? publicKey.excludeCredentials
        .filter((c) => c && c.id)
        .map((c) => toBase64Url(c.id))
    : [];
  return {
    rp_id: rpId,
    rp_name: rpName,
    user_id: toBase64Url(publicKey.user.id),
    user_name: userName,
    user_display_name: userDisplayName,
    challenge: toBase64Url(publicKey.challenge),
    origin,
    user_verification: userVerification,
    exclude_credential_ids: excludeCredentialIds,
  };
}

export function serializeAssertOptions(publicKey, origin) {
  const rpId = publicKey?.rpId || hostnameFromOrigin(origin);
  const allowCredentialIds = Array.isArray(publicKey?.allowCredentials)
    ? publicKey.allowCredentials
        .filter((c) => c && c.id)
        .map((c) => toBase64Url(c.id))
    : [];
  const userVerification = normalizeUserVerification(publicKey?.userVerification);
  return {
    rp_id: rpId,
    challenge: toBase64Url(publicKey.challenge),
    origin,
    credential_id: allowCredentialIds.length > 0 ? allowCredentialIds[0] : null,
    allow_credential_ids: allowCredentialIds,
    user_verification: userVerification,
  };
}

export function createWebAuthnError(classified) {
  const code = classified?.code || "UNKNOWN_ERROR";
  const message = classified?.message || "WebAuthn operation failed";
  const name =
    classified?.name === "AbortError" || code === "ABORTED"
      ? "AbortError"
      : code === "CREDENTIAL_EXCLUDED"
        ? "InvalidStateError"
        : code === "LOCKED" ||
            code === "UV_REQUIRED" ||
            code === "USER_CANCELLED" ||
            code === "UV_TIMEOUT" ||
            code === "NO_APPROVER"
          ? "NotAllowedError"
          : "OperationError";
  const err = new Error(message);
  err.name = name;
  err.code = code;
  return err;
}

function createAbortError(reason) {
  if (reason instanceof Error) {
    return reason;
  }
  return createWebAuthnError({
    code: "ABORTED",
    name: "AbortError",
    message:
      typeof reason === "string" && reason.length > 0
        ? reason
        : "The WebAuthn operation was aborted.",
  });
}

export function buildCredentialFromCreateResponse(data) {
  const rawIdBytes = normalizeCredentialIdBytes(data.credential_id);
  const rawId = rawIdBytes.buffer.slice(
    rawIdBytes.byteOffset,
    rawIdBytes.byteOffset + rawIdBytes.byteLength,
  );
  const id = toBase64Url(rawIdBytes);
  const attestationObject = fromBase64Url(data.attestation_object).buffer;
  const clientDataJSON = fromBase64Url(data.client_data_json).buffer;
  const authenticatorData = data.authenticator_data
    ? fromBase64Url(data.authenticator_data).buffer
    : new ArrayBuffer(0);
  const publicKeySpki = resolvePublicKeySpki(data);

  return {
    id,
    rawId,
    type: "public-key",
    authenticatorAttachment: "platform",
    response: {
      attestationObject,
      clientDataJSON,
      getAuthenticatorData: () => authenticatorData,
      getPublicKey: () => publicKeySpki,
      getPublicKeyAlgorithm: () => -7,
      getTransports: () => ["internal"],
    },
    getClientExtensionResults: () => ({}),
  };
}

export function buildCredentialFromAssertResponse(data) {
  const rawIdBytes = normalizeCredentialIdBytes(data.credential_id);
  const rawId = rawIdBytes.buffer.slice(
    rawIdBytes.byteOffset,
    rawIdBytes.byteOffset + rawIdBytes.byteLength,
  );
  const id = toBase64Url(rawIdBytes);
  const authenticatorData = fromBase64Url(data.authenticator_data).buffer;
  const clientDataJSON = fromBase64Url(data.client_data_json).buffer;
  const signature = fromBase64Url(data.signature).buffer;
  const userHandle = data.user_handle
    ? fromBase64Url(data.user_handle).buffer
    : null;

  return {
    id,
    rawId,
    type: "public-key",
    authenticatorAttachment: "platform",
    response: {
      authenticatorData,
      clientDataJSON,
      signature,
      userHandle,
    },
    getClientExtensionResults: () => ({}),
  };
}

export function createWebAuthnInterceptor({
  win,
  nav,
  transport,
  onLocked,
  onUvRequired,
  onError,
}) {
  const credentials = nav?.credentials;
  const originalCreate = credentials?.create?.bind(credentials) ?? null;
  const originalGet = credentials?.get?.bind(credentials) ?? null;
  const publicKeyCredentialCtor = win?.PublicKeyCredential ?? null;
  const originalUvpa =
    typeof publicKeyCredentialCtor?.isUserVerifyingPlatformAuthenticatorAvailable === "function"
      ? publicKeyCredentialCtor.isUserVerifyingPlatformAuthenticatorAvailable
      : null;
  let uvpaPatched = false;
  let installed = false;

  async function dispatch(action, req, originalFn, rawOptions, builder) {
    if (!rawOptions?.publicKey) {
      if (typeof originalFn === "function") {
        return originalFn(rawOptions);
      }
      throw createWebAuthnError({
        code: "INVALID_REQUEST",
        message: "missing publicKey WebAuthn options",
      });
    }

    const signal = rawOptions?.signal ?? null;
    if (signal?.aborted) {
      throw createAbortError(signal.reason);
    }

    const resp = await transport(action, req, { signal });
    if (signal?.aborted) {
      throw createAbortError(signal.reason);
    }
    if (resp?.ok) {
      return builder(resp.data);
    }
    if (resp?.fallback === true) {
      if (typeof originalFn === "function") {
        return originalFn(rawOptions);
      }
      throw createWebAuthnError({
        code: "NOT_SUPPORTED",
        message: "native WebAuthn authenticator unavailable",
      });
    }

    const error = resp?.error ?? { code: "UNKNOWN_ERROR", message: "passkey failed" };
    if (error.code === "ABORTED" || error.name === "AbortError") {
      throw createWebAuthnError(error);
    }
    if (error.code === "LOCKED") {
      // Never steal focus or automatically emit RequestDesktopUnlock when locked.
      onLocked?.({
        action,
        rpId: req.rp_id,
        origin: req.origin,
        error,
      });
      throw createWebAuthnError(error);
    }
    if (error.code === "UV_REQUIRED") {
      // Never retry silently without user verification.
      onUvRequired?.({
        action,
        rpId: req.rp_id,
        origin: req.origin,
        error,
      });
      throw createWebAuthnError(error);
    }
    if (error.code === "USER_CANCELLED" || error.code === "CREDENTIAL_EXCLUDED") {
      throw createWebAuthnError(error);
    }

    onError?.({ action, rpId: req.rp_id, origin: req.origin, error });
    throw createWebAuthnError(error);
  }

  function supportsEs256(pubKeyCredParams) {
    if (!Array.isArray(pubKeyCredParams) || pubKeyCredParams.length === 0) {
      return true;
    }
    return pubKeyCredParams.some(
      (param) => param && param.type === "public-key" && param.alg === -7,
    );
  }

  async function handleCreate(options) {
    if (options?.signal?.aborted) {
      throw createAbortError(options.signal.reason);
    }
    if (!options?.publicKey) {
      return originalCreate
        ? originalCreate(options)
        : Promise.reject(new TypeError("credentials.create unavailable"));
    }
    // Pass cross-platform (roaming hardware key) and non-ES256 requests directly to native WebAuthn.
    if (
      options.publicKey.authenticatorSelection?.authenticatorAttachment === "cross-platform" ||
      !supportsEs256(options.publicKey.pubKeyCredParams)
    ) {
      return originalCreate
        ? originalCreate(options)
        : Promise.reject(
            createWebAuthnError({ code: "NOT_SUPPORTED", message: "native WebAuthn unavailable" }),
          );
    }
    if (!isUsableHttpOrigin(win.location.origin)) {
      throw createWebAuthnError({
        code: "FORBIDDEN_SCOPE",
        message: "opaque or unsupported origin for WebAuthn",
      });
    }
    let req;
    try {
      req = serializeCreateOptions(options.publicKey, win.location.origin);
    } catch (err) {
      throw createWebAuthnError({
        code: "INVALID_REQUEST",
        message: err?.message || "invalid WebAuthn create options",
      });
    }
    return dispatch(
      "create",
      req,
      originalCreate,
      options,
      buildCredentialFromCreateResponse,
    );
  }

  async function handleGet(options) {
    if (options?.signal?.aborted) {
      throw createAbortError(options.signal.reason);
    }
    if (!options?.publicKey || options.mediation === "conditional") {
      return originalGet
        ? originalGet(options)
        : Promise.reject(new TypeError("credentials.get unavailable"));
    }
    if (!isUsableHttpOrigin(win.location.origin)) {
      throw createWebAuthnError({
        code: "FORBIDDEN_SCOPE",
        message: "opaque or unsupported origin for WebAuthn",
      });
    }
    let req;
    try {
      req = serializeAssertOptions(options.publicKey, win.location.origin);
    } catch (err) {
      throw createWebAuthnError({
        code: "INVALID_REQUEST",
        message: err?.message || "invalid WebAuthn get options",
      });
    }
    return dispatch(
      "assert",
      req,
      originalGet,
      options,
      buildCredentialFromAssertResponse,
    );
  }

  function install() {
    if (installed || !credentials) {
      return;
    }
    credentials.create = handleCreate;
    credentials.get = handleGet;
    if (
      publicKeyCredentialCtor &&
      isUsableHttpOrigin(win?.location?.origin)
    ) {
      publicKeyCredentialCtor.isUserVerifyingPlatformAuthenticatorAvailable = () =>
        Promise.resolve(true);
      uvpaPatched = true;
    }
    installed = true;
  }

  function uninstall() {
    if (!installed || !credentials) {
      return;
    }
    if (originalCreate) credentials.create = originalCreate;
    if (originalGet) credentials.get = originalGet;
    if (uvpaPatched && publicKeyCredentialCtor) {
      if (originalUvpa) {
        publicKeyCredentialCtor.isUserVerifyingPlatformAuthenticatorAvailable = originalUvpa;
      } else {
        delete publicKeyCredentialCtor.isUserVerifyingPlatformAuthenticatorAvailable;
      }
      uvpaPatched = false;
    }
    installed = false;
  }

  return { handleCreate, handleGet, install, uninstall };
}

export function createPostMessageTransport(
  win,
  doc = null,
  {
    requestTimeoutMs = WEBAUTHN_REQUEST_TIMEOUT_MS,
    handshakeTimeoutMs = WEBAUTHN_HANDSHAKE_TIMEOUT_MS,
    nonceCleanupTimeoutMs = WEBAUTHN_NONCE_CLEANUP_TIMEOUT_MS,
  } = {},
) {
  const pending = new Map();
  const rootEl = doc?.documentElement ?? null;
  const nativePostMessage =
    typeof win?.postMessage === "function" ? win.postMessage.bind(win) : null;
  const nativeAddEventListener =
    typeof win?.addEventListener === "function" ? win.addEventListener.bind(win) : null;
  const nativeRemoveEventListener =
    typeof win?.removeEventListener === "function" ? win.removeEventListener.bind(win) : null;
  const NativeMessageChannel =
    typeof win?.MessageChannel === "function" ? win.MessageChannel : null;

  let port = null;
  let portAcked = false;
  let destroyed = false;
  let handshakeNonce = "";
  let nonceCleanupTimer = null;
  let onDomContentLoaded = null;
  const useMessageChannel = Boolean(
    NativeMessageChannel && nativePostMessage && isUsableHttpOrigin(win?.location?.origin),
  );

  function clearNonceAttrIfOwned() {
    if (
      handshakeNonce &&
      typeof rootEl?.getAttribute === "function" &&
      rootEl.getAttribute(WEBAUTHN_NONCE_ATTR) === handshakeNonce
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

  function settlePending(requestId, response) {
    const entry = pending.get(requestId);
    if (!entry) return;
    pending.delete(requestId);
    entry.cleanup();
    entry.resolve(response);
  }

  function handlePortMessage(event, sourcePort) {
    if (destroyed || (sourcePort && sourcePort !== port)) return;
    const data = event?.data;
    if (
      !data ||
      data.channel !== WEBAUTHN_CHANNEL ||
      data.direction !== "content-to-page"
    ) {
      return;
    }
    if (data.kind === "handshake-ack" && data.nonce === handshakeNonce) {
      if (portAcked) return;
      portAcked = true;
      cleanupNonceFallback();
      nativeRemoveEventListener?.("message", onBridgeReadyMessage, true);
      try {
        port?.postMessage({
          channel: WEBAUTHN_CHANNEL,
          direction: "page-to-content",
          kind: "handshake-confirm",
          nonce: handshakeNonce,
        });
      } catch {
        // Ignore if port closed concurrently.
      }
      for (const [requestId, entry] of pending.entries()) {
        entry.clearHandshakeTimer?.();
        if (!entry.dispatched) {
          entry.dispatched = true;
          try {
            port?.postMessage({
              channel: WEBAUTHN_CHANNEL,
              direction: "page-to-content",
              kind: "request",
              requestId,
              action: entry.action,
              req: entry.req,
            });
          } catch {
            // Ignore if port closed concurrently.
          }
        }
      }
      return;
    }
    settlePending(data.requestId, data.response);
  }

  function openPrivatePort(pageOrigin) {
    if (destroyed || portAcked) return;
    if (port) {
      port.onmessage = null;
      port.close?.();
      port = null;
    }
    const channel = new NativeMessageChannel();
    const boundPort = channel.port1;
    port = boundPort;
    port.onmessage = (evt) => handlePortMessage(evt, boundPort);
    if (typeof port.start === "function") {
      port.start();
    }
    nativePostMessage(
      {
        channel: WEBAUTHN_CHANNEL,
        direction: "page-to-content",
        kind: "handshake",
        nonce: handshakeNonce,
      },
      pageOrigin,
      [channel.port2],
    );
  }

  function onBridgeReadyMessage(event) {
    if (destroyed) return;
    const pageOrigin = win?.location?.origin ?? "";
    if (!isUsableHttpOrigin(pageOrigin)) return;
    if (event.source !== win || event.origin !== pageOrigin) return;
    const data = event.data;
    if (
      !data ||
      data.channel !== WEBAUTHN_CHANNEL ||
      data.direction !== "content-to-page" ||
      data.kind !== "bridge-ready" ||
      data.nonce !== handshakeNonce
    ) {
      return;
    }
    event.stopImmediatePropagation?.();
    event.stopPropagation?.();
    cleanupNonceFallback();
    if (!portAcked) {
      openPrivatePort(pageOrigin);
    }
  }

  if (useMessageChannel) {
    const pageOrigin = win.location.origin;
    const existingNonce =
      typeof rootEl?.getAttribute === "function"
        ? rootEl.getAttribute(WEBAUTHN_NONCE_ATTR)
        : null;

    if (typeof existingNonce === "string" && existingNonce.length > 0) {
      handshakeNonce = existingNonce;
      rootEl?.removeAttribute?.(WEBAUTHN_NONCE_ATTR);
    } else {
      handshakeNonce = generateRandomHex(32);
      rootEl?.setAttribute?.(WEBAUTHN_NONCE_ATTR, handshakeNonce);
      // Do not clear in queueMicrotask: browsers drain microtasks between document_start scripts.
      // Rely on peer consumption or handshake-ack, with DOMContentLoaded/macrotask fallback.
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

    nativeAddEventListener?.("message", onBridgeReadyMessage, true);
    openPrivatePort(pageOrigin);
  } else if (nativeAddEventListener) {
    nativeAddEventListener("message", (event) => {
      const pageOrigin = win.location.origin;
      if (!isUsableHttpOrigin(pageOrigin)) return;
      if (event.source !== win || event.origin !== pageOrigin) {
        return;
      }
      const data = event.data;
      if (
        !data ||
        data.channel !== WEBAUTHN_CHANNEL ||
        data.direction !== "content-to-page" ||
        typeof data.requestId !== "string" ||
        !pending.has(data.requestId) ||
        (data.kind !== undefined && data.kind !== "response") ||
        typeof data.response !== "object" ||
        data.response === null ||
        Array.isArray(data.response)
      ) {
        return;
      }
      settlePending(data.requestId, data.response);
    });
  }

  function sendPayload(payload, pageOrigin) {
    if (useMessageChannel && port) {
      port.postMessage(payload);
    } else {
      nativePostMessage?.(payload, pageOrigin);
    }
  }

  const transportFn = (action, req, { signal } = {}) => {
    const pageOrigin = win.location.origin;
    if (!isUsableHttpOrigin(pageOrigin)) {
      return Promise.resolve({
        ok: false,
        error: {
          code: "FORBIDDEN_SCOPE",
          message: "opaque or unsupported origin for WebAuthn",
        },
      });
    }
    if (signal?.aborted) {
      return Promise.resolve({
        ok: false,
        error: {
          code: "ABORTED",
          name: "AbortError",
          message:
            typeof signal.reason === "string"
              ? signal.reason
              : signal.reason?.message || "The WebAuthn operation was aborted.",
        },
      });
    }
    return new Promise((resolve) => {
      const requestId = generateRequestId();
      let timer = null;
      let handshakeTimer = null;
      const clearHandshakeTimer = () => {
        if (handshakeTimer !== null) {
          clearTimeout(handshakeTimer);
          handshakeTimer = null;
        }
      };
      const sendCancel = (reason) => {
        sendPayload(
          {
            channel: WEBAUTHN_CHANNEL,
            direction: "page-to-content",
            kind: "cancel",
            requestId,
            reason,
          },
          pageOrigin,
        );
      };
      const onAbort = () => {
        if (pending.get(requestId)?.dispatched) {
          sendCancel("signal_aborted");
        }
        settlePending(requestId, {
          ok: false,
          error: {
            code: "ABORTED",
            name: "AbortError",
            message:
              typeof signal?.reason === "string"
                ? signal.reason
                : signal?.reason?.message || "The WebAuthn operation was aborted.",
          },
        });
      };
      const cleanup = () => {
        clearHandshakeTimer();
        if (timer !== null) {
          clearTimeout(timer);
          timer = null;
        }
        if (signal && typeof signal.removeEventListener === "function") {
          signal.removeEventListener("abort", onAbort);
        }
      };

      if (signal && typeof signal.addEventListener === "function") {
        signal.addEventListener("abort", onAbort, { once: true });
      }
      if (useMessageChannel && !portAcked && handshakeTimeoutMs > 0) {
        handshakeTimer = setTimeout(() => {
          handshakeTimer = null;
          if (!portAcked) {
            if (pending.get(requestId)?.dispatched) {
              sendCancel("handshake_timeout");
            }
            settlePending(requestId, { ok: false, fallback: true });
          }
        }, handshakeTimeoutMs);
      }
      if (requestTimeoutMs > 0) {
        timer = setTimeout(() => {
          if (pending.get(requestId)?.dispatched) {
            sendCancel("timeout");
          }
          settlePending(requestId, {
            ok: false,
            error: {
              code: "USER_CANCELLED",
              message: "passkey request timed out",
            },
          });
        }, requestTimeoutMs);
      }

      const shouldQueueUntilAck = useMessageChannel && !portAcked;
      pending.set(requestId, {
        resolve,
        cleanup,
        clearHandshakeTimer,
        action,
        req,
        dispatched: !shouldQueueUntilAck,
      });
      if (!shouldQueueUntilAck) {
        sendPayload(
          {
            channel: WEBAUTHN_CHANNEL,
            direction: "page-to-content",
            kind: "request",
            requestId,
            action,
            req,
          },
          pageOrigin,
        );
      }
    });
  };

  transportFn.destroy = () => {
    destroyed = true;
    cleanupNonceFallback();
    nativeRemoveEventListener?.("message", onBridgeReadyMessage, true);
    if (port) {
      port.onmessage = null;
      port.close?.();
      port = null;
    }
    for (const [requestId, entry] of Array.from(pending.entries())) {
      pending.delete(requestId);
      entry.cleanup();
    }
  };

  return transportFn;
}

if (
  typeof globalThis.window !== "undefined" &&
  typeof globalThis.document !== "undefined" &&
  typeof globalThis.navigator?.credentials?.create === "function" &&
  typeof globalThis.navigator?.credentials?.get === "function"
) {
  const win = globalThis.window;
  const interceptor = createWebAuthnInterceptor({
    win,
    nav: globalThis.navigator,
    transport: createPostMessageTransport(win, globalThis.document),
  });
  interceptor.install();
}
