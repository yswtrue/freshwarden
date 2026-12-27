/**
 * MAIN-world WebAuthn Passkey interceptor (zero imports for direct MV3 content-script bundling).
 * Never caches credentials, never steals focus on LOCKED, and never silently retries UV_REQUIRED.
 */

export const WEBAUTHN_CHANNEL = "freshwarden-webauthn";
const WEBAUTHN_REQUEST_TIMEOUT_MS = 180000;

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
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const paddingLen = (4 - (normalized.length % 4)) % 4;
  const binary = globalThis.atob(normalized + "=".repeat(paddingLen));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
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

function generateRequestId() {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return `fw-pk-${hex}`;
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
    code === "CREDENTIAL_EXCLUDED"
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

export function buildCredentialFromCreateResponse(data) {
  const rawId = fromBase64Url(data.credential_id).buffer;
  const attestationObject = fromBase64Url(data.attestation_object).buffer;
  const clientDataJSON = fromBase64Url(data.client_data_json).buffer;
  const authenticatorData = data.authenticator_data
    ? fromBase64Url(data.authenticator_data).buffer
    : new ArrayBuffer(0);
  const publicKeyCose = data.public_key_cose
    ? fromBase64Url(data.public_key_cose).buffer
    : null;

  return {
    id: data.credential_id,
    rawId,
    type: "public-key",
    authenticatorAttachment: "platform",
    response: {
      attestationObject,
      clientDataJSON,
      getAuthenticatorData: () => authenticatorData,
      getPublicKey: () => publicKeyCose,
      getPublicKeyAlgorithm: () => -7,
      getTransports: () => ["internal"],
    },
    getClientExtensionResults: () => ({}),
  };
}

export function buildCredentialFromAssertResponse(data) {
  const rawId = fromBase64Url(data.credential_id).buffer;
  const authenticatorData = fromBase64Url(data.authenticator_data).buffer;
  const clientDataJSON = fromBase64Url(data.client_data_json).buffer;
  const signature = fromBase64Url(data.signature).buffer;
  const userHandle = data.user_handle
    ? fromBase64Url(data.user_handle).buffer
    : null;

  return {
    id: data.credential_id,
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

    const resp = await transport(action, req);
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
        : Promise.reject(createWebAuthnError({ code: "NOT_SUPPORTED", message: "native WebAuthn unavailable" }));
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

export function createPostMessageTransport(win) {
  const pending = new Map();

  win.addEventListener("message", (event) => {
    const pageOrigin = win.location.origin;
    if (!isUsableHttpOrigin(pageOrigin)) return;
    if (event.source !== win || event.origin !== pageOrigin) {
      return;
    }
    const data = event.data;
    if (
      !data ||
      data.channel !== WEBAUTHN_CHANNEL ||
      data.direction !== "content-to-page"
    ) {
      return;
    }
    const entry = pending.get(data.requestId);
    if (!entry) return;
    clearTimeout(entry.timer);
    pending.delete(data.requestId);
    entry.resolve(data.response);
  });

  return (action, req) => {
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
    return new Promise((resolve) => {
      const requestId = generateRequestId();
      const timer = setTimeout(() => {
        pending.delete(requestId);
        resolve({
          ok: false,
          error: {
            code: "USER_CANCELLED",
            message: "passkey request timed out",
          },
        });
      }, WEBAUTHN_REQUEST_TIMEOUT_MS);
      pending.set(requestId, { resolve, timer });
      win.postMessage(
        {
          channel: WEBAUTHN_CHANNEL,
          direction: "page-to-content",
          requestId,
          action,
          req,
        },
        pageOrigin,
      );
    });
  };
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
    transport: createPostMessageTransport(win),
  });
  interceptor.install();
}
