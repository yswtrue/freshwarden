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
const ALLOWED_PERSIST_MODES = new Set(["ephemeral", "create_new", "attach_existing"]);
const MAX_CREDENTIAL_ID_LIST_LEN = 128;
const DEFAULT_REQUEST_TIMEOUT_MS = 120000;
const CONTENT_SCRIPT_ALLOWED_TYPES = new Set([
  "freshwarden:inline-matches",
  "freshwarden:inline-fill",
  "freshwarden:capture-login",
  "freshwarden:get-pending-save",
  "freshwarden:confirm-pending-save",
  "freshwarden:dismiss-pending-save",
  "freshwarden:passkey-list",
  "freshwarden:passkey-create-context",
  "freshwarden:passkey-create",
  "freshwarden:passkey-assert",
  "freshwarden:passkey-cancel",
  "freshwarden:request-desktop-unlock",
  "freshwarden:request-desktop-edit",
]);
const PASSKEY_CREATE_FIELDS = [
  "rp_id",
  "rp_name",
  "user_id",
  "user_name",
  "user_display_name",
  "challenge",
  "origin",
];
const PASSKEY_ASSERT_FIELDS = ["rp_id", "challenge", "origin"];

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

function extractSenderOrigin(sender) {
  if (sender?.origin !== undefined) {
    return isUsableHttpOrigin(sender.origin) ? sender.origin : null;
  }
  if (typeof sender?.url === "string" && sender.url.length > 0) {
    try {
      const parsed = new URL(sender.url);
      if (isUsableHttpOrigin(parsed.origin)) {
        return parsed.origin;
      }
    } catch {
      return null;
    }
  }
  return null;
}

function safeHostFromOrigin(origin) {
  try {
    return new URL(origin).host;
  } catch {
    return origin || "站点";
  }
}

export function isSameSiteOrigin(originA, originB) {
  if (!isUsableHttpOrigin(originA) || !isUsableHttpOrigin(originB)) {
    return false;
  }
  try {
    const urlA = new URL(originA);
    const urlB = new URL(originB);
    return urlA.origin === urlB.origin;
  } catch {
    return false;
  }
}

function extractSenderUrl(sender) {
  const origin = extractSenderOrigin(sender);
  if (!origin) return null;
  if (typeof sender?.url === "string" && sender.url.length > 0) {
    try {
      const parsed = new URL(sender.url);
      if (parsed.origin !== origin) {
        return null;
      }
      return { url: sender.url, origin };
    } catch {
      return null;
    }
  }
  return { url: origin, origin };
}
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

function sanitizeStringArray(raw) {
  if (!Array.isArray(raw)) {
    return [];
  }
  const out = [];
  for (const entry of raw) {
    if (typeof entry === "string" && entry.length > 0) {
      out.push(entry);
      if (out.length >= MAX_CREDENTIAL_ID_LIST_LEN) break;
    }
  }
  return out;
}

export function sanitizePasskeyPayload(req, action = "assert") {
  if (typeof req !== "object" || req === null || Array.isArray(req)) {
    throw new TypeError("passkey request payload must be an object");
  }
  if (action !== "create" && action !== "assert") {
    throw new TypeError(`unsupported passkey action: ${String(action)}`);
  }

  const out = {};
  const fields =
    action === "create" ? PASSKEY_CREATE_FIELDS : PASSKEY_ASSERT_FIELDS;
  for (const field of fields) {
    if (typeof req[field] === "string") {
      out[field] = req[field];
    }
  }

  if (typeof out.rp_id !== "string" || out.rp_id.length === 0) {
    throw new TypeError("passkey rp_id must be a non-empty string");
  }
  if (typeof out.challenge !== "string" || out.challenge.length === 0) {
    throw new TypeError("passkey challenge must be a non-empty string");
  }
  if (action === "create" && (typeof out.user_id !== "string" || out.user_id.length === 0)) {
    throw new TypeError("passkey user_id must be a non-empty string");
  }

  if (action === "assert") {
    out.credential_id =
      typeof req.credential_id === "string" && req.credential_id.length > 0
        ? req.credential_id
        : null;
    const allowIds = sanitizeStringArray(req.allow_credential_ids);
    if (allowIds.length > 0) {
      out.allow_credential_ids = allowIds;
    }
  } else {
    const excludeIds = sanitizeStringArray(req.exclude_credential_ids);
    if (excludeIds.length > 0) {
      out.exclude_credential_ids = excludeIds;
    }
    if (req.persist_mode !== undefined && req.persist_mode !== null) {
      if (
        typeof req.persist_mode !== "string" ||
        !ALLOWED_PERSIST_MODES.has(req.persist_mode)
      ) {
        throw new TypeError(`invalid persist_mode value: ${String(req.persist_mode)}`);
      }
      out.persist_mode = req.persist_mode;
      if (req.persist_mode === "create_new" && typeof req.item_name === "string") {
        const trimmed = req.item_name.trim();
        if (trimmed.length > 0) {
          out.item_name = trimmed;
        }
      } else if (req.persist_mode === "attach_existing") {
        if (typeof req.cipher_id !== "string" || req.cipher_id.trim().length === 0) {
          throw new TypeError("attach_existing requires non-empty cipher_id");
        }
        out.cipher_id = req.cipher_id.trim();
      }
    }
  }

  if (req.user_verification === undefined || req.user_verification === null) {
    out.user_verification = "preferred";
  } else if (
    typeof req.user_verification === "string" &&
    ALLOWED_PASSKEY_UV.has(req.user_verification)
  ) {
    out.user_verification = req.user_verification;
  } else {
    throw new TypeError(`invalid user_verification value: ${String(req.user_verification)}`);
  }

  return out;
}

export function createNativeBridge({
  connectNative,
  hostName = NATIVE_HOST_NAME,
  getLastError = () => null,
  requestTimeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
  setTimeoutFn = globalThis.setTimeout?.bind(globalThis),
  clearTimeoutFn = globalThis.clearTimeout?.bind(globalThis),
}) {
  if (typeof connectNative !== "function") {
    throw new TypeError("connectNative must be a function");
  }

  let port = null;
  let nextRequestId = 1;
  const pending = new Map();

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
      pending.set(requestId, { resolve, timer, cancelKey });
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
      entry.resolve({ ok: false, version: null, requestId: reqId, error: classified });
      cancelled += 1;
    }
    return cancelled;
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

  return { send, cancel, cancelPrefix, disconnect, pendingCount: () => pending.size };
}

function forbidden(message) {
  return {
    ok: false,
    error: classifyError({
      code: ERROR_CODES.FORBIDDEN_SCOPE,
      message,
    }),
  };
}

function callSettingApi(setting, method, arg, ext) {
  return new Promise((resolve, reject) => {
    const fn = setting?.[method];
    if (typeof fn !== "function") {
      reject(new Error(`privacy setting API missing ${method}`));
      return;
    }
    let settled = false;
    const done = (value) => {
      if (!settled) {
        settled = true;
        resolve(value);
      }
    };
    const fail = (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    };
    try {
      const maybePromise = fn.call(setting, arg, (result) => {
        const lastErr = ext?.runtime?.lastError;
        if (lastErr) {
          fail(new Error(lastErr.message || String(lastErr)));
          return;
        }
        done(result);
      });
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(done, fail);
      }
    } catch (err) {
      fail(err);
    }
  });
}

function getPasswordSavingSetting(ext) {
  return ext?.privacy?.services?.passwordSavingEnabled ?? null;
}

export async function getDefaultPasswordManagerState(ext) {
  const setting = getPasswordSavingSetting(ext);
  if (!setting || typeof setting.get !== "function") {
    return {
      supported: false,
      enabled: false,
      controllable: false,
      levelOfControl: "not_controllable",
    };
  }
  try {
    const details = await callSettingApi(setting, "get", {}, ext);
    const levelOfControl =
      typeof details?.levelOfControl === "string"
        ? details.levelOfControl
        : "not_controllable";
    const controllable =
      levelOfControl === "controllable_by_this_extension" ||
      levelOfControl === "controlled_by_this_extension";
    const enabled =
      levelOfControl === "controlled_by_this_extension" &&
      details?.value === false;
    return { supported: true, enabled, controllable, levelOfControl };
  } catch {
    return {
      supported: false,
      enabled: false,
      controllable: false,
      levelOfControl: "not_controllable",
    };
  }
}

export async function setDefaultPasswordManager(ext, enabled) {
  const setting = getPasswordSavingSetting(ext);
  if (!setting) {
    return {
      supported: false,
      enabled: false,
      controllable: false,
      levelOfControl: "not_controllable",
    };
  }
  const current = await getDefaultPasswordManagerState(ext);
  if (!current.supported || !current.controllable) {
    return current;
  }
  try {
    if (enabled) {
      await callSettingApi(setting, "set", { value: false }, ext);
    } else {
      await callSettingApi(setting, "clear", {}, ext);
    }
  } catch {
    return current;
  }
  return getDefaultPasswordManagerState(ext);
}

export function createMessageRouter({
  bridge,
  extensionId,
  ext = globalThis.chrome ?? globalThis.browser,
  pendingSaveTtlMs = 60000,
  setTimeoutFn = globalThis.setTimeout?.bind(globalThis),
  clearTimeoutFn = globalThis.clearTimeout?.bind(globalThis),
}) {
  if (!bridge || typeof bridge.send !== "function") {
    throw new TypeError("bridge with send() is required");
  }

  // Strictly ephemeral tab-scoped memory; wiped on confirm, dismiss, tab close, or TTL expiry.
  const pendingSaves = new Map();
  let nextPendingToken = 1;

  function clearPendingSave(tabKey) {
    const entry = pendingSaves.get(tabKey);
    if (!entry) return;
    if (entry.timer !== null && clearTimeoutFn) {
      clearTimeoutFn(entry.timer);
    }
    entry.password = "";
    pendingSaves.delete(tabKey);
  }

  function clearTabPendingSave(tabId) {
    if (tabId === undefined || tabId === null) return;
    clearPendingSave(tabId);
    bridge.cancelPrefix?.(`${tabId}:`, "tab closed");
  }

  function publicPendingSummary(entry) {
    return {
      token: entry.token,
      action: entry.action,
      mode: entry.action,
      origin: entry.origin,
      url: entry.url,
      title: entry.title,
      username: entry.username,
      itemId: entry.itemId,
      itemName: entry.itemName,
      has_password: true,
    };
  }

  function tabKeyFor(sender) {
    return sender?.tab?.id ?? "__default__";
  }

  async function handleMessage(message, sender) {
    if (typeof message !== "object" || message === null) {
      return {
        ok: false,
        error: classifyError({
          code: ERROR_CODES.INVALID_REQUEST,
          message: "extension message must be an object",
        }),
      };
    }

    if (sender !== undefined) {
      if (extensionId !== undefined && sender?.id !== extensionId) {
        return forbidden("untrusted message sender id");
      }
      if (sender?.tab && !CONTENT_SCRIPT_ALLOWED_TYPES.has(message.type)) {
        return forbidden(
          `content script is not permitted to invoke ${String(message.type)}`,
        );
      }
    }

    const isContentScript = Boolean(sender?.tab);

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

      case "freshwarden:record-item-use":
        if (typeof message.id !== "string" || message.id.length === 0) {
          return {
            ok: false,
            error: classifyError({
              code: ERROR_CODES.INVALID_REQUEST,
              message: "id must be a non-empty string",
            }),
          };
        }
        return bridge.send(requests.recordItemUse(message.id));

      case "freshwarden:get-default-pm-status":
        return {
          ok: true,
          data: await getDefaultPasswordManagerState(ext),
        };

      case "freshwarden:set-default-pm":
        return {
          ok: true,
          data: await setDefaultPasswordManager(ext, Boolean(message.enabled)),
        };

      case "freshwarden:get-fill-credentials":
        if (
          typeof message.id !== "string" ||
          message.id.length === 0 ||
          typeof message.url !== "string" ||
          message.url.length === 0
        ) {
          return {
            ok: false,
            error: classifyError({
              code: ERROR_CODES.INVALID_REQUEST,
              message: "id and url must be non-empty strings",
            }),
          };
        }
        return bridge.send(requests.getFillCredentials(message.id, message.url));

      case "freshwarden:inline-matches": {
        const senderLoc = isContentScript ? extractSenderUrl(sender) : null;
        if (isContentScript && !senderLoc) {
          return forbidden("missing or opaque sender origin for inline autofill");
        }
        const targetUrl = senderLoc
          ? senderLoc.url
          : typeof message.url === "string"
            ? message.url
            : "";
        const targetOrigin = senderLoc
          ? senderLoc.origin
          : (() => {
              try {
                const parsed = new URL(targetUrl);
                return isUsableHttpOrigin(parsed.origin) ? parsed.origin : "";
              } catch {
                return "";
              }
            })();
        if (!targetUrl || !targetOrigin) {
          return {
            ok: false,
            error: classifyError({
              code: ERROR_CODES.INVALID_REQUEST,
              message: "valid http/https url is required for inline autofill",
            }),
          };
        }
        const statusResp = await bridge.send(requests.status());
        if (!statusResp?.ok) {
          return statusResp;
        }
        if (!statusResp.data?.unlocked) {
          return {
            ok: true,
            data: { unlocked: false, origin: targetOrigin, items: [] },
          };
        }
        const matchResp = await bridge.send(requests.matchUris(targetUrl));
        if (!matchResp?.ok) {
          return matchResp;
        }
        const rawItems = Array.isArray(matchResp.data) ? matchResp.data : [];
        const items = rawItems
          .filter(
            (item) =>
              item &&
              !item.deleted_date &&
              (item.cipher_type === undefined || item.cipher_type === 1),
          )
          .map((item) => ({
            id: String(item.id ?? ""),
            name: String(item.name ?? "未命名登录项"),
            username: String(item.subtitle ?? ""),
            has_totp: Boolean(item.has_totp),
            has_passkey: Boolean(item.has_passkey),
            favorite: Boolean(item.favorite),
            last_used_utc:
              typeof item.last_used_utc === "number" &&
              Number.isFinite(item.last_used_utc)
                ? item.last_used_utc
                : null,
          }))
          .filter((item) => item.id.length > 0)
          .sort((a, b) => {
            if (a.last_used_utc !== null && b.last_used_utc !== null) {
              if (b.last_used_utc !== a.last_used_utc) {
                return b.last_used_utc - a.last_used_utc;
              }
            } else if (a.last_used_utc !== null) {
              return -1;
            } else if (b.last_used_utc !== null) {
              return 1;
            }
            const byFav = Number(b.favorite) - Number(a.favorite);
            if (byFav !== 0) return byFav;
            return a.name.localeCompare(b.name);
          });
        return {
          ok: true,
          data: { unlocked: true, origin: targetOrigin, items },
        };
      }

      case "freshwarden:inline-fill": {
        if (typeof message.id !== "string" || message.id.length === 0) {
          return {
            ok: false,
            error: classifyError({
              code: ERROR_CODES.INVALID_REQUEST,
              message: "id must be a non-empty string",
            }),
          };
        }
        const senderLoc = isContentScript ? extractSenderUrl(sender) : null;
        if (isContentScript && !senderLoc) {
          return forbidden("missing or opaque sender origin for inline fill");
        }
        const targetUrl = senderLoc
          ? senderLoc.url
          : typeof message.url === "string"
            ? message.url
            : "";
        if (!targetUrl) {
          return {
            ok: false,
            error: classifyError({
              code: ERROR_CODES.INVALID_REQUEST,
              message: "url must be a non-empty string",
            }),
          };
        }
        return bridge.send(requests.getFillCredentials(message.id, targetUrl));
      }

      case "freshwarden:capture-login": {
        const senderLoc = isContentScript ? extractSenderUrl(sender) : null;
        if (isContentScript && !senderLoc) {
          return forbidden("missing or opaque sender origin for login capture");
        }
        const targetUrl = senderLoc
          ? senderLoc.url
          : typeof message.url === "string"
            ? message.url
            : "";
        const targetOrigin = senderLoc
          ? senderLoc.origin
          : (() => {
              try {
                const parsed = new URL(targetUrl);
                return isUsableHttpOrigin(parsed.origin) ? parsed.origin : "";
              } catch {
                return "";
              }
            })();
        if (!targetUrl || !targetOrigin) {
          return {
            ok: false,
            error: classifyError({
              code: ERROR_CODES.INVALID_REQUEST,
              message: "valid http/https url is required for login capture",
            }),
          };
        }
        if (typeof message.password !== "string" || message.password.length === 0) {
          return { ok: true, data: { action: "ignore" } };
        }
        const username = typeof message.username === "string" ? message.username.trim() : "";
        const title = typeof message.title === "string" ? message.title : "";
        const tabKey = tabKeyFor(sender);

        const checkResp = await bridge.send(
          requests.checkCredentialSave(targetUrl, username, message.password),
        );
        if (!checkResp?.ok) {
          if (checkResp?.error?.code === ERROR_CODES.LOCKED) {
            return { ok: true, data: { action: "locked", origin: targetOrigin } };
          }
          return checkResp;
        }
        const action = checkResp.data?.action;
        if (action === "unchanged") {
          clearPendingSave(tabKey);
          return { ok: true, data: { action: "unchanged" } };
        }
        const normalizedAction = action === "update" ? "update" : "save";
        clearPendingSave(tabKey);
        const token = `fw-save-${nextPendingToken++}`;
        const timer =
          pendingSaveTtlMs > 0 && setTimeoutFn
            ? setTimeoutFn(() => clearPendingSave(tabKey), pendingSaveTtlMs)
            : null;
        const entry = {
          token,
          action: normalizedAction,
          origin: targetOrigin,
          url: targetUrl,
          title,
          username: username || checkResp.data?.existing_username || "",
          password: message.password,
          itemId: checkResp.data?.item_id ?? null,
          itemName: checkResp.data?.item_name ?? null,
          timer,
        };
        pendingSaves.set(tabKey, entry);
        return { ok: true, data: publicPendingSummary(entry) };
      }

      case "freshwarden:get-pending-save": {
        const senderLoc = isContentScript ? extractSenderUrl(sender) : null;
        if (isContentScript && !senderLoc) {
          return forbidden("missing or opaque sender origin for pending save lookup");
        }
        const targetOrigin = senderLoc
          ? senderLoc.origin
          : (() => {
              try {
                const parsed = new URL(String(message.origin || message.url || ""));
                return isUsableHttpOrigin(parsed.origin) ? parsed.origin : "";
              } catch {
                return "";
              }
            })();
        const entry = pendingSaves.get(tabKeyFor(sender));
        if (!entry || !targetOrigin || !isSameSiteOrigin(entry.origin, targetOrigin)) {
          return { ok: true, data: null };
        }
        return { ok: true, data: publicPendingSummary(entry) };
      }

      case "freshwarden:confirm-pending-save": {
        const senderLoc = isContentScript ? extractSenderUrl(sender) : null;
        if (isContentScript && !senderLoc) {
          return forbidden("missing or opaque sender origin for pending save confirm");
        }
        const targetOrigin = senderLoc
          ? senderLoc.origin
          : (() => {
              try {
                const parsed = new URL(String(message.origin || message.url || ""));
                return isUsableHttpOrigin(parsed.origin) ? parsed.origin : "";
              } catch {
                return "";
              }
            })();
        const tabKey = tabKeyFor(sender);
        const entry = pendingSaves.get(tabKey);
        if (
          !entry ||
          typeof message.token !== "string" ||
          entry.token !== message.token ||
          !targetOrigin ||
          !isSameSiteOrigin(entry.origin, targetOrigin)
        ) {
          return forbidden("no matching pending save for tab/origin");
        }
        const snapshot = { ...entry };
        clearPendingSave(tabKey);
        const mode =
          message.mode === "update"
            ? "update"
            : message.mode === "save"
              ? "save"
              : snapshot.action;
        const desktopDraft = {
          mode,
          ...(mode === "update" && snapshot.itemId ? { id: snapshot.itemId } : {}),
          name:
            (mode === "update" && snapshot.itemName) ||
            snapshot.title ||
            safeHostFromOrigin(snapshot.origin),
          title: snapshot.title,
          url: snapshot.url,
          uri: snapshot.url,
          origin: snapshot.origin,
          username: snapshot.username,
          password: snapshot.password,
          has_password: true,
        };
        snapshot.password = "";
        return bridge.send(requests.requestDesktopEdit(desktopDraft));
      }

      case "freshwarden:dismiss-pending-save": {
        clearPendingSave(tabKeyFor(sender));
        return { ok: true, data: { dismissed: true } };
      }

      case "freshwarden:item-totp":
        if (
          typeof message.id !== "string" ||
          message.id.length === 0 ||
          typeof message.url !== "string" ||
          message.url.length === 0
        ) {
          return {
            ok: false,
            error: classifyError({
              code: ERROR_CODES.INVALID_REQUEST,
              message: "id and url must be non-empty strings",
            }),
          };
        }
        return bridge.send(requests.getItemTotp(message.id, message.url));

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

      case "freshwarden:passkey-list": {
        const req = message.req ?? {};
        const rpId = typeof req.rp_id === "string" ? req.rp_id.trim() : "";
        if (!rpId) {
          return {
            ok: false,
            error: classifyError({
              code: ERROR_CODES.INVALID_REQUEST,
              message: "passkey rp_id must be a non-empty string",
            }),
          };
        }
        let origin = typeof req.origin === "string" ? req.origin : "";
        if (isContentScript) {
          const senderOrigin = extractSenderOrigin(sender);
          if (!senderOrigin) {
            return forbidden("missing or opaque sender origin for passkey list");
          }
          if (origin && origin !== senderOrigin) {
            return forbidden("passkey list origin does not match sender origin");
          }
          origin = senderOrigin;
        }
        const allowIds = sanitizeStringArray(req.allow_credential_ids);
        return await bridge.send(requests.passkeyList(rpId, origin, allowIds));
      }

      case "freshwarden:passkey-create-context": {
        const req = message.req ?? {};
        const rpId = typeof req.rp_id === "string" ? req.rp_id.trim() : "";
        if (!rpId) {
          return {
            ok: false,
            error: classifyError({
              code: ERROR_CODES.INVALID_REQUEST,
              message: "passkey rp_id must be a non-empty string",
            }),
          };
        }
        let origin = typeof req.origin === "string" ? req.origin : "";
        if (isContentScript) {
          const senderOrigin = extractSenderOrigin(sender);
          if (!senderOrigin) {
            return forbidden("missing or opaque sender origin for passkey create context");
          }
          if (origin && origin !== senderOrigin) {
            return forbidden("passkey create context origin does not match sender origin");
          }
          origin = senderOrigin;
        }
        const excludeIds = sanitizeStringArray(req.exclude_credential_ids);
        return await bridge.send(requests.passkeyCreateContext(rpId, origin, excludeIds));
      }

      case "freshwarden:passkey-create": {
        try {
          const payload = sanitizePasskeyPayload(message.req, "create");
          if (isContentScript) {
            const senderOrigin = extractSenderOrigin(sender);
            if (!senderOrigin) {
              return forbidden("missing or opaque sender origin for passkey create");
            }
            if (payload.origin && payload.origin !== senderOrigin) {
              return forbidden("passkey create origin does not match sender origin");
            }
            payload.origin = senderOrigin;
          }
          const cancelKey =
            typeof message.requestId === "string" && message.requestId.length > 0
              ? `${tabKeyFor(sender)}:${message.requestId}`
              : `${tabKeyFor(sender)}:passkey`;
          // Returns LOCKED / UV_REQUIRED / USER_CANCELLED verbatim without auto-unlock or retry.
          return await bridge.send(requests.passkeyCreate(payload), { cancelKey });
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
          const payload = sanitizePasskeyPayload(message.req, "assert");
          if (isContentScript) {
            const senderOrigin = extractSenderOrigin(sender);
            if (!senderOrigin) {
              return forbidden("missing or opaque sender origin for passkey assert");
            }
            if (payload.origin && payload.origin !== senderOrigin) {
              return forbidden("passkey assert origin does not match sender origin");
            }
            payload.origin = senderOrigin;
          }
          const cancelKey =
            typeof message.requestId === "string" && message.requestId.length > 0
              ? `${tabKeyFor(sender)}:${message.requestId}`
              : `${tabKeyFor(sender)}:passkey`;
          // Returns LOCKED / UV_REQUIRED / USER_CANCELLED verbatim without auto-unlock or retry.
          return await bridge.send(requests.passkeyAssert(payload), { cancelKey });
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

      case "freshwarden:passkey-cancel": {
        if (isContentScript && !extractSenderOrigin(sender)) {
          return forbidden("missing or opaque sender origin for passkey cancel");
        }
        const tabKey = tabKeyFor(sender);
        const reason =
          typeof message.reason === "string" && message.reason.length > 0
            ? message.reason
            : "passkey request cancelled";
        let cancelled = 0;
        if (typeof message.requestId === "string" && message.requestId.length > 0) {
          cancelled = bridge.cancel?.(`${tabKey}:${message.requestId}`, reason) ?? 0;
        } else {
          cancelled = bridge.cancelPrefix?.(`${tabKey}:`, reason) ?? 0;
        }
        return { ok: true, data: { cancelled: cancelled > 0, count: cancelled } };
      }

      case "freshwarden:request-desktop-edit": {
        const draft = sanitizeDraftMetadata(message.draft);
        if (isContentScript) {
          const senderOrigin = extractSenderOrigin(sender);
          if (!senderOrigin) {
            return forbidden("missing or opaque sender origin for desktop edit draft");
          }
          if (draft.origin && draft.origin !== senderOrigin) {
            return forbidden("desktop edit draft origin does not match sender origin");
          }
          if (draft.url) {
            try {
              const parsedUrl = new URL(draft.url);
              if (parsedUrl.origin !== senderOrigin) {
                return forbidden("desktop edit draft url does not match sender origin");
              }
            } catch {
              return forbidden("invalid desktop edit draft url");
            }
          } else {
            draft.url = senderOrigin;
          }
          draft.origin = senderOrigin;
        }
        return bridge.send(requests.requestDesktopEdit(draft));
      }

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

  return { handleMessage, clearTabPendingSave };
}

export function setupContextMenus(ext) {
  const menus = ext?.contextMenus;
  if (!menus || typeof menus.create !== "function") {
    return;
  }
  const ignoreLastError = () => {
    void ext?.runtime?.lastError;
  };
  menus.removeAll?.(() => {
    ignoreLastError();
    menus.create(
      {
        id: "freshwarden-unlock",
        title: "解锁 FreshWarden",
        contexts: ["page", "editable"],
      },
      ignoreLastError,
    );
    menus.create(
      {
        id: "freshwarden-edit-desktop",
        title: "在桌面端编辑",
        contexts: ["page", "editable"],
      },
      ignoreLastError,
    );
  });
}

export function registerContextMenuClickListener(ext, router) {
  const menus = ext?.contextMenus;
  if (!menus?.onClicked || typeof menus.onClicked.addListener !== "function") {
    return;
  }
  menus.onClicked.addListener((info, tab) => {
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
        const parsed = new URL(tab.url);
        origin = isUsableHttpOrigin(parsed.origin) ? parsed.origin : "";
      } catch {
        origin = "";
      }
      if (!origin) return;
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

export function registerContextMenus(ext, router) {
  setupContextMenus(ext);
  registerContextMenuClickListener(ext, router);
}

export function initBackground(ext = globalThis.chrome ?? globalThis.browser) {
  if (!ext?.runtime || typeof ext.runtime.connectNative !== "function") {
    return null;
  }
  const bridge = createNativeBridge({
    connectNative: (name) => ext.runtime.connectNative(name),
    getLastError: () => ext.runtime.lastError ?? null,
  });
  const router = createMessageRouter({
    bridge,
    extensionId: ext.runtime.id,
    ext,
  });

  // Always register context menu clicks at top-level startup so MV3 wakeups stay wired.
  registerContextMenuClickListener(ext, router);

  ext.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (
      typeof message?.type !== "string" ||
      !message.type.startsWith("freshwarden:")
    ) {
      return false;
    }
    if (!sender || (ext.runtime.id !== undefined && sender.id !== ext.runtime.id)) {
      sendResponse(forbidden("untrusted message sender"));
      return false;
    }
    router
      .handleMessage(message, sender)
      .then(sendResponse)
      .catch((err) => {
        sendResponse({
          ok: false,
          error: classifyError({
            code: ERROR_CODES.UNKNOWN_ERROR,
            message: err?.message || "internal background error",
          }),
        });
      });
    return true;
  });

  if (ext.runtime.onInstalled) {
    ext.runtime.onInstalled.addListener((details) => {
      setupContextMenus(ext);
      if (details?.reason === "install") {
        void setDefaultPasswordManager(ext, true);
      }
    });
  }

  ext.tabs?.onRemoved?.addListener?.((tabId) => {
    router.clearTabPendingSave(tabId);
  });

  return { bridge, router };
}

if (
  typeof globalThis !== "undefined" &&
  (globalThis.chrome?.runtime?.connectNative ||
    globalThis.browser?.runtime?.connectNative)
) {
  initBackground();
}
