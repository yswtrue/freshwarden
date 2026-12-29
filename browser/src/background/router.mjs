/**
 * Stateless MV3 extension message router with content-script scope enforcement
 * and ephemeral tab-scoped pending-save tracking.
 */

import { ERROR_CODES, classifyError, requests } from "../protocol.mjs";
import {
  getDefaultPasswordManagerState,
  setDefaultPasswordManager,
} from "./default_pm.mjs";
import {
  extractSenderOrigin,
  extractSenderUrl,
  isExactOrigin,
  isUsableHttpOrigin,
  safeHostFromOrigin,
} from "./origin_utils.mjs";
import {
  sanitizeDraftMetadata,
  sanitizePasskeyPayload,
  sanitizeStringArray,
} from "./passkey_sanitize.mjs";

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

const MAX_UNLOCK_REASON_LEN = 128;
const ALLOWED_CONTENT_UNLOCK_PREFIXES = [
  "passkey_create",
  "passkey_assert",
  "inline_autofill",
  "webauthn_locked",
];

function sanitizeUnlockReason(rawReason, senderOrigin) {
  const cleaned =
    typeof rawReason === "string"
      ? rawReason.replace(/[\r\n\t\x00-\x1f\x7f]/g, " ").trim().slice(0, MAX_UNLOCK_REASON_LEN)
      : "";
  if (!senderOrigin) {
    return cleaned || "browser_user_request";
  }
  const tag = cleaned.split(":", 1)[0].trim();
  const safeTag = ALLOWED_CONTENT_UNLOCK_PREFIXES.includes(tag)
    ? tag
    : "content_script";
  return `${safeTag}:${senderOrigin}`.slice(0, MAX_UNLOCK_REASON_LEN);
}

export function forbidden(message) {
  return {
    ok: false,
    error: classifyError({
      code: ERROR_CODES.FORBIDDEN_SCOPE,
      message,
    }),
  };
}

export function createMessageRouter({
  bridge,
  extensionId,
  ext = globalThis.chrome ?? globalThis.browser,
  pendingSaveTtlMs = 60000,
  unlockCooldownMs = 3000,
  nowFn = () => Date.now(),
  setTimeoutFn = globalThis.setTimeout?.bind(globalThis),
  clearTimeoutFn = globalThis.clearTimeout?.bind(globalThis),
}) {
  if (!bridge || typeof bridge.send !== "function") {
    throw new TypeError("bridge with send() is required");
  }

  // Strictly ephemeral tab-scoped memory; wiped on confirm, dismiss, tab close, or TTL expiry.
  const pendingSaves = new Map();
  const lastUnlockRequestAt = new Map();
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

  function hasValidContentTabId(sender) {
    return sender?.tab?.id !== undefined && sender?.tab?.id !== null;
  }

  function passkeyCancelPrefix(tabKey, originScope) {
    return originScope ? `${tabKey}:${originScope}:` : `${tabKey}:`;
  }

  function safeSendPasskeyCancel(cancelKey, originScope, reason) {
    if (!originScope || !cancelKey) return;
    try {
      if (typeof bridge.notifyPasskeyCancel === "function") {
        bridge.notifyPasskeyCancel(cancelKey, originScope, reason);
        return;
      }
      const res = bridge.send(requests.passkeyCancel(cancelKey, originScope));
      if (res && typeof res.catch === "function") {
        res.catch(() => {});
      }
    } catch {
      // Fire-and-forget: never let cancel notification errors break local cleanup.
    }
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
      if (sender?.tab && sender.frameId !== undefined && sender.frameId !== 0) {
        return forbidden("subframe content scripts are not permitted to invoke vault actions");
      }
      if (sender?.tab && !hasValidContentTabId(sender)) {
        return forbidden("content script message missing tab id");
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
        if (!entry || !targetOrigin || !isExactOrigin(entry.origin, targetOrigin)) {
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
          !isExactOrigin(entry.origin, targetOrigin)
        ) {
          return forbidden("no matching pending save for tab/origin");
        }
        const snapshot = { ...entry };
        clearPendingSave(tabKey);
        const mode =
          message.mode === "update" && snapshot.itemId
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
          let originScope = "";
          if (isContentScript) {
            const senderOrigin = extractSenderOrigin(sender);
            if (!senderOrigin) {
              return forbidden("missing or opaque sender origin for passkey create");
            }
            if (payload.origin && payload.origin !== senderOrigin) {
              return forbidden("passkey create origin does not match sender origin");
            }
            payload.origin = senderOrigin;
            originScope = senderOrigin;
          }
          const cancelPrefix = passkeyCancelPrefix(tabKeyFor(sender), originScope);
          const cancelKey =
            typeof message.requestId === "string" && message.requestId.length > 0
              ? `${cancelPrefix}${message.requestId}`
              : `${cancelPrefix}passkey`;
          const passkeyOrigin =
            originScope || (typeof payload.origin === "string" ? payload.origin : "");
          payload.client_request_id = cancelKey;
          // Returns LOCKED / UV_REQUIRED / USER_CANCELLED verbatim without auto-unlock or retry.
          return await bridge.send(requests.passkeyCreate(payload), {
            cancelKey,
            origin: passkeyOrigin,
            clientRequestId: cancelKey,
          });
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
          let originScope = "";
          if (isContentScript) {
            const senderOrigin = extractSenderOrigin(sender);
            if (!senderOrigin) {
              return forbidden("missing or opaque sender origin for passkey assert");
            }
            if (payload.origin && payload.origin !== senderOrigin) {
              return forbidden("passkey assert origin does not match sender origin");
            }
            payload.origin = senderOrigin;
            originScope = senderOrigin;
          }
          const cancelPrefix = passkeyCancelPrefix(tabKeyFor(sender), originScope);
          const cancelKey =
            typeof message.requestId === "string" && message.requestId.length > 0
              ? `${cancelPrefix}${message.requestId}`
              : `${cancelPrefix}passkey`;
          const passkeyOrigin =
            originScope || (typeof payload.origin === "string" ? payload.origin : "");
          payload.client_request_id = cancelKey;
          // Returns LOCKED / UV_REQUIRED / USER_CANCELLED verbatim without auto-unlock or retry.
          return await bridge.send(requests.passkeyAssert(payload), {
            cancelKey,
            origin: passkeyOrigin,
            clientRequestId: cancelKey,
          });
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
        let originScope = "";
        if (isContentScript) {
          const senderOrigin = extractSenderOrigin(sender);
          if (!senderOrigin) {
            return forbidden("missing or opaque sender origin for passkey cancel");
          }
          if (
            typeof message.origin === "string" &&
            message.origin.length > 0 &&
            message.origin !== senderOrigin
          ) {
            return forbidden("passkey cancel origin does not match sender origin");
          }
          originScope = senderOrigin;
        } else if (typeof message.origin === "string" && message.origin.trim().length > 0) {
          originScope = message.origin.trim();
        }
        const tabKey = tabKeyFor(sender);
        const cancelPrefix = passkeyCancelPrefix(tabKey, originScope);
        const reason =
          typeof message.reason === "string" && message.reason.length > 0
            ? message.reason
            : "passkey request cancelled";
        let cancelled = 0;
        if (typeof message.requestId === "string" && message.requestId.length > 0) {
          const cancelKey = `${cancelPrefix}${message.requestId}`;
          cancelled = bridge.cancel?.(cancelKey, reason) ?? 0;
          if (cancelled === 0 && originScope) {
            safeSendPasskeyCancel(cancelKey, originScope, reason);
          }
        } else {
          cancelled = bridge.cancelPrefix?.(cancelPrefix, reason) ?? 0;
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

      case "freshwarden:request-desktop-unlock": {
        let senderOrigin = "";
        if (isContentScript) {
          senderOrigin = extractSenderOrigin(sender) || "";
          if (!senderOrigin) {
            return forbidden("missing or opaque sender origin for desktop unlock request");
          }
          if (unlockCooldownMs > 0) {
            const now = nowFn();
            if (lastUnlockRequestAt.size >= 64) {
              for (const [originKey, ts] of lastUnlockRequestAt) {
                if (now - ts >= unlockCooldownMs) {
                  lastUnlockRequestAt.delete(originKey);
                }
              }
            }
            const prev = lastUnlockRequestAt.get(senderOrigin) ?? 0;
            if (prev > 0 && now - prev < unlockCooldownMs) {
              return {
                ok: false,
                error: classifyError({
                  code: ERROR_CODES.RATE_LIMITED,
                  message: "unlock request rate limited; please wait before retrying",
                }),
              };
            }
            lastUnlockRequestAt.set(senderOrigin, now);
          }
        }
        const safeReason = sanitizeUnlockReason(message.reason, senderOrigin);
        return bridge.send(
          requests.requestDesktopUnlock(safeReason),
        );
      }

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
