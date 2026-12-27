/**
 * Stateless MV3 background entrypoint (Chrome/Edge service worker & Firefox background script).
 * Holds only ephemeral in-flight Native Messaging request callbacks in memory.
 */

import { ERROR_CODES, classifyError } from "./protocol.mjs";
import {
  registerContextMenuClickListener,
  registerContextMenus,
  setupContextMenus,
} from "./background/context_menus.mjs";
import {
  getDefaultPasswordManagerState,
  setDefaultPasswordManager,
} from "./background/default_pm.mjs";
import { createNativeBridge } from "./background/native_bridge.mjs";
import { isSameSiteOrigin } from "./background/origin_utils.mjs";
import { sanitizePasskeyPayload } from "./background/passkey_sanitize.mjs";
import { createMessageRouter, forbidden } from "./background/router.mjs";

export {
  createMessageRouter,
  createNativeBridge,
  getDefaultPasswordManagerState,
  isSameSiteOrigin,
  registerContextMenuClickListener,
  registerContextMenus,
  sanitizePasskeyPayload,
  setDefaultPasswordManager,
  setupContextMenus,
};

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
