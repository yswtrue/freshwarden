/**
 * Context menu registration and click handlers for MV3 background startup.
 */

import { isUsableHttpOrigin } from "./origin_utils.mjs";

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
