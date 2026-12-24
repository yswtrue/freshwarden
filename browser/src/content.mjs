/**
 * Isolated-world content script (zero imports for direct MV3 content-script bundling).
 * Provides login autofill, TOTP copy helper, save/update/"在桌面端编辑" prompt bar,
 * and inline non-focus-stealing "解锁 FreshWarden" WebAuthn unlock prompt.
 */

export const WEBAUTHN_CHANNEL = "freshwarden-webauthn";
const UNLOCK_PROMPT_ID = "freshwarden-unlock-prompt";
const SAVE_BAR_ID = "freshwarden-save-update-bar";

function dispatchInputEvents(el) {
  if (!el || typeof el.dispatchEvent !== "function") return;
  for (const type of ["input", "change"]) {
    const evt =
      typeof globalThis.Event === "function"
        ? new globalThis.Event(type, { bubbles: true })
        : { type, bubbles: true };
    el.dispatchEvent(evt);
  }
}

export function findLoginForms(doc) {
  if (!doc || typeof doc.querySelectorAll !== "function") {
    return [];
  }
  const passwordInputs = Array.from(doc.querySelectorAll('input[type="password"]'));
  return passwordInputs.map((passwordInput) => {
    const form =
      typeof passwordInput.closest === "function"
        ? passwordInput.closest("form")
        : null;
    const scope = form ?? doc;
    const usernameInput =
      typeof scope.querySelector === "function"
        ? scope.querySelector(
            'input[autocomplete="username"], input[type="email"], input[name*="user" i], input[name*="email" i], input[type="text"]',
          )
        : null;
    const totpInput =
      typeof scope.querySelector === "function"
        ? scope.querySelector(
            'input[autocomplete="one-time-code"], input[name*="totp" i], input[name*="otp" i], input[name*="code" i]',
          )
        : null;
    return { form, usernameInput, passwordInput, totpInput };
  });
}

export function fillLoginForm(doc, credentials) {
  const forms = findLoginForms(doc);
  if (forms.length === 0) {
    return { filledUsername: false, filledPassword: false };
  }
  const target = forms[0];
  let filledUsername = false;
  let filledPassword = false;

  if (target.usernameInput && typeof credentials?.username === "string") {
    target.usernameInput.value = credentials.username;
    dispatchInputEvents(target.usernameInput);
    filledUsername = true;
  }
  if (target.passwordInput && typeof credentials?.password === "string") {
    target.passwordInput.value = credentials.password;
    dispatchInputEvents(target.passwordInput);
    filledPassword = true;
  }

  return { filledUsername, filledPassword };
}

export async function copyTotpCode(code, clipboard = globalThis.navigator?.clipboard) {
  if (typeof code !== "string" || code.length === 0) {
    return false;
  }
  if (!clipboard || typeof clipboard.writeText !== "function") {
    return false;
  }
  await clipboard.writeText(code);
  return true;
}

/**
 * Builds metadata-only draft payload for `RequestDesktopEdit`.
 * Raw password values are deliberately excluded from extension metadata drafts.
 */
export function buildDesktopEditDraft({
  mode = "save",
  url = "",
  origin = "",
  title = "",
  username = "",
  hasPassword = false,
} = {}) {
  return {
    mode: mode === "update" ? "update" : "save",
    url: String(url),
    origin: String(origin),
    title: String(title),
    username: String(username),
    has_password: Boolean(hasPassword),
  };
}

function mountOverlayContainer(doc, id) {
  const existing = doc.getElementById?.(id);
  if (existing && typeof existing.remove === "function") {
    existing.remove();
  }
  const host = doc.createElement("div");
  host.setAttribute("id", id);
  host.setAttribute("role", "status");
  host.setAttribute("aria-live", "polite");
  host.style.cssText =
    "position:fixed;top:12px;right:12px;z-index:2147483647;font-family:system-ui,-apple-system,sans-serif;";

  let root = host;
  if (typeof host.attachShadow === "function") {
    root = host.attachShadow({ mode: "closed" });
  }
  doc.body?.appendChild(host);
  return { host, root };
}

function makeButton(doc, label, onClick, primary = false) {
  const btn = doc.createElement("button");
  btn.setAttribute("type", "button");
  btn.textContent = label;
  btn.style.cssText = primary
    ? "padding:6px 10px;border:none;border-radius:6px;background:#1d4ed8;color:#fff;font-size:12px;cursor:pointer;"
    : "padding:6px 10px;border:1px solid #cbd5e1;border-radius:6px;background:#fff;color:#0f172a;font-size:12px;cursor:pointer;";
  btn.addEventListener("click", (evt) => {
    evt?.preventDefault?.();
    evt?.stopPropagation?.();
    onClick();
  });
  return btn;
}

function makeCard(doc) {
  const card = doc.createElement("div");
  card.style.cssText =
    "display:flex;align-items:center;gap:8px;padding:10px 12px;background:#f8fafc;color:#0f172a;border:1px solid #cbd5e1;border-radius:10px;box-shadow:0 8px 24px rgba(15,23,42,0.16);font-size:13px;";
  return card;
}

/**
 * Renders an inline, non-focus-stealing unlock prompt when `fw-agent` returns LOCKED.
 * Clicking "解锁 FreshWarden" is the sole trigger for `RequestDesktopUnlock`.
 */
export function renderLockedUnlockPrompt({
  doc,
  reason = "webauthn_locked",
  onUnlock,
  onDismiss,
}) {
  const { host, root } = mountOverlayContainer(doc, UNLOCK_PROMPT_ID);
  const card = makeCard(doc);

  const label = doc.createElement("span");
  label.textContent = "FreshWarden 保险库已锁定，请点击解锁以继续通行密钥操作。";
  card.appendChild(label);

  const unlockBtn = makeButton(
    doc,
    "解锁 FreshWarden",
    () => {
      onUnlock?.(reason);
    },
    true,
  );
  card.appendChild(unlockBtn);

  const dismissBtn = makeButton(doc, "关闭", () => {
    host.remove();
    onDismiss?.();
  });
  card.appendChild(dismissBtn);

  root.appendChild(card);

  return {
    element: host,
    dismiss() {
      host.remove();
    },
  };
}

/**
 * Renders the save / update / "在桌面端编辑" prompt bar using draft metadata only.
 */
export function renderSaveUpdateBar({
  doc,
  draft,
  onDesktopEdit,
  onDismiss,
}) {
  const safeDraft = buildDesktopEditDraft({
    mode: draft?.mode,
    url: draft?.url,
    origin: draft?.origin,
    title: draft?.title,
    username: draft?.username,
    hasPassword: draft?.has_password ?? draft?.hasPassword,
  });

  const { host, root } = mountOverlayContainer(doc, SAVE_BAR_ID);
  const card = makeCard(doc);

  const label = doc.createElement("span");
  label.textContent =
    safeDraft.mode === "update"
      ? `检测到 ${safeDraft.origin || "当前站点"} 登录信息变更：`
      : `是否在 FreshWarden 中保存 ${safeDraft.origin || "当前站点"}？`;
  card.appendChild(label);

  card.appendChild(
    makeButton(
      doc,
      "保存",
      () => {
        onDesktopEdit?.({ ...safeDraft, mode: "save" });
        host.remove();
      },
      safeDraft.mode !== "update",
    ),
  );

  card.appendChild(
    makeButton(
      doc,
      "更新",
      () => {
        onDesktopEdit?.({ ...safeDraft, mode: "update" });
        host.remove();
      },
      safeDraft.mode === "update",
    ),
  );

  card.appendChild(
    makeButton(doc, "在桌面端编辑", () => {
      onDesktopEdit?.(safeDraft);
      host.remove();
    }),
  );

  card.appendChild(
    makeButton(doc, "忽略", () => {
      host.remove();
      onDismiss?.();
    }),
  );

  root.appendChild(card);

  return {
    element: host,
    draft: safeDraft,
    dismiss() {
      host.remove();
    },
  };
}

export function createContentController({
  doc,
  win,
  runtime,
  clipboard,
}) {
  function sendToBackground(msg) {
    return new Promise((resolve) => {
      let settled = false;
      const done = (value) => {
        if (!settled) {
          settled = true;
          resolve(value);
        }
      };
      try {
        const result = runtime.sendMessage(msg, (cbResp) => {
          done(cbResp);
        });
        if (result && typeof result.then === "function") {
          result.then(done, () =>
            done({
              ok: false,
              error: {
                code: "NATIVE_HOST_UNAVAILABLE",
                message: "background unreachable",
              },
            }),
          );
        }
      } catch {
        done({
          ok: false,
          error: {
            code: "NATIVE_HOST_UNAVAILABLE",
            message: "background unreachable",
          },
        });
      }
    });
  }

  function handleWindowMessage(event) {
    if (event.source !== win) return;
    if (
      win.location.origin &&
      win.location.origin !== "null" &&
      event.origin !== win.location.origin
    ) {
      return;
    }
    const data = event.data;
    if (
      !data ||
      data.channel !== WEBAUTHN_CHANNEL ||
      data.direction !== "page-to-content"
    ) {
      return;
    }
    const msgType =
      data.action === "create"
        ? "freshwarden:passkey-create"
        : data.action === "assert"
          ? "freshwarden:passkey-assert"
          : null;
    if (!msgType) return;

    void sendToBackground({ type: msgType, req: data.req }).then((response) => {
      if (response?.error?.code === "LOCKED") {
        // Render non-focus-stealing unlock trigger instead of auto-requesting desktop unlock.
        renderLockedUnlockPrompt({
          doc,
          reason: `passkey_${data.action}:${win.location.origin}`,
          onUnlock: (reason) => {
            void sendToBackground({
              type: "freshwarden:request-desktop-unlock",
              reason,
            });
          },
        });
      }
      const targetOrigin =
        win.location.origin && win.location.origin !== "null"
          ? win.location.origin
          : "*";
      win.postMessage(
        {
          channel: WEBAUTHN_CHANNEL,
          direction: "content-to-page",
          requestId: data.requestId,
          response,
        },
        targetOrigin,
      );
    });
  }

  function handleFormSubmit(event) {
    const form = event?.target;
    if (!form || typeof form.querySelector !== "function") return;
    const passwordInput = form.querySelector('input[type="password"]');
    if (!passwordInput || !passwordInput.value) return;
    const usernameInput = form.querySelector(
      'input[autocomplete="username"], input[type="email"], input[name*="user" i], input[name*="email" i], input[type="text"]',
    );
    const draft = buildDesktopEditDraft({
      mode: "save",
      url: win.location.href,
      origin: win.location.origin,
      title: doc.title || "",
      username: usernameInput?.value || "",
      hasPassword: true,
    });
    renderSaveUpdateBar({
      doc,
      draft,
      onDesktopEdit: (payload) => {
        void sendToBackground({
          type: "freshwarden:request-desktop-edit",
          draft: payload,
        });
      },
    });
  }

  function start() {
    win.addEventListener("message", handleWindowMessage);
    doc.addEventListener?.("submit", handleFormSubmit, true);

    runtime.onMessage?.addListener((message, _sender, sendResponse) => {
      if (message?.type === "freshwarden:fill") {
        const result = fillLoginForm(doc, message.credentials);
        sendResponse?.({ ok: true, data: result });
        return false;
      }
      if (message?.type === "freshwarden:copy-totp") {
        void copyTotpCode(message.code, clipboard).then((copied) => {
          sendResponse?.({ ok: copied });
        });
        return true;
      }
      if (message?.type === "freshwarden:get-page-meta") {
        sendResponse?.({
          ok: true,
          data: {
            url: win.location.href,
            origin: win.location.origin,
            title: doc.title || "",
          },
        });
        return false;
      }
      return false;
    });
  }

  return { start, handleWindowMessage, handleFormSubmit };
}

const activeExt =
  typeof globalThis !== "undefined"
    ? globalThis.chrome ?? globalThis.browser
    : null;

if (
  typeof globalThis.document !== "undefined" &&
  typeof globalThis.window !== "undefined" &&
  activeExt?.runtime?.sendMessage
) {
  const controller = createContentController({
    doc: globalThis.document,
    win: globalThis.window,
    runtime: activeExt.runtime,
    clipboard: globalThis.navigator?.clipboard,
  });
  controller.start();
}
