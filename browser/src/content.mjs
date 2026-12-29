/**
 * Isolated-world content script (zero imports for direct MV3 content-script bundling).
 * Provides login autofill, TOTP copy helper, save/update/"在桌面端编辑" prompt bar,
 * and inline non-focus-stealing "解锁 FreshWarden" WebAuthn unlock prompt.
 */

export const WEBAUTHN_CHANNEL = "freshwarden-webauthn";
const WEBAUTHN_BRIDGE_GLOBAL = "__freshwardenWebAuthnBridge";
const UNLOCK_PROMPT_ID = "freshwarden-unlock-prompt";
const PASSKEY_OVERLAY_ID = "freshwarden-passkey-overlay";
const SAVE_BAR_ID = "freshwarden-save-update-bar";
const INLINE_AUTOFILL_ID = "freshwarden-inline-autofill";
const TOTP_SELECTOR = [
  'input[autocomplete="one-time-code"]',
  'input[name*="totp" i]',
  'input[id*="totp" i]',
  'input[name*="otp" i]',
  'input[id*="otp" i]',
  'input[name*="2fa" i]',
  'input[id*="2fa" i]',
  'input[name*="mfa" i]',
  'input[id*="mfa" i]',
  'input[name*="auth_code" i]',
  'input[name*="authcode" i]',
  'input[name*="verify_code" i]',
  'input[name*="verification_code" i]',
  'input[name*="security_code" i]',
].join(", ");
const NON_TOTP_CODE_HINT_REGEX =
  /country|postal|zip|promo|coupon|discount|referral|voucher|gift|area|invite/i;
const TOTP_HINT_REGEX =
  /one-time-code|totp|\botp\b|2fa|mfa|auth_?code|verif(?:y|ication)_?code|security_?code/i;
const USERNAME_HINT_REGEX = /user|login|email|account|identifier|phone/i;
const PASSWORD_HINT_REGEX = /passw(?:or)?d|pwd/i;
const SEARCH_HINT_REGEX = /search|query|filter/i;
const NON_FILLABLE_INPUT_TYPES = new Set([
  "hidden",
  "checkbox",
  "radio",
  "submit",
  "button",
  "reset",
  "image",
  "file",
  "range",
  "color",
]);
const USERNAME_INPUT_TYPES = new Set(["", "text", "email", "tel"]);
const TOTP_INPUT_TYPES = new Set(["", "text", "tel", "number"]);
const USERNAME_SELECTORS = [
  'input[autocomplete="username"]',
  'input[type="email"]',
  'input[name*="user" i]',
  'input[name*="email" i]',
  'input[type="text"]',
];

let isAutofilling = false;
const syntheticFillEvents = new WeakSet();
const seenPasswordInputs = new WeakSet();
const autofillTargetCache = new WeakMap();

function invalidateAutofillTargetCache(el) {
  if (el && (typeof el === "object" || typeof el === "function")) {
    autofillTargetCache.delete(el);
  }
}

function isAutofillTargetInputCached(el) {
  if (!el || (typeof el !== "object" && typeof el !== "function")) {
    return false;
  }
  const type = getInputType(el);
  if (type === "password") {
    seenPasswordInputs.add(el);
  }
  const cached = autofillTargetCache.get(el);
  if (cached !== undefined && cached.type === type) {
    return cached.result;
  }
  const result = isAutofillTargetInput(el);
  autofillTargetCache.set(el, { type, result });
  return result;
}

function isNodeConnected(node) {
  if (!node) return false;
  if (typeof node.isConnected === "boolean") {
    return node.isConnected;
  }
  return Boolean(node.parentNode) && !node.removed;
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

function getInputType(el) {
  if (!el) return "";
  const propType = typeof el.type === "string" && el.type.length > 0 ? el.type : "";
  const attrType =
    typeof el.getAttribute === "function" ? el.getAttribute("type") || "" : "";
  return (propType || attrType || "text").toLowerCase();
}

function isUsableInput(el) {
  if (!el) return false;
  if (el.disabled || el.readOnly || el.hidden === true || el.inert === true) return false;
  if (el.style?.display === "none" || el.style?.visibility === "hidden") {
    return false;
  }
  if (typeof el.getAttribute === "function") {
    if (
      el.getAttribute("disabled") !== null ||
      el.getAttribute("readonly") !== null ||
      el.getAttribute("hidden") !== null ||
      el.getAttribute("inert") !== null ||
      el.getAttribute("aria-hidden") === "true"
    ) {
      return false;
    }
  }
  if (
    typeof globalThis.getComputedStyle === "function" &&
    el.nodeType === 1
  ) {
    try {
      const computed = globalThis.getComputedStyle(el);
      if (
        computed &&
        (computed.display === "none" ||
          computed.visibility === "hidden" ||
          computed.visibility === "collapse" ||
          computed.opacity === "0")
      ) {
        return false;
      }
    } catch {
      // Ignore detached/cross-realm elements where getComputedStyle is unavailable.
    }
  }
  const type = getInputType(el);
  if (NON_FILLABLE_INPUT_TYPES.has(type)) return false;
  return true;
}

function isUsablePasswordInput(el) {
  return isUsableInput(el) && getInputType(el) === "password";
}

function isUsableTotpInput(el) {
  if (!isUsableInput(el)) return false;
  const type = getInputType(el);
  if (!TOTP_INPUT_TYPES.has(type)) return false;
  const ac = readInputAttr(el, "autocomplete").toLowerCase();
  if (ac.includes("one-time-code")) return true;
  const nameId = `${readInputAttr(el, "name")} ${readInputAttr(el, "id")}`;
  if (NON_TOTP_CODE_HINT_REGEX.test(nameId)) return false;
  return true;
}

function isUsableUsernameInput(el) {
  if (!isUsableInput(el)) return false;
  if (seenPasswordInputs.has(el)) return false;
  const type = getInputType(el);
  if (!USERNAME_INPUT_TYPES.has(type)) return false;
  const ac = readInputAttr(el, "autocomplete").toLowerCase();
  if (ac.includes("one-time-code")) return false;
  if (ac.includes("current-password") || ac.includes("new-password")) return false;
  const nameId = `${readInputAttr(el, "name")} ${readInputAttr(el, "id")}`;
  if (TOTP_HINT_REGEX.test(nameId) && !ac.includes("username")) {
    return false;
  }
  if (PASSWORD_HINT_REGEX.test(nameId) && !ac.includes("username")) {
    return false;
  }
  const searchHintText = `${nameId} ${readInputAttr(el, "placeholder")} ${readInputAttr(el, "aria-label")}`;
  if (SEARCH_HINT_REGEX.test(searchHintText) && !ac.includes("username")) {
    return false;
  }
  return true;
}

export function findTotpInput(scope) {
  if (!scope) return null;
  if (typeof scope.querySelectorAll === "function") {
    const candidates = Array.from(scope.querySelectorAll(TOTP_SELECTOR));
    const usable = candidates.find(isUsableTotpInput);
    if (usable) return usable;
  }
  if (typeof scope.querySelector === "function") {
    const candidate = scope.querySelector(TOTP_SELECTOR);
    if (isUsableTotpInput(candidate)) return candidate;
  }
  return null;
}

export function findUsernameInput(scope) {
  if (!scope) return null;
  for (const selector of USERNAME_SELECTORS) {
    if (typeof scope.querySelectorAll === "function") {
      const candidates = Array.from(scope.querySelectorAll(selector));
      const usable = candidates.find(isUsableUsernameInput);
      if (usable) return usable;
    } else if (typeof scope.querySelector === "function") {
      const candidate = scope.querySelector(selector);
      if (isUsableUsernameInput(candidate)) return candidate;
    }
  }
  return null;
}

function detectFormEditMode(form, passwordInputs) {
  if (passwordInputs.length >= 2) {
    return "update";
  }
  let hasNewPassword = false;
  let hasCurrentPassword = false;
  for (const input of passwordInputs) {
    const ac = (
      (typeof input.autocomplete === "string" ? input.autocomplete : "") ||
      (typeof input.getAttribute === "function" ? input.getAttribute("autocomplete") || "" : "")
    )
      .toLowerCase()
      .split(/\s+/);
    if (ac.includes("new-password")) hasNewPassword = true;
    if (ac.includes("current-password")) hasCurrentPassword = true;
  }
  if (hasNewPassword && hasCurrentPassword) {
    return "update";
  }
  if (hasNewPassword && form?.dataset?.fwMode === "update") {
    return "update";
  }
  return "save";
}

function readInputAttr(el, name) {
  if (!el) return "";
  if (typeof el.getAttribute === "function") {
    const val = el.getAttribute(name);
    if (typeof val === "string") return val;
  }
  const prop = el[name];
  return typeof prop === "string" ? prop : "";
}

function dispatchInputEvents(el) {
  if (!el || typeof el.dispatchEvent !== "function") return;
  for (const type of ["input", "change"]) {
    const evt =
      typeof globalThis.Event === "function"
        ? new globalThis.Event(type, { bubbles: true, composed: true })
        : { type, bubbles: true, composed: true };
    if (evt && typeof evt === "object") {
      syntheticFillEvents.add(evt);
    }
    el.dispatchEvent(evt);
  }
}

function setInputValue(el, value) {
  if (!el) return;
  const str = String(value);
  let assigned = false;
  try {
    const proto = globalThis.HTMLInputElement?.prototype;
    const desc = proto ? Object.getOwnPropertyDescriptor(proto, "value") : null;
    if (desc?.set && proto && el instanceof globalThis.HTMLInputElement) {
      desc.set.call(el, str);
      assigned = true;
    }
  } catch {
    assigned = false;
  }
  if (!assigned) {
    el.value = str;
  }
  dispatchInputEvents(el);
}

export function isAutofillTargetInput(el) {
  if (!isUsableInput(el)) return false;
  const tag = typeof el.tagName === "string" ? el.tagName.toUpperCase() : "";
  if (tag !== "INPUT") return false;
  const type = getInputType(el);
  if (
    type === "hidden" ||
    type === "search" ||
    type === "checkbox" ||
    type === "radio" ||
    type === "submit" ||
    type === "button" ||
    type === "file" ||
    type === "reset" ||
    type === "range" ||
    type === "color"
  ) {
    return false;
  }
  if (type === "password") {
    seenPasswordInputs.add(el);
    return true;
  }

  const ac = readInputAttr(el, "autocomplete").toLowerCase();
  const nameId = `${readInputAttr(el, "name")} ${readInputAttr(el, "id")}`;
  if (
    ac.includes("current-password") ||
    ac.includes("new-password") ||
    (PASSWORD_HINT_REGEX.test(nameId) && !ac.includes("username"))
  ) {
    return false;
  }
  if (SEARCH_HINT_REGEX.test(nameId) && !ac.includes("username")) {
    return false;
  }
  if (ac.includes("username") || type === "email") {
    return true;
  }
  if (type === "" || type === "text" || type === "tel") {
    const hintText = `${nameId} ${readInputAttr(el, "placeholder")} ${ac}`;
    if (USERNAME_HINT_REGEX.test(hintText)) {
      return true;
    }
    const form = typeof el.closest === "function" ? el.closest("form") : null;
    if (form && typeof form.querySelector === "function" && form.querySelector('input[type="password"]')) {
      return findUsernameInput(form) === el;
    }
  }
  return false;
}

export function findLoginForms(doc) {
  if (!doc || typeof doc.querySelectorAll !== "function") {
    return [];
  }
  const passwordInputs = Array.from(doc.querySelectorAll('input[type="password"]')).filter(
    isUsablePasswordInput,
  );
  return passwordInputs.map((passwordInput) => {
    const form =
      typeof passwordInput.closest === "function"
        ? passwordInput.closest("form")
        : null;
    const scope = form ?? doc;
    const usernameInput = findUsernameInput(scope);
    const totpInput = findTotpInput(scope);
    return { form, usernameInput, passwordInput, totpInput };
  });
}

function isLikelyTotpElement(el) {
  if (!isUsableTotpInput(el)) return false;
  const ac = readInputAttr(el, "autocomplete").toLowerCase();
  if (ac.includes("one-time-code")) return true;
  const nameId = `${readInputAttr(el, "name")} ${readInputAttr(el, "id")}`;
  return TOTP_HINT_REGEX.test(nameId);
}

function isFormActionAllowed(form, expectedOrigin) {
  if (!form || !isUsableHttpOrigin(expectedOrigin)) {
    return true;
  }
  const rawAction =
    typeof form.getAttribute === "function"
      ? form.getAttribute("action")
      : typeof form.action === "string"
        ? form.action
        : "";
  if (typeof rawAction !== "string") {
    return true;
  }
  const trimmed = rawAction.trim();
  if (!trimmed || trimmed.startsWith("#")) {
    return true;
  }
  const lower = trimmed.toLowerCase();
  if (
    lower.startsWith("javascript:") ||
    lower.startsWith("data:") ||
    lower.startsWith("vbscript:")
  ) {
    return false;
  }
  try {
    const resolved = new URL(trimmed, expectedOrigin);
    return (
      (resolved.protocol === "https:" || resolved.protocol === "http:") &&
      resolved.origin === expectedOrigin
    );
  } catch {
    return false;
  }
}

export function fillLoginForm(doc, credentials, preferredInput = null, expectedOrigin = null) {
  const forms = findLoginForms(doc);
  let target = forms[0] ?? null;

  if (preferredInput) {
    const preferredForm =
      typeof preferredInput.closest === "function"
        ? preferredInput.closest("form")
        : null;
    const matched = forms.find(
      (entry) =>
        entry.usernameInput === preferredInput ||
        entry.passwordInput === preferredInput ||
        entry.totpInput === preferredInput ||
        (preferredForm !== null && entry.form === preferredForm),
    );
    if (matched) {
      target = matched;
    } else {
      const scope = preferredForm ?? doc;
      const totpInput = isLikelyTotpElement(preferredInput)
        ? preferredInput
        : findTotpInput(scope);
      const isPassword = isUsablePasswordInput(preferredInput);
      const isTotp = totpInput === preferredInput;
      target = {
        form: preferredForm,
        usernameInput: isPassword
          ? findUsernameInput(scope)
          : isTotp
            ? null
            : isUsableUsernameInput(preferredInput)
              ? preferredInput
              : findUsernameInput(scope),
        passwordInput: isPassword ? preferredInput : null,
        totpInput,
      };
    }
  } else if (!target) {
    // Support two-step username-only pages and standalone 2FA/TOTP pages.
    const fallbackTotp = findTotpInput(doc);
    let fallbackUsername = findUsernameInput(doc);
    if (fallbackTotp && fallbackUsername === fallbackTotp) {
      fallbackUsername = null;
    }
    if (fallbackUsername || fallbackTotp) {
      target = {
        form: null,
        usernameInput: fallbackUsername,
        passwordInput: null,
        totpInput: fallbackTotp,
      };
    }
  }

  if (!target) {
    return { filledUsername: false, filledPassword: false, filledTotp: false };
  }

  if (!isFormActionAllowed(target.form, expectedOrigin)) {
    return {
      filledUsername: false,
      filledPassword: false,
      filledTotp: false,
      blockedCrossOriginAction: true,
    };
  }

  let filledUsername = false;
  let filledPassword = false;
  let filledTotp = false;

  const prevAutofilling = isAutofilling;
  isAutofilling = true;
  try {
    if (
      target.usernameInput &&
      typeof credentials?.username === "string" &&
      credentials.username.length > 0
    ) {
      setInputValue(target.usernameInput, credentials.username);
      filledUsername = true;
    }
    if (
      target.passwordInput &&
      typeof credentials?.password === "string" &&
      credentials.password.length > 0
    ) {
      setInputValue(target.passwordInput, credentials.password);
      filledPassword = true;
    }
    if (
      target.totpInput &&
      typeof credentials?.totpCode === "string" &&
      credentials.totpCode.length > 0
    ) {
      setInputValue(target.totpInput, credentials.totpCode);
      filledTotp = true;
    }
  } finally {
    isAutofilling = prevAutofilling;
  }

  return { filledUsername, filledPassword, filledTotp };
}

export async function copyTotpCode(code, clipboard = globalThis.navigator?.clipboard) {
  if (typeof code !== "string" || code.length === 0) {
    return false;
  }
  if (!clipboard || typeof clipboard.writeText !== "function") {
    return false;
  }
  try {
    await clipboard.writeText(code);
    return true;
  } catch {
    return false;
  }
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
  const container = doc.body ?? doc.documentElement;
  container?.appendChild?.(host);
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
      if (unlockBtn.disabled) return;
      unlockBtn.disabled = true;
      unlockBtn.setAttribute?.("disabled", "");
      unlockBtn.textContent = "正在请求解锁…";
      Promise.resolve()
        .then(() => onUnlock?.(reason))
        .then(
          (resp) => {
            if (resp && resp.ok === false) {
              unlockBtn.disabled = false;
              unlockBtn.removeAttribute?.("disabled");
              unlockBtn.textContent = "解锁 FreshWarden";
              label.textContent =
                resp.error?.message || "解锁请求失败，请检查 FreshWarden 桌面端。";
              return;
            }
            label.textContent = "已向 FreshWarden 桌面端发送解锁请求。";
          },
          (err) => {
            unlockBtn.disabled = false;
            unlockBtn.removeAttribute?.("disabled");
            unlockBtn.textContent = "解锁 FreshWarden";
            label.textContent =
              err?.message || "解锁请求失败，请检查 FreshWarden 桌面端。";
          },
        );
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
  onConfirm,
  onDismiss,
}) {
  const safeDraft = buildDesktopEditDraft({
    mode: draft?.mode ?? draft?.action,
    url: draft?.url,
    origin: draft?.origin,
    title: draft?.title,
    username: draft?.username,
    hasPassword: draft?.has_password ?? draft?.hasPassword,
  });
  const displayItemName =
    typeof draft?.itemName === "string" && draft.itemName.length > 0
      ? draft.itemName
      : typeof draft?.item_name === "string" && draft.item_name.length > 0
        ? draft.item_name
        : "";
  const userSuffix = safeDraft.username ? `（${safeDraft.username}）` : "";

  const { host, root } = mountOverlayContainer(doc, SAVE_BAR_ID);
  const card = makeCard(doc);

  const label = doc.createElement("span");
  label.textContent =
    safeDraft.mode === "update"
      ? `检测到 ${displayItemName || safeDraft.origin || "当前站点"} 登录信息变更${userSuffix}：`
      : `是否在 FreshWarden 中保存 ${safeDraft.origin || "当前站点"}${userSuffix}？`;
  card.appendChild(label);

  const triggerAction = (mode) => {
    if (typeof onConfirm === "function") {
      onConfirm(mode);
    } else {
      onDesktopEdit?.({ ...safeDraft, mode });
    }
    host.remove();
  };

  card.appendChild(
    makeButton(doc, "保存", () => triggerAction("save"), safeDraft.mode !== "update"),
  );

  card.appendChild(
    makeButton(doc, "更新", () => triggerAction("update"), safeDraft.mode === "update"),
  );

  card.appendChild(
    makeButton(doc, "在桌面端编辑", () => triggerAction(safeDraft.mode)),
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

const INLINE_AUTOFILL_CSS = `
:host { all: initial; }
.fw-inline-root {
  position: fixed;
  inset: 0;
  pointer-events: none;
  z-index: 2147483646;
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  color: #0f172a;
}
.fw-badge-btn {
  position: fixed;
  width: 22px;
  height: 22px;
  padding: 0;
  margin: 0;
  border: none;
  border-radius: 6px;
  background: rgba(23, 93, 220, 0.12);
  color: #175ddc;
  display: flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  pointer-events: auto;
  transition: background 120ms ease, transform 120ms ease;
}
.fw-badge-btn:hover {
  background: rgba(23, 93, 220, 0.22);
  transform: scale(1.06);
}
.fw-popover {
  position: fixed;
  box-sizing: border-box;
  border-radius: 12px;
  background: #ffffff;
  color: #0f172a;
  border: 1px solid #e2e8f0;
  box-shadow: 0 12px 32px rgba(15, 23, 42, 0.18), 0 2px 6px rgba(15, 23, 42, 0.08);
  pointer-events: auto;
  overflow: hidden;
  font-size: 13px;
  line-height: 1.35;
}
.fw-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 10px;
  background: #f8fafc;
  border-bottom: 1px solid #e2e8f0;
}
.fw-header-title {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  font-weight: 600;
  color: #334155;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.fw-close-btn {
  border: none;
  background: transparent;
  color: #64748b;
  font-size: 16px;
  line-height: 1;
  padding: 2px 5px;
  border-radius: 4px;
  cursor: pointer;
}
.fw-close-btn:hover {
  background: #e2e8f0;
  color: #0f172a;
}
.fw-filter-wrap {
  padding: 6px 8px;
  border-bottom: 1px solid #e2e8f0;
}
.fw-filter-input {
  width: 100%;
  box-sizing: border-box;
  padding: 5px 8px;
  border: 1px solid #cbd5e1;
  border-radius: 6px;
  background: #ffffff;
  color: #0f172a;
  font-size: 12px;
  outline: none;
}
.fw-filter-input:focus {
  border-color: #175ddc;
}
.fw-list {
  list-style: none;
  margin: 0;
  padding: 4px;
  max-height: 240px;
  overflow-y: auto;
}
.fw-item-btn {
  width: 100%;
  box-sizing: border-box;
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 7px 8px;
  border: none;
  border-radius: 8px;
  background: transparent;
  color: inherit;
  text-align: left;
  cursor: pointer;
}
.fw-item-btn:hover,
.fw-item-btn[data-active="true"] {
  background: #eff6ff;
}
.fw-avatar {
  width: 28px;
  height: 28px;
  border-radius: 8px;
  flex-shrink: 0;
  background: #175ddc;
  color: #ffffff;
  font-size: 13px;
  font-weight: 700;
  display: flex;
  align-items: center;
  justify-content: center;
  text-transform: uppercase;
}
.fw-meta {
  min-width: 0;
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 1px;
}
.fw-name-row {
  display: flex;
  align-items: center;
  gap: 6px;
}
.fw-name {
  font-weight: 600;
  font-size: 13px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.fw-totp-pill {
  font-size: 10px;
  font-weight: 700;
  padding: 1px 5px;
  border-radius: 4px;
  background: rgba(23, 93, 220, 0.14);
  color: #1d4ed8;
  flex-shrink: 0;
}
.fw-user {
  font-size: 12px;
  color: #64748b;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.fw-state {
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
  font-size: 12px;
  color: #475569;
}
.fw-action-btn {
  align-self: flex-start;
  border: none;
  border-radius: 7px;
  padding: 6px 12px;
  background: #175ddc;
  color: #ffffff;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}
.fw-action-btn:hover {
  background: #1d4ed8;
}
.fw-action-btn:disabled {
  opacity: 0.6;
  cursor: default;
}
@media (prefers-color-scheme: dark) {
  .fw-badge-btn {
    background: rgba(96, 165, 250, 0.18);
    color: #93c5fd;
  }
  .fw-badge-btn:hover {
    background: rgba(96, 165, 250, 0.30);
  }
  .fw-popover {
    background: #181c23;
    color: #f1f5f9;
    border-color: #334155;
    box-shadow: 0 14px 36px rgba(0, 0, 0, 0.55);
  }
  .fw-header {
    background: #11141a;
    border-bottom-color: #293241;
  }
  .fw-header-title {
    color: #cbd5e1;
  }
  .fw-close-btn {
    color: #94a3b8;
  }
  .fw-close-btn:hover {
    background: #293241;
    color: #f8fafc;
  }
  .fw-filter-wrap {
    border-bottom-color: #293241;
  }
  .fw-filter-input {
    background: #11141a;
    color: #f1f5f9;
    border-color: #334155;
  }
  .fw-item-btn:hover,
  .fw-item-btn[data-active="true"] {
    background: rgba(59, 130, 246, 0.2);
  }
  .fw-totp-pill {
    background: rgba(96, 165, 250, 0.22);
    color: #93c5fd;
  }
  .fw-user {
    color: #94a3b8;
  }
  .fw-state {
    color: #cbd5e1;
  }
}
`;

function createShieldIcon(doc, size = 14) {
  if (typeof doc.createElementNS === "function") {
    const ns = "http://www.w3.org/2000/svg";
    const svg = doc.createElementNS(ns, "svg");
    svg.setAttribute("width", String(size));
    svg.setAttribute("height", String(size));
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("aria-hidden", "true");
    const path = doc.createElementNS(ns, "path");
    path.setAttribute(
      "d",
      "M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3zm0 4.2l5 1.88v3.01c0 3.63-2.2 7.02-5 8.1-2.8-1.08-5-4.47-5-8.1V8.08l5-1.88z",
    );
    path.setAttribute("fill", "currentColor");
    svg.appendChild(path);
    return svg;
  }
  const fallback = doc.createElement("span");
  fallback.textContent = "FW";
  fallback.setAttribute("aria-hidden", "true");
  return fallback;
}

function safeHostname(origin) {
  try {
    return new URL(origin).host;
  } catch {
    return origin || "当前站点";
  }
}

function itemAvatarChar(name, username) {
  const src = (name || username || "?").trim();
  return src.length > 0 ? src[0].toUpperCase() : "?";
}

function appendChildSafe(parent, child) {
  if (parent && child && typeof parent.appendChild === "function") {
    parent.appendChild(child);
  }
}

function clearChildren(el) {
  if (!el) return;
  if (typeof el.replaceChildren === "function") {
    el.replaceChildren();
    return;
  }
  if (Array.isArray(el.children)) {
    for (const child of el.children) {
      if (child) child.parentNode = null;
    }
    el.children.length = 0;
  }
}

function setClassName(el, cls) {
  if (!el) return;
  el.className = cls;
  if (typeof el.setAttribute === "function") {
    el.setAttribute("class", cls);
  }
}

/**
 * Creates a closed Shadow DOM 1Password-style inline autofill trigger badge & account picker.
 */
export function createInlineAutofillController({
  doc,
  win,
  sendToBackground,
}) {
  let host = null;
  let root = null;
  let overlayRoot = null;
  let badgeBtn = null;
  let popover = null;

  let activeInput = null;
  let activeInputTrackConnected = false;
  let viewportListenersAttached = false;
  let positionRafId = null;
  let popoverOpen = false;
  let loading = false;
  let lastState = { unlocked: true, origin: "", items: [], error: null };
  let filterText = "";
  let activeIndex = -1;
  let fetchToken = 0;
  let renderedOptionButtons = [];

  function cancelScheduledPositionUpdate() {
    if (positionRafId !== null) {
      win.cancelAnimationFrame?.(positionRafId);
      positionRafId = null;
    }
  }

  function scheduleUpdatePositions() {
    if (!activeInput) return;
    if (typeof win.requestAnimationFrame === "function") {
      if (positionRafId !== null) return;
      positionRafId = win.requestAnimationFrame(() => {
        positionRafId = null;
        updatePositions();
      });
      return;
    }
    updatePositions();
  }

  function attachViewportListeners() {
    if (viewportListenersAttached) return;
    viewportListenersAttached = true;
    win.addEventListener?.("scroll", scheduleUpdatePositions, { capture: true, passive: true });
    win.addEventListener?.("resize", scheduleUpdatePositions, { passive: true });
  }

  function detachViewportListeners() {
    cancelScheduledPositionUpdate();
    if (!viewportListenersAttached) return;
    viewportListenersAttached = false;
    win.removeEventListener?.("scroll", scheduleUpdatePositions, { capture: true });
    win.removeEventListener?.("resize", scheduleUpdatePositions);
  }

  function ensureMounted() {
    if (host && overlayRoot && isNodeConnected(host)) return;
    const existing = doc.getElementById?.(INLINE_AUTOFILL_ID);
    if (existing && typeof existing.remove === "function") {
      existing.remove();
    }
    host = doc.createElement("div");
    host.setAttribute("id", INLINE_AUTOFILL_ID);
    host.style.cssText =
      "position:fixed;inset:0;width:0;height:0;overflow:visible;pointer-events:none;z-index:2147483646;";
    root = typeof host.attachShadow === "function" ? host.attachShadow({ mode: "closed" }) : host;

    const style = doc.createElement("style");
    style.textContent = INLINE_AUTOFILL_CSS;
    appendChildSafe(root, style);

    overlayRoot = doc.createElement("div");
    setClassName(overlayRoot, "fw-inline-root");
    appendChildSafe(root, overlayRoot);

    badgeBtn = doc.createElement("button");
    badgeBtn.setAttribute("type", "button");
    badgeBtn.setAttribute("title", "FreshWarden 自动填充");
    badgeBtn.setAttribute("aria-label", "FreshWarden 自动填充");
    setClassName(badgeBtn, "fw-badge-btn");
    appendChildSafe(badgeBtn, createShieldIcon(doc, 14));
    badgeBtn.addEventListener("mousedown", (evt) => {
      evt?.preventDefault?.();
    });
    badgeBtn.addEventListener("click", (evt) => {
      evt?.preventDefault?.();
      evt?.stopPropagation?.();
      if (!activeInput) return;
      if (popoverOpen) {
        closePopover();
      } else {
        void openForInput(activeInput, { forceRefresh: true });
      }
    });
    badgeBtn.style.display = "none";
    appendChildSafe(overlayRoot, badgeBtn);

    popover = doc.createElement("div");
    setClassName(popover, "fw-popover");
    popover.setAttribute("role", "listbox");
    popover.setAttribute("aria-label", "FreshWarden 匹配账户");
    popover.addEventListener("mousedown", (evt) => {
      if (evt?.target?.tagName?.toUpperCase?.() !== "INPUT") {
        evt?.preventDefault?.();
      }
    });
    popover.style.display = "none";
    appendChildSafe(overlayRoot, popover);

    appendChildSafe(doc.body ?? doc.documentElement, host);
  }

  function filteredItems() {
    const items = Array.isArray(lastState.items) ? lastState.items : [];
    const q = filterText.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (item) =>
        item.name.toLowerCase().includes(q) ||
        item.username.toLowerCase().includes(q),
    );
  }

  function updatePositions() {
    if (!activeInput || !badgeBtn || !popover) return;
    if (
      (activeInputTrackConnected && !isNodeConnected(activeInput)) ||
      activeInput.isConnected === false ||
      activeInput.removed === true
    ) {
      hideAll();
      return;
    }
    const rect =
      typeof activeInput.getBoundingClientRect === "function"
        ? activeInput.getBoundingClientRect()
        : { top: 40, left: 40, right: 320, bottom: 76, width: 280, height: 36 };
    const vw = typeof win.innerWidth === "number" && win.innerWidth > 0 ? win.innerWidth : 1280;
    const vh = typeof win.innerHeight === "number" && win.innerHeight > 0 ? win.innerHeight : 720;

    if (
      rect.width <= 0 ||
      rect.height <= 0 ||
      rect.bottom < 0 ||
      rect.top > vh ||
      rect.right < 0 ||
      rect.left > vw
    ) {
      badgeBtn.style.display = "none";
      popover.style.display = "none";
      return;
    }

    const badgeSize = 22;
    const badgeTop = Math.round(rect.top + (rect.height - badgeSize) / 2);
    const badgeLeft = Math.round(rect.right - badgeSize - 8);
    badgeBtn.style.display = "flex";
    badgeBtn.style.top = `${badgeTop}px`;
    badgeBtn.style.left = `${Math.max(4, badgeLeft)}px`;

    if (!popoverOpen) {
      popover.style.display = "none";
      return;
    }

    const popWidth = Math.min(Math.max(280, Math.round(rect.width)), 360, vw - 16);
    const popLeft = Math.max(8, Math.min(Math.round(rect.left), vw - popWidth - 8));
    const estHeight = 220;
    const spaceBelow = vh - rect.bottom;
    popover.style.display = "block";
    popover.style.width = `${popWidth}px`;
    popover.style.left = `${popLeft}px`;
    if (spaceBelow < estHeight && rect.top > estHeight) {
      popover.style.top = "";
      popover.style.bottom = `${Math.max(8, Math.round(vh - rect.top + 6))}px`;
    } else {
      popover.style.bottom = "";
      popover.style.top = `${Math.max(8, Math.round(rect.bottom + 6))}px`;
    }
  }

  function closePopover() {
    popoverOpen = false;
    filterText = "";
    activeIndex = -1;
    renderedOptionButtons = [];
    if (popover) {
      popover.style.display = "none";
    }
  }

  function hideAll() {
    detachViewportListeners();
    closePopover();
    activeInput = null;
    activeInputTrackConnected = false;
    if (badgeBtn) {
      badgeBtn.style.display = "none";
    }
  }

  async function selectItem(item) {
    if (!item || !item.id || !activeInput) return;
    const targetInput = activeInput;
    const requestOrigin = win.location.origin;
    const resp = await sendToBackground({
      type: "freshwarden:inline-fill",
      id: item.id,
    });
    if (!resp?.ok) {
      lastState = {
        ...lastState,
        error: resp?.error?.message || "填充失败，请检查 FreshWarden 桌面端。",
      };
      renderPopover();
      return;
    }
    if (
      win.location.origin !== requestOrigin ||
      targetInput.isConnected === false ||
      targetInput.removed === true
    ) {
      hideAll();
      return;
    }
    fillLoginForm(
      doc,
      {
        username: resp.data?.username ?? item.username ?? "",
        password: resp.data?.password ?? "",
        totpCode: resp.data?.totp_code ?? "",
      },
      targetInput,
      requestOrigin,
    );
    closePopover();
  }

  function renderPopover() {
    if (!popover) return;
    clearChildren(popover);

    const header = doc.createElement("div");
    setClassName(header, "fw-header");
    const title = doc.createElement("span");
    setClassName(title, "fw-header-title");
    appendChildSafe(title, createShieldIcon(doc, 13));
    const titleText = doc.createElement("span");
    titleText.textContent = `FreshWarden · ${safeHostname(lastState.origin || win.location.origin)}`;
    appendChildSafe(title, titleText);
    appendChildSafe(header, title);

    const closeBtn = doc.createElement("button");
    closeBtn.setAttribute("type", "button");
    closeBtn.setAttribute("aria-label", "关闭");
    setClassName(closeBtn, "fw-close-btn");
    closeBtn.textContent = "×";
    closeBtn.addEventListener("click", (evt) => {
      evt?.preventDefault?.();
      evt?.stopPropagation?.();
      closePopover();
    });
    appendChildSafe(header, closeBtn);
    appendChildSafe(popover, header);

    if (loading) {
      const state = doc.createElement("div");
      setClassName(state, "fw-state");
      state.textContent = "正在查找匹配的登录项…";
      appendChildSafe(popover, state);
      updatePositions();
      return;
    }

    if (lastState.error) {
      const state = doc.createElement("div");
      setClassName(state, "fw-state");
      state.textContent = lastState.error;
      appendChildSafe(popover, state);
      updatePositions();
      return;
    }

    if (!lastState.unlocked) {
      const state = doc.createElement("div");
      setClassName(state, "fw-state");
      const msg = doc.createElement("span");
      msg.textContent = "FreshWarden 已锁定，解锁后即可选择账户快速填充。";
      appendChildSafe(state, msg);
      const unlockBtn = doc.createElement("button");
      unlockBtn.setAttribute("type", "button");
      setClassName(unlockBtn, "fw-action-btn");
      unlockBtn.textContent = "解锁 FreshWarden";
      unlockBtn.addEventListener("click", (evt) => {
        evt?.preventDefault?.();
        evt?.stopPropagation?.();
        unlockBtn.disabled = true;
        unlockBtn.textContent = "正在请求解锁…";
        void sendToBackground({
          type: "freshwarden:request-desktop-unlock",
          reason: `inline_autofill:${win.location.origin}`,
        }).then((resp) => {
          if (resp && resp.ok === false) {
            unlockBtn.disabled = false;
            unlockBtn.textContent = "解锁 FreshWarden";
            msg.textContent = resp.error?.message || "解锁请求失败，请检查桌面端。";
            return;
          }
          msg.textContent = "已向 FreshWarden 桌面端发送解锁请求。";
        });
      });
      appendChildSafe(state, unlockBtn);
      appendChildSafe(popover, state);
      updatePositions();
      return;
    }

    const allItems = Array.isArray(lastState.items) ? lastState.items : [];
    if (allItems.length === 0) {
      const state = doc.createElement("div");
      setClassName(state, "fw-state");
      const msg = doc.createElement("span");
      msg.textContent = "未找到此站点的登录项。";
      appendChildSafe(state, msg);
      const createBtn = doc.createElement("button");
      createBtn.setAttribute("type", "button");
      setClassName(createBtn, "fw-action-btn");
      createBtn.textContent = "在桌面端新建";
      createBtn.addEventListener("click", (evt) => {
        evt?.preventDefault?.();
        evt?.stopPropagation?.();
        const form =
          typeof activeInput?.closest === "function" ? activeInput.closest("form") : null;
        const usernameInput = findUsernameInput(form ?? doc);
        const draft = buildDesktopEditDraft({
          mode: "save",
          url: win.location.href,
          origin: win.location.origin,
          title: doc.title || "",
          username: usernameInput?.value || "",
          hasPassword: false,
        });
        void sendToBackground({
          type: "freshwarden:request-desktop-edit",
          draft,
        });
        closePopover();
      });
      appendChildSafe(state, createBtn);
      appendChildSafe(popover, state);
      updatePositions();
      return;
    }

    if (allItems.length > 4) {
      const filterWrap = doc.createElement("div");
      setClassName(filterWrap, "fw-filter-wrap");
      const filterInput = doc.createElement("input");
      filterInput.setAttribute("type", "text");
      filterInput.setAttribute("placeholder", "筛选账户…");
      setClassName(filterInput, "fw-filter-input");
      filterInput.value = filterText;
      filterInput.addEventListener("input", () => {
        filterText = filterInput.value || "";
        activeIndex = -1;
        renderListOnly(list);
      });
      appendChildSafe(filterWrap, filterInput);
      appendChildSafe(popover, filterWrap);
    }

    const list = doc.createElement("ul");
    setClassName(list, "fw-list");
    renderListOnly(list);
    appendChildSafe(popover, list);
    updatePositions();
  }

  function updateActiveHighlight() {
    for (let i = 0; i < renderedOptionButtons.length; i += 1) {
      const btn = renderedOptionButtons[i];
      const isActive = i === activeIndex;
      btn.setAttribute("aria-selected", isActive ? "true" : "false");
      btn.setAttribute("data-active", isActive ? "true" : "false");
    }
  }

  function renderListOnly(list) {
    clearChildren(list);
    renderedOptionButtons = [];
    const items = filteredItems();
    if (items.length === 0) {
      activeIndex = -1;
      const empty = doc.createElement("li");
      setClassName(empty, "fw-state");
      empty.textContent = "没有匹配的筛选结果。";
      appendChildSafe(list, empty);
      return;
    }
    if (activeIndex >= items.length || activeIndex < -1) {
      activeIndex = -1;
    }

    items.forEach((item, idx) => {
      const li = doc.createElement("li");
      const btn = doc.createElement("button");
      btn.setAttribute("type", "button");
      btn.setAttribute("role", "option");
      btn.setAttribute("aria-selected", idx === activeIndex ? "true" : "false");
      btn.setAttribute("data-active", idx === activeIndex ? "true" : "false");
      setClassName(btn, "fw-item-btn");

      const avatar = doc.createElement("span");
      setClassName(avatar, "fw-avatar");
      avatar.textContent = itemAvatarChar(item.name, item.username);
      appendChildSafe(btn, avatar);

      const meta = doc.createElement("span");
      setClassName(meta, "fw-meta");

      const nameRow = doc.createElement("span");
      setClassName(nameRow, "fw-name-row");
      const nameEl = doc.createElement("span");
      setClassName(nameEl, "fw-name");
      nameEl.textContent = item.name || "未命名登录项";
      appendChildSafe(nameRow, nameEl);

      if (item.has_totp) {
        const badge = doc.createElement("span");
        setClassName(badge, "fw-totp-pill");
        badge.textContent = "TOTP";
        appendChildSafe(nameRow, badge);
      }
      appendChildSafe(meta, nameRow);

      if (item.username) {
        const userEl = doc.createElement("span");
        setClassName(userEl, "fw-user");
        userEl.textContent = item.username;
        appendChildSafe(meta, userEl);
      }

      appendChildSafe(btn, meta);
      btn.addEventListener("mouseenter", () => {
        activeIndex = idx;
        updateActiveHighlight();
      });
      btn.addEventListener("click", (evt) => {
        evt?.preventDefault?.();
        evt?.stopPropagation?.();
        void selectItem(item);
      });
      renderedOptionButtons.push(btn);
      appendChildSafe(li, btn);
      appendChildSafe(list, li);
    });
  }

  async function openForInput(el, { forceRefresh = false } = {}) {
    if (!isUsableHttpOrigin(win.location.origin)) return;
    if (!el || el.isConnected === false || el.removed === true) {
      hideAll();
      return;
    }
    ensureMounted();
    const isSameInput = activeInput === el;
    activeInput = el;
    activeInputTrackConnected = isNodeConnected(el);
    attachViewportListeners();
    popoverOpen = true;
    activeIndex = -1;

    if (!forceRefresh && isSameInput && !loading) {
      renderPopover();
      return;
    }

    loading = true;
    lastState = { unlocked: true, origin: win.location.origin, items: [], error: null };
    renderPopover();
    const myToken = ++fetchToken;

    const resp = await sendToBackground({
      type: "freshwarden:inline-matches",
    });
    if (myToken !== fetchToken) return;
    loading = false;

    if (!resp?.ok) {
      lastState = {
        unlocked: false,
        origin: win.location.origin,
        items: [],
        error:
          resp?.error?.code === "NATIVE_HOST_UNAVAILABLE"
            ? "未连接 FreshWarden 桌面端"
            : resp?.error?.message || "无法读取匹配登录项",
      };
    } else {
      lastState = {
        unlocked: Boolean(resp.data?.unlocked),
        origin: resp.data?.origin || win.location.origin,
        items: Array.isArray(resp.data?.items) ? resp.data.items : [],
        error: null,
      };
    }
    if (popoverOpen) {
      renderPopover();
    }
  }

  function handleFocusIn(event) {
    const target = event?.target;
    if (!target) return;
    if (host && (target === host || (typeof host.contains === "function" && host.contains(target)))) {
      return;
    }
    invalidateAutofillTargetCache(target);
    if (!isAutofillTargetInputCached(target)) {
      return;
    }
    void openForInput(target, { forceRefresh: true });
  }

  function handleActiveInputTyping(event) {
    if (!popoverOpen || !activeInput) return;
    if (isAutofilling || (event && syntheticFillEvents.has(event))) return;
    if (event?.target === activeInput) {
      closePopover();
    }
  }

  function handleKeyDown(event) {
    if (!popoverOpen || !activeInput) return;
    const key = event?.key;
    if (key === "Escape") {
      event?.preventDefault?.();
      closePopover();
      return;
    }
    if (!lastState.unlocked || loading || lastState.error) return;
    const items = filteredItems();
    if (items.length === 0) return;

    if (key === "ArrowDown") {
      event?.preventDefault?.();
      activeIndex = activeIndex < 0 ? 0 : (activeIndex + 1) % items.length;
      updateActiveHighlight();
    } else if (key === "ArrowUp") {
      event?.preventDefault?.();
      activeIndex =
        activeIndex < 0 ? items.length - 1 : (activeIndex - 1 + items.length) % items.length;
      updateActiveHighlight();
    } else if (key === "Enter") {
      if (activeIndex >= 0 && activeIndex < items.length) {
        event?.preventDefault?.();
        void selectItem(items[activeIndex]);
      } else {
        // Do not hijack manual form submission when user has not selected a popover row.
        closePopover();
      }
    }
  }

  function handleOutsideMouseDown(event) {
    if (!popoverOpen) return;
    const path = typeof event?.composedPath === "function" ? event.composedPath() : null;
    if (path && (path.includes(host) || path.includes(activeInput))) {
      return;
    }
    const target = event?.target;
    if (target === activeInput || target === host) return;
    if (host && typeof host.contains === "function" && host.contains(target)) return;
    closePopover();
  }

  function start({ attachInputAndKeydown = true } = {}) {
    doc.addEventListener?.("focusin", handleFocusIn, true);
    if (attachInputAndKeydown) {
      doc.addEventListener?.("input", handleActiveInputTyping, true);
      doc.addEventListener?.("keydown", handleKeyDown, true);
    }
    doc.addEventListener?.("mousedown", handleOutsideMouseDown, true);
  }

  return {
    start,
    openForInput,
    handleFocusIn,
    handleActiveInputTyping,
    handleKeyDown,
    handleOutsideMouseDown,
    closePopover,
    hideAll,
    getState: () => ({
      popoverOpen,
      loading,
      activeIndex,
      ...lastState,
    }),
    getOverlayHost: () => host,
    getPopover: () => popover,
  };
}

export function createContentController({
  doc,
  win,
  runtime,
  clipboard,
  webauthnBridge = null,
}) {
  function sendToBackgroundWithCallback(msg, onDone) {
    let settled = false;
    const done = (value) => {
      if (!settled) {
        settled = true;
        onDone(value);
      }
    };
    const unavailable = (err) => ({
      ok: false,
      error: {
        code: "NATIVE_HOST_UNAVAILABLE",
        message: err?.message || "background unreachable",
      },
    });
    try {
      const result = runtime.sendMessage(msg, (cbResp) => {
        const lastErr = runtime?.lastError;
        if (lastErr) {
          done(unavailable(lastErr));
          return;
        }
        done(cbResp ?? unavailable(null));
      });
      if (result && typeof result.then === "function") {
        result.then(
          (resp) => done(resp ?? unavailable(null)),
          (err) => done(unavailable(err)),
        );
      }
    } catch (err) {
      done(unavailable(err));
    }
  }

  function sendToBackground(msg) {
    return new Promise((resolve) => {
      sendToBackgroundWithCallback(msg, resolve);
    });
  }

  let activePasskeyFlow = null;

  function makePasskeyPanel(titleText, onEscape) {
    const { host, root } = mountOverlayContainer(doc, PASSKEY_OVERLAY_ID);
    const panel = doc.createElement("div");
    panel.style.cssText =
      "width:340px;max-width:calc(100vw - 24px);display:flex;flex-direction:column;gap:8px;padding:12px;background:#f8fafc;color:#0f172a;border:1px solid #cbd5e1;border-radius:12px;box-shadow:0 12px 32px rgba(15,23,42,0.22);font-size:13px;";
    const header = doc.createElement("div");
    header.style.cssText = "display:flex;align-items:center;justify-content:space-between;gap:8px;";
    const title = doc.createElement("strong");
    title.textContent = titleText;
    title.style.cssText = "font-size:13px;font-weight:700;";
    header.appendChild(title);
    const closeBtn = makeButton(doc, "×", () => {
      onEscape?.();
    });
    closeBtn.setAttribute("aria-label", "关闭");
    header.appendChild(closeBtn);
    panel.appendChild(header);

    const body = doc.createElement("div");
    body.style.cssText = "display:flex;flex-direction:column;gap:8px;";
    panel.appendChild(body);
    root.appendChild(panel);

    let dismissed = false;
    const keyHandler = (evt) => {
      if (evt?.key === "Escape") {
        evt?.preventDefault?.();
        onEscape?.();
      }
    };
    doc.addEventListener?.("keydown", keyHandler);

    return {
      host,
      body,
      dismiss() {
        if (dismissed) return;
        dismissed = true;
        doc.removeEventListener?.("keydown", keyHandler);
        host.remove();
      },
    };
  }

  function passkeyErrorMessage(error) {
    const code = error?.code || "";
    if (code === "NO_APPROVER") return "请先打开 FreshWarden 桌面端以确认本次通行密钥操作。";
    if (code === "UV_TIMEOUT") return "等待 FreshWarden 桌面端验证超时。";
    if (code === "UV_REQUIRED") return "未完成用户验证，通行密钥请求已拒绝。";
    if (code === "NETWORK_REQUIRED") return "当前处于离线模式，无法将新通行密钥保存到密码库。";
    if (code === "CREDENTIAL_EXCLUDED") return "FreshWarden 中已存在此站点的该通行密钥。";
    if (code === "READ_ONLY_COLLECTION") return "目标条目位于只读集合，无法绑定通行密钥。";
    if (code === "SIGNATURE_INVALID") return "目标条目签名验证失败，已阻止操作。";
    if (code === "USER_CANCELLED") return "已取消本次通行密钥操作。";
    return error?.message || "通行密钥操作失败。";
  }

  function showPasskeyTerminalError(panel, message, onFallback, onClose) {
    clearChildren(panel.body);
    const msg = doc.createElement("div");
    msg.textContent = message;
    msg.style.cssText = "font-size:12px;color:#991b1b;background:#fee2e2;padding:8px;border-radius:8px;";
    panel.body.appendChild(msg);
    const actions = doc.createElement("div");
    actions.style.cssText = "display:flex;gap:8px;flex-wrap:wrap;justify-content:flex-end;";
    actions.appendChild(makeButton(doc, "改用浏览器/硬件密钥", () => {
      panel.dismiss();
      onFallback();
    }));
    actions.appendChild(makeButton(doc, "关闭", () => {
      panel.dismiss();
      onClose();
    }));
    panel.body.appendChild(actions);
  }

  function showPasskeyLockedOverlay(
    replacePanel,
    action,
    pageOrigin,
    onRetry,
    onFallback,
    onCancel,
  ) {
    const panel = replacePanel("FreshWarden 已锁定", () => {
      panel.dismiss();
      onCancel();
    });
    const text = doc.createElement("div");
    text.textContent = "FreshWarden 保险库已锁定，解锁后可继续使用通行密钥，或改用浏览器/硬件密钥。";
    text.style.cssText = "font-size:12px;color:#334155;";
    panel.body.appendChild(text);

    const actions = doc.createElement("div");
    actions.style.cssText = "display:flex;gap:6px;flex-wrap:wrap;";
    const unlockBtn = makeButton(doc, "解锁 FreshWarden", () => {
      unlockBtn.disabled = true;
      void sendToBackground({
        type: "freshwarden:request-desktop-unlock",
        reason: `passkey_${action}:${pageOrigin}`,
      }).then((resp) => {
        if (resp?.ok === false) {
          unlockBtn.disabled = false;
          text.textContent = resp.error?.message || "解锁请求失败，请检查桌面端。";
        } else {
          text.textContent = "已发送解锁请求，在桌面端解锁后点击“已解锁，重试”。";
        }
      });
    }, true);
    actions.appendChild(unlockBtn);
    actions.appendChild(makeButton(doc, "已解锁，重试", () => {
      panel.dismiss();
      onRetry();
    }));
    actions.appendChild(makeButton(doc, "改用浏览器/硬件密钥", () => {
      panel.dismiss();
      onFallback();
    }));
    actions.appendChild(makeButton(doc, "取消", () => {
      panel.dismiss();
      onCancel();
    }));
    panel.body.appendChild(actions);
  }

  function beginPasskeyFlow(requestId, startFlow) {
    if (activePasskeyFlow !== null) {
      activePasskeyFlow.cancel("USER_CANCELLED", "superseded by a newer passkey request");
    }
    return new Promise((resolve) => {
      let settled = false;
      let currentPanel = null;
      let inFlightBackground = false;

      const dismissCurrentPanel = () => {
        if (currentPanel) {
          const panel = currentPanel;
          currentPanel = null;
          panel.dismiss();
        }
      };

      const replacePanel = (titleText, onEscape) => {
        dismissCurrentPanel();
        currentPanel = makePasskeyPanel(titleText, onEscape);
        return currentPanel;
      };

      const notifyBackgroundCancel = (reason) => {
        if (!inFlightBackground) return;
        inFlightBackground = false;
        void sendToBackground({
          type: "freshwarden:passkey-cancel",
          requestId,
          reason,
        });
      };

      const finish = (response) => {
        if (settled) return;
        settled = true;
        dismissCurrentPanel();
        if (activePasskeyFlow?.requestId === requestId) {
          activePasskeyFlow = null;
        }
        resolve(response);
      };

      const fallback = () => {
        notifyBackgroundCancel("fallback_to_native");
        finish({ ok: false, fallback: true });
      };

      const cancel = (
        code = "USER_CANCELLED",
        message = "passkey request cancelled",
        name = null,
      ) => {
        notifyBackgroundCancel(message);
        finish({
          ok: false,
          error: name ? { code, name, message } : { code, message },
        });
      };

      activePasskeyFlow = { requestId, cancel };

      startFlow({
        isSettled: () => settled,
        replacePanel,
        setInFlightBackground: (val) => {
          inFlightBackground = Boolean(val);
        },
        finish,
        fallback,
        cancel,
      });
    });
  }

  function handlePasskeyAssertFlow(req, pageOrigin, requestId) {
    return beginPasskeyFlow(
      requestId,
      ({ isSettled, replacePanel, setInFlightBackground, finish, fallback, cancel }) => {
        const runList = () => {
          if (isSettled()) return;
          void sendToBackground({
            type: "freshwarden:passkey-list",
            req: {
              rp_id: req.rp_id,
              origin: pageOrigin,
              allow_credential_ids: Array.isArray(req.allow_credential_ids)
                ? req.allow_credential_ids
                : [],
            },
          }).then((listResp) => {
            if (isSettled()) return;
            if (!listResp?.ok) {
              const code = listResp?.error?.code;
              if (code === "NATIVE_HOST_UNAVAILABLE" || code === "FORBIDDEN_SCOPE") {
                fallback();
                return;
              }
              if (code === "LOCKED") {
                showPasskeyLockedOverlay(
                  replacePanel,
                  "assert",
                  pageOrigin,
                  runList,
                  fallback,
                  () => cancel("LOCKED", "vault is locked"),
                );
                return;
              }
              const panel = replacePanel("通行密钥登录", () => {
                finish(listResp);
              });
              showPasskeyTerminalError(
                panel,
                passkeyErrorMessage(listResp?.error),
                fallback,
                () => finish(listResp),
              );
              return;
            }

            const credentials = Array.isArray(listResp.data?.credentials)
              ? listResp.data.credentials
              : [];
            if (credentials.length === 0) {
              fallback();
              return;
            }

            const panel = replacePanel(`选择通行密钥 (${req.rp_id})`, () => {
              cancel();
            });
            const listWrap = doc.createElement("div");
            listWrap.style.cssText =
              "display:flex;flex-direction:column;gap:6px;max-height:220px;overflow-y:auto;";
            for (const cred of credentials) {
              const primaryLabel = cred.item_name || cred.rp_name || cred.rp_id || "Passkey";
              const secondaryLabel = cred.user_name || cred.user_display_name || "";
              const label = secondaryLabel ? `${primaryLabel} · ${secondaryLabel}` : primaryLabel;
              const btn = makeButton(doc, cred.item_id ? label : `${label} (临时)`, () => {
                if (isSettled()) return;
                clearChildren(panel.body);
                const waiting = doc.createElement("div");
                waiting.textContent = "正在等待 FreshWarden 桌面端验证…";
                waiting.style.cssText = "font-size:12px;color:#334155;";
                panel.body.appendChild(waiting);
                const authoritativeReq = {
                  ...req,
                  origin: pageOrigin,
                  credential_id: cred.credential_id,
                };
                setInFlightBackground(true);
                void sendToBackground({
                  type: "freshwarden:passkey-assert",
                  requestId,
                  req: authoritativeReq,
                }).then((assertResp) => {
                  setInFlightBackground(false);
                  if (isSettled()) return;
                  if (assertResp?.ok) {
                    finish(assertResp);
                    return;
                  }
                  showPasskeyTerminalError(
                    panel,
                    passkeyErrorMessage(assertResp?.error),
                    fallback,
                    () => finish(assertResp),
                  );
                });
              });
              btn.style.cssText =
                "width:100%;text-align:left;padding:8px 10px;border:1px solid #cbd5e1;border-radius:8px;background:#ffffff;color:#0f172a;font-size:12px;cursor:pointer;";
              listWrap.appendChild(btn);
            }
            panel.body.appendChild(listWrap);

            const footer = doc.createElement("div");
            footer.style.cssText = "display:flex;gap:8px;justify-content:space-between;";
            footer.appendChild(makeButton(doc, "改用浏览器/硬件密钥", () => {
              fallback();
            }));
            footer.appendChild(makeButton(doc, "取消", () => {
              cancel();
            }));
            panel.body.appendChild(footer);
          });
        };

        runList();
      },
    );
  }

  function handlePasskeyCreateFlow(req, pageOrigin, requestId) {
    return beginPasskeyFlow(
      requestId,
      ({ isSettled, replacePanel, setInFlightBackground, finish, fallback, cancel }) => {
        const runContext = () => {
          if (isSettled()) return;
          void sendToBackground({
            type: "freshwarden:passkey-create-context",
            req: {
              rp_id: req.rp_id,
              origin: pageOrigin,
              exclude_credential_ids: Array.isArray(req.exclude_credential_ids)
                ? req.exclude_credential_ids
                : [],
            },
          }).then((ctxResp) => {
            if (isSettled()) return;
            if (!ctxResp?.ok) {
              const code = ctxResp?.error?.code;
              if (code === "NATIVE_HOST_UNAVAILABLE") {
                fallback();
                return;
              }
              if (code === "LOCKED") {
                showPasskeyLockedOverlay(
                  replacePanel,
                  "create",
                  pageOrigin,
                  runContext,
                  fallback,
                  () => cancel("LOCKED", "vault is locked"),
                );
                return;
              }
              const panel = replacePanel("保存通行密钥", () => {
                finish(ctxResp);
              });
              showPasskeyTerminalError(
                panel,
                passkeyErrorMessage(ctxResp?.error),
                fallback,
                () => finish(ctxResp),
              );
              return;
            }

            if (ctxResp.data?.excluded_match === true) {
              const panel = replacePanel("通行密钥已存在", () => {
                cancel("CREDENTIAL_EXCLUDED", "passkey already exists in FreshWarden");
              });
              showPasskeyTerminalError(
                panel,
                "FreshWarden 中已存在此站点的该通行密钥。",
                fallback,
                () => cancel("CREDENTIAL_EXCLUDED", "passkey already exists in FreshWarden"),
              );
              return;
            }

            if (ctxResp.data?.online === false) {
              const panel = replacePanel("当前处于离线模式", () => {
                cancel("NETWORK_REQUIRED", "network connection required to save passkey");
              });
              showPasskeyTerminalError(
                panel,
                "当前处于离线模式，无法将新通行密钥保存到密码库。",
                fallback,
                () => cancel("NETWORK_REQUIRED", "network connection required to save passkey"),
              );
              return;
            }

            const candidates = Array.isArray(ctxResp.data?.candidates)
              ? ctxResp.data.candidates
              : [];
            const defaultItemName = req.rp_name || req.rp_id || "Passkey";
            let selectedMode = "create_new";
            let selectedCipherId = null;

            const panel = replacePanel("保存通行密钥到 FreshWarden", () => {
              cancel();
            });
            const meta = doc.createElement("div");
            meta.textContent = `${req.rp_name || req.rp_id}${req.user_name ? ` · ${req.user_name}` : ""}`;
            meta.style.cssText = "font-size:12px;color:#475569;";
            panel.body.appendChild(meta);

            const nameInput = doc.createElement("input");
            nameInput.setAttribute("type", "text");
            nameInput.value = defaultItemName;
            nameInput.style.cssText =
              "width:100%;box-sizing:border-box;padding:6px 8px;border:1px solid #cbd5e1;border-radius:6px;background:#fff;color:#0f172a;font-size:12px;";

            const optionButtons = [];
            const refreshSelection = () => {
              for (const entry of optionButtons) {
                const active =
                  entry.mode === selectedMode && entry.cipherId === selectedCipherId;
                entry.btn.setAttribute("data-selected", active ? "true" : "false");
                entry.btn.style.borderColor = active ? "#1d4ed8" : "#cbd5e1";
                entry.btn.style.background = active ? "#eff6ff" : "#ffffff";
              }
              nameInput.disabled = selectedMode !== "create_new";
            };

            const newBtn = makeButton(doc, "新建登录条目", () => {
              selectedMode = "create_new";
              selectedCipherId = null;
              refreshSelection();
            });
            newBtn.setAttribute("data-persist-mode", "create_new");
            newBtn.style.cssText =
              "width:100%;text-align:left;padding:7px 10px;border:1px solid #1d4ed8;border-radius:8px;background:#eff6ff;color:#0f172a;font-size:12px;cursor:pointer;";
            optionButtons.push({ mode: "create_new", cipherId: null, btn: newBtn });
            panel.body.appendChild(newBtn);
            panel.body.appendChild(nameInput);

            for (const cand of candidates) {
              const labelBase = cand.username ? `${cand.name} (${cand.username})` : cand.name;
              const suffix = cand.writable
                ? ""
                : cand.reason === "read_only"
                  ? " [只读]"
                  : " [不可写]";
              const candBtn = makeButton(doc, `绑定到：${labelBase}${suffix}`, () => {
                if (!cand.writable) return;
                selectedMode = "attach_existing";
                selectedCipherId = cand.id;
                refreshSelection();
              });
              candBtn.setAttribute("data-persist-mode", "attach_existing");
              candBtn.setAttribute("data-cipher-id", String(cand.id));
              if (!cand.writable) {
                candBtn.disabled = true;
                candBtn.setAttribute("disabled", "");
              }
              candBtn.style.cssText = cand.writable
                ? "width:100%;text-align:left;padding:7px 10px;border:1px solid #cbd5e1;border-radius:8px;background:#ffffff;color:#0f172a;font-size:12px;cursor:pointer;"
                : "width:100%;text-align:left;padding:7px 10px;border:1px solid #e2e8f0;border-radius:8px;background:#f1f5f9;color:#94a3b8;font-size:12px;cursor:not-allowed;";
              optionButtons.push({ mode: "attach_existing", cipherId: cand.id, btn: candBtn });
              panel.body.appendChild(candBtn);
            }

            refreshSelection();

            const actions = doc.createElement("div");
            actions.style.cssText = "display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end;";
            actions.appendChild(makeButton(doc, "改用浏览器/硬件密钥", () => {
              fallback();
            }));
            actions.appendChild(makeButton(doc, "取消", () => {
              cancel();
            }));
            const saveBtn = makeButton(doc, "保存通行密钥", () => {
              if (isSettled()) return;
              const payload = {
                ...req,
                origin: pageOrigin,
                persist_mode: selectedMode,
                ...(selectedMode === "create_new"
                  ? { item_name: (nameInput.value || defaultItemName).trim() }
                  : { cipher_id: selectedCipherId }),
              };
              clearChildren(panel.body);
              const waiting = doc.createElement("div");
              waiting.textContent = "请在 FreshWarden 桌面端确认保存…";
              waiting.style.cssText = "font-size:12px;color:#334155;";
              panel.body.appendChild(waiting);
              setInFlightBackground(true);
              void sendToBackground({
                type: "freshwarden:passkey-create",
                requestId,
                req: payload,
              }).then((createResp) => {
                setInFlightBackground(false);
                if (isSettled()) return;
                if (createResp?.ok) {
                  finish(createResp);
                  return;
                }
                showPasskeyTerminalError(
                  panel,
                  passkeyErrorMessage(createResp?.error),
                  fallback,
                  () => finish(createResp),
                );
              });
            }, true);
            actions.appendChild(saveBtn);
            panel.body.appendChild(actions);
          });
        };

        runContext();
      },
    );
  }

  function cancelPasskeyRequest(requestId, reason = "passkey request cancelled") {
    if (
      activePasskeyFlow &&
      (!requestId || activePasskeyFlow.requestId === requestId)
    ) {
      if (reason === "signal_aborted") {
        activePasskeyFlow.cancel(
          "ABORTED",
          "The WebAuthn operation was aborted.",
          "AbortError",
        );
      } else {
        activePasskeyFlow.cancel("USER_CANCELLED", reason);
      }
      return true;
    }
    return false;
  }

  function dispatchPasskeyRequest(entry, replyFn) {
    const pageOrigin = win.location.origin;
    if (!isUsableHttpOrigin(pageOrigin)) return;
    if (typeof entry?.req !== "object" || entry.req === null || Array.isArray(entry.req)) {
      return;
    }
    // Never trust origin supplied by MAIN-world page JS; always overwrite from window.location.origin.
    const authoritativeReq = { ...entry.req, origin: pageOrigin };
    const flowPromise =
      entry.action === "create"
        ? handlePasskeyCreateFlow(authoritativeReq, pageOrigin, entry.requestId)
        : entry.action === "assert"
          ? handlePasskeyAssertFlow(authoritativeReq, pageOrigin, entry.requestId)
          : null;
    if (!flowPromise) return;
    void flowPromise.then((response) => {
      replyFn(response);
    });
  }

  function handleWindowMessage(event) {
    const pageOrigin = win.location.origin;
    if (!isUsableHttpOrigin(pageOrigin)) return;
    if (event.source !== win || event.origin !== pageOrigin) {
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
    if (data.kind === "cancel") {
      if (typeof data.requestId === "string" && data.requestId.length > 0) {
        cancelPasskeyRequest(data.requestId, data.reason);
      }
      return;
    }
    if (data.kind !== undefined && data.kind !== "request") {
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
    dispatchPasskeyRequest(
      { requestId: data.requestId, action: data.action, req: data.req },
      (response) => {
        win.postMessage(
          {
            channel: WEBAUTHN_CHANNEL,
            direction: "content-to-page",
            kind: "response",
            requestId: data.requestId,
            response,
          },
          pageOrigin,
        );
      },
    );
  }

  const inlineAutofill = createInlineAutofillController({
    doc,
    win,
    sendToBackground,
  });

  // Ephemeral in-memory tracker for SPA logins & JS redirects (zero persistent storage).
  let trackedUsername = "";
  let lastCaptureAt = 0;
  let lastCapturedPassword = "";
  let lastCaptureExpireTimer = null;

  function clearLastCapturedPassword() {
    if (lastCaptureExpireTimer !== null) {
      clearTimeout(lastCaptureExpireTimer);
      lastCaptureExpireTimer = null;
    }
    lastCapturedPassword = "";
    lastCaptureAt = 0;
  }

  function renderPendingSaveBar(pending) {
    renderSaveUpdateBar({
      doc,
      draft: pending,
      onConfirm: (mode) => {
        void sendToBackground({
          type: "freshwarden:confirm-pending-save",
          token: pending.token,
          mode,
        });
      },
      onDismiss: () => {
        void sendToBackground({
          type: "freshwarden:dismiss-pending-save",
        });
      },
    });
  }

  function captureAndMaybePrompt({ username, password, fallbackMode = "save" }) {
    const pageOrigin = win.location.origin;
    if (!isUsableHttpOrigin(pageOrigin)) return;
    if (typeof password !== "string" || password.length === 0) return;

    const now = Date.now();
    if (password === lastCapturedPassword && now - lastCaptureAt < 1500) {
      return;
    }
    clearLastCapturedPassword();
    lastCaptureAt = now;
    lastCapturedPassword = password;
    lastCaptureExpireTimer = setTimeout(() => {
      lastCaptureExpireTimer = null;
      lastCapturedPassword = "";
      lastCaptureAt = 0;
    }, 1500);
    lastCaptureExpireTimer?.unref?.();

    const fallbackDraft = buildDesktopEditDraft({
      mode: fallbackMode,
      url: win.location.href,
      origin: pageOrigin,
      title: doc.title || "",
      username: username || "",
      hasPassword: true,
    });

    sendToBackgroundWithCallback(
      {
        type: "freshwarden:capture-login",
        username: username || "",
        password,
        title: doc.title || "",
      },
      (resp) => {
        if (!resp?.ok) return;
        const data = resp.data;
        if (data?.action === "unchanged" || data?.action === "ignore") {
          const existing = doc.getElementById?.(SAVE_BAR_ID);
          existing?.remove?.();
          return;
        }
        if (data?.action === "locked") {
          return;
        }
        if ((data?.action === "save" || data?.action === "update") && data?.token) {
          renderPendingSaveBar(data);
          return;
        }
        // Compatibility fallback for metadata-only responders without CheckCredentialSave.
        renderSaveUpdateBar({
          doc,
          draft: fallbackDraft,
          onDesktopEdit: (payload) => {
            void sendToBackground({
              type: "freshwarden:request-desktop-edit",
              draft: payload,
            });
          },
        });
      },
    );
  }

  function collectPasswordValueFromForm(form) {
    if (!form) return { passwordInputs: [], password: "" };
    const rawInputs =
      typeof form.querySelectorAll === "function"
        ? Array.from(form.querySelectorAll('input[type="password"]'))
        : typeof form.querySelector === "function"
          ? [form.querySelector('input[type="password"]')].filter(Boolean)
          : [];
    const passwordInputs = rawInputs.filter(isUsablePasswordInput);
    const nonEmpty = passwordInputs.filter((input) => Boolean(input?.value));
    if (nonEmpty.length === 0) {
      return { passwordInputs, password: "" };
    }
    // On password-change forms, pick the last non-empty password input (new password).
    return {
      passwordInputs,
      password: String(nonEmpty[nonEmpty.length - 1].value),
    };
  }

  function handleTrackedInput(event) {
    if (isAutofilling || (event && syntheticFillEvents.has(event))) return;
    const target = event?.target;
    if (!target || typeof target.tagName !== "string") return;
    if (target.tagName.toUpperCase() !== "INPUT") return;
    const type = getInputType(target);
    if (type === "password") {
      seenPasswordInputs.add(target);
      return;
    }
    if (seenPasswordInputs.has(target)) {
      return;
    }
    if (isAutofillTargetInputCached(target)) {
      trackedUsername =
        typeof target.value === "string" ? target.value.trim() : "";
    }
  }

  function handleFormSubmit(event) {
    inlineAutofill.hideAll();
    const pageOrigin = win.location.origin;
    if (!isUsableHttpOrigin(pageOrigin)) return;
    const form = event?.target;
    if (!form) return;
    const { passwordInputs, password } = collectPasswordValueFromForm(form);
    if (!password) return;

    const usernameInput = findUsernameInput(form);
    const username = usernameInput?.value || trackedUsername || "";
    const mode = detectFormEditMode(form, passwordInputs);
    captureAndMaybePrompt({ username, password, fallbackMode: mode });
  }

  function handleSpaSubmitClick(event) {
    const target = event?.target;
    if (!target) return;
    const btn =
      typeof target.closest === "function"
        ? target.closest('button, input[type="submit"], [role="button"]')
        : target.tagName?.toUpperCase?.() === "BUTTON"
          ? target
          : null;
    if (!btn) return;
    const hostEl = inlineAutofill.getOverlayHost();
    if (hostEl && (btn === hostEl || (typeof hostEl.contains === "function" && hostEl.contains(btn)))) {
      return;
    }

    const form = typeof btn.closest === "function" ? btn.closest("form") : null;
    const tagName = btn.tagName?.toUpperCase?.() || "";
    const rawExplicitType = typeof btn.getAttribute === "function" ? btn.getAttribute("type") : null;
    const explicitType =
      typeof rawExplicitType === "string" ? rawExplicitType.trim().toLowerCase() : "";
    const btnType = (readInputAttr(btn, "type") || "").trim().toLowerCase();
    if (explicitType === "reset" || btnType === "reset") return;
    const btnText = (btn.textContent || readInputAttr(btn, "value") || "").trim().toLowerCase();
    const isExplicitSubmit =
      explicitType === "submit" || (tagName === "INPUT" && btnType === "submit");
    const looksLikeSubmit =
      isExplicitSubmit ||
      /^(?:sign\s*in|log\s*in|login|submit|continue|next|save|update|登录|登陆|提交|保存|更新|继续)(?:\s*[→>›»]+)?$/.test(
        btnText,
      ) ||
      /\b(?:sign\s*in|log\s*in|login)\b|登录|登陆/.test(
        btnText,
      );
    const hasFormOwner = Boolean(form || readInputAttr(btn, "form").trim());
    const isImplicitFormSubmit =
      tagName === "BUTTON" && explicitType === "" && hasFormOwner;
    if (!looksLikeSubmit && !isImplicitFormSubmit) return;

    const scope = form ?? doc;
    const { passwordInputs, password } = collectPasswordValueFromForm(scope);
    // Require an active usable password input with a value in the current view/form.
    if (passwordInputs.length === 0 || !password) return;

    const usernameInput = findUsernameInput(scope);
    const username = usernameInput?.value || trackedUsername || "";
    const mode = detectFormEditMode(form, passwordInputs);
    captureAndMaybePrompt({ username, password, fallbackMode: mode });
  }

  function handlePasswordEnterKey(event) {
    if (event?.key !== "Enter") return;
    if (inlineAutofill.getState().popoverOpen) return;
    const target = event?.target;
    if (!target) return;
    if (!isUsablePasswordInput(target)) return;
    const password = typeof target.value === "string" ? target.value : "";
    if (!password) return;

    const form = typeof target.closest === "function" ? target.closest("form") : null;
    const scope = form ?? doc;
    const { passwordInputs } = collectPasswordValueFromForm(scope);
    const usernameInput = findUsernameInput(scope);
    const username = usernameInput?.value || trackedUsername || "";
    const mode = detectFormEditMode(form, passwordInputs);
    captureAndMaybePrompt({ username, password, fallbackMode: mode });
  }

  function handlePageHide() {
    // Never capture unsubmitted inputs on pagehide; simply clear transient in-memory fields.
    clearLastCapturedPassword();
    trackedUsername = "";
  }

  function handleCaptureInput(event) {
    inlineAutofill.handleActiveInputTyping(event);
    handleTrackedInput(event);
  }

  function handleCaptureKeyDown(event) {
    const wasPopoverOpen = inlineAutofill.getState().popoverOpen;
    inlineAutofill.handleKeyDown(event);
    if (!wasPopoverOpen) {
      handlePasswordEnterKey(event);
    }
  }

  function restorePendingSaveBanner() {
    if (!isUsableHttpOrigin(win.location.origin)) return;
    void sendToBackground({ type: "freshwarden:get-pending-save" }).then((resp) => {
      if (resp?.ok && resp.data?.token) {
        renderPendingSaveBar(resp.data);
      }
    });
  }

  function start() {
    if (webauthnBridge && typeof webauthnBridge.registerHandler === "function") {
      webauthnBridge.registerHandler({
        onRequest: (entry) =>
          dispatchPasskeyRequest(entry, (response) =>
            webauthnBridge.sendResponse(entry.requestId, response),
          ),
        onCancel: (requestId, reason) => cancelPasskeyRequest(requestId, reason),
      });
    } else {
      win.addEventListener("message", handleWindowMessage);
    }
    win.addEventListener?.("pagehide", handlePageHide);
    doc.addEventListener?.("input", handleCaptureInput, true);
    doc.addEventListener?.("change", handleTrackedInput, true);
    doc.addEventListener?.("submit", handleFormSubmit, true);
    doc.addEventListener?.("click", handleSpaSubmitClick, true);
    doc.addEventListener?.("keydown", handleCaptureKeyDown, true);
    inlineAutofill.start({ attachInputAndKeydown: false });
    restorePendingSaveBanner();

    runtime.onMessage?.addListener((message, sender, sendResponse) => {
      if (
        sender?.id !== undefined &&
        runtime?.id !== undefined &&
        sender.id !== runtime.id
      ) {
        return false;
      }
      if (message?.type === "freshwarden:fill") {
        const pageOrigin = win.location.origin;
        if (
          !isUsableHttpOrigin(message.targetOrigin) ||
          !isUsableHttpOrigin(pageOrigin) ||
          message.targetOrigin !== pageOrigin
        ) {
          sendResponse?.({
            ok: false,
            error: {
              code: "ORIGIN_CHANGED",
              message: "当前页面来源与填充请求不匹配，已阻止自动填充。",
            },
          });
          return false;
        }
        const result = fillLoginForm(doc, message.credentials, null, pageOrigin);
        inlineAutofill.closePopover();
        sendResponse?.({ ok: true, data: result });
        return false;
      }
      if (message?.type === "freshwarden:copy-totp") {
        void copyTotpCode(message.code, clipboard)
          .then((copied) => {
            sendResponse?.({ ok: copied });
          })
          .catch(() => {
            sendResponse?.({ ok: false });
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

  return {
    start,
    handleWindowMessage,
    cancelPasskeyRequest,
    handleFormSubmit,
    handleSpaSubmitClick,
    handlePasswordEnterKey,
    handleTrackedInput,
    handlePageHide,
    restorePendingSaveBanner,
    inlineAutofill,
  };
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
    webauthnBridge: globalThis[WEBAUTHN_BRIDGE_GLOBAL] ?? null,
  });
  controller.start();
}
