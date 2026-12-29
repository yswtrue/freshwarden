import assert from "node:assert/strict";
import test from "node:test";

import {
  createMessageRouter,
  createNativeBridge,
  getDefaultPasswordManagerState,
  initBackground,
  isSameSiteOrigin,
  sanitizePasskeyPayload,
  setDefaultPasswordManager,
} from "../src/background.mjs";
import {
  WEBAUTHN_CHANNEL,
  buildDesktopEditDraft,
  copyTotpCode,
  createContentController,
  createInlineAutofillController,
  fillLoginForm,
  findLoginForms,
  findTotpInput,
  findUsernameInput,
  isAutofillTargetInput,
  renderLockedUnlockPrompt,
  renderSaveUpdateBar,
} from "../src/content.mjs";
import { createWebAuthnBridge } from "../src/webauthn_bridge.mjs";
import {
  buildCredentialFromAssertResponse,
  buildCredentialFromCreateResponse,
  createPostMessageTransport,
  createWebAuthnInterceptor,
  normalizeCredentialIdBytes,
  serializeAssertOptions,
  serializeCreateOptions,
} from "../src/webauthn_page.mjs";

function createMockPort(handler) {
  const messageListeners = [];
  const disconnectListeners = [];
  const posted = [];
  return {
    posted,
    postMessage(msg) {
      posted.push(msg);
      const reply = handler(msg);
      if (reply !== undefined) {
        queueMicrotask(() => {
          for (const listener of messageListeners) {
            listener(reply);
          }
        });
      }
    },
    onMessage: {
      addListener(fn) {
        messageListeners.push(fn);
      },
    },
    onDisconnect: {
      addListener(fn) {
        disconnectListeners.push(fn);
      },
    },
    disconnect() {
      for (const listener of disconnectListeners) {
        listener();
      }
    },
  };
}

class MockElement {
  constructor(tagName) {
    this.tagName = tagName.toUpperCase();
    this.attributes = new Map();
    this.dataset = {};
    this.style = {};
    this.children = [];
    this.listeners = new Map();
    this.textContent = "";
    this.value = "";
    this.type = "";
    this.parentNode = null;
    this.removed = false;
  }

  setAttribute(name, val) {
    this.attributes.set(name, String(val));
  }

  removeAttribute(name) {
    this.attributes.delete(name);
  }

  getAttribute(name) {
    return this.attributes.get(name) ?? null;
  }

  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    return child;
  }

  addEventListener(type, fn) {
    const list = this.listeners.get(type) ?? [];
    list.push(fn);
    this.listeners.set(type, list);
  }

  dispatchEvent(evt) {
    const list = this.listeners.get(evt.type) ?? [];
    for (const fn of list) {
      fn(evt);
    }
    return true;
  }

  click() {
    this.dispatchEvent({ type: "click", preventDefault() {}, stopPropagation() {} });
  }

  remove() {
    this.removed = true;
    if (this.parentNode) {
      this.parentNode.children = this.parentNode.children.filter((c) => c !== this);
      this.parentNode = null;
    }
  }

  querySelectorAll(predicateTag) {
    const out = [];
    const visit = (node) => {
      for (const child of node.children) {
        if (child.tagName === predicateTag.toUpperCase()) {
          out.push(child);
        }
        visit(child);
      }
    };
    visit(this);
    return out;
  }
}

function createMockDocument() {
  const body = new MockElement("body");
  return {
    body,
    title: "Example Sign In",
    createElement(tag) {
      return new MockElement(tag);
    },
    getElementById(id) {
      const find = (node) => {
        for (const child of node.children) {
          if (child.getAttribute("id") === id) return child;
          const nested = find(child);
          if (nested) return nested;
        }
        return null;
      };
      return find(body);
    },
  };
}

test("test_webauthn_locked_no_focus_steal_and_uv_required", async () => {
  let focusCalls = 0;
  let currentMode = "locked";
  const mockPort = createMockPort((envelope) => {
    if (envelope.request.PasskeyAssert || envelope.request.PasskeyCreate) {
      if (currentMode === "locked") {
        return {
          version: 1,
          request_id: envelope.request_id,
          ok: false,
          error: { code: "LOCKED", message: "vault is locked" },
        };
      }
      if (currentMode === "uv_required") {
        return {
          version: 1,
          request_id: envelope.request_id,
          ok: false,
          error: { code: "UV_REQUIRED", message: "explicit user verification required" },
        };
      }
    }
    if (envelope.request.RequestDesktopUnlock) {
      return {
        version: 1,
        request_id: envelope.request_id,
        ok: true,
        data: { accepted: true },
      };
    }
    if (envelope.request.RequestDesktopEdit) {
      return {
        version: 1,
        request_id: envelope.request_id,
        ok: true,
        data: { accepted: true },
      };
    }
    return {
      version: 1,
      request_id: envelope.request_id,
      ok: true,
      data: { unlocked: false },
    };
  });

  const bridge = createNativeBridge({ connectNative: () => mockPort });
  const router = createMessageRouter({ bridge });
  const doc = createMockDocument();
  const mockWindow = {
    location: { origin: "https://example.com", href: "https://example.com/login", hostname: "example.com" },
    focus() {
      focusCalls += 1;
    },
  };

  let lockedPrompt = null;
  const interceptor = createWebAuthnInterceptor({
    win: mockWindow,
    nav: { credentials: { async create() {}, async get() {} } },
    transport: async (action, req) =>
      router.handleMessage({
        type: action === "create" ? "freshwarden:passkey-create" : "freshwarden:passkey-assert",
        req,
      }),
    onLocked: ({ action, origin }) => {
      lockedPrompt = renderLockedUnlockPrompt({
        doc,
        reason: `passkey_${action}:${origin}`,
        onUnlock: (reason) =>
          router.handleMessage({
            type: "freshwarden:request-desktop-unlock",
            reason,
          }),
      });
    },
  });

  // 1. LOCKED returns immediately without RequestDesktopUnlock or window.focus()
  const assertOptions = {
    publicKey: {
      rpId: "example.com",
      challenge: new Uint8Array([1, 2, 3, 4]),
      userVerification: "required",
    },
  };

  await assert.rejects(
    () => interceptor.handleGet(assertOptions),
    (err) => err.code === "LOCKED" && err.name === "NotAllowedError",
  );

  assert.equal(focusCalls, 0, "LOCKED must never steal browser focus");
  assert.equal(
    mockPort.posted.some((m) => Boolean(m.request?.RequestDesktopUnlock)),
    false,
    "LOCKED must not auto-send RequestDesktopUnlock",
  );
  assert.ok(lockedPrompt, "inline unlock prompt must be rendered");

  const buttons = lockedPrompt.element.querySelectorAll("button");
  const unlockBtn = buttons.find((b) => b.textContent.includes("解锁 FreshWarden"));
  assert.ok(unlockBtn, "must render an inline '解锁 FreshWarden' button");

  // User explicitly clicks the unlock button -> RequestDesktopUnlock is sent
  unlockBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(focusCalls, 0, "button click delegates unlock to desktop without window.focus()");
  const unlockMsgs = mockPort.posted.filter((m) => Boolean(m.request?.RequestDesktopUnlock));
  assert.equal(unlockMsgs.length, 1);

  // 2. userVerification: "required" is forwarded verbatim and UV_REQUIRED never retries silently
  currentMode = "uv_required";
  mockPort.posted.length = 0;

  const createOptions = {
    publicKey: {
      rp: { id: "example.com", name: "Example" },
      user: { id: new Uint8Array([9, 8, 7]), name: "alice@example.com", displayName: "Alice" },
      challenge: new Uint8Array([5, 6, 7, 8]),
      authenticatorSelection: { userVerification: "required" },
    },
  };

  const serializedCreate = serializeCreateOptions(createOptions.publicKey, "https://example.com");
  assert.equal(serializedCreate.user_verification, "required");
  assert.equal(serializedCreate.rp_id, "example.com");
  assert.equal(serializedCreate.cipher_id, undefined);

  const serializedAssert = serializeAssertOptions(assertOptions.publicKey, "https://example.com");
  assert.equal(serializedAssert.user_verification, "required");

  await assert.rejects(
    () => interceptor.handleCreate(createOptions),
    (err) => err.code === "UV_REQUIRED" && err.name === "NotAllowedError",
  );
  const createCalls = mockPort.posted.filter((m) => Boolean(m.request?.PasskeyCreate));
  assert.equal(createCalls.length, 1, "UV_REQUIRED must not retry silently");
  assert.equal(createCalls[0].request.PasskeyCreate.req.user_verification, "required");

  mockPort.posted.length = 0;
  await assert.rejects(
    () => interceptor.handleGet(assertOptions),
    (err) => err.code === "UV_REQUIRED" && err.name === "NotAllowedError",
  );
  const assertCalls = mockPort.posted.filter((m) => Boolean(m.request?.PasskeyAssert));
  assert.equal(assertCalls.length, 1, "UV_REQUIRED must not retry silently on assertion");
  assert.equal(assertCalls[0].request.PasskeyAssert.req.user_verification, "required");

  // 3. Save/update bar emits RequestDesktopEdit with draft metadata only
  mockPort.posted.length = 0;
  const draft = buildDesktopEditDraft({
    mode: "save",
    url: "https://example.com/login",
    origin: "https://example.com",
    title: "Example Sign In",
    username: "alice@example.com",
    hasPassword: true,
    password: "must-not-leak-in-metadata",
  });
  assert.equal("password" in draft, false, "draft metadata must not carry raw password");
  assert.equal(draft.has_password, true);

  const bar = renderSaveUpdateBar({
    doc,
    draft,
    onDesktopEdit: (payload) =>
      router.handleMessage({
        type: "freshwarden:request-desktop-edit",
        draft: payload,
      }),
  });
  const editBtn = bar.element
    .querySelectorAll("button")
    .find((b) => b.textContent.includes("在桌面端编辑"));
  assert.ok(editBtn, "save/update bar must include '在桌面端编辑' button");

  editBtn.click();
  await new Promise((r) => setTimeout(r, 10));

  const editMsgs = mockPort.posted.filter((m) => Boolean(m.request?.RequestDesktopEdit));
  assert.equal(editMsgs.length, 1);
  assert.deepEqual(editMsgs[0].request.RequestDesktopEdit.draft, {
    mode: "save",
    url: "https://example.com/login",
    origin: "https://example.com",
    title: "Example Sign In",
    username: "alice@example.com",
    has_password: true,
  });
  assert.equal("password" in editMsgs[0].request.RequestDesktopEdit.draft, false);
});

test("fillLoginForm populates username and password inputs and dispatches input/change events", () => {
  const userInput = new MockElement("input");
  userInput.type = "email";
  const passInput = new MockElement("input");
  passInput.type = "password";

  const userEvents = [];
  const passEvents = [];
  userInput.addEventListener("input", (e) => userEvents.push(e.type));
  userInput.addEventListener("change", (e) => userEvents.push(e.type));
  passInput.addEventListener("input", (e) => passEvents.push(e.type));
  passInput.addEventListener("change", (e) => passEvents.push(e.type));

  const form = new MockElement("form");
  form.appendChild(userInput);
  form.appendChild(passInput);

  const doc = {
    querySelectorAll(selector) {
      if (selector === 'input[type="password"]') return [passInput];
      if (selector === "form") return [form];
      return [];
    },
  };

  // Provide form reference for priority-ordered CSS selector lookup
  passInput.closest = (sel) => (sel === "form" ? form : null);
  form.querySelectorAll = (sel) => {
    if (sel === 'input[type="email"]') return [userInput];
    return [];
  };
  form.querySelector = (sel) => {
    if (sel.includes("email") || sel.includes("text")) return userInput;
    return null;
  };

  const result = fillLoginForm(doc, { username: "alice@example.com", password: "demo-value" });
  assert.equal(result.filledUsername, true);
  assert.equal(result.filledPassword, true);
  assert.equal(userInput.value, "alice@example.com");
  assert.equal(passInput.value, "demo-value");
  assert.deepEqual(userEvents, ["input", "change"]);
  assert.deepEqual(passEvents, ["input", "change"]);
});

test("origin boundary rejects forged req.origin and opaque null origins", async () => {
  const mockPort = createMockPort((envelope) => ({
    version: 1,
    request_id: envelope.request_id,
    ok: true,
    data: { accepted: true },
  }));
  const bridge = createNativeBridge({ connectNative: () => mockPort });
  const router = createMessageRouter({ bridge, extensionId: "ext-freshwarden" });

  // Untrusted extension sender ID is denied
  const badExt = await router.handleMessage(
    { type: "freshwarden:status" },
    { id: "evil-extension" },
  );
  assert.equal(badExt.ok, false);
  assert.equal(badExt.error.code, "FORBIDDEN_SCOPE");

  // Content script cannot invoke popup-only status/totp/generate-password/match-uris
  for (const type of [
    "freshwarden:status",
    "freshwarden:match-uris",
    "freshwarden:totp",
    "freshwarden:generate-password",
  ]) {
    const res = await router.handleMessage(
      { type, url: "https://example.com", secret_or_uri: "JBSW" },
      { id: "ext-freshwarden", tab: { id: 1 }, origin: "https://example.com" },
    );
    assert.equal(res.ok, false);
    assert.equal(res.error.code, "FORBIDDEN_SCOPE");
  }

  // Forged passkey origin mismatch is rejected
  const forgedPasskey = await router.handleMessage(
    {
      type: "freshwarden:passkey-assert",
      req: {
        rp_id: "bank.example",
        challenge: "AQID",
        origin: "https://bank.example",
        user_verification: "required",
      },
    },
    { id: "ext-freshwarden", tab: { id: 1 }, origin: "https://evil.example" },
  );
  assert.equal(forgedPasskey.ok, false);
  assert.equal(forgedPasskey.error.code, "FORBIDDEN_SCOPE");

  // Opaque "null" sender origin is rejected even when sender.url is populated
  const nullSender = await router.handleMessage(
    {
      type: "freshwarden:passkey-assert",
      req: {
        rp_id: "example.com",
        challenge: "AQID",
        origin: "https://example.com",
      },
    },
    { id: "ext-freshwarden", tab: { id: 1 }, origin: "null", url: "https://example.com/frame" },
  );
  assert.equal(nullSender.ok, false);
  assert.equal(nullSender.error.code, "FORBIDDEN_SCOPE");

  // Forged draft origin/url is rejected
  const forgedDraft = await router.handleMessage(
    {
      type: "freshwarden:request-desktop-edit",
      draft: {
        mode: "save",
        origin: "https://bank.example",
        url: "https://bank.example/login",
      },
    },
    { id: "ext-freshwarden", tab: { id: 1 }, origin: "https://evil.example" },
  );
  assert.equal(forgedDraft.ok, false);
  assert.equal(forgedDraft.error.code, "FORBIDDEN_SCOPE");

  // content.mjs overwrites forged req.origin from window.location.origin and rejects "null"
  const relayed = [];
  const winListeners = [];
  const postedToWin = [];
  const mockWin = {
    location: { origin: "https://real.example", href: "https://real.example/login" },
    addEventListener(type, fn) {
      if (type === "message") winListeners.push(fn);
    },
    postMessage(data, targetOrigin) {
      postedToWin.push({ data, targetOrigin });
    },
  };
  const mockDoc = createMockDocument();
  const controller = createContentController({
    doc: mockDoc,
    win: mockWin,
    runtime: {
      sendMessage(msg, cb) {
        relayed.push(msg);
        if (msg.type === "freshwarden:passkey-list") {
          cb({
            ok: true,
            data: {
              credentials: [
                {
                  credential_id: "cred-origin-test",
                  rp_id: "real.example",
                  item_id: "item-1",
                  item_name: "Real Example",
                  user_name: "alice",
                },
              ],
            },
          });
          return;
        }
        cb({ ok: true, data: {} });
      },
    },
  });
  controller.start();
  winListeners[0]({
    source: mockWin,
    origin: "https://real.example",
    data: {
      channel: WEBAUTHN_CHANNEL,
      direction: "page-to-content",
      requestId: "r1",
      action: "assert",
      req: { rp_id: "real.example", challenge: "AQID", origin: "https://spoof.example" },
    },
  });
  await new Promise((r) => setTimeout(r, 10));
  const listRelayed = relayed.filter((m) => m.type === "freshwarden:passkey-list");
  assert.equal(listRelayed.length, 1);
  assert.equal(listRelayed[0].req.origin, "https://real.example");
  const overlay = mockDoc.getElementById("freshwarden-passkey-overlay");
  assert.ok(overlay, "passkey picker overlay must appear");
  const credBtn = overlay.querySelectorAll("button").find((b) => b.textContent.includes("Real Example"));
  assert.ok(credBtn, "picker must render matching credential button");
  credBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  const passkeyRelayed = relayed.filter((m) => m.type === "freshwarden:passkey-assert");
  assert.equal(passkeyRelayed.length, 1);
  assert.equal(passkeyRelayed[0].req.origin, "https://real.example");
  assert.equal(postedToWin[0].targetOrigin, "https://real.example");

  // webauthn_page rejects "null" origin and uses random hex request IDs
  const transportPosts = [];
  const opaqueWin = {
    location: { origin: "null" },
    addEventListener() {},
    postMessage(data, targetOrigin) {
      transportPosts.push({ data, targetOrigin });
    },
  };
  const opaqueTransport = createPostMessageTransport(opaqueWin);
  const opaqueResp = await opaqueTransport("assert", { rp_id: "x", challenge: "AQID" });
  assert.equal(opaqueResp.ok, false);
  assert.equal(opaqueResp.error.code, "FORBIDDEN_SCOPE");
  assert.equal(transportPosts.length, 0);

  const validTransport = createPostMessageTransport(mockWin);
  const pendingPromise = validTransport("assert", { rp_id: "real.example", challenge: "AQID" });
  const sentReq = postedToWin.find((p) => p.data.direction === "page-to-content");
  assert.match(sentReq.data.requestId, /^fw-pk-[0-9a-f]{32}$/);
  assert.equal(sentReq.targetOrigin, "https://real.example");
  winListeners[winListeners.length - 1]({
    source: mockWin,
    origin: "https://real.example",
    data: {
      channel: WEBAUTHN_CHANNEL,
      direction: "content-to-page",
      requestId: sentReq.data.requestId,
      response: { ok: true, data: {} },
    },
  });
  const resolved = await pendingPromise;
  assert.equal(resolved.ok, true);

  // Invalid WebAuthn options reject asynchronously instead of throwing synchronously
  const interceptor = createWebAuthnInterceptor({
    win: { location: { origin: "https://real.example" } },
    nav: { credentials: { async create() {}, async get() {} } },
    transport: async () => ({ ok: true, data: {} }),
  });
  const createRet = interceptor.handleCreate({ publicKey: { rp: { id: "real.example" } } });
  assert.equal(typeof createRet.then, "function");
  await assert.rejects(() => createRet, (err) => err.code === "INVALID_REQUEST");
});

test("background registers contextMenus.onClicked outside onInstalled", () => {
  let installedListener = null;
  let menuClickListeners = 0;
  let menuCreated = 0;
  const mockPort = createMockPort((envelope) => ({
    version: 1,
    request_id: envelope.request_id,
    ok: true,
    data: { accepted: true },
  }));
  const mockExt = {
    runtime: {
      id: "ext-fw",
      connectNative: () => mockPort,
      onMessage: { addListener() {} },
      onInstalled: {
        addListener(fn) {
          installedListener = fn;
        },
      },
    },
    contextMenus: {
      onClicked: {
        addListener() {
          menuClickListeners += 1;
        },
      },
      removeAll(cb) {
        cb?.();
      },
      create() {
        menuCreated += 1;
      },
    },
  };

  initBackground(mockExt);
  assert.equal(menuClickListeners, 1, "onClicked must register immediately on startup");
  assert.equal(menuCreated, 0, "menu items are created only in onInstalled");
  installedListener();
  assert.equal(menuCreated, 2);
});

test("sanitizePasskeyPayload allowlists fields and native bridge times out pending requests", async () => {
  const sanitizedCreate = sanitizePasskeyPayload(
    {
      rp_id: "example.com",
      rp_name: "Example",
      user_id: "AQID",
      user_name: "alice",
      user_display_name: "Alice",
      challenge: "BAUG",
      origin: "https://example.com",
      user_verification: "required",
      cipher_id: "should-drop",
      extra_evil: "should-drop",
    },
    "create",
  );
  assert.deepEqual(Object.keys(sanitizedCreate).sort(), [
    "challenge",
    "origin",
    "rp_id",
    "rp_name",
    "user_display_name",
    "user_id",
    "user_name",
    "user_verification",
  ]);
  assert.equal("cipher_id" in sanitizedCreate, false);
  assert.equal("extra_evil" in sanitizedCreate, false);

  const sanitizedAssert = sanitizePasskeyPayload(
    {
      rp_id: "example.com",
      challenge: "BAUG",
      origin: "https://example.com",
      credential_id: "cred-1",
      extra: 123,
    },
    "assert",
  );
  assert.equal(sanitizedAssert.user_verification, "preferred");
  assert.equal("extra" in sanitizedAssert, false);

  assert.throws(
    () =>
      sanitizePasskeyPayload(
        { rp_id: "example.com", challenge: "BAUG", user_verification: "bypass" },
        "assert",
      ),
    TypeError,
  );

  // Silent native port triggers bounded timeout and cleans pending map
  const silentPort = createMockPort(() => undefined);
  const bridge = createNativeBridge({
    connectNative: () => silentPort,
    requestTimeoutMs: 20,
  });
  const pendingPromise = bridge.send("Status");
  assert.equal(bridge.pendingCount(), 1);
  const timeoutResp = await pendingPromise;
  assert.equal(timeoutResp.ok, false);
  assert.equal(timeoutResp.error.code, "REQUEST_TIMEOUT");
  assert.equal(bridge.pendingCount(), 0);
});

test("findUsernameInput obeys priority order and skips disabled/readonly/hidden fields", () => {
  const hiddenText = new MockElement("input");
  hiddenText.type = "hidden";
  const disabledEmail = new MockElement("input");
  disabledEmail.type = "email";
  disabledEmail.disabled = true;
  const readonlyText = new MockElement("input");
  readonlyText.type = "text";
  readonlyText.readOnly = true;
  const namedUser = new MockElement("input");
  namedUser.type = "text";
  namedUser.setAttribute("name", "username");
  const emailInput = new MockElement("input");
  emailInput.type = "email";
  const acUser = new MockElement("input");
  acUser.type = "text";
  acUser.setAttribute("autocomplete", "username");

  const map = new Map([
    ['input[autocomplete="username"]', [acUser]],
    ['input[type="email"]', [disabledEmail, emailInput]],
    ['input[name*="user" i]', [namedUser]],
    ['input[type="text"]', [hiddenText, readonlyText, namedUser, acUser]],
  ]);
  const scope = {
    querySelectorAll(sel) {
      return map.get(sel) ?? [];
    },
  };
  assert.equal(findUsernameInput(scope), acUser);

  // Without autocomplete="username", email wins over text/name even if earlier in DOM
  map.set('input[autocomplete="username"]', []);
  assert.equal(findUsernameInput(scope), emailInput);
});

test("handleFormSubmit detects update mode and unlock button handles errors cleanly", async () => {
  const doc = createMockDocument();
  const win = {
    location: { origin: "https://example.com", href: "https://example.com/settings" },
    addEventListener() {},
    postMessage() {},
  };
  const controller = createContentController({
    doc,
    win,
    runtime: { sendMessage(_msg, cb) { cb({ ok: true, data: {} }); } },
  });

  const currentPw = new MockElement("input");
  currentPw.type = "password";
  currentPw.value = "old-pw";
  currentPw.setAttribute("autocomplete", "current-password");
  const newPw = new MockElement("input");
  newPw.type = "password";
  newPw.value = "new-pw";
  newPw.setAttribute("autocomplete", "new-password");
  const userField = new MockElement("input");
  userField.type = "email";
  userField.value = "alice@example.com";

  const form = {
    querySelectorAll(sel) {
      if (sel === 'input[type="password"]') return [currentPw, newPw];
      if (sel === 'input[type="email"]') return [userField];
      return [];
    },
  };
  controller.handleFormSubmit({ target: form });
  const bar = doc.getElementById("freshwarden-save-update-bar");
  assert.ok(bar, "save/update bar must appear on password change form submit");
  assert.match(bar.children[0].children[0].textContent, /变更/);

  // Inline unlock button disables on click and re-enables with error message on failure
  let callCount = 0;
  const prompt = renderLockedUnlockPrompt({
    doc,
    reason: "passkey_assert:https://example.com",
    onUnlock: async () => {
      callCount += 1;
      return { ok: false, error: { code: "NATIVE_HOST_UNAVAILABLE", message: "桌面端未启动" } };
    },
  });
  const unlockBtn = prompt.element
    .querySelectorAll("button")
    .find((b) => b.textContent.includes("解锁 FreshWarden"));
  unlockBtn.click();
  assert.equal(unlockBtn.disabled, true);
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(callCount, 1);
  assert.equal(unlockBtn.disabled, false);
  assert.equal(unlockBtn.textContent, "解锁 FreshWarden");
  assert.match(prompt.element.children[0].children[0].textContent, /桌面端未启动/);
});

test("inline-matches and inline-fill are origin-bound and strip secrets from match lists", async () => {
  const seenRequests = [];
  const bridge = {
    async send(req) {
      seenRequests.push(req);
      if (req === "Status") {
        return { ok: true, data: { unlocked: true } };
      }
      if (req.MatchUris) {
        return {
          ok: true,
          data: [
            {
              id: "item-norm",
              cipher_type: 1,
              name: "Work Login",
              subtitle: "bob@example.com",
              has_totp: false,
              has_passkey: false,
              favorite: false,
              password: "should-never-leak-in-matches",
            },
            {
              id: "item-fav",
              cipher_type: 1,
              name: "Main Login",
              subtitle: "alice@example.com",
              has_totp: true,
              has_passkey: true,
              favorite: true,
            },
            {
              id: "item-note",
              cipher_type: 2,
              name: "Secret Note",
              subtitle: "",
            },
            {
              id: "item-trashed",
              cipher_type: 1,
              name: "Old Login",
              subtitle: "old@example.com",
              deleted_date: "2026-12-01T00:00:00Z",
            },
          ],
        };
      }
      if (req.GetFillCredentials) {
        return {
          ok: true,
          data: {
            id: req.GetFillCredentials.id,
            name: "Main Login",
            username: "alice@example.com",
            password: "super-secret-password",
            totp_code: "123456",
          },
        };
      }
      return { ok: false, error: { code: "UNKNOWN_ERROR", message: "unexpected" } };
    },
  };

  const router = createMessageRouter({ bridge, extensionId: "ext-freshwarden" });

  // Popup-only get-fill-credentials must remain forbidden to content scripts
  const popupOnly = await router.handleMessage(
    { type: "freshwarden:get-fill-credentials", id: "item-fav", url: "https://example.com/login" },
    { id: "ext-freshwarden", tab: { id: 1 }, origin: "https://example.com", url: "https://example.com/login" },
  );
  assert.equal(popupOnly.ok, false);
  assert.equal(popupOnly.error.code, "FORBIDDEN_SCOPE");

  // Opaque sender origin is rejected for both inline-matches and inline-fill
  const opaqueMatch = await router.handleMessage(
    { type: "freshwarden:inline-matches", url: "https://example.com/login" },
    { id: "ext-freshwarden", tab: { id: 1 }, origin: "null", url: "https://example.com/login" },
  );
  assert.equal(opaqueMatch.ok, false);
  assert.equal(opaqueMatch.error.code, "FORBIDDEN_SCOPE");

  // Spoofed message.url is ignored; sender.url is authoritative
  const matches = await router.handleMessage(
    { type: "freshwarden:inline-matches", url: "https://evil.example/login" },
    { id: "ext-freshwarden", tab: { id: 1 }, origin: "https://example.com", url: "https://example.com/login" },
  );
  assert.equal(matches.ok, true);
  assert.equal(matches.data.unlocked, true);
  assert.equal(matches.data.origin, "https://example.com");
  assert.equal(matches.data.items.length, 2);
  assert.equal(matches.data.items[0].id, "item-fav");
  assert.equal(matches.data.items[0].has_totp, true);
  assert.equal("password" in matches.data.items[1], false);
  assert.equal(
    seenRequests.find((r) => typeof r === "object" && r.MatchUris).MatchUris.url,
    "https://example.com/login",
  );

  // inline-fill ignores spoofed URL and calls GetFillCredentials with sender.url
  const filled = await router.handleMessage(
    { type: "freshwarden:inline-fill", id: "item-fav", url: "https://evil.example/login" },
    { id: "ext-freshwarden", tab: { id: 1 }, origin: "https://example.com", url: "https://example.com/login" },
  );
  assert.equal(filled.ok, true);
  assert.equal(filled.data.username, "alice@example.com");
  assert.equal(filled.data.password, "super-secret-password");
  assert.equal(filled.data.totp_code, "123456");
  assert.deepEqual(
    seenRequests.find((r) => typeof r === "object" && r.GetFillCredentials),
    { GetFillCredentials: { id: "item-fav", url: "https://example.com/login" } },
  );
});

test("inline autofill picker supports click, keyboard navigation, Escape, locked prompt, and single-step fill", async () => {
  const doc = createMockDocument();
  const win = {
    location: { origin: "https://example.com", href: "https://example.com/login" },
    innerWidth: 1280,
    innerHeight: 720,
    addEventListener() {},
    postMessage() {},
  };

  const userInput = new MockElement("input");
  userInput.type = "email";
  userInput.setAttribute("autocomplete", "username");
  userInput.getBoundingClientRect = () => ({ top: 100, left: 200, right: 500, bottom: 136, width: 300, height: 36 });

  const pwInput = new MockElement("input");
  pwInput.type = "password";
  pwInput.getBoundingClientRect = () => ({ top: 150, left: 200, right: 500, bottom: 186, width: 300, height: 36 });

  const totpInput = new MockElement("input");
  totpInput.type = "text";
  totpInput.setAttribute("autocomplete", "one-time-code");

  const searchInput = new MockElement("input");
  searchInput.type = "search";
  searchInput.setAttribute("name", "q");

  assert.equal(isAutofillTargetInput(userInput), true);
  assert.equal(isAutofillTargetInput(pwInput), true);
  assert.equal(isAutofillTargetInput(searchInput), false);

  const form = {
    querySelectorAll(sel) {
      if (sel === 'input[autocomplete="username"]') return [userInput];
      if (sel === 'input[type="email"]') return [userInput];
      if (sel === 'input[type="password"]') return [pwInput];
      return [];
    },
    querySelector(sel) {
      if (sel.includes("one-time-code")) return totpInput;
      if (sel === 'input[type="password"]') return pwInput;
      return null;
    },
  };
  userInput.closest = () => form;
  pwInput.closest = () => form;
  doc.querySelectorAll = (sel) => (sel === 'input[type="password"]' ? [pwInput] : []);

  let lockedMode = false;
  let unlockRequests = 0;
  const fillCalls = [];
  const controller = createInlineAutofillController({
    doc,
    win,
    sendToBackground: async (msg) => {
      if (msg.type === "freshwarden:inline-matches") {
        if (lockedMode) {
          return { ok: true, data: { unlocked: false, origin: "https://example.com", items: [] } };
        }
        return {
          ok: true,
          data: {
            unlocked: true,
            origin: "https://example.com",
            items: [
              { id: "acct-1", name: "Primary", username: "alice@example.com", has_totp: true },
              { id: "acct-2", name: "Secondary", username: "bob@example.com", has_totp: false },
            ],
          },
        };
      }
      if (msg.type === "freshwarden:inline-fill") {
        fillCalls.push(msg.id);
        return {
          ok: true,
          data:
            msg.id === "acct-2"
              ? { username: "bob@example.com", password: "bob-password", totp_code: "654321" }
              : { username: "alice@example.com", password: "alice-password", totp_code: "123456" },
        };
      }
      if (msg.type === "freshwarden:request-desktop-unlock") {
        unlockRequests += 1;
        return { ok: true, data: { accepted: true } };
      }
      return { ok: false };
    },
  });

  // Focus opens picker with activeIndex = -1; Enter does not hijack submit until navigated
  controller.handleFocusIn({ target: userInput });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(controller.getState().popoverOpen, true);
  assert.equal(controller.getState().activeIndex, -1);
  assert.equal(controller.getState().items.length, 2);

  let enterPrevented = false;
  controller.handleKeyDown({
    key: "Enter",
    preventDefault() {
      enterPrevented = true;
    },
  });
  assert.equal(enterPrevented, false, "Enter with activeIndex = -1 must not hijack manual submit");
  assert.equal(fillCalls.length, 0);
  assert.equal(controller.getState().popoverOpen, false);

  // Reopen, ArrowDown twice (0 -> 1) + Enter fills second account (+ TOTP)
  await controller.openForInput(userInput, { forceRefresh: true });
  assert.equal(controller.getState().activeIndex, -1);
  controller.handleKeyDown({ key: "ArrowDown", preventDefault() {} });
  assert.equal(controller.getState().activeIndex, 0);
  controller.handleKeyDown({ key: "ArrowDown", preventDefault() {} });
  assert.equal(controller.getState().activeIndex, 1);
  controller.handleKeyDown({ key: "Enter", preventDefault() {} });
  await new Promise((r) => setTimeout(r, 15));
  assert.deepEqual(fillCalls, ["acct-2"]);
  assert.equal(userInput.value, "bob@example.com");
  assert.equal(pwInput.value, "bob-password");
  assert.equal(totpInput.value, "654321");
  assert.equal(controller.getState().popoverOpen, false);

  // Clicking first option fills first account
  await controller.openForInput(pwInput, { forceRefresh: true });
  const options = controller.getPopover().querySelectorAll("button").filter((b) => b.getAttribute("role") === "option");
  assert.equal(options.length, 2);
  options[0].click();
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(userInput.value, "alice@example.com");
  assert.equal(pwInput.value, "alice-password");
  assert.equal(totpInput.value, "123456");

  // Escape closes popover
  await controller.openForInput(userInput, { forceRefresh: true });
  controller.handleKeyDown({ key: "Escape", preventDefault() {} });
  assert.equal(controller.getState().popoverOpen, false);

  // Locked vault shows unlock button without auto-requesting unlock
  lockedMode = true;
  await controller.openForInput(userInput, { forceRefresh: true });
  assert.equal(unlockRequests, 0);
  const unlockBtn = controller.getPopover().querySelectorAll("button").find((b) => b.textContent.includes("解锁 FreshWarden"));
  assert.ok(unlockBtn, "expected unlock button when locked");
  unlockBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(unlockRequests, 1);

  // Single-step username-only page fills preferredInput cleanly
  const singleUser = new MockElement("input");
  singleUser.type = "email";
  const singleRes = fillLoginForm(
    { querySelectorAll: () => [], querySelector: () => null },
    { username: "solo@example.com", password: "pw" },
    singleUser,
  );
  assert.deepEqual(singleRes, { filledUsername: true, filledPassword: false, filledTotp: false });
  assert.equal(singleUser.value, "solo@example.com");
});

test("post-login pending save/update survives navigation, checks same-site, dedupes unchanged, and sends password once on confirm", async () => {
  const sentToAgent = [];
  let checkAction = "unchanged";
  const bridge = {
    async send(req) {
      sentToAgent.push(req);
      if (req.CheckCredentialSave) {
        if (checkAction === "unchanged") {
          return { ok: true, data: { action: "unchanged", item_id: "item-1", item_name: "Example" } };
        }
        if (checkAction === "update") {
          return {
            ok: true,
            data: {
              action: "update",
              item_id: "item-1",
              item_name: "Example",
              existing_username: "alice@example.com",
            },
          };
        }
        return { ok: true, data: { action: "save", item_id: null, item_name: null } };
      }
      if (req.RequestDesktopEdit) {
        return { ok: true, data: { accepted: true } };
      }
      return { ok: false, error: { code: "UNKNOWN_ERROR", message: "unexpected" } };
    },
  };

  let ttlCallback = null;
  const router = createMessageRouter({
    bridge,
    extensionId: "ext-freshwarden",
    pendingSaveTtlMs: 60000,
    setTimeoutFn: (fn) => {
      ttlCallback = fn;
      return 99;
    },
    clearTimeoutFn: () => {},
  });

  // 1. Unchanged credential does not create a pending save
  const unchanged = await router.handleMessage(
    { type: "freshwarden:capture-login", username: "alice@example.com", password: "same-pw", title: "Login" },
    { id: "ext-freshwarden", tab: { id: 7 }, origin: "https://auth.example.com", url: "https://auth.example.com/login" },
  );
  assert.equal(unchanged.ok, true);
  assert.equal(unchanged.data.action, "unchanged");
  const afterUnchanged = await router.handleMessage(
    { type: "freshwarden:get-pending-save" },
    { id: "ext-freshwarden", tab: { id: 7 }, origin: "https://auth.example.com", url: "https://auth.example.com/home" },
  );
  assert.equal(afterUnchanged.data, null);

  // 2. Updated credential is stored ephemerally without returning password to content scripts
  checkAction = "update";
  const captured = await router.handleMessage(
    { type: "freshwarden:capture-login", username: "alice@example.com", password: "new-pw-value", title: "Example Sign In" },
    { id: "ext-freshwarden", tab: { id: 7 }, origin: "https://auth.example.com", url: "https://auth.example.com/login" },
  );
  assert.equal(captured.ok, true);
  assert.equal(captured.data.action, "update");
  assert.equal("password" in captured.data, false);
  assert.ok(captured.data.token);

  // Cross-site origin cannot read or confirm pending save
  const crossSite = await router.handleMessage(
    { type: "freshwarden:get-pending-save" },
    { id: "ext-freshwarden", tab: { id: 7 }, origin: "https://evil.org", url: "https://evil.org/steal" },
  );
  assert.equal(crossSite.data, null);

  // Cross-subdomain origin cannot read pending save (strict exact origin comparison)
  const crossSubdomain = await router.handleMessage(
    { type: "freshwarden:get-pending-save" },
    { id: "ext-freshwarden", tab: { id: 7 }, origin: "https://app.example.com", url: "https://app.example.com/dashboard" },
  );
  assert.equal(crossSubdomain.data, null);

  // Same-origin redirect restores the pending save bar summary
  const restored = await router.handleMessage(
    { type: "freshwarden:get-pending-save" },
    { id: "ext-freshwarden", tab: { id: 7 }, origin: "https://auth.example.com", url: "https://auth.example.com/dashboard" },
  );
  assert.equal(restored.data.token, captured.data.token);
  assert.equal("password" in restored.data, false);

  // Confirming on exact origin forwards id + password + url to RequestDesktopEdit once and wipes memory
  const confirmed = await router.handleMessage(
    { type: "freshwarden:confirm-pending-save", token: captured.data.token, mode: "update" },
    { id: "ext-freshwarden", tab: { id: 7 }, origin: "https://auth.example.com", url: "https://auth.example.com/dashboard" },
  );
  assert.equal(confirmed.ok, true);
  const editReq = sentToAgent.find((r) => Boolean(r.RequestDesktopEdit));
  assert.ok(editReq);
  assert.equal(editReq.RequestDesktopEdit.draft.id, "item-1");
  assert.equal(editReq.RequestDesktopEdit.draft.password, "new-pw-value");
  assert.equal(editReq.RequestDesktopEdit.draft.url, "https://auth.example.com/login");

  const replay = await router.handleMessage(
    { type: "freshwarden:confirm-pending-save", token: captured.data.token, mode: "update" },
    { id: "ext-freshwarden", tab: { id: 7 }, origin: "https://auth.example.com", url: "https://auth.example.com/dashboard" },
  );
  assert.equal(replay.ok, false);
  assert.equal(replay.error.code, "FORBIDDEN_SCOPE");

  // 3. TTL expiry wipes pending save cleanly
  checkAction = "save";
  await router.handleMessage(
    { type: "freshwarden:capture-login", username: "bob@example.com", password: "pw", title: "New" },
    { id: "ext-freshwarden", tab: { id: 9 }, origin: "https://example.com", url: "https://example.com/login" },
  );
  assert.equal(typeof ttlCallback, "function");
  ttlCallback();
  const afterTtl = await router.handleMessage(
    { type: "freshwarden:get-pending-save" },
    { id: "ext-freshwarden", tab: { id: 9 }, origin: "https://example.com", url: "https://example.com/home" },
  );
  assert.equal(afterTtl.data, null);

  // 4. Content controller SPA click capture + post-navigation restore
  const doc = createMockDocument();
  const win = {
    location: { origin: "https://app.example.com", href: "https://app.example.com/dashboard" },
    addEventListener() {},
    postMessage() {},
  };
  const confirmedCalls = [];
  const runtime = {
    sendMessage(msg, cb) {
      if (msg.type === "freshwarden:get-pending-save") {
        cb({
          ok: true,
          data: {
            token: "fw-save-42",
            action: "save",
            mode: "save",
            origin: "https://auth.example.com",
            url: "https://auth.example.com/login",
            title: "Example",
            username: "bob@example.com",
            has_password: true,
          },
        });
        return;
      }
      if (msg.type === "freshwarden:capture-login") {
        cb({
          ok: true,
          data: {
            token: "fw-save-43",
            action: "save",
            mode: "save",
            origin: "https://app.example.com",
            url: "https://app.example.com/login",
            title: "SPA Login",
            username: "spa@example.com",
            has_password: true,
          },
        });
        return;
      }
      if (msg.type === "freshwarden:confirm-pending-save") {
        confirmedCalls.push(msg);
        cb({ ok: true, data: { accepted: true } });
        return;
      }
      cb({ ok: true, data: {} });
    },
  };
  const controller = createContentController({ doc, win, runtime });
  controller.start();
  await new Promise((r) => setTimeout(r, 15));
  const restoredBar = doc.getElementById("freshwarden-save-update-bar");
  assert.ok(restoredBar, "pending save bar must restore after navigation");
  const saveBtn = restoredBar.querySelectorAll("button").find((b) => b.textContent === "保存");
  saveBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(confirmedCalls.length, 1);
  assert.equal(confirmedCalls[0].token, "fw-save-42");

  // SPA click capture without form submit
  const spaUser = new MockElement("input");
  spaUser.type = "email";
  spaUser.value = "spa@example.com";
  const spaPw = new MockElement("input");
  spaPw.type = "password";
  spaPw.value = "spa-secret-pw";
  doc.querySelectorAll = (sel) => (sel === 'input[type="password"]' ? [spaPw] : sel === 'input[type="email"]' ? [spaUser] : []);
  const spaBtn = new MockElement("button");
  spaBtn.type = "button";
  spaBtn.textContent = "Sign in";
  controller.handleTrackedInput({ target: spaUser });
  controller.handleTrackedInput({ target: spaPw });
  controller.handleSpaSubmitClick({ target: spaBtn });
  await new Promise((r) => setTimeout(r, 15));
  const spaBar = doc.getElementById("freshwarden-save-update-bar");
  assert.ok(spaBar, "SPA login button click must show save/update bar");
  assert.match(spaBar.children[0].children[0].textContent, /spa@example\.com/);
});

test("inline-matches sorts by last_used_utc DESC then favorite DESC", async () => {
  const bridge = {
    async send(req) {
      if (req === "Status") return { ok: true, data: { unlocked: true } };
      if (req.MatchUris) {
        return {
          ok: true,
          data: [
            { id: "fav-unused", cipher_type: 1, name: "Fav Unused", favorite: true },
            { id: "old-used", cipher_type: 1, name: "Old Used", favorite: false, last_used_utc: 1000 },
            { id: "new-used", cipher_type: 1, name: "New Used", favorite: false, last_used_utc: 5000 },
            { id: "plain-unused", cipher_type: 1, name: "Plain Unused", favorite: false },
          ],
        };
      }
      if (req.RecordItemUse) {
        return { ok: true, data: { id: req.RecordItemUse.id, last_used_utc: 9000 } };
      }
      return { ok: false, error: { code: "UNKNOWN_ERROR", message: "unexpected" } };
    },
  };
  const router = createMessageRouter({ bridge, extensionId: "ext-freshwarden" });

  const resp = await router.handleMessage(
    { type: "freshwarden:inline-matches", url: "https://example.com/login" },
    { id: "ext-freshwarden", tab: { id: 1 }, origin: "https://example.com", url: "https://example.com/login" },
  );
  assert.equal(resp.ok, true);
  assert.deepEqual(
    resp.data.items.map((item) => item.id),
    ["new-used", "old-used", "fav-unused", "plain-unused"],
  );

  // Content script cannot invoke popup-only record-item-use.
  const denied = await router.handleMessage(
    { type: "freshwarden:record-item-use", id: "new-used" },
    { id: "ext-freshwarden", tab: { id: 1 }, origin: "https://example.com", url: "https://example.com/login" },
  );
  assert.equal(denied.ok, false);
  assert.equal(denied.error.code, "FORBIDDEN_SCOPE");

  // Popup can invoke record-item-use.
  const allowed = await router.handleMessage(
    { type: "freshwarden:record-item-use", id: "new-used" },
    { id: "ext-freshwarden" },
  );
  assert.equal(allowed.ok, true);
  assert.equal(allowed.data.last_used_utc, 9000);
});

test("default password manager binding toggles privacy.services.passwordSavingEnabled", async () => {
  let state = { value: true, levelOfControl: "controllable_by_this_extension" };
  const calls = [];
  const ext = {
    privacy: {
      services: {
        passwordSavingEnabled: {
          async get() {
            calls.push(["get"]);
            return { ...state };
          },
          async set(arg) {
            calls.push(["set", arg]);
            state = { value: arg.value, levelOfControl: "controlled_by_this_extension" };
          },
          async clear() {
            calls.push(["clear"]);
            state = { value: true, levelOfControl: "controllable_by_this_extension" };
          },
        },
      },
    },
  };

  const initial = await getDefaultPasswordManagerState(ext);
  assert.deepEqual(initial, {
    supported: true,
    enabled: false,
    controllable: true,
    levelOfControl: "controllable_by_this_extension",
  });

  const enabled = await setDefaultPasswordManager(ext, true);
  assert.equal(enabled.enabled, true);
  assert.deepEqual(calls.find((c) => c[0] === "set"), ["set", { value: false }]);

  const disabled = await setDefaultPasswordManager(ext, false);
  assert.equal(disabled.enabled, false);
  assert.ok(calls.some((c) => c[0] === "clear"));

  const router = createMessageRouter({
    bridge: { async send() { return { ok: true, data: {} }; } },
    extensionId: "ext-freshwarden",
    ext,
  });
  const setResp = await router.handleMessage(
    { type: "freshwarden:set-default-pm", enabled: true },
    { id: "ext-freshwarden" },
  );
  assert.equal(setResp.ok, true);
  assert.equal(setResp.data.enabled, true);

  // Content script cannot change default password manager setting.
  const denied = await router.handleMessage(
    { type: "freshwarden:set-default-pm", enabled: false },
    { id: "ext-freshwarden", tab: { id: 1 }, origin: "https://example.com", url: "https://example.com/login" },
  );
  assert.equal(denied.ok, false);
  assert.equal(denied.error.code, "FORBIDDEN_SCOPE");
});

test("webauthn_page passthroughs, full credential lists, fallback, InvalidStateError, and uvpa", async () => {
  let nativeGetCalls = 0;
  let nativeCreateCalls = 0;
  const origUvpa = async () => false;
  const mockWin = {
    location: { origin: "https://example.com" },
    PublicKeyCredential: {
      isUserVerifyingPlatformAuthenticatorAvailable: origUvpa,
    },
  };
  const mockNav = {
    credentials: {
      async get(opts) {
        nativeGetCalls += 1;
        return { native: true, kind: "get", opts };
      },
      async create(opts) {
        nativeCreateCalls += 1;
        return { native: true, kind: "create", opts };
      },
    },
  };

  let transportResp = { ok: false, fallback: true };
  let transportCalls = 0;
  const interceptor = createWebAuthnInterceptor({
    win: mockWin,
    nav: mockNav,
    transport: async () => {
      transportCalls += 1;
      return transportResp;
    },
  });
  interceptor.install();

  // isUserVerifyingPlatformAuthenticatorAvailable returns true while installed, restored on uninstall.
  assert.equal(
    await mockWin.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(),
    true,
  );

  // Full allow_credential_ids and exclude_credential_ids serialization.
  const serializedGet = serializeAssertOptions(
    {
      rpId: "example.com",
      challenge: new Uint8Array([1, 2]),
      allowCredentials: [
        { type: "public-key", id: new Uint8Array([10, 20]) },
        { type: "public-key", id: new Uint8Array([30, 40]) },
      ],
    },
    "https://example.com",
  );
  assert.equal(serializedGet.allow_credential_ids.length, 2);
  assert.equal(serializedGet.credential_id, serializedGet.allow_credential_ids[0]);

  const serializedCreate = serializeCreateOptions(
    {
      rp: { id: "example.com", name: "Example" },
      user: { id: new Uint8Array([1]), name: "alice" },
      challenge: new Uint8Array([3, 4]),
      excludeCredentials: [
        { type: "public-key", id: new Uint8Array([50]) },
        { type: "public-key", id: new Uint8Array([60]) },
      ],
    },
    "https://example.com",
  );
  assert.equal(serializedCreate.exclude_credential_ids.length, 2);

  // mediation: "conditional" passes directly to native get without calling transport.
  const condRes = await mockNav.credentials.get({
    mediation: "conditional",
    publicKey: { rpId: "example.com", challenge: new Uint8Array([1]) },
  });
  assert.equal(condRes.native, true);
  assert.equal(transportCalls, 0);

  // cross-platform attachment passes directly to native create without calling transport.
  const crossRes = await mockNav.credentials.create({
    publicKey: {
      rp: { id: "example.com" },
      user: { id: new Uint8Array([1]), name: "a" },
      challenge: new Uint8Array([1]),
      authenticatorSelection: { authenticatorAttachment: "cross-platform" },
    },
  });
  assert.equal(crossRes.native, true);
  assert.equal(transportCalls, 0);

  // pubKeyCredParams without ES256 (-7) passes directly to native create.
  const rs256Res = await mockNav.credentials.create({
    publicKey: {
      rp: { id: "example.com" },
      user: { id: new Uint8Array([1]), name: "a" },
      challenge: new Uint8Array([1]),
      pubKeyCredParams: [{ type: "public-key", alg: -257 }],
    },
  });
  assert.equal(rs256Res.native, true);
  assert.equal(transportCalls, 0);

  // { ok: false, fallback: true } invokes native originalGet.
  const fallbackRes = await mockNav.credentials.get({
    publicKey: { rpId: "example.com", challenge: new Uint8Array([1]) },
  });
  assert.equal(fallbackRes.native, true);
  assert.equal(nativeGetCalls, 2);
  assert.equal(nativeCreateCalls, 2);
  assert.equal(transportCalls, 1);

  // CREDENTIAL_EXCLUDED maps to InvalidStateError.
  transportResp = {
    ok: false,
    error: { code: "CREDENTIAL_EXCLUDED", message: "already exists" },
  };
  await assert.rejects(
    () =>
      mockNav.credentials.create({
        publicKey: {
          rp: { id: "example.com" },
          user: { id: new Uint8Array([1]), name: "a" },
          challenge: new Uint8Array([1]),
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        },
      }),
    (err) => err.name === "InvalidStateError" && err.code === "CREDENTIAL_EXCLUDED",
  );

  interceptor.uninstall();
  assert.equal(
    mockWin.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable,
    origUvpa,
  );
});

test("content passkey overlays handle empty fallback, locked retry, create targets, excluded and offline", async () => {
  // sanitizePasskeyPayload enforces persist_mode rules.
  const createNew = sanitizePasskeyPayload(
    {
      rp_id: "example.com",
      user_id: "dTE",
      challenge: "AQID",
      persist_mode: "create_new",
      item_name: " My Site ",
      exclude_credential_ids: ["ex-1", ""],
    },
    "create",
  );
  assert.equal(createNew.persist_mode, "create_new");
  assert.equal(createNew.item_name, "My Site");
  assert.deepEqual(createNew.exclude_credential_ids, ["ex-1"]);
  assert.throws(() =>
    sanitizePasskeyPayload(
      { rp_id: "example.com", user_id: "dTE", challenge: "AQID", persist_mode: "attach_existing" },
      "create",
    ),
  );
  const attach = sanitizePasskeyPayload(
    {
      rp_id: "example.com",
      user_id: "dTE",
      challenge: "AQID",
      persist_mode: "attach_existing",
      cipher_id: "cipher-1",
    },
    "create",
  );
  assert.equal(attach.cipher_id, "cipher-1");

  // 1. Empty PasskeyList resolves with fallback: true.
  const posted = [];
  const doc = createMockDocument();
  const mockWin = {
    location: { origin: "https://example.com", href: "https://example.com" },
    addEventListener() {},
    postMessage(data) {
      posted.push(data);
    },
  };
  let mode = "empty";
  const sent = [];
  const ctrl = createContentController({
    doc,
    win: mockWin,
    runtime: {
      sendMessage(msg, cb) {
        sent.push(msg);
        if (msg.type === "freshwarden:passkey-list") {
          if (mode === "locked") {
            cb({ ok: false, error: { code: "LOCKED", message: "locked" } });
            return;
          }
          cb({ ok: true, data: { credentials: [] } });
          return;
        }
        if (msg.type === "freshwarden:passkey-create-context") {
          if (mode === "excluded") {
            cb({ ok: true, data: { online: true, excluded_match: true, candidates: [] } });
            return;
          }
          if (mode === "offline") {
            cb({ ok: true, data: { online: false, excluded_match: false, candidates: [] } });
            return;
          }
          cb({
            ok: true,
            data: {
              online: true,
              excluded_match: false,
              candidates: [
                { id: "w-1", name: "Writable", username: "alice", writable: true, reason: null },
                { id: "ro-1", name: "ReadOnly", username: "org", writable: false, reason: "read_only" },
              ],
            },
          });
          return;
        }
        if (msg.type === "freshwarden:passkey-create") {
          cb({ ok: true, data: { credential_id: "new-cred" } });
          return;
        }
        cb({ ok: true, data: {} });
      },
    },
  });

  const emitPage = (requestId, action, req) =>
    ctrl.handleWindowMessage({
      source: mockWin,
      origin: "https://example.com",
      data: { channel: WEBAUTHN_CHANNEL, direction: "page-to-content", requestId, action, req },
    });

  emitPage("p-empty", "assert", { rp_id: "example.com", challenge: "AQID" });
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(posted.find((p) => p.requestId === "p-empty").response.fallback, true);

  // 2. Locked list overlay retries and falls back once empty.
  mode = "locked";
  emitPage("p-locked", "assert", { rp_id: "example.com", challenge: "AQID" });
  await new Promise((r) => setTimeout(r, 10));
  mode = "empty";
  const retryBtn = doc
    .getElementById("freshwarden-passkey-overlay")
    .querySelectorAll("button")
    .find((b) => b.textContent.includes("已解锁，重试"));
  assert.ok(retryBtn);
  retryBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(posted.find((p) => p.requestId === "p-locked").response.fallback, true);

  // 3. Create overlay: excluded_match cancel returns CREDENTIAL_EXCLUDED.
  mode = "excluded";
  emitPage("p-excl", "create", { rp_id: "example.com", user_id: "dTE", challenge: "AQID" });
  await new Promise((r) => setTimeout(r, 10));
  doc
    .getElementById("freshwarden-passkey-overlay")
    .querySelectorAll("button")
    .find((b) => b.textContent === "关闭")
    .click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(posted.find((p) => p.requestId === "p-excl").response.error.code, "CREDENTIAL_EXCLUDED");

  // 4. Create overlay: offline allows fallback to browser/hardware key.
  mode = "offline";
  emitPage("p-off", "create", { rp_id: "example.com", user_id: "dTE", challenge: "AQID" });
  await new Promise((r) => setTimeout(r, 10));
  doc
    .getElementById("freshwarden-passkey-overlay")
    .querySelectorAll("button")
    .find((b) => b.textContent.includes("改用浏览器/硬件密钥"))
    .click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(posted.find((p) => p.requestId === "p-off").response.fallback, true);

  // 5. Create overlay: read-only candidate disabled, writable candidate attaches cleanly.
  mode = "ok";
  emitPage("p-create", "create", {
    rp_id: "example.com",
    rp_name: "Example",
    user_id: "dTE",
    user_name: "alice",
    challenge: "AQID",
  });
  await new Promise((r) => setTimeout(r, 10));
  const createOverlay = doc.getElementById("freshwarden-passkey-overlay");
  const buttons = createOverlay.querySelectorAll("button");
  const roBtn = buttons.find((b) => b.getAttribute("data-cipher-id") === "ro-1");
  const wBtn = buttons.find((b) => b.getAttribute("data-cipher-id") === "w-1");
  assert.equal(roBtn.disabled, true);
  assert.ok(roBtn.textContent.includes("只读"));
  wBtn.click();
  buttons.find((b) => b.textContent === "保存通行密钥").click();
  await new Promise((r) => setTimeout(r, 10));
  const createMsg = sent.find((m) => m.type === "freshwarden:passkey-create");
  assert.equal(createMsg.req.persist_mode, "attach_existing");
  assert.equal(createMsg.req.cipher_id, "w-1");
  assert.equal(posted.find((p) => p.requestId === "p-create").response.ok, true);
});

test("popup renders Passkey badge when item.has_passkey is true", async () => {
  const { createPopupController } = await import("../src/popup.mjs");
  const elements = new Map();
  const doc = createMockDocument();
  const makeEl = (id) => {
    const el = new MockElement("div");
    el.setAttribute("id", id);
    el.replaceChildren = function (...nodes) {
      this.children = [];
      for (const n of nodes) this.appendChild(n);
    };
    elements.set(id, el);
    return el;
  };
  for (const id of [
    "fw-status-badge",
    "fw-refresh-btn",
    "fw-version-banner",
    "fw-error-banner",
    "fw-locked-panel",
    "fw-unlock-btn",
    "fw-current-url",
    "fw-desktop-edit-btn",
    "fw-matches-list",
    "fw-matches-empty",
    "fw-totp-section",
    "fw-totp-code",
    "fw-totp-remaining",
    "fw-totp-copy-btn",
  ]) {
    makeEl(id);
  }
  const origGetById = doc.getElementById.bind(doc);
  doc.getElementById = (id) => elements.get(id) ?? origGetById(id);

  const popup = createPopupController({
    doc,
    runtime: {
      sendMessage(msg, cb) {
        if (msg.type === "freshwarden:status") {
          cb({ ok: true, data: { unlocked: true } });
          return;
        }
        if (msg.type === "freshwarden:match-uris") {
          cb({
            ok: true,
            data: [
              { id: "1", name: "WithPK", subtitle: "alice", has_passkey: true, has_totp: false },
              { id: "2", name: "NoPK", subtitle: "bob", has_passkey: false, has_totp: false },
            ],
          });
          return;
        }
        cb({ ok: true, data: {} });
      },
    },
    tabs: {
      query(_q, cb) {
        cb([{ id: 1, url: "https://example.com" }]);
      },
    },
  });
  await popup.refresh();
  const listItems = elements.get("fw-matches-list").children;
  assert.equal(listItems.length, 2);
  const hasBadge = (li) => {
    const found = [];
    const walk = (n) => {
      if (n.textContent === "Passkey") found.push(n);
      for (const c of n.children ?? []) walk(c);
    };
    walk(li);
    return found.length > 0;
  };
  assert.equal(hasBadge(listItems[0]), true);
  assert.equal(hasBadge(listItems[1]), false);
});


test("popup item-totp button gates on item.has_totp and routes freshwarden:item-totp without raw secret", async () => {
  const { createPopupController } = await import("../src/popup.mjs");
  const bridgeSent = [];
  const bridge = {
    async send(req) {
      bridgeSent.push(req);
      if (req.GetItemTotp) {
        return {
          ok: true,
          data: { code: "482910", remaining_secs: 17, period: 30 },
        };
      }
      return { ok: true, data: {} };
    },
  };
  const router = createMessageRouter({ bridge, extensionId: "ext-fw" });

  // Content script cannot call popup-only freshwarden:item-totp
  const denied = await router.handleMessage(
    { type: "freshwarden:item-totp", id: "item-1", url: "https://example.com" },
    { id: "ext-fw", tab: { id: 1 }, origin: "https://example.com" },
  );
  assert.equal(denied.ok, false);
  assert.equal(denied.error.code, "FORBIDDEN_SCOPE");

  // Popup calls freshwarden:item-totp -> GetItemTotp { id, url }
  const elements = new Map();
  const doc = createMockDocument();
  const makeEl = (id) => {
    const el = new MockElement("div");
    el.setAttribute("id", id);
    el.hidden = true;
    el.replaceChildren = function (...nodes) {
      this.children = [];
      for (const n of nodes) this.appendChild(n);
    };
    elements.set(id, el);
    return el;
  };
  for (const id of [
    "fw-status-badge",
    "fw-refresh-btn",
    "fw-version-banner",
    "fw-error-banner",
    "fw-permission-banner",
    "fw-permission-text",
    "fw-permission-btn",
    "fw-locked-panel",
    "fw-unlock-btn",
    "fw-current-url",
    "fw-desktop-edit-btn",
    "fw-matches-list",
    "fw-matches-empty",
    "fw-totp-section",
    "fw-totp-code",
    "fw-totp-remaining",
    "fw-totp-copy-btn",
  ]) {
    makeEl(id);
  }
  const origGetById = doc.getElementById.bind(doc);
  doc.getElementById = (id) => elements.get(id) ?? origGetById(id);

  const popup = createPopupController({
    doc,
    runtime: {
      sendMessage(msg, cb) {
        if (msg.type === "freshwarden:status") {
          cb({ ok: true, data: { unlocked: true } });
          return;
        }
        if (msg.type === "freshwarden:match-uris") {
          // MatchUris returns has_totp: true and intentionally omits raw totp secret
          cb({
            ok: true,
            data: [
              { id: "item-totp", name: "MFA Account", subtitle: "alice", has_totp: true },
              { id: "item-no-totp", name: "Plain Account", subtitle: "bob", has_totp: false },
            ],
          });
          return;
        }
        void router.handleMessage(msg, { id: "ext-fw" }).then(cb);
      },
    },
    tabs: {
      query(_q, cb) {
        cb([{ id: 1, url: "https://example.com/login" }]);
      },
    },
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
  });

  await popup.refresh();
  const rows = elements.get("fw-matches-list").children;
  assert.equal(rows.length, 2);
  const totpBtn = rows[0].querySelectorAll("button").find((b) => b.textContent === "获取 TOTP");
  assert.ok(totpBtn, "TOTP button must render when item.has_totp is true without raw item.totp");
  assert.equal(
    rows[1].querySelectorAll("button").some((b) => b.textContent === "获取 TOTP"),
    false,
  );

  totpBtn.click();
  await new Promise((r) => setTimeout(r, 15));
  assert.deepEqual(bridgeSent, [
    { GetItemTotp: { id: "item-totp", url: "https://example.com/login" } },
  ]);
  assert.equal(elements.get("fw-totp-section").hidden, false);
  assert.equal(elements.get("fw-totp-code").textContent, "482910");
  assert.equal(elements.get("fw-totp-remaining").textContent, "17s");
});

test("callSettingApi supports 0-arity callback-only ChromeSetting and respects runtime.lastError", async () => {
  let settingState = { value: true, levelOfControl: "controllable_by_this_extension" };
  let simulatedLastError = null;

  // Variadic 0-arity wrappers (fn.length === 0) that return undefined and invoke callback asynchronously,
  // mirroring native Chrome/Firefox ChromeSetting APIs.
  const zeroAritySetting = {
    get(...args) {
      const cb = args[1];
      assert.equal(this.get.length, 0);
      queueMicrotask(() => cb({ ...settingState }));
    },
    set(...args) {
      const details = args[0];
      const cb = args[1];
      assert.equal(this.set.length, 0);
      queueMicrotask(() => {
        if (!simulatedLastError) {
          settingState = { value: details.value, levelOfControl: "controlled_by_this_extension" };
        }
        cb();
      });
    },
    clear(...args) {
      const cb = args[1];
      assert.equal(this.clear.length, 0);
      queueMicrotask(() => {
        if (!simulatedLastError) {
          settingState = { value: true, levelOfControl: "controllable_by_this_extension" };
        }
        cb();
      });
    },
  };

  const ext = {
    runtime: {
      get lastError() {
        return simulatedLastError;
      },
    },
    privacy: {
      services: {
        passwordSavingEnabled: zeroAritySetting,
      },
    },
  };

  const initial = await getDefaultPasswordManagerState(ext);
  assert.deepEqual(initial, {
    supported: true,
    enabled: false,
    controllable: true,
    levelOfControl: "controllable_by_this_extension",
  });

  const enabled = await setDefaultPasswordManager(ext, true);
  assert.equal(enabled.enabled, true);
  assert.equal(enabled.levelOfControl, "controlled_by_this_extension");

  const disabled = await setDefaultPasswordManager(ext, false);
  assert.equal(disabled.enabled, false);

  // runtime.lastError in callback must reject and fail safely
  simulatedLastError = { message: "policy locked" };
  const errState = await getDefaultPasswordManagerState(ext);
  assert.equal(errState.supported, false);
  assert.equal(errState.controllable, false);
});

test("isSameSiteOrigin enforces strict exact origin comparison (scheme + host + port)", () => {
  assert.equal(isSameSiteOrigin("https://bank.co.uk", "https://bank.co.uk"), true);
  assert.equal(isSameSiteOrigin("http://localhost:3000", "http://localhost:3000"), true);
  assert.equal(isSameSiteOrigin("http://[::1]:8080", "http://[::1]:8080"), true);

  // Multi-part public suffixes must NOT match across unrelated origins
  assert.equal(isSameSiteOrigin("https://bank.co.uk", "https://evil.co.uk"), false);
  assert.equal(isSameSiteOrigin("https://victim.github.io", "https://attacker.github.io"), false);
  assert.equal(isSameSiteOrigin("https://corp.com.cn", "https://phish.com.cn"), false);

  // Subdomain, port, and scheme mismatches must all be rejected
  assert.equal(isSameSiteOrigin("https://auth.example.com", "https://app.example.com"), false);
  assert.equal(isSameSiteOrigin("http://localhost:3000", "http://localhost:8080"), false);
  assert.equal(isSameSiteOrigin("https://example.com", "https://example.com:8443"), false);
  assert.equal(isSameSiteOrigin("http://example.com", "https://example.com"), false);
});

test("authenticated document_start WebAuthn MessageChannel bridge buffers early calls and blocks page spoofing", async () => {
  function createMockWindowHarness(origin = "https://example.com") {
    const captureListeners = [];
    const bubbleListeners = [];
    const doc = createMockDocument();
    doc.documentElement = new MockElement("html");

    const win = {
      location: { origin, href: `${origin}/login`, hostname: new URL(origin).hostname },
      MessageChannel,
      addEventListener(type, fn, capture) {
        if (type !== "message") return;
        const list = capture ? captureListeners : bubbleListeners;
        list.push(fn);
      },
      removeEventListener(type, fn, capture) {
        if (type !== "message") return;
        const list = capture ? captureListeners : bubbleListeners;
        const idx = list.indexOf(fn);
        if (idx !== -1) list.splice(idx, 1);
      },
      postMessage(data, targetOrigin, transfer = []) {
        queueMicrotask(() => {
          let stopped = false;
          const evt = {
            source: win,
            origin: targetOrigin,
            data,
            ports: Array.isArray(transfer) ? transfer : [],
            stopPropagation() {},
            stopImmediatePropagation() {
              stopped = true;
            },
          };
          for (const fn of [...captureListeners, ...bubbleListeners]) {
            fn(evt);
            if (stopped) break;
          }
        });
      },
    };
    return { win, doc, captureListeners, bubbleListeners };
  }

  // Case 1: bridge runs first, page runs second, early WebAuthn call happens BEFORE content.js loads,
  // and a malicious page script tries to spoof content-to-page on window.
  const h1 = createMockWindowHarness("https://example.com");
  const bridge1 = createWebAuthnBridge({ win: h1.win, doc: h1.doc });
  const transport1 = createPostMessageTransport(h1.win, h1.doc);

  // Nonce attribute is immediately stripped after handshake setup
  assert.equal(h1.doc.documentElement.getAttribute("data-fw-webauthn-nonce"), null);

  // Malicious page script attaches a window listener after document_start and tries to spoof
  const pageObservedMessages = [];
  h1.win.addEventListener("message", (evt) => {
    pageObservedMessages.push(evt.data);
  });

  // Early request BEFORE content.js calls start()
  const earlyPromise = transport1("assert", { rp_id: "example.com", challenge: "AQID" });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(bridge1.isConnected(), true);
  assert.equal(bridge1.pendingCount(), 1, "early request must be buffered until content.js attaches");
  assert.equal(pageObservedMessages.length, 0, "private MessageChannel traffic must not be visible on window");

  // Spoof attempt on window.postMessage cannot hijack the in-flight request
  h1.win.postMessage(
    {
      channel: WEBAUTHN_CHANNEL,
      direction: "content-to-page",
      kind: "response",
      requestId: "fw-pk-spoof",
      response: { ok: false, fallback: true },
    },
    "https://example.com",
  );

  // Now content.js attaches at document_idle and drains the buffered early request
  const ctrl1 = createContentController({
    doc: h1.doc,
    win: h1.win,
    webauthnBridge: bridge1,
    runtime: {
      sendMessage(msg, cb) {
        if (msg.type === "freshwarden:passkey-list") {
          cb({ ok: true, data: { credentials: [] } });
          return;
        }
        cb({ ok: true, data: {} });
      },
    },
  });
  ctrl1.start();

  const earlyResult = await earlyPromise;
  assert.equal(earlyResult.fallback, true);
  assert.equal(bridge1.pendingCount(), 0);
  transport1.destroy();
  bridge1.destroy();

  // Case 2: reverse execution order — page runs first, bridge runs second
  const h2 = createMockWindowHarness("https://reverse.example");
  const transport2 = createPostMessageTransport(h2.win, h2.doc);
  const bridge2 = createWebAuthnBridge({ win: h2.win, doc: h2.doc });
  assert.equal(h2.doc.documentElement.getAttribute("data-fw-webauthn-nonce"), null);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(bridge2.isConnected(), true, "reverse execution order must establish private MessageChannel");
  const p2 = transport2("assert", { rp_id: "reverse.example", challenge: "AQID" });
  const ctrl2 = createContentController({
    doc: h2.doc,
    win: h2.win,
    webauthnBridge: bridge2,
    runtime: {
      sendMessage(_msg, cb) {
        cb({ ok: true, data: { credentials: [] } });
      },
    },
  });
  ctrl2.start();
  const r2 = await p2;
  assert.equal(r2.fallback, true);
  transport2.destroy();
  bridge2.destroy();

  // Case 3: mid-flight AbortController.abort() cancels buffered/active request over MessageChannel
  const h3 = createMockWindowHarness("https://abort.example");
  const bridge3 = createWebAuthnBridge({ win: h3.win, doc: h3.doc });
  const transport3 = createPostMessageTransport(h3.win, h3.doc);
  const ac3 = new AbortController();
  const p3 = transport3(
    "assert",
    { rp_id: "abort.example", challenge: "AQID" },
    { signal: ac3.signal },
  );
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(bridge3.pendingCount(), 1);
  ac3.abort();
  const r3 = await p3;
  assert.equal(r3.ok, false);
  assert.equal(r3.error.name, "AbortError");
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(bridge3.pendingCount(), 0, "cancel message must remove aborted buffered request from bridge");
  transport3.destroy();
  bridge3.destroy();
});

test("webauthn_page returns valid P-256 SPKI DER from getPublicKey() and normalizes b64./UUID credential_id", async () => {
  // Generate a real P-256 keypair in Node test to verify WebCrypto SPKI import
  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const rawSec1 = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", keyPair.publicKey));
  const expectedSpki = new Uint8Array(
    await globalThis.crypto.subtle.exportKey("spki", keyPair.publicKey),
  );
  assert.equal(rawSec1.length, 65);
  assert.equal(rawSec1[0], 0x04);

  const toB64Url = (u8) =>
    Buffer.from(u8).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  // 1. Prepend P-256 SPKI DER header to 65-byte uncompressed public_key_sec1
  const credFromSec1 = buildCredentialFromCreateResponse({
    credential_id: "b64.AQIDBA==",
    attestation_object: "AQID",
    client_data_json: "AQID",
    authenticator_data: "AQID",
    public_key_sec1: toB64Url(rawSec1),
    public_key_cose: "pQECAyYgASFYIA",
  });
  const spkiBuf = credFromSec1.response.getPublicKey();
  assert.ok(spkiBuf instanceof ArrayBuffer);
  assert.deepEqual(new Uint8Array(spkiBuf), expectedSpki);
  // Must import cleanly as SPKI P-256 public key
  const imported = await globalThis.crypto.subtle.importKey(
    "spki",
    spkiBuf,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"],
  );
  assert.equal(imported.type, "public");
  assert.deepEqual(new Uint8Array(credFromSec1.rawId), new Uint8Array([1, 2, 3, 4]));
  assert.equal(credFromSec1.id, "AQIDBA");

  // 2. Prefer explicit data.public_key_spki when provided
  const credFromSpki = buildCredentialFromCreateResponse({
    credential_id: "550e8400-e29b-41d4-a716-446655440000",
    attestation_object: "AQID",
    client_data_json: "AQID",
    public_key_spki: toB64Url(expectedSpki),
  });
  assert.deepEqual(new Uint8Array(credFromSpki.response.getPublicKey()), expectedSpki);
  const expectedUuidBytes = new Uint8Array([
    0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4,
    0xa7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00, 0x00,
  ]);
  assert.deepEqual(new Uint8Array(credFromSpki.rawId), expectedUuidBytes);
  assert.equal(credFromSpki.id, toB64Url(expectedUuidBytes));

  // 3. Assert response normalizes b64. and UUID credential IDs identically
  const assertUuid = buildCredentialFromAssertResponse({
    credential_id: "550e8400-e29b-41d4-a716-446655440000",
    authenticator_data: "AQID",
    client_data_json: "AQID",
    signature: "AQID",
  });
  assert.deepEqual(new Uint8Array(assertUuid.rawId), expectedUuidBytes);
  assert.equal(assertUuid.id, toB64Url(expectedUuidBytes));
  assert.deepEqual(normalizeCredentialIdBytes("b64.AQIDBA"), new Uint8Array([1, 2, 3, 4]));
});

test("inline autofill updates highlight in-place without rebuilding filter input and closes on typing", async () => {
  const doc = createMockDocument();
  const win = {
    location: { origin: "https://example.com", href: "https://example.com/login" },
    innerWidth: 1280,
    innerHeight: 720,
    addEventListener() {},
  };
  const userInput = new MockElement("input");
  userInput.type = "email";
  userInput.setAttribute("autocomplete", "username");

  const items = Array.from({ length: 6 }, (_, i) => ({
    id: `acct-${i + 1}`,
    name: `Account ${i + 1}`,
    username: `user${i + 1}@example.com`,
    has_totp: false,
  }));

  const controller = createInlineAutofillController({
    doc,
    win,
    sendToBackground: async () => ({
      ok: true,
      data: { unlocked: true, origin: "https://example.com", items },
    }),
  });

  await controller.openForInput(userInput, { forceRefresh: true });
  const filterBefore = controller
    .getPopover()
    .querySelectorAll("input")
    .find((el) => el.getAttribute("class") === "fw-filter-input");
  assert.ok(filterBefore, "filter input must render when >4 items exist");

  controller.handleKeyDown({ key: "ArrowDown", preventDefault() {} });
  controller.handleKeyDown({ key: "ArrowDown", preventDefault() {} });
  const filterAfter = controller
    .getPopover()
    .querySelectorAll("input")
    .find((el) => el.getAttribute("class") === "fw-filter-input");
  assert.equal(filterAfter, filterBefore, "ArrowDown must update highlight in-place without rebuilding filter input");

  const options = controller
    .getPopover()
    .querySelectorAll("button")
    .filter((b) => b.getAttribute("role") === "option");
  assert.equal(options[0].getAttribute("data-active"), "false");
  assert.equal(options[1].getAttribute("data-active"), "true");

  // Typing in activeInput closes popover and resets activeIndex
  controller.handleActiveInputTyping({ target: userInput });
  assert.equal(controller.getState().popoverOpen, false);
  assert.equal(controller.getState().activeIndex, -1);

  // ensureMounted remounts when SPA detaches host (host.isConnected === false)
  const firstHost = controller.getOverlayHost();
  firstHost.isConnected = false;
  await controller.openForInput(userInput, { forceRefresh: false });
  const remountedHost = controller.getOverlayHost();
  assert.notEqual(remountedHost, firstHost, "ensureMounted must remount when host.isConnected is false");
});

test("content capture ignores synthetic fill events, clears trackedPassword, requires active password input, and stops pagehide capture", async () => {
  const doc = createMockDocument();
  const win = {
    location: { origin: "https://example.com", href: "https://example.com/login" },
    addEventListener() {},
    postMessage() {},
  };
  const captured = [];
  const runtime = {
    sendMessage(msg, cb) {
      if (msg.type === "freshwarden:capture-login") {
        captured.push(msg);
      }
      cb({ ok: true, data: { action: "ignore" } });
    },
  };
  const controller = createContentController({ doc, win, runtime });

  const userInput = new MockElement("input");
  userInput.type = "email";
  const passInput = new MockElement("input");
  passInput.type = "password";
  const form = new MockElement("form");
  form.appendChild(userInput);
  form.appendChild(passInput);
  passInput.closest = (sel) => (sel === "form" ? form : null);
  form.querySelectorAll = (sel) => {
    if (sel === 'input[type="password"]') return [passInput];
    if (sel === 'input[type="email"]') return [userInput];
    return [];
  };
  doc.querySelectorAll = (sel) => (sel === 'input[type="password"]' ? [passInput] : []);

  // Synthetic input/change events from fillLoginForm must be ignored by handleTrackedInput
  passInput.addEventListener("input", (evt) => controller.handleTrackedInput(evt));
  passInput.addEventListener("change", (evt) => controller.handleTrackedInput(evt));
  fillLoginForm(doc, { username: "alice@example.com", password: "filled-secret" });

  // Unsubmitted pagehide must NOT capture anything even after real typing
  passInput.value = "typed-unsubmitted";
  controller.handleTrackedInput({ target: passInput });
  controller.handlePageHide();
  assert.equal(captured.length, 0, "pagehide must never capture unsubmitted passwords");

  // Clearing password input clears trackedPassword
  passInput.value = "pw-before-clear";
  controller.handleTrackedInput({ target: passInput });
  passInput.value = "";
  controller.handleTrackedInput({ target: passInput });

  // SPA click on a view WITHOUT an active password input must NOT capture stale trackedPassword
  passInput.value = "stale-pw";
  controller.handleTrackedInput({ target: passInput });
  doc.querySelectorAll = () => [];
  const continueBtn = new MockElement("button");
  continueBtn.type = "button";
  continueBtn.textContent = "Continue";
  controller.handleSpaSubmitClick({ target: continueBtn });
  assert.equal(captured.length, 0, "handleSpaSubmitClick must require an active password input");
});

test("WebAuthn AbortSignal, concurrent passkey cancellation, keydown cleanup, and background cancel propagation", async () => {
  // 1. Pre-aborted AbortSignal rejects immediately with AbortError
  const preAborted = new AbortController();
  preAborted.abort();
  let transportCalled = 0;
  const interceptor = createWebAuthnInterceptor({
    win: { location: { origin: "https://example.com" } },
    nav: { credentials: { async create() {}, async get() {} } },
    transport: async () => {
      transportCalled += 1;
      return { ok: true, data: {} };
    },
  });
  await assert.rejects(
    () =>
      interceptor.handleGet({
        signal: preAborted.signal,
        publicKey: { rpId: "example.com", challenge: new Uint8Array([1, 2]) },
      }),
    (err) => err.name === "AbortError",
  );
  assert.equal(transportCalled, 0);

  // 2. Concurrent passkey requests cleanly cancel prior overlay & remove keydown listeners
  let addedKeydowns = 0;
  let removedKeydowns = 0;
  const doc = createMockDocument();
  doc.addEventListener = (type) => {
    if (type === "keydown") addedKeydowns += 1;
  };
  doc.removeEventListener = (type) => {
    if (type === "keydown") removedKeydowns += 1;
  };
  const posted = [];
  const win = {
    location: { origin: "https://example.com", href: "https://example.com/login" },
    addEventListener() {},
    postMessage(data) {
      posted.push(data);
    },
  };

  // Wire to real background bridge + router so passkey-cancel resolves in-flight native request
  const silentPort = createMockPort((envelope) => {
    if (envelope.request.PasskeyList) {
      return {
        version: 1,
        request_id: envelope.request_id,
        ok: true,
        data: {
          credentials: [
            {
              credential_id: "cred-1",
              rp_id: "example.com",
              item_id: "item-1",
              item_name: "Example",
              user_name: "alice",
            },
          ],
        },
      };
    }
    // PasskeyAssert stays pending to simulate awaiting desktop UV
    return undefined;
  });
  const bridge = createNativeBridge({ connectNative: () => silentPort, requestTimeoutMs: 60000 });
  const router = createMessageRouter({ bridge, extensionId: "ext-fw" });
  const sender = { id: "ext-fw", tab: { id: 42 }, origin: "https://example.com", url: "https://example.com/login" };

  const ctrl = createContentController({
    doc,
    win,
    runtime: {
      sendMessage(msg, cb) {
        void router.handleMessage(msg, sender).then(cb);
      },
    },
  });

  // Start request 1 and click credential so PasskeyAssert is pending in background
  ctrl.handleWindowMessage({
    source: win,
    origin: "https://example.com",
    data: {
      channel: WEBAUTHN_CHANNEL,
      direction: "page-to-content",
      kind: "request",
      requestId: "req-1",
      action: "assert",
      req: { rp_id: "example.com", challenge: "AQID" },
    },
  });
  await new Promise((r) => setTimeout(r, 15));
  const credBtn = doc
    .getElementById("freshwarden-passkey-overlay")
    .querySelectorAll("button")
    .find((b) => b.textContent.includes("Example"));
  credBtn.click();
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(bridge.pendingCount(), 1, "PasskeyAssert should be pending in native bridge");

  // Start concurrent request 2 -> must cleanly cancel req-1, remove its keydown listener, and cancel background bridge call
  ctrl.handleWindowMessage({
    source: win,
    origin: "https://example.com",
    data: {
      channel: WEBAUTHN_CHANNEL,
      direction: "page-to-content",
      kind: "request",
      requestId: "req-2",
      action: "assert",
      req: { rp_id: "example.com", challenge: "BAUG" },
    },
  });
  await new Promise((r) => setTimeout(r, 20));
  const req1Reply = posted.find((p) => p.requestId === "req-1");
  assert.ok(req1Reply, "superseded request must resolve immediately instead of hanging");
  assert.equal(req1Reply.response.error.code, "USER_CANCELLED");
  assert.equal(bridge.pendingCount(), 0, "freshwarden:passkey-cancel must cancel in-flight native request");

  // Cancel req-2 via cancel message (as emitted by AbortSignal)
  ctrl.handleWindowMessage({
    source: win,
    origin: "https://example.com",
    data: {
      channel: WEBAUTHN_CHANNEL,
      direction: "page-to-content",
      kind: "cancel",
      requestId: "req-2",
      reason: "signal_aborted",
    },
  });
  await new Promise((r) => setTimeout(r, 15));
  const req2Reply = posted.find((p) => p.requestId === "req-2");
  assert.equal(req2Reply.response.error.code, "ABORTED");
  assert.equal(req2Reply.response.error.name, "AbortError");
  assert.equal(removedKeydowns, addedKeydowns, "all document keydown listeners must be removed cleanly");
  bridge.disconnect();
});

test("form detection restricts username/password/TOTP inputs and supports username-only & standalone-TOTP fill", () => {
  // 1. findUsernameInput skips checkbox remember_user and password user_password
  const rememberCheckbox = new MockElement("input");
  rememberCheckbox.type = "checkbox";
  rememberCheckbox.setAttribute("name", "remember_user");
  const pwNamedUser = new MockElement("input");
  pwNamedUser.type = "password";
  pwNamedUser.setAttribute("name", "user_password");
  const realUser = new MockElement("input");
  realUser.type = "text";
  realUser.setAttribute("name", "login_id");

  const userScope = {
    querySelectorAll(sel) {
      if (sel === 'input[name*="user" i]') return [rememberCheckbox, pwNamedUser];
      if (sel === 'input[type="text"]') return [realUser];
      return [];
    },
  };
  assert.equal(findUsernameInput(userScope), realUser);

  // 2. findLoginForms filters out disabled/hidden decoy password inputs
  const disabledPw = new MockElement("input");
  disabledPw.type = "password";
  disabledPw.disabled = true;
  const hiddenPw = new MockElement("input");
  hiddenPw.type = "password";
  hiddenPw.style.display = "none";
  const realPw = new MockElement("input");
  realPw.type = "password";
  const decoyDoc = {
    querySelectorAll(sel) {
      if (sel === 'input[type="password"]') return [disabledPw, hiddenPw, realPw];
      return [];
    },
  };
  const detectedForms = findLoginForms(decoyDoc);
  assert.equal(detectedForms.length, 1);
  assert.equal(detectedForms[0].passwordInput, realPw);

  // 3. Narrow TOTP selector does not match country_code/postal_code/promo_code
  const countryCode = new MockElement("input");
  countryCode.type = "text";
  countryCode.setAttribute("name", "country_code");
  const postalCode = new MockElement("input");
  postalCode.type = "text";
  postalCode.setAttribute("name", "postal_code");
  const promoCode = new MockElement("input");
  promoCode.type = "text";
  promoCode.setAttribute("name", "promo_code");
  const realOtp = new MockElement("input");
  realOtp.type = "text";
  realOtp.setAttribute("autocomplete", "one-time-code");

  const nonTotpScope = {
    querySelectorAll() {
      return [countryCode, postalCode, promoCode];
    },
  };
  assert.equal(findTotpInput(nonTotpScope), null);

  // 4. fillLoginForm without preferredInput works on username-only step-1 page
  const step1User = new MockElement("input");
  step1User.type = "email";
  const step1Doc = {
    querySelectorAll(sel) {
      if (sel === 'input[type="email"]') return [step1User];
      return [];
    },
  };
  const step1Res = fillLoginForm(step1Doc, {
    username: "step1@example.com",
    password: "pw",
    totpCode: "123456",
  });
  assert.deepEqual(step1Res, { filledUsername: true, filledPassword: false, filledTotp: false });
  assert.equal(step1User.value, "step1@example.com");

  // 5. fillLoginForm without preferredInput works on standalone TOTP page (no password field)
  const totpOnlyDoc = {
    querySelectorAll(sel) {
      if (sel.includes("one-time-code")) return [realOtp];
      if (sel === 'input[type="text"]') return [realOtp];
      return [];
    },
  };
  const totpOnlyRes = fillLoginForm(totpOnlyDoc, {
    username: "alice@example.com",
    password: "pw",
    totpCode: "654321",
  });
  assert.deepEqual(totpOnlyRes, { filledUsername: false, filledPassword: false, filledTotp: true });
  assert.equal(realOtp.value, "654321");
});

test("popup checks runtime.lastError, awaits sendTabMessage feedback on LAN HTTP, and shows Firefox host-permission banner", async () => {
  const { createPopupController, getInjectableOriginPattern } = await import("../src/popup.mjs");

  assert.equal(getInjectableOriginPattern("https://example.com:8443/login"), "https://example.com/*");
  assert.equal(getInjectableOriginPattern("http://localhost:3000/login"), "http://localhost/*");
  assert.equal(getInjectableOriginPattern("http://127.0.0.1:8080/login"), "http://127.0.0.1/*");
  assert.equal(getInjectableOriginPattern("http://[::1]:8080/login"), "http://[::1]/*");
  assert.equal(getInjectableOriginPattern("http://192.168.1.50/login"), null);

  const elements = new Map();
  const doc = createMockDocument();
  const makeEl = (id) => {
    const el = new MockElement("div");
    el.setAttribute("id", id);
    el.hidden = true;
    el.replaceChildren = function (...nodes) {
      this.children = [];
      for (const n of nodes) this.appendChild(n);
    };
    elements.set(id, el);
    return el;
  };
  for (const id of [
    "fw-status-badge",
    "fw-refresh-btn",
    "fw-version-banner",
    "fw-error-banner",
    "fw-permission-banner",
    "fw-permission-text",
    "fw-permission-btn",
    "fw-locked-panel",
    "fw-unlock-btn",
    "fw-current-url",
    "fw-desktop-edit-btn",
    "fw-matches-list",
    "fw-matches-empty",
    "fw-totp-section",
    "fw-totp-code",
    "fw-totp-remaining",
    "fw-totp-copy-btn",
  ]) {
    makeEl(id);
  }
  const origGetById = doc.getElementById.bind(doc);
  doc.getElementById = (id) => elements.get(id) ?? origGetById(id);

  // 1. Firefox optional host-permission check & one-click request banner
  let requestedOrigins = null;
  let currentUrl = "https://example.com/login";
  let lastErr = null;
  const runtime = {
    get lastError() {
      return lastErr;
    },
    sendMessage(msg, cb) {
      if (msg.type === "freshwarden:status") {
        cb({ ok: true, data: { unlocked: true } });
        return;
      }
      if (msg.type === "freshwarden:match-uris") {
        cb({
          ok: true,
          data: [{ id: "lan-1", name: "Router", subtitle: "admin", has_totp: false }],
        });
        return;
      }
      if (msg.type === "freshwarden:get-fill-credentials") {
        cb({ ok: true, data: { username: "admin", password: "pw" } });
        return;
      }
      cb({ ok: true, data: {} });
    },
  };
  const tabs = {
    query(_q, cb) {
      cb([{ id: 5, url: currentUrl }]);
    },
    sendMessage(_tabId, _msg, opts, cb) {
      assert.deepEqual(opts, { frameId: 0 });
      lastErr = { message: "Could not establish connection. Receiving end does not exist." };
      cb(undefined);
      lastErr = null;
    },
  };
  const permissions = {
    contains(_q, cb) {
      cb(false);
    },
    request(q, cb) {
      requestedOrigins = q.origins;
      cb(true);
    },
  };

  const popup = createPopupController({ doc, runtime, tabs, permissions });
  await popup.init();
  assert.equal(elements.get("fw-permission-banner").hidden, false);
  elements.get("fw-permission-btn").click();
  await new Promise((r) => setTimeout(r, 15));
  assert.deepEqual(requestedOrigins, ["https://example.com/*"]);
  assert.equal(elements.get("fw-permission-banner").hidden, true);

  // 2. Unsupported http:// LAN URL displays actionable feedback when clicking 填充
  currentUrl = "http://192.168.1.50/login";
  await popup.refresh();
  const fillBtn = elements
    .get("fw-matches-list")
    .children[0].querySelectorAll("button")
    .find((b) => b.textContent === "填充");
  fillBtn.click();
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(elements.get("fw-error-banner").hidden, false);
  assert.match(elements.get("fw-error-banner").textContent, /HTTP|loopback|不支持/);
});

test("popup fill guards against navigation TOCTOU, clears secrets on lock, and content verifies targetOrigin", async () => {
  const { createPopupController } = await import("../src/popup.mjs");
  const elements = new Map();
  const doc = createMockDocument();
  const makeEl = (id) => {
    const el = new MockElement("div");
    el.setAttribute("id", id);
    el.hidden = true;
    el.replaceChildren = function (...nodes) {
      this.children = [];
      for (const n of nodes) this.appendChild(n);
    };
    elements.set(id, el);
    return el;
  };
  for (const id of [
    "fw-status-badge",
    "fw-refresh-btn",
    "fw-version-banner",
    "fw-error-banner",
    "fw-permission-banner",
    "fw-permission-text",
    "fw-permission-btn",
    "fw-locked-panel",
    "fw-unlock-btn",
    "fw-current-url",
    "fw-desktop-edit-btn",
    "fw-matches-list",
    "fw-matches-empty",
    "fw-totp-section",
    "fw-totp-code",
    "fw-totp-remaining",
    "fw-totp-copy-btn",
    "fw-gen-output",
  ]) {
    makeEl(id);
  }
  const origGetById = doc.getElementById.bind(doc);
  doc.getElementById = (id) => elements.get(id) ?? origGetById(id);

  let unlocked = true;
  let liveTabUrl = "https://example.com/login";
  let navigateOnGet = true;
  const tabSendCalls = [];
  const runtime = {
    id: "ext-fw",
    sendMessage(msg, cb) {
      if (msg.type === "freshwarden:status") {
        cb({ ok: true, data: { unlocked } });
        return;
      }
      if (msg.type === "freshwarden:match-uris") {
        cb({ ok: true, data: [{ id: "1", name: "Example", subtitle: "alice", has_totp: false }] });
        return;
      }
      if (msg.type === "freshwarden:get-fill-credentials") {
        // Simulate tab navigating to attacker origin right before credentials arrive
        if (navigateOnGet) {
          liveTabUrl = "https://evil.example/phish";
        }
        cb({ ok: true, data: { username: "alice", password: "secret" } });
        return;
      }
      if (msg.type === "freshwarden:generate-password") {
        cb({ ok: true, data: { password: "generated-secret-pw" } });
        return;
      }
      cb({ ok: true, data: {} });
    },
  };
  const tabs = {
    query(_q, cb) {
      cb([{ id: 9, url: "https://example.com/login" }]);
    },
    get(_id, cb) {
      cb({ id: 9, url: liveTabUrl });
    },
    sendMessage(tabId, msg, opts, cb) {
      tabSendCalls.push({ tabId, msg, opts });
      cb({ ok: true, data: { filledUsername: true, filledPassword: true, filledTotp: false } });
    },
  };

  const popup = createPopupController({ doc, runtime, tabs });
  await popup.init();
  await popup.generatePassword();
  assert.equal(elements.get("fw-gen-output").textContent, "generated-secret-pw");

  // Clicking 填充 after tab navigated to evil.example must abort without calling tabs.sendMessage
  const fillBtn = elements
    .get("fw-matches-list")
    .children[0].querySelectorAll("button")
    .find((b) => b.textContent === "填充");
  fillBtn.click();
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(tabSendCalls.length, 0);
  assert.equal(elements.get("fw-error-banner").hidden, false);
  assert.match(elements.get("fw-error-banner").textContent, /跳转|泄漏/);

  // When origin stays identical, sendTabMessage includes targetOrigin and frameId: 0
  navigateOnGet = false;
  liveTabUrl = "https://example.com/login";
  const fillBtn2 = elements
    .get("fw-matches-list")
    .children[0].querySelectorAll("button")
    .find((b) => b.textContent === "填充");
  fillBtn2.click();
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(tabSendCalls.length, 1);
  assert.equal(tabSendCalls[0].msg.targetOrigin, "https://example.com");
  assert.deepEqual(tabSendCalls[0].opts, { frameId: 0 });

  // Locked refresh clears stale generated password & TOTP display
  unlocked = false;
  await popup.refresh();
  assert.equal(elements.get("fw-gen-output").textContent, "点击生成密码");
  assert.equal(elements.get("fw-totp-code").textContent, "------");

  // Content script rejects freshwarden:fill when targetOrigin mismatches win.location.origin
  let onMsg = null;
  const userInput = new MockElement("input");
  userInput.type = "email";
  const pwInput = new MockElement("input");
  pwInput.type = "password";
  const cDoc = createMockDocument();
  cDoc.querySelectorAll = (sel) => (sel === 'input[type="password"]' ? [pwInput] : []);
  const ctrl = createContentController({
    doc: cDoc,
    win: { location: { origin: "https://evil.example", href: "https://evil.example/" }, addEventListener() {}, postMessage() {} },
    runtime: {
      id: "ext-fw",
      sendMessage(_m, cb) { cb?.({ ok: true, data: null }); },
      onMessage: { addListener(fn) { onMsg = fn; } },
    },
  });
  ctrl.start();
  const mismatchResp = await new Promise((resolve) =>
    onMsg({ type: "freshwarden:fill", targetOrigin: "https://example.com", credentials: { username: "a", password: "pw" } }, { id: "ext-fw" }, resolve),
  );
  assert.equal(mismatchResp.ok, false);
  assert.equal(mismatchResp.error.code, "ORIGIN_CHANGED");
  assert.equal(pwInput.value, "");
});

test("router enforces top-frame, origin-bound passkey-cancel, unlock reason sanitization and rate limit", async () => {
  const sent = [];
  const cancelledKeys = [];
  const bridge = {
    async send(req, opts) {
      sent.push({ req, opts });
      return { ok: true, data: { accepted: true } };
    },
    cancel(key) {
      cancelledKeys.push(key);
      return 1;
    },
    cancelPrefix(prefix) {
      cancelledKeys.push(`PREFIX:${prefix}`);
      return 1;
    },
  };
  let now = 10000;
  const router = createMessageRouter({
    bridge,
    extensionId: "ext-fw",
    unlockCooldownMs: 3000,
    nowFn: () => now,
  });

  // Subframe content script rejected
  const subframe = await router.handleMessage(
    { type: "freshwarden:inline-matches" },
    { id: "ext-fw", tab: { id: 1 }, frameId: 2, origin: "https://example.com", url: "https://example.com/" },
  );
  assert.equal(subframe.ok, false);
  assert.equal(subframe.error.code, "FORBIDDEN_SCOPE");

  // Missing tab id on content script rejected
  const noTabId = await router.handleMessage(
    { type: "freshwarden:inline-matches" },
    { id: "ext-fw", tab: {}, origin: "https://example.com", url: "https://example.com/" },
  );
  assert.equal(noTabId.ok, false);
  assert.equal(noTabId.error.code, "FORBIDDEN_SCOPE");

  // Unlock from opaque origin rejected; valid content script reason normalized and rate-limited
  const badUnlock = await router.handleMessage(
    { type: "freshwarden:request-desktop-unlock", reason: "popup_button" },
    { id: "ext-fw", tab: { id: 1 }, origin: "null" },
  );
  assert.equal(badUnlock.ok, false);
  assert.equal(badUnlock.error.code, "FORBIDDEN_SCOPE");

  const okUnlock = await router.handleMessage(
    { type: "freshwarden:request-desktop-unlock", reason: "popup_button:spoofed" },
    { id: "ext-fw", tab: { id: 1 }, origin: "https://example.com" },
  );
  assert.equal(okUnlock.ok, true);
  assert.equal(sent[0].req.RequestDesktopUnlock.reason, "content_script:https://example.com");

  const throttled = await router.handleMessage(
    { type: "freshwarden:request-desktop-unlock", reason: "passkey_assert:https://example.com" },
    { id: "ext-fw", tab: { id: 1 }, origin: "https://example.com" },
  );
  assert.equal(throttled.ok, false);
  assert.equal(throttled.error.code, "RATE_LIMITED");

  now += 4000;
  const afterCooldown = await router.handleMessage(
    { type: "freshwarden:request-desktop-unlock", reason: "passkey_assert:https://evil.example" },
    { id: "ext-fw", tab: { id: 1 }, origin: "https://example.com" },
  );
  assert.equal(afterCooldown.ok, true);
  assert.equal(sent[1].req.RequestDesktopUnlock.reason, "passkey_assert:https://example.com");

  // Promise-only 3-argument browser.tabs.sendMessage compatibility in popup
  const { createPopupController } = await import("../src/popup.mjs");
  const promiseTabCalls = [];
  const pElements = new Map();
  const pDoc = createMockDocument();
  for (const id of [
    "fw-status-badge",
    "fw-refresh-btn",
    "fw-version-banner",
    "fw-error-banner",
    "fw-permission-banner",
    "fw-permission-text",
    "fw-permission-btn",
    "fw-locked-panel",
    "fw-unlock-btn",
    "fw-current-url",
    "fw-desktop-edit-btn",
    "fw-matches-list",
    "fw-matches-empty",
    "fw-totp-section",
    "fw-totp-code",
    "fw-totp-remaining",
    "fw-totp-copy-btn",
    "fw-gen-output",
  ]) {
    const el = new MockElement("div");
    el.setAttribute("id", id);
    el.hidden = true;
    el.replaceChildren = function (...nodes) {
      this.children = [];
      for (const n of nodes) this.appendChild(n);
    };
    pElements.set(id, el);
  }
  const origPGetById = pDoc.getElementById.bind(pDoc);
  pDoc.getElementById = (id) => pElements.get(id) ?? origPGetById(id);
  const promisePopup = createPopupController({
    doc: pDoc,
    runtime: {
      id: "ext-fw",
      sendMessage(msg, cb) {
        if (msg.type === "freshwarden:status") return cb({ ok: true, data: { unlocked: true } });
        if (msg.type === "freshwarden:match-uris") {
          return cb({ ok: true, data: [{ id: "1", name: "Ex", subtitle: "u", has_totp: false }] });
        }
        if (msg.type === "freshwarden:get-fill-credentials") {
          return cb({ ok: true, data: { username: "u", password: "p" } });
        }
        return cb({ ok: true, data: {} });
      },
    },
    tabs: {
      query(_q, cb) { cb([{ id: 3, url: "https://example.com/login" }]); },
      get(_id, cb) { cb({ id: 3, url: "https://example.com/login" }); },
      async sendMessage(tabId, message, options) {
        promiseTabCalls.push({ tabId, message, options });
        return { ok: true, data: { filledUsername: true, filledPassword: true, filledTotp: false } };
      },
    },
  });
  await promisePopup.init();
  pElements.get("fw-matches-list").children[0].querySelectorAll("button").find((b) => b.textContent === "填充").click();
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(promiseTabCalls.length, 1);
  assert.deepEqual(promiseTabCalls[0].options, { frameId: 0 });
  assert.equal(promiseTabCalls[0].message.targetOrigin, "https://example.com");

  // passkey-assert and passkey-cancel bind cancelKey to senderOrigin
  await router.handleMessage(
    {
      type: "freshwarden:passkey-assert",
      requestId: "r1",
      req: { rp_id: "example.com", challenge: "AQID" },
    },
    { id: "ext-fw", tab: { id: 5 }, origin: "https://example.com" },
  );
  assert.equal(sent[2].opts.cancelKey, "5:https://example.com:r1");

  await router.handleMessage(
    { type: "freshwarden:passkey-cancel", requestId: "r1" },
    { id: "ext-fw", tab: { id: 5 }, origin: "https://other.example" },
  );
  assert.equal(cancelledKeys[0], "5:https://other.example:r1");

  await router.handleMessage(
    { type: "freshwarden:passkey-cancel" },
    { id: "ext-fw", tab: { id: 5 }, origin: "https://example.com" },
  );
  assert.equal(cancelledKeys[1], "PREFIX:5:https://example.com:");

  // Prune expired entries when lastUnlockRequestAt exceeds threshold (64)
  for (let i = 0; i < 70; i += 1) {
    const res = await router.handleMessage(
      { type: "freshwarden:request-desktop-unlock", reason: "passkey_assert" },
      { id: "ext-fw", tab: { id: 1 }, origin: `https://site-${i}.example` },
    );
    assert.equal(res.ok, true);
  }
  now += 4000;
  const postPrune = await router.handleMessage(
    { type: "freshwarden:request-desktop-unlock", reason: "passkey_assert" },
    { id: "ext-fw", tab: { id: 1 }, origin: "https://site-0.example" },
  );
  assert.equal(postPrune.ok, true);
});

test("content blocks cross-origin form.action, skips search/aria-hidden inputs, and narrows SPA button capture", async () => {
  const userInput = new MockElement("input");
  userInput.type = "email";
  const pwInput = new MockElement("input");
  pwInput.type = "password";
  const evilForm = new MockElement("form");
  evilForm.setAttribute("action", "https://attacker.example/steal");
  evilForm.querySelectorAll = (sel) => (sel === 'input[type="email"]' ? [userInput] : []);
  pwInput.closest = (sel) => (sel === "form" ? evilForm : null);

  const res = fillLoginForm(
    { querySelectorAll: (sel) => (sel === 'input[type="password"]' ? [pwInput] : []) },
    { username: "alice", password: "secret" },
    null,
    "https://example.com",
  );
  assert.equal(res.filledPassword, false);
  assert.equal(res.blockedCrossOriginAction, true);
  assert.equal(pwInput.value, "");

  // aria-hidden and search text inputs are skipped by findUsernameInput
  const hiddenUser = new MockElement("input");
  hiddenUser.type = "email";
  hiddenUser.setAttribute("aria-hidden", "true");
  const searchBox = new MockElement("input");
  searchBox.type = "text";
  searchBox.setAttribute("name", "search_query");
  const realUser = new MockElement("input");
  realUser.type = "text";
  realUser.setAttribute("name", "account");
  const scope = {
    querySelectorAll(sel) {
      if (sel === 'input[type="email"]') return [hiddenUser];
      if (sel === 'input[type="text"]') return [searchBox, realUser];
      return [];
    },
  };
  assert.equal(findUsernameInput(scope), realUser);

  // Non-auth buttons containing "save" / "continue" do not trigger SPA login capture
  const captured = [];
  const cDoc = createMockDocument();
  cDoc.querySelectorAll = (sel) => (sel === 'input[type="password"]' ? [pwInput] : []);
  pwInput.value = "typed-pw";
  pwInput.closest = () => null;
  const ctrl = createContentController({
    doc: cDoc,
    win: { location: { origin: "https://example.com", href: "https://example.com/" }, addEventListener() {}, postMessage() {} },
    runtime: {
      sendMessage(msg, cb) {
        if (msg.type === "freshwarden:capture-login") captured.push(msg);
        cb?.({ ok: true, data: { action: "ignore" } });
      },
    },
  });
  for (const label of ["Save preferences", "Continue reading", "Update settings"]) {
    const btn = new MockElement("button");
    btn.type = "button";
    btn.textContent = label;
    ctrl.handleSpaSubmitClick({ target: btn });
  }
  assert.equal(captured.length, 0);
});


test("background initBackground catches rejected handler promises in runtime.onMessage", async () => {
  let messageListener = null;
  const mockPort = createMockPort(() => {
    throw new Error("boom");
  });
  const mockExt = {
    runtime: {
      id: "ext-fw",
      connectNative: () => mockPort,
      onMessage: {
        addListener(fn) {
          messageListener = fn;
        },
      },
    },
  };
  const bg = initBackground(mockExt);
  // Force handleMessage to reject to verify .catch(...) handles it safely
  bg.router.handleMessage = () => Promise.reject(new Error("unexpected crash"));

  const response = await new Promise((resolve) => {
    const keepOpen = messageListener(
      { type: "freshwarden:status" },
      { id: "ext-fw" },
      resolve,
    );
    assert.equal(keepOpen, true);
  });
  assert.equal(response.ok, false);
  assert.equal(response.error.code, "UNKNOWN_ERROR");
  assert.match(response.error.message, /unexpected crash/);
});

test("webauthn document_start handshake survives microtask drain between scripts, cleans up fallback nonce, and falls back when unacked", async () => {
  function createHarness(origin) {
    const captureListeners = [];
    const bubbleListeners = [];
    const docListeners = new Map();
    const doc = createMockDocument();
    doc.documentElement = new MockElement("html");
    doc.addEventListener = (type, fn) => {
      const list = docListeners.get(type) ?? [];
      list.push(fn);
      docListeners.set(type, list);
    };
    doc.removeEventListener = (type, fn) => {
      const list = docListeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx !== -1) list.splice(idx, 1);
    };
    doc.dispatchDocEvent = (type) => {
      for (const fn of [...(docListeners.get(type) ?? [])]) {
        fn({ type });
      }
    };
    const win = {
      location: { origin, href: `${origin}/login` },
      MessageChannel: globalThis.MessageChannel,
      addEventListener(type, fn, capture) {
        if (type !== "message") return;
        (capture ? captureListeners : bubbleListeners).push(fn);
      },
      removeEventListener(type, fn, capture) {
        if (type !== "message") return;
        const list = capture ? captureListeners : bubbleListeners;
        const idx = list.indexOf(fn);
        if (idx !== -1) list.splice(idx, 1);
      },
      postMessage(data, targetOrigin, transfer = []) {
        queueMicrotask(() => {
          let stopped = false;
          const evt = {
            source: win,
            origin: targetOrigin,
            data,
            ports: Array.isArray(transfer) ? transfer : [],
            stopPropagation() {},
            stopImmediatePropagation() {
              stopped = true;
            },
          };
          for (const fn of [...captureListeners, ...bubbleListeners]) {
            fn(evt);
            if (stopped) break;
          }
        });
      },
    };
    return { win, doc };
  }

  // 1. Script 1 (bridge) -> explicitly drain microtasks -> Script 2 (page)
  const h1 = createHarness("https://microtask-bridge-first.example");
  const bridge1 = createWebAuthnBridge({ win: h1.win, doc: h1.doc });
  await Promise.resolve();
  await Promise.resolve();
  assert.ok(
    h1.doc.documentElement.getAttribute("data-fw-webauthn-nonce"),
    "nonce must survive microtask drain until peer script consumes it",
  );
  const transport1 = createPostMessageTransport(h1.win, h1.doc);
  assert.equal(
    h1.doc.documentElement.getAttribute("data-fw-webauthn-nonce"),
    null,
    "nonce must be stripped once consumed by peer script",
  );
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(bridge1.isConnected(), true, "bridge must connect after microtask drain");
  bridge1.registerHandler({
    onRequest(entry) {
      bridge1.sendResponse(entry.requestId, { ok: false, fallback: true });
    },
  });
  const res1 = await transport1("assert", { rp_id: "microtask-bridge-first.example", challenge: "AQID" });
  assert.equal(res1.fallback, true);
  transport1.destroy();
  bridge1.destroy();

  // 2. Script 1 (page) -> explicitly drain microtasks -> Script 2 (bridge)
  const h2 = createHarness("https://microtask-page-first.example");
  const transport2 = createPostMessageTransport(h2.win, h2.doc);
  await Promise.resolve();
  await Promise.resolve();
  assert.ok(
    h2.doc.documentElement.getAttribute("data-fw-webauthn-nonce"),
    "page-created nonce must survive microtask drain until bridge consumes it",
  );
  const bridge2 = createWebAuthnBridge({ win: h2.win, doc: h2.doc });
  assert.equal(h2.doc.documentElement.getAttribute("data-fw-webauthn-nonce"), null);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(bridge2.isConnected(), true, "reverse order must connect after microtask drain");
  bridge2.registerHandler({
    onRequest(entry) {
      bridge2.sendResponse(entry.requestId, { ok: false, fallback: true });
    },
  });
  const res2 = await transport2("assert", { rp_id: "microtask-page-first.example", challenge: "AQID" });
  assert.equal(res2.fallback, true);
  transport2.destroy();
  bridge2.destroy();

  // 3. Fallback cleanup via DOMContentLoaded and macrotask timer when peer never runs
  const h3 = createHarness("https://dcl-cleanup.example");
  const bridge3 = createWebAuthnBridge({
    win: h3.win,
    doc: h3.doc,
    nonceCleanupTimeoutMs: 5000,
  });
  assert.ok(h3.doc.documentElement.getAttribute("data-fw-webauthn-nonce"));
  h3.doc.dispatchDocEvent("DOMContentLoaded");
  assert.equal(
    h3.doc.documentElement.getAttribute("data-fw-webauthn-nonce"),
    null,
    "DOMContentLoaded must clean up unclaimed nonce",
  );
  bridge3.destroy();

  const h4 = createHarness("https://timer-cleanup.example");
  const bridge4 = createWebAuthnBridge({
    win: h4.win,
    doc: h4.doc,
    nonceCleanupTimeoutMs: 20,
  });
  assert.ok(h4.doc.documentElement.getAttribute("data-fw-webauthn-nonce"));
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(
    h4.doc.documentElement.getAttribute("data-fw-webauthn-nonce"),
    null,
    "macrotask fallback timer must clean up unclaimed nonce",
  );
  bridge4.destroy();

  // 4. Unacked MessagePort falls back to native WebAuthn after handshake grace timeout
  const h5 = createHarness("https://unacked-fallback.example");
  const transport5 = createPostMessageTransport(h5.win, h5.doc, {
    handshakeTimeoutMs: 25,
    requestTimeoutMs: 5000,
    nonceCleanupTimeoutMs: 5000,
  });
  let nativeGetCalls = 0;
  const nativeCred = { id: "native-passkey" };
  const interceptor5 = createWebAuthnInterceptor({
    win: h5.win,
    nav: {
      credentials: {
        async create() {
          return nativeCred;
        },
        async get() {
          nativeGetCalls += 1;
          return nativeCred;
        },
      },
    },
    transport: transport5,
  });
  const got = await interceptor5.handleGet({
    publicKey: { rpId: "unacked-fallback.example", challenge: new Uint8Array([1, 2, 3]) },
  });
  assert.equal(nativeGetCalls, 1, "unacked port must fall back to native WebAuthn");
  assert.equal(got, nativeCred);
  transport5.destroy();
});

test("copyTotpCode catches clipboard writeText rejection and content onMessage responds ok: false", async () => {
  const failingClipboard = {
    writeText() {
      return Promise.reject(new Error("NotAllowedError: clipboard denied"));
    },
  };
  assert.equal(await copyTotpCode("123456", failingClipboard), false);

  const doc = createMockDocument();
  const win = {
    location: { origin: "https://example.com", href: "https://example.com/login" },
    addEventListener() {},
    removeEventListener() {},
    postMessage() {},
  };
  let onMessageListener = null;
  const runtime = {
    sendMessage(_msg, cb) {
      cb?.({ ok: true, data: null });
    },
    onMessage: {
      addListener(fn) {
        onMessageListener = fn;
      },
    },
  };
  const controller = createContentController({
    doc,
    win,
    runtime,
    clipboard: failingClipboard,
  });
  controller.start();
  const resp = await new Promise((resolve) => {
    const keepOpen = onMessageListener({ type: "freshwarden:copy-totp", code: "123456" }, {}, resolve);
    assert.equal(keepOpen, true);
  });
  assert.deepEqual(resp, { ok: false });
});

test("content DOM optimizations: dynamic passive scroll/resize with rAF, disconnected input hide, merged capture listeners, and early SPA submit filter", async () => {
  const winListeners = [];
  const winRemoved = [];
  const docListeners = [];
  const rafQueue = [];

  const doc = createMockDocument();
  doc.addEventListener = (type, fn, opts) => {
    docListeners.push({ type, fn, opts });
  };
  let docQueryCount = 0;
  doc.querySelectorAll = () => {
    docQueryCount += 1;
    return [];
  };

  const win = {
    location: { origin: "https://example.com", href: "https://example.com/login" },
    innerWidth: 1280,
    innerHeight: 720,
    addEventListener(type, fn, opts) {
      winListeners.push({ type, fn, opts });
    },
    removeEventListener(type, fn, opts) {
      winRemoved.push({ type, fn, opts });
    },
    requestAnimationFrame(cb) {
      rafQueue.push(cb);
      return rafQueue.length;
    },
    cancelAnimationFrame() {},
    postMessage() {},
  };

  const captured = [];
  const runtime = {
    sendMessage(msg, cb) {
      if (msg.type === "freshwarden:inline-matches") {
        cb({ ok: true, data: { unlocked: true, origin: "https://example.com", items: [] } });
        return;
      }
      if (msg.type === "freshwarden:capture-login") {
        captured.push(msg);
        cb({ ok: true, data: { action: "ignore" } });
        return;
      }
      cb({ ok: true, data: null });
    },
  };

  const controller = createContentController({ doc, win, runtime });
  controller.start();

  // 1. Merged capture listeners: exactly 1 capture input and 1 capture keydown listener
  assert.equal(
    docListeners.filter((l) => l.type === "input").length,
    1,
    "expected a single merged capture input listener",
  );
  assert.equal(
    docListeners.filter((l) => l.type === "keydown").length,
    1,
    "expected a single merged capture keydown listener",
  );
  // 2. scroll/resize must NOT be attached at startup before any input is active
  assert.equal(winListeners.filter((l) => l.type === "scroll").length, 0);
  assert.equal(winListeners.filter((l) => l.type === "resize").length, 0);

  // 3. Opening inline autofill attaches passive scroll (capture) & passive resize, coalesces via rAF
  const userInput = new MockElement("input");
  userInput.type = "email";
  userInput.isConnected = true;
  let rectCalls = 0;
  userInput.getBoundingClientRect = () => {
    rectCalls += 1;
    return { top: 80, left: 100, right: 380, bottom: 116, width: 280, height: 36 };
  };
  await controller.inlineAutofill.openForInput(userInput, { forceRefresh: true });
  const scrollEntry = winListeners.find((l) => l.type === "scroll");
  const resizeEntry = winListeners.find((l) => l.type === "resize");
  assert.ok(scrollEntry, "scroll listener must attach when activeInput is visible");
  assert.deepEqual(scrollEntry.opts, { capture: true, passive: true });
  assert.ok(resizeEntry, "resize listener must attach when activeInput is visible");
  assert.deepEqual(resizeEntry.opts, { passive: true });

  const beforeBurst = rectCalls;
  scrollEntry.fn();
  scrollEntry.fn();
  resizeEntry.fn();
  assert.equal(rafQueue.length, 1, "multiple scroll/resize events must coalesce into 1 rAF");
  rafQueue.shift()();
  assert.equal(rectCalls, beforeBurst + 1, "coalesced rAF must invoke updatePositions once");

  // 4. Disconnected activeInput hides overlay & detaches viewport listeners on next update
  userInput.isConnected = false;
  scrollEntry.fn();
  rafQueue.shift()();
  assert.equal(controller.inlineAutofill.getState().popoverOpen, false);
  assert.equal(winRemoved.filter((l) => l.type === "scroll").length, 1);
  assert.equal(winRemoved.filter((l) => l.type === "resize").length, 1);

  // 5. handleSpaSubmitClick checks looksLikeSubmit BEFORE querying doc for password inputs
  docQueryCount = 0;
  const nonSubmitBtn = new MockElement("button");
  nonSubmitBtn.type = "button";
  nonSubmitBtn.textContent = "Share Post";
  controller.handleSpaSubmitClick({ target: nonSubmitBtn });
  assert.equal(docQueryCount, 0, "non-submit button outside form must skip doc.querySelectorAll");

  // 6. handlePageHide clears lastCapturedPassword deduplication cache
  const form = new MockElement("form");
  const pwInput = new MockElement("input");
  pwInput.type = "password";
  pwInput.value = "same-secret";
  form.querySelectorAll = (sel) => (sel === 'input[type="password"]' ? [pwInput] : []);
  controller.handleFormSubmit({ target: form });
  assert.equal(captured.length, 1);
  // Immediately submitting again within 1500ms is deduplicated
  controller.handleFormSubmit({ target: form });
  assert.equal(captured.length, 1);
  // handlePageHide clears lastCapturedPassword so a subsequent capture is not stale-deduplicated
  controller.handlePageHide();
  controller.handleFormSubmit({ target: form });
  assert.equal(captured.length, 2);
});

test("F-1: toggling password input to type=text without focusin never leaks plaintext password into trackedUsername or save banner", async () => {
  const docListeners = new Map();
  const doc = createMockDocument();
  doc.addEventListener = (type, fn) => {
    const list = docListeners.get(type) ?? [];
    list.push(fn);
    docListeners.set(type, list);
  };
  doc.removeEventListener = (type, fn) => {
    const list = docListeners.get(type);
    if (!list) return;
    const idx = list.indexOf(fn);
    if (idx !== -1) list.splice(idx, 1);
  };
  const dispatchDoc = (type, event) => {
    for (const fn of [...(docListeners.get(type) ?? [])]) {
      fn(event);
    }
  };

  const win = {
    location: { origin: "https://example.com", href: "https://example.com/login" },
    innerWidth: 1280,
    innerHeight: 720,
    addEventListener() {},
    removeEventListener() {},
    requestAnimationFrame(cb) {
      cb();
      return 1;
    },
    cancelAnimationFrame() {},
    postMessage() {},
  };

  const captured = [];
  const runtime = {
    sendMessage(msg, cb) {
      if (msg.type === "freshwarden:inline-matches") {
        cb({ ok: true, data: { unlocked: true, origin: "https://example.com", items: [] } });
        return;
      }
      if (msg.type === "freshwarden:capture-login") {
        captured.push(msg);
        cb({
          ok: true,
          data: {
            action: "save",
            token: "tok-f1",
            origin: "https://example.com",
            username: msg.username ?? "",
          },
        });
        return;
      }
      cb({ ok: true, data: null });
    },
  };

  const controller = createContentController({ doc, win, runtime });
  controller.start();

  // Case 1: Plain password field focused (primes autofillTargetCache with type="password"),
  // then toggled to type="text" WITHOUT focusin (like a "Show password" eye button).
  const form = new MockElement("form");
  const pwInput = new MockElement("input");
  pwInput.type = "password";
  pwInput.setAttribute("type", "password");
  pwInput.setAttribute("name", "password");
  pwInput.isConnected = true;
  pwInput.getBoundingClientRect = () => ({
    top: 80,
    left: 100,
    right: 380,
    bottom: 116,
    width: 280,
    height: 36,
  });
  pwInput.closest = (sel) => (sel === "form" ? form : null);
  form.appendChild(pwInput);
  form.querySelector = (sel) =>
    sel === 'input[type="password"]' && pwInput.type === "password" ? pwInput : null;
  form.querySelectorAll = (sel) => {
    if (sel === 'input[type="password"]') {
      return pwInput.type === "password" ? [pwInput] : [];
    }
    if (sel === 'input[type="text"]') {
      return pwInput.type === "text" ? [pwInput] : [];
    }
    return [];
  };

  // Focus primes autofillTargetCache while type === "password".
  dispatchDoc("focusin", { target: pwInput });
  await new Promise((r) => setTimeout(r, 10));

  // Toggle type="password" -> type="text" WITHOUT another focusin, then type secret.
  const secretPassword = "MyPlaintextSecret!9876";
  pwInput.type = "text";
  pwInput.setAttribute("type", "text");
  pwInput.value = secretPassword;
  dispatchDoc("input", { target: pwInput });
  dispatchDoc("change", { target: pwInput });

  // Also test a password field whose name matches USERNAME_HINT_REGEX ("user_password").
  const namedPwInput = new MockElement("input");
  namedPwInput.type = "password";
  namedPwInput.setAttribute("type", "password");
  namedPwInput.setAttribute("name", "user_password");
  namedPwInput.setAttribute("autocomplete", "current-password");
  namedPwInput.isConnected = true;
  namedPwInput.getBoundingClientRect = pwInput.getBoundingClientRect;
  dispatchDoc("focusin", { target: namedPwInput });
  await new Promise((r) => setTimeout(r, 10));
  namedPwInput.type = "text";
  namedPwInput.setAttribute("type", "text");
  namedPwInput.value = secretPassword;
  dispatchDoc("input", { target: namedPwInput });
  dispatchDoc("change", { target: namedPwInput });

  // Toggle password back to type="password" and submit form (no username field on step 2).
  pwInput.type = "password";
  pwInput.setAttribute("type", "password");
  controller.handleFormSubmit({ target: form });
  await new Promise((r) => setTimeout(r, 15));

  assert.equal(captured.length, 1);
  assert.equal(
    captured[0].username,
    "",
    "plaintext password must never be written into trackedUsername",
  );
  const saveBar = doc.getElementById("freshwarden-save-update-bar");
  assert.ok(saveBar, "save/update banner should render");
  const collectText = (node) =>
    [node.textContent || "", ...(node.children || []).map(collectText)].join(" ");
  assert.equal(
    collectText(saveBar).includes(secretPassword),
    false,
    "save/update banner must never display plaintext password as username",
  );

  // Confirm a legitimate username input still populates trackedUsername normally.
  const realUser = new MockElement("input");
  realUser.type = "email";
  realUser.setAttribute("name", "email");
  realUser.value = "alice@example.com";
  dispatchDoc("input", { target: realUser });
  controller.handlePageHide();
  dispatchDoc("input", { target: realUser });
  controller.handleFormSubmit({ target: form });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(captured.length, 2);
  assert.equal(captured[1].username, "alice@example.com");
});

test("WebAuthn handshake survives bridge-ready-before-handshake-ack task-source race and cancels timed-out requests before late handshake-ack", async () => {
  function createControlledHarness(origin) {
    const captureListeners = [];
    const bubbleListeners = [];
    const windowQueue = [];
    const portQueue = [];
    const doc = createMockDocument();
    doc.documentElement = new MockElement("html");
    doc.addEventListener = () => {};
    doc.removeEventListener = () => {};

    class ControlledPort {
      constructor() {
        this.peer = null;
        this.onmessage = null;
        this.closed = false;
        this.started = false;
      }
      start() {
        this.started = true;
      }
      close() {
        this.closed = true;
        this.onmessage = null;
      }
      postMessage(data) {
        if (this.closed) return;
        const target = this.peer;
        portQueue.push({
          target,
          data,
          deliver() {
            if (!target || target.closed || typeof target.onmessage !== "function") return;
            target.onmessage({ data });
          },
        });
      }
    }

    class ControlledMessageChannel {
      constructor() {
        this.port1 = new ControlledPort();
        this.port2 = new ControlledPort();
        this.port1.peer = this.port2;
        this.port2.peer = this.port1;
      }
    }

    const win = {
      location: { origin, href: `${origin}/login` },
      MessageChannel: ControlledMessageChannel,
      addEventListener(type, fn, capture) {
        if (type !== "message") return;
        (capture ? captureListeners : bubbleListeners).push(fn);
      },
      removeEventListener(type, fn, capture) {
        if (type !== "message") return;
        const list = capture ? captureListeners : bubbleListeners;
        const idx = list.indexOf(fn);
        if (idx !== -1) list.splice(idx, 1);
      },
      postMessage(data, targetOrigin, transfer = []) {
        windowQueue.push({
          data,
          targetOrigin,
          ports: Array.isArray(transfer) ? transfer : [],
          deliver() {
            let stopped = false;
            const evt = {
              source: win,
              origin: targetOrigin,
              data,
              ports: Array.isArray(transfer) ? transfer : [],
              stopPropagation() {},
              stopImmediatePropagation() {
                stopped = true;
              },
            };
            for (const fn of [...captureListeners, ...bubbleListeners]) {
              fn(evt);
              if (stopped) break;
            }
          },
        });
      },
    };

    const deliverWindowWhere = (predicate) => {
      const idx = windowQueue.findIndex(predicate);
      if (idx === -1) return false;
      const [item] = windowQueue.splice(idx, 1);
      item.deliver();
      return true;
    };

    const flushPorts = () => {
      let guard = 0;
      while (portQueue.length > 0 && guard < 100) {
        guard += 1;
        const item = portQueue.shift();
        item.deliver();
      }
    };

    const flushAll = () => {
      let guard = 0;
      while ((windowQueue.length > 0 || portQueue.length > 0) && guard < 100) {
        guard += 1;
        while (windowQueue.length > 0) {
          windowQueue.shift().deliver();
        }
        while (portQueue.length > 0) {
          portQueue.shift().deliver();
        }
      }
    };

    return { win, doc, windowQueue, portQueue, deliverWindowWhere, flushPorts, flushAll };
  }

  // 1. Exact task-source race: bridge-ready (window queue) arrives at page BEFORE handshake-ack (port queue)
  const h1 = createControlledHarness("https://race-order.example");
  const transport1 = createPostMessageTransport(h1.win, h1.doc, {
    handshakeTimeoutMs: 500,
    requestTimeoutMs: 5000,
  });
  const bridge1 = createWebAuthnBridge({ win: h1.win, doc: h1.doc });

  // Wait for bridgeReadyTimer (setTimeout 0) to enqueue bridge-ready while handshake1 is still queued.
  await new Promise((r) => setTimeout(r, 15));
  assert.ok(
    h1.windowQueue.some((m) => m.data?.kind === "handshake"),
    "initial handshake must be queued",
  );
  assert.ok(
    h1.windowQueue.some((m) => m.data?.kind === "bridge-ready"),
    "bridge-ready must be queued",
  );

  // Deliver handshake1 to bridge -> bridge binds port1 and enqueues handshake-ack on MessagePort queue.
  assert.equal(
    h1.deliverWindowWhere((m) => m.data?.kind === "handshake"),
    true,
  );
  assert.ok(
    h1.portQueue.some((m) => m.data?.kind === "handshake-ack"),
    "bridge must enqueue handshake-ack on MessagePort",
  );

  // Now deliver bridge-ready BEFORE handshake-ack (simulating Window vs MessagePort task-source ordering).
  assert.equal(
    h1.deliverWindowWhere((m) => m.data?.kind === "bridge-ready"),
    true,
  );

  // Page re-handshakes with a fresh channel; flush remaining messages in both queues.
  h1.flushAll();

  let receivedEntries = [];
  bridge1.registerHandler({
    onRequest(entry) {
      receivedEntries.push(entry);
      bridge1.sendResponse(entry.requestId, {
        ok: true,
        data: { credential_id: "cred-after-race" },
      });
    },
  });

  const racePromise = transport1("assert", {
    rp_id: "race-order.example",
    challenge: "AQID",
  });
  h1.flushAll();
  const raceResp = await racePromise;
  assert.equal(raceResp.ok, true, "re-handshake after bridge-ready-before-ack race must stay connected");
  assert.equal(raceResp.data.credential_id, "cred-after-race");
  assert.equal(receivedEntries.length, 1);
  transport1.destroy();
  bridge1.destroy();

  // 2. Reverse race: handshake-ack arrives BEFORE late bridge-ready -> page must NOT close already-acked port
  const h2 = createControlledHarness("https://ack-before-ready.example");
  const transport2 = createPostMessageTransport(h2.win, h2.doc, {
    handshakeTimeoutMs: 500,
    requestTimeoutMs: 5000,
  });
  const bridge2 = createWebAuthnBridge({ win: h2.win, doc: h2.doc });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(
    h2.deliverWindowWhere((m) => m.data?.kind === "handshake"),
    true,
  );
  // Deliver handshake-ack FIRST (and handshake-confirm back to bridge).
  h2.flushPorts();
  // Now deliver the late bridge-ready; must be ignored without closing the acked port.
  h2.deliverWindowWhere((m) => m.data?.kind === "bridge-ready");
  assert.equal(
    h2.windowQueue.filter((m) => m.data?.kind === "handshake").length,
    0,
    "already-acked page must not open a replacement port on late bridge-ready",
  );
  bridge2.registerHandler({
    onRequest(entry) {
      bridge2.sendResponse(entry.requestId, { ok: true, data: { credential_id: "kept-port" } });
    },
  });
  const keptPromise = transport2("assert", {
    rp_id: "ack-before-ready.example",
    challenge: "AQID",
  });
  h2.flushAll();
  const keptResp = await keptPromise;
  assert.equal(keptResp.ok, true);
  assert.equal(keptResp.data.credential_id, "kept-port");
  transport2.destroy();
  bridge2.destroy();

  // 3. handshakeTimer timeout cancels pending request cleanly so a late handshake-ack
  //    cannot open an orphan FreshWarden passkey overlay after native fallback.
  const h3 = createControlledHarness("https://late-ack-cancel.example");
  const transport3 = createPostMessageTransport(h3.win, h3.doc, {
    handshakeTimeoutMs: 25,
    requestTimeoutMs: 5000,
    nonceCleanupTimeoutMs: 5000,
  });
  const bridge3 = createWebAuthnBridge({ win: h3.win, doc: h3.doc });

  let passkeyListCalls = 0;
  const ctrl3 = createContentController({
    doc: h3.doc,
    win: h3.win,
    webauthnBridge: bridge3,
    runtime: {
      sendMessage(msg, cb) {
        if (msg.type === "freshwarden:passkey-list") {
          passkeyListCalls += 1;
          cb({
            ok: true,
            data: {
              credentials: [
                {
                  credential_id: "c-orphan",
                  rp_id: "late-ack-cancel.example",
                  user_name: "alice",
                  item_name: "Example",
                },
              ],
            },
          });
          return;
        }
        cb({ ok: true, data: null });
      },
    },
  });
  ctrl3.start();

  // Bridge receives handshake and queues handshake-ack, but we hold delivery past handshakeTimeoutMs.
  assert.equal(
    h3.deliverWindowWhere((m) => m.data?.kind === "handshake"),
    true,
  );

  let nativeGetCalls = 0;
  const nativeCred = { id: "native-fallback-cred" };
  const interceptor3 = createWebAuthnInterceptor({
    win: h3.win,
    nav: {
      credentials: {
        async create() {
          return nativeCred;
        },
        async get() {
          nativeGetCalls += 1;
          return nativeCred;
        },
      },
    },
    transport: transport3,
  });

  // Request starts while handshake-ack is still delayed; handshakeTimer fires and falls back to native.
  const gotNative = await interceptor3.handleGet({
    publicKey: { rpId: "late-ack-cancel.example", challenge: new Uint8Array([1, 2, 3]) },
  });
  assert.equal(nativeGetCalls, 1, "delayed handshake-ack must trigger native WebAuthn fallback");
  assert.equal(gotNative, nativeCred);

  // NOW deliver the late handshake-ack and flush everything!
  h3.flushAll();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(bridge3.pendingCount(), 0, "timed-out request must never remain buffered on bridge");
  assert.equal(
    passkeyListCalls,
    0,
    "late handshake-ack must not dispatch the timed-out request to content script",
  );
  assert.equal(
    h3.doc.getElementById("freshwarden-passkey-overlay"),
    null,
    "late handshake-ack must never open an orphan FreshWarden passkey overlay after native fallback",
  );

  // Subsequent requests after late handshake-ack still work over the now-established channel.
  let subsequentCalls = 0;
  bridge3.registerHandler({
    onRequest(entry) {
      subsequentCalls += 1;
      bridge3.sendResponse(entry.requestId, { ok: true, data: { credential_id: "subsequent-ok" } });
    },
  });
  const subsequentPromise = transport3("assert", {
    rp_id: "late-ack-cancel.example",
    challenge: "AQID",
  });
  h3.flushAll();
  const subsequentResp = await subsequentPromise;
  assert.equal(subsequentCalls, 1);
  assert.equal(subsequentResp.ok, true);
  assert.equal(subsequentResp.data.credential_id, "subsequent-ok");

  transport3.destroy();
  bridge3.destroy();
});

test("handleSpaSubmitClick ignores non-submit buttons inside form (Show password, Cancel, Forgot password, reset, role=button) while preserving submit capture", async () => {
  const doc = createMockDocument();
  const win = {
    location: { origin: "https://example.com", href: "https://example.com/login" },
    innerWidth: 1280,
    innerHeight: 720,
    addEventListener() {},
    removeEventListener() {},
    requestAnimationFrame(cb) {
      cb();
      return 1;
    },
    cancelAnimationFrame() {},
    postMessage() {},
  };

  const captured = [];
  const runtime = {
    sendMessage(msg, cb) {
      if (msg.type === "freshwarden:capture-login") {
        captured.push(msg);
        cb({
          ok: true,
          data: {
            action: "save",
            token: `tok-spa-${captured.length}`,
            origin: "https://example.com",
            username: msg.username ?? "",
          },
        });
        return;
      }
      cb({ ok: true, data: null });
    },
  };

  const controller = createContentController({ doc, win, runtime });
  controller.start();

  const form = new MockElement("form");
  const userInput = new MockElement("input");
  userInput.type = "email";
  userInput.setAttribute("type", "email");
  userInput.value = "alice@example.com";
  const pwInput = new MockElement("input");
  pwInput.type = "password";
  pwInput.setAttribute("type", "password");
  pwInput.value = "hunter2-secret";
  form.appendChild(userInput);
  form.appendChild(pwInput);
  form.querySelectorAll = (sel) => {
    if (sel === 'input[type="password"]') return [pwInput];
    if (sel === 'input[type="email"]' || sel.includes('input[type="email"]')) return [userInput];
    return [];
  };

  const makeFormButton = (tag, { type = null, role = null, text = "" } = {}) => {
    const el = new MockElement(tag);
    if (type !== null) {
      el.type = type;
      el.setAttribute("type", type);
    }
    if (role !== null) {
      el.setAttribute("role", role);
    }
    el.textContent = text;
    el.closest = (sel) => {
      if (sel === "form") return form;
      if (sel.includes("button")) return el;
      return null;
    };
    form.appendChild(el);
    return el;
  };

  // Non-submit buttons inside <form> must NOT trigger premature capture or save banner.
  const showPwBtn = makeFormButton("button", { type: "button", text: "Show password" });
  const cancelBtn = makeFormButton("button", { type: "button", text: "Cancel" });
  const forgotBtn = makeFormButton("button", { type: "button", text: "Forgot password" });
  const resetBtn = makeFormButton("button", { type: "reset", text: "Reset Login" });
  const roleToggleBtn = makeFormButton("div", { role: "button", text: "Toggle visibility" });

  for (const btn of [showPwBtn, cancelBtn, forgotBtn, resetBtn, roleToggleBtn]) {
    controller.handleSpaSubmitClick({ target: btn });
  }
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(captured.length, 0, "non-submit form controls must never trigger capture");
  assert.equal(
    doc.getElementById("freshwarden-save-update-bar"),
    null,
    "non-submit form controls must never show save/update banner",
  );

  // Implicit submit <button> (no type attribute) inside <form> still captures.
  const implicitSubmitBtn = makeFormButton("button", { text: "Go" });
  controller.handleSpaSubmitClick({ target: implicitSubmitBtn });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(captured.length, 1, "implicit <button> submit inside <form> must capture");
  assert.equal(captured[0].username, "alice@example.com");
  assert.equal(captured[0].password, "hunter2-secret");
  assert.ok(doc.getElementById("freshwarden-save-update-bar"));

  // Explicit type="submit" inside <form> captures.
  controller.handlePageHide();
  const explicitSubmitBtn = makeFormButton("button", { type: "submit", text: "Go" });
  controller.handleSpaSubmitClick({ target: explicitSubmitBtn });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(captured.length, 2, 'explicit <button type="submit"> inside <form> must capture');

  // Explicit type="button" whose label matches submit keywords (SPA submit) inside <form> captures.
  controller.handlePageHide();
  const spaSubmitBtn = makeFormButton("button", { type: "button", text: "Sign in" });
  controller.handleSpaSubmitClick({ target: spaSubmitBtn });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(captured.length, 3, 'SPA <button type="button">Sign in</button> inside <form> must capture');

  // [role="button"] whose label matches submit keywords inside <form> captures.
  controller.handlePageHide();
  const roleSubmitBtn = makeFormButton("div", { role: "button", text: "Continue" });
  controller.handleSpaSubmitClick({ target: roleSubmitBtn });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(captured.length, 4, 'SPA [role="button"] Continue inside <form> must capture');
});

test("handleSpaSubmitClick ignores unattributed <button> outside <form> even when DOM .type defaults to 'submit'", async () => {
  const doc = createMockDocument();
  const win = {
    location: { origin: "https://spa.example.com", href: "https://spa.example.com/login" },
    innerWidth: 1280,
    innerHeight: 720,
    addEventListener() {},
    removeEventListener() {},
    requestAnimationFrame(cb) {
      cb();
      return 1;
    },
    cancelAnimationFrame() {},
    postMessage() {},
  };

  const captured = [];
  const runtime = {
    sendMessage(msg, cb) {
      if (msg.type === "freshwarden:capture-login") {
        captured.push(msg);
        cb({
          ok: true,
          data: {
            action: "save",
            token: `tok-spa-unwrapped-${captured.length}`,
            origin: "https://spa.example.com",
            username: msg.username ?? "",
          },
        });
        return;
      }
      cb({ ok: true, data: null });
    },
  };

  const controller = createContentController({ doc, win, runtime });
  controller.start();

  // SPA login page without a <form> wrapper: inputs live directly in doc.
  const userInput = new MockElement("input");
  userInput.type = "email";
  userInput.setAttribute("type", "email");
  userInput.value = "bob@example.com";
  const pwInput = new MockElement("input");
  pwInput.type = "password";
  pwInput.setAttribute("type", "password");
  pwInput.value = "s3cr3t-spa-pass";
  doc.body.appendChild(userInput);
  doc.body.appendChild(pwInput);
  doc.querySelectorAll = (sel) => {
    if (sel === 'input[type="password"]') return [pwInput];
    if (sel === 'input[type="email"]' || sel.includes('input[type="email"]')) return [userInput];
    return [];
  };

  const makeBrowserButtonOutsideForm = ({
    tag = "button",
    explicitType = null,
    domType = tag === "button" ? "submit" : "",
    formAttr = null,
    text = "",
    value = null,
  } = {}) => {
    const el = new MockElement(tag);
    // Simulate real-browser HTMLButtonElement.prototype.type defaulting to "submit"
    // even when getAttribute("type") is null and the button is outside <form>.
    el.type = domType;
    if (explicitType !== null) {
      el.setAttribute("type", explicitType);
    }
    if (formAttr !== null) {
      el.setAttribute("form", formAttr);
    }
    if (value !== null) {
      el.setAttribute("value", value);
    }
    el.textContent = text;
    el.closest = (sel) => {
      if (sel === "form") return null;
      if (sel.includes("button") || sel.includes('input[type="submit"]')) return el;
      return null;
    };
    doc.body.appendChild(el);
    return el;
  };

  const showPwBtn = makeBrowserButtonOutsideForm({ text: "Show password" });
  const cancelBtn = makeBrowserButtonOutsideForm({ text: "Cancel" });
  const forgotBtn = makeBrowserButtonOutsideForm({ text: "Forgot password?" });
  const menuBtn = makeBrowserButtonOutsideForm({ text: "Menu" });
  const explicitButtonWithFormAttr = makeBrowserButtonOutsideForm({
    explicitType: "button",
    domType: "button",
    formAttr: "login-form",
    text: "Show password",
  });

  // Verify the mock faithfully reproduces real-browser DOM behavior.
  assert.equal(showPwBtn.type, "submit");
  assert.equal(showPwBtn.getAttribute("type"), null);

  for (const btn of [showPwBtn, cancelBtn, forgotBtn, menuBtn, explicitButtonWithFormAttr]) {
    controller.handleSpaSubmitClick({ target: btn });
  }
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(
    captured.length,
    0,
    "unattributed <button> outside <form> with defaulted .type='submit' must NOT trigger capture",
  );
  assert.equal(
    doc.getElementById("freshwarden-save-update-bar"),
    null,
    "unattributed <button> outside <form> must NOT show save/update banner",
  );

  // Explicit <button type="submit"> outside <form> DOES capture.
  const explicitSubmitBtn = makeBrowserButtonOutsideForm({
    explicitType: "submit",
    domType: "submit",
    text: "Go",
  });
  controller.handleSpaSubmitClick({ target: explicitSubmitBtn });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(captured.length, 1, 'explicit <button type="submit"> outside <form> must capture');
  assert.equal(captured[0].username, "bob@example.com");
  assert.equal(captured[0].password, "s3cr3t-spa-pass");

  // Unattributed <button form="login-form"> outside <form> (implicit form submit via form attr) DOES capture.
  controller.handlePageHide();
  const formAttrSubmitBtn = makeBrowserButtonOutsideForm({
    formAttr: "login-form",
    text: "Go",
  });
  assert.equal(formAttrSubmitBtn.getAttribute("type"), null);
  assert.equal(formAttrSubmitBtn.type, "submit");
  controller.handleSpaSubmitClick({ target: formAttrSubmitBtn });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(captured.length, 2, 'implicit <button form="login-form"> outside <form> must capture');

  // Unattributed <button>Sign in</button> outside <form> (submit keyword text) DOES capture.
  controller.handlePageHide();
  const spaSignInBtn = makeBrowserButtonOutsideForm({ text: "Sign in" });
  controller.handleSpaSubmitClick({ target: spaSignInBtn });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(captured.length, 3, 'unattributed SPA <button>Sign in</button> outside <form> must capture');

  // <input type="submit" value="Go"> outside <form> DOES capture.
  controller.handlePageHide();
  const inputSubmitBtn = makeBrowserButtonOutsideForm({
    tag: "input",
    explicitType: "submit",
    domType: "submit",
    value: "Go",
  });
  controller.handleSpaSubmitClick({ target: inputSubmitBtn });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(captured.length, 4, '<input type="submit"> outside <form> must capture');
});

test("PasskeyCancel propagates on passkey-cancel, tab close, and timeout with safety guards", async () => {
  // 1. Real native bridge + router forwards PasskeyCancel on passkey-cancel and tab close.
  const silentPort = createMockPort(() => undefined);
  const bridge = createNativeBridge({
    connectNative: () => silentPort,
    requestTimeoutMs: 60000,
  });
  const router = createMessageRouter({ bridge, extensionId: "ext-fw" });

  const assertPromise = router.handleMessage(
    {
      type: "freshwarden:passkey-assert",
      requestId: "pk-cancel-1",
      req: { rp_id: "example.com", challenge: "AQID" },
    },
    { id: "ext-fw", tab: { id: 12 }, origin: "https://example.com" },
  );
  const assertMsg = silentPort.posted.find((m) => Boolean(m.request?.PasskeyAssert));
  assert.equal(
    assertMsg.request.PasskeyAssert.req.client_request_id,
    "12:https://example.com:pk-cancel-1",
  );

  // Forged origin on passkey-cancel is rejected without emitting PasskeyCancel.
  const forgedCancel = await router.handleMessage(
    {
      type: "freshwarden:passkey-cancel",
      requestId: "pk-cancel-1",
      origin: "https://evil.example",
    },
    { id: "ext-fw", tab: { id: 12 }, origin: "https://example.com" },
  );
  assert.equal(forgedCancel.ok, false);
  assert.equal(forgedCancel.error.code, "FORBIDDEN_SCOPE");
  assert.equal(
    silentPort.posted.some((m) => Boolean(m.request?.PasskeyCancel)),
    false,
  );

  // Valid passkey-cancel cancels locally and sends PasskeyCancel over NM port once.
  const cancelRes = await router.handleMessage(
    {
      type: "freshwarden:passkey-cancel",
      requestId: "pk-cancel-1",
      reason: "signal_aborted",
    },
    { id: "ext-fw", tab: { id: 12 }, origin: "https://example.com" },
  );
  assert.equal(cancelRes.ok, true);
  assert.equal(cancelRes.data.cancelled, true);
  const assertResp = await assertPromise;
  assert.equal(assertResp.ok, false);
  assert.equal(assertResp.error.code, "USER_CANCELLED");
  assert.equal(bridge.pendingCount(), 0);
  const cancelMsgs = silentPort.posted.filter((m) => Boolean(m.request?.PasskeyCancel));
  assert.equal(cancelMsgs.length, 1);
  assert.deepEqual(cancelMsgs[0].request.PasskeyCancel, {
    request_id: "12:https://example.com:pk-cancel-1",
    origin: "https://example.com",
  });

  // Late cancel when pending is empty still forwards PasskeyCancel fire-and-forget without leaking pending.
  await router.handleMessage(
    { type: "freshwarden:passkey-cancel", requestId: "pk-late-1" },
    { id: "ext-fw", tab: { id: 12 }, origin: "https://example.com" },
  );
  assert.equal(bridge.pendingCount(), 0);
  assert.deepEqual(
    silentPort.posted.filter((m) => Boolean(m.request?.PasskeyCancel))[1].request.PasskeyCancel,
    {
      request_id: "12:https://example.com:pk-late-1",
      origin: "https://example.com",
    },
  );

  // Tab close (clearTabPendingSave) notifies PasskeyCancel for pending passkeys in that tab.
  const createPromise = router.handleMessage(
    {
      type: "freshwarden:passkey-create",
      requestId: "pk-tab-close",
      req: {
        rp_id: "example.com",
        rp_name: "Example",
        user_id: "AQID",
        user_name: "alice",
        user_display_name: "Alice",
        challenge: "BAUG",
      },
    },
    { id: "ext-fw", tab: { id: 15 }, origin: "https://example.com" },
  );
  router.clearTabPendingSave(15);
  const createResp = await createPromise;
  assert.equal(createResp.ok, false);
  assert.equal(createResp.error.code, "USER_CANCELLED");
  assert.deepEqual(
    silentPort.posted.filter((m) => Boolean(m.request?.PasskeyCancel))[2].request.PasskeyCancel,
    {
      request_id: "15:https://example.com:pk-tab-close",
      origin: "https://example.com",
    },
  );
  bridge.disconnect();

  // 2. Timeout notifies PasskeyCancel over active port.
  const timeoutPort = createMockPort(() => undefined);
  const timeoutBridge = createNativeBridge({
    connectNative: () => timeoutPort,
    requestTimeoutMs: 20,
  });
  const timeoutRes = await timeoutBridge.send(
    {
      PasskeyAssert: {
        req: {
          rp_id: "timeout.example",
          challenge: "AQID",
          origin: "https://timeout.example",
          client_request_id: "timeout-pk-1",
        },
      },
    },
    { cancelKey: "timeout-pk-1" },
  );
  assert.equal(timeoutRes.ok, false);
  assert.equal(timeoutRes.error.code, "REQUEST_TIMEOUT");
  const timeoutCancel = timeoutPort.posted.filter((m) => Boolean(m.request?.PasskeyCancel));
  assert.equal(timeoutCancel.length, 1);
  assert.deepEqual(timeoutCancel[0].request.PasskeyCancel, {
    request_id: "timeout-pk-1",
    origin: "https://timeout.example",
  });
  timeoutBridge.disconnect();

  // 3. Optional onCancel callback is re-entrancy safe and swallows thrown errors/rejections.
  const events = [];
  const cbPort = createMockPort(() => undefined);
  let cbBridge;
  cbBridge = createNativeBridge({
    connectNative: () => cbPort,
    onCancel(info) {
      events.push(info);
      // Re-entrant cancel call must not trigger duplicate callback or stack overflow.
      cbBridge.cancelPrefix("cb:");
      throw new Error("boom");
    },
  });
  const cbPending = cbBridge.send(
    {
      PasskeyAssert: {
        req: { rp_id: "cb.example", challenge: "AQID", origin: "https://cb.example" },
      },
    },
    { cancelKey: "cb:1", origin: "https://cb.example", clientRequestId: "cb:1" },
  );
  assert.equal(cbBridge.cancel("cb:1", "user_abort"), 1);
  assert.equal((await cbPending).error.code, "USER_CANCELLED");
  assert.equal(events.length, 1);
  assert.equal(events[0].origin, "https://cb.example");
  assert.equal(events[0].clientRequestId, "cb:1");
  assert.equal(events[0].isPasskey, true);

  // Disconnect suppresses onCancel (agent EOF handler cleans up).
  const dcPending = cbBridge.send(
    {
      PasskeyAssert: {
        req: { rp_id: "cb.example", challenge: "AQID", origin: "https://cb.example" },
      },
    },
    { cancelKey: "cb:2" },
  );
  cbBridge.disconnect();
  assert.equal((await dcPending).error.code, "NATIVE_HOST_UNAVAILABLE");
  assert.equal(events.length, 1);
  assert.equal(cbBridge.notifyPasskeyCancel("cb:2", "https://cb.example"), false);
});

test("router falls back to bridge.send(PasskeyCancel) for mock bridges without notifyPasskeyCancel", async () => {
  const sent = [];
  const bridge = {
    async send(req) {
      sent.push(req);
      return { ok: true, data: { cancelled: true } };
    },
    cancel() {
      return 0;
    },
    cancelPrefix() {
      return 0;
    },
  };
  const router = createMessageRouter({ bridge, extensionId: "ext-fw" });
  const res = await router.handleMessage(
    { type: "freshwarden:passkey-cancel", requestId: "r-mock-1" },
    { id: "ext-fw", tab: { id: 9 }, origin: "https://mock.example" },
  );
  assert.equal(res.ok, true);
  assert.deepEqual(sent, [
    {
      PasskeyCancel: {
        request_id: "9:https://mock.example:r-mock-1",
        origin: "https://mock.example",
      },
    },
  ]);
});
