import assert from "node:assert/strict";
import test from "node:test";

import { createMessageRouter, createNativeBridge } from "../src/background.mjs";
import {
  buildDesktopEditDraft,
  fillLoginForm,
  renderLockedUnlockPrompt,
  renderSaveUpdateBar,
} from "../src/content.mjs";
import {
  createWebAuthnInterceptor,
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

  // Provide form reference for input lookup
  passInput.closest = (sel) => (sel === "form" ? form : null);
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
