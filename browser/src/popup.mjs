/**
 * Stateless popup UI controller.
 * Fetches live status, site matches, TOTP codes, and generated passwords from `fw-agent`
 * via the MV3 background script without caching vault data.
 */

import { formatVersionMismatchBanner } from "./protocol.mjs";

export function getInjectableOriginPattern(url) {
  if (typeof url !== "string" || url.length === 0) {
    return null;
  }
  try {
    const parsed = new URL(url);
    if (parsed.protocol === "https:") {
      return `https://${parsed.hostname}/*`;
    }
    if (parsed.protocol === "http:") {
      const host = parsed.hostname.toLowerCase();
      if (host === "localhost" || host === "127.0.0.1" || host === "[::1]" || host === "::1") {
        const formattedHost = host === "::1" ? "[::1]" : host;
        return `http://${formattedHost}/*`;
      }
    }
    return null;
  } catch {
    return null;
  }
}

function sendMessage(runtime, message) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (value) => {
      if (!settled) {
        settled = true;
        resolve(value);
      }
    };
    const fallback = (err) => ({
      ok: false,
      error: {
        code: "NATIVE_HOST_UNAVAILABLE",
        kind: "host_unavailable",
        message: err?.message || "无法连接 FreshWarden 桌面端",
      },
    });
    try {
      const maybePromise = runtime.sendMessage(message, (cbResp) => {
        const lastErr = runtime?.lastError;
        if (lastErr) {
          done(fallback(lastErr));
          return;
        }
        done(cbResp ?? fallback(new Error("扩展后台未响应")));
      });
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(
          (resp) => done(resp ?? fallback(new Error("扩展后台未响应"))),
          (err) => done(fallback(err)),
        );
      }
    } catch (err) {
      done(fallback(err));
    }
  });
}

function queryActiveTab(tabs, runtime) {
  return new Promise((resolve) => {
    if (!tabs || typeof tabs.query !== "function") {
      resolve(null);
      return;
    }
    let settled = false;
    const done = (value) => {
      if (!settled) {
        settled = true;
        resolve(value);
      }
    };
    try {
      const maybePromise = tabs.query(
        { active: true, currentWindow: true },
        (result) => {
          if (runtime?.lastError) {
            done(null);
            return;
          }
          done(result?.[0] ?? null);
        },
      );
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(
          (result) => done(result?.[0] ?? null),
          () => done(null),
        );
      }
    } catch {
      done(null);
    }
  });
}

function getTabById(tabs, tabId, runtime) {
  return new Promise((resolve) => {
    if (!tabs || typeof tabs.get !== "function" || tabId === undefined) {
      resolve(null);
      return;
    }
    let settled = false;
    const done = (value) => {
      if (!settled) {
        settled = true;
        resolve(value);
      }
    };
    try {
      const maybePromise = tabs.get(tabId, (result) => {
        if (runtime?.lastError) {
          done(null);
          return;
        }
        done(result ?? null);
      });
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(
          (result) => done(result ?? null),
          () => done(null),
        );
      }
    } catch {
      done(null);
    }
  });
}

function safeHttpOrigin(url) {
  if (typeof url !== "string" || url.length === 0) return null;
  try {
    const parsed = new URL(url);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.origin;
    }
    return null;
  } catch {
    return null;
  }
}

function sendTabMessage(tabs, tabId, message, runtime, options = { frameId: 0 }) {
  return new Promise((resolve) => {
    if (!tabs || typeof tabs.sendMessage !== "function" || tabId === undefined) {
      resolve({
        ok: false,
        error: {
          code: "NO_CONTENT_SCRIPT",
          message: "当前标签页不可用，无法执行自动填充。",
        },
      });
      return;
    }
    let settled = false;
    const done = (value) => {
      if (!settled) {
        settled = true;
        resolve(value);
      }
    };
    const failResp = (err) => ({
      ok: false,
      error: {
        code: "NO_CONTENT_SCRIPT",
        message: err?.message || "当前页面未挂载填充脚本。",
      },
    });
    try {
      const callback = (resp) => {
        const lastErr = runtime?.lastError;
        if (lastErr) {
          done(failResp(lastErr));
          return;
        }
        done(resp ?? failResp(null));
      };
      let maybePromise;
      if (tabs.sendMessage.length === 3) {
        maybePromise = tabs.sendMessage(tabId, message, options);
      } else {
        try {
          maybePromise = tabs.sendMessage(tabId, message, options, callback);
        } catch (err) {
          if (err instanceof TypeError) {
            maybePromise = tabs.sendMessage(tabId, message, options);
          } else {
            throw err;
          }
        }
      }
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(
          (resp) => done(resp ?? failResp(null)),
          (err) => done(failResp(err)),
        );
      }
    } catch (err) {
      done(failResp(err));
    }
  });
}

function callPermissionsApi(permissions, method, query, runtime) {
  return new Promise((resolve) => {
    const fn = permissions?.[method];
    if (typeof fn !== "function") {
      resolve(null);
      return;
    }
    let settled = false;
    const done = (value) => {
      if (!settled) {
        settled = true;
        resolve(value);
      }
    };
    try {
      const maybePromise = fn.call(permissions, query, (result) => {
        if (runtime?.lastError) {
          done(null);
          return;
        }
        done(Boolean(result));
      });
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(
          (result) => done(Boolean(result)),
          () => done(null),
        );
      }
    } catch {
      done(null);
    }
  });
}

export function createPopupController({
  doc,
  runtime,
  tabs,
  permissions = null,
  clipboard = globalThis.navigator?.clipboard,
  setIntervalFn = globalThis.setInterval?.bind(globalThis),
  clearIntervalFn = globalThis.clearInterval?.bind(globalThis),
}) {
  const els = {
    statusBadge: doc.getElementById("fw-status-badge"),
    refreshBtn: doc.getElementById("fw-refresh-btn"),
    versionBanner: doc.getElementById("fw-version-banner"),
    errorBanner: doc.getElementById("fw-error-banner"),
    permissionBanner: doc.getElementById("fw-permission-banner"),
    permissionText: doc.getElementById("fw-permission-text"),
    permissionBtn: doc.getElementById("fw-permission-btn"),
    lockedPanel: doc.getElementById("fw-locked-panel"),
    unlockBtn: doc.getElementById("fw-unlock-btn"),
    currentUrl: doc.getElementById("fw-current-url"),
    desktopEditBtn: doc.getElementById("fw-desktop-edit-btn"),
    matchesList: doc.getElementById("fw-matches-list"),
    matchesEmpty: doc.getElementById("fw-matches-empty"),
    totpSection: doc.getElementById("fw-totp-section"),
    totpCode: doc.getElementById("fw-totp-code"),
    totpRemaining: doc.getElementById("fw-totp-remaining"),
    totpCopyBtn: doc.getElementById("fw-totp-copy-btn"),
    genLength: doc.getElementById("fw-gen-length"),
    genLengthLabel: doc.getElementById("fw-gen-length-label"),
    genUpper: doc.getElementById("fw-gen-upper"),
    genLower: doc.getElementById("fw-gen-lower"),
    genNum: doc.getElementById("fw-gen-num"),
    genSym: doc.getElementById("fw-gen-sym"),
    genAmbig: doc.getElementById("fw-gen-ambig"),
    genOutput: doc.getElementById("fw-gen-output"),
    genBtn: doc.getElementById("fw-gen-btn"),
    genCopyBtn: doc.getElementById("fw-gen-copy-btn"),
    defaultPmCard: doc.getElementById("fw-default-pm-card"),
    defaultPmToggle: doc.getElementById("fw-default-pm-toggle"),
    defaultPmStatus: doc.getElementById("fw-default-pm-status"),
  };

  let activeTab = null;
  let pendingOriginPattern = null;
  let currentTotpCode = "";
  let currentTotpItemId = null;
  let currentGenerated = "";
  let totpTimer = null;

  function clearBanners() {
    if (els.versionBanner) {
      els.versionBanner.hidden = true;
      els.versionBanner.textContent = "";
    }
    if (els.errorBanner) {
      els.errorBanner.hidden = true;
      els.errorBanner.textContent = "";
    }
    if (els.permissionBanner) {
      els.permissionBanner.hidden = true;
    }
    pendingOriginPattern = null;
  }

  function showError(classifiedError) {
    if (!classifiedError) return;
    if (classifiedError.kind === "version_mismatch" && els.versionBanner) {
      els.versionBanner.textContent = formatVersionMismatchBanner(classifiedError);
      els.versionBanner.hidden = false;
      return;
    }
    if (els.errorBanner) {
      els.errorBanner.textContent = classifiedError.message || classifiedError.code;
      els.errorBanner.hidden = false;
    }
  }

  function setBadge(label, variant) {
    if (!els.statusBadge) return;
    els.statusBadge.textContent = label;
    els.statusBadge.className = `fw-badge fw-badge-${variant}`;
  }

  function stopTotpTimer() {
    if (totpTimer !== null && clearIntervalFn) {
      clearIntervalFn(totpTimer);
      totpTimer = null;
    }
  }

  function clearSensitiveState() {
    currentTotpCode = "";
    currentTotpItemId = null;
    currentGenerated = "";
    if (els.totpCode) els.totpCode.textContent = "------";
    if (els.totpRemaining) els.totpRemaining.textContent = "--s";
    if (els.totpCopyBtn) els.totpCopyBtn.disabled = true;
    if (els.totpSection) els.totpSection.hidden = true;
    if (els.genOutput) els.genOutput.textContent = "点击生成密码";
  }

  function renderTotp(totpData) {
    stopTotpTimer();
    if (!els.totpSection || !totpData?.code) return;
    currentTotpCode = totpData.code;
    let remaining = Number(totpData.remaining_secs ?? totpData.period ?? 30);
    els.totpCode.textContent = currentTotpCode;
    els.totpRemaining.textContent = `${remaining}s`;
    if (els.totpCopyBtn) els.totpCopyBtn.disabled = false;
    els.totpSection.hidden = false;

    if (setIntervalFn) {
      totpTimer = setIntervalFn(() => {
        remaining -= 1;
        if (remaining <= 0) {
          stopTotpTimer();
          currentTotpCode = "";
          els.totpCode.textContent = "------";
          els.totpRemaining.textContent = "已过期";
          if (els.totpCopyBtn) els.totpCopyBtn.disabled = true;
          return;
        }
        els.totpRemaining.textContent = `${remaining}s`;
      }, 1000);
    }
  }

  async function copyText(text) {
    if (!text || !clipboard || typeof clipboard.writeText !== "function") {
      showError({ code: "CLIPBOARD_ERROR", message: "剪贴板不可用，无法复制。" });
      return false;
    }
    try {
      await clipboard.writeText(text);
      return true;
    } catch (err) {
      showError({
        code: "CLIPBOARD_ERROR",
        message: err?.message || "复制到剪贴板失败，请重试。",
      });
      return false;
    }
  }

  function renderMatches(items) {
    if (!els.matchesList || !els.matchesEmpty) return;
    els.matchesList.replaceChildren();
    if (!Array.isArray(items) || items.length === 0) {
      els.matchesEmpty.hidden = false;
      return;
    }
    els.matchesEmpty.hidden = true;

    for (const item of items) {
      const li = doc.createElement("li");
      li.className = "fw-match-item";

      const meta = doc.createElement("div");
      meta.className = "fw-match-meta";
      const nameRow = doc.createElement("div");
      nameRow.className = "fw-match-name-row";
      const name = doc.createElement("span");
      name.className = "fw-match-name";
      name.textContent = item.name || "未命名登录项";
      nameRow.appendChild(name);
      if (item.has_passkey) {
        const pkBadge = doc.createElement("span");
        pkBadge.className = "fw-badge fw-badge-passkey";
        pkBadge.textContent = "Passkey";
        nameRow.appendChild(pkBadge);
      }
      meta.appendChild(nameRow);
      if (item.subtitle) {
        const sub = doc.createElement("span");
        sub.className = "fw-match-sub";
        sub.textContent = item.subtitle;
        meta.appendChild(sub);
      }
      li.appendChild(meta);

      const actions = doc.createElement("div");
      actions.className = "fw-match-actions";

      const fillBtn = doc.createElement("button");
      fillBtn.type = "button";
      fillBtn.className = "fw-btn fw-btn-primary";
      fillBtn.textContent = "填充";
      fillBtn.addEventListener("click", async () => {
        const targetUrl = activeTab?.url || "";
        const targetOrigin = safeHttpOrigin(targetUrl);
        if (!targetOrigin) {
          showError({
            code: "UNSUPPORTED_ORIGIN",
            message: "当前页面不支持自动填充注入，请改用复制功能。",
          });
          return;
        }
        const credResp = await sendMessage(runtime, {
          type: "freshwarden:get-fill-credentials",
          id: item.id,
          url: targetUrl,
        });
        if (!credResp?.ok) {
          showError(credResp?.error);
          return;
        }
        // Re-verify active tab origin before dispatching plaintext credentials (prevents navigation TOCTOU).
        if (typeof tabs?.get === "function" && activeTab?.id !== undefined) {
          const latestTab = await getTabById(tabs, activeTab.id, runtime);
          const latestOrigin = safeHttpOrigin(latestTab?.url || "");
          if (!latestTab || latestOrigin !== targetOrigin) {
            showError({
              code: "ORIGIN_CHANGED",
              message: "检测到当前标签页已跳转，已取消自动填充以防止凭据泄漏，请刷新列表后重试。",
            });
            return;
          }
        }
        const fillResp = await sendTabMessage(
          tabs,
          activeTab?.id,
          {
            type: "freshwarden:fill",
            targetOrigin,
            credentials: {
              username: credResp.data?.username ?? item.subtitle ?? "",
              password: credResp.data?.password ?? "",
              totpCode: credResp.data?.totp_code ?? "",
            },
          },
          runtime,
          { frameId: 0 },
        );
        if (!fillResp?.ok) {
          const supportedPattern = getInjectableOriginPattern(targetUrl);
          if (!supportedPattern && targetUrl.startsWith("http://")) {
            showError({
              code: "UNSUPPORTED_ORIGIN",
              message:
                "当前 HTTP 局域网/非本机页面不支持自动填充注入（仅支持 HTTPS 或本机 loopback），请改用复制功能。",
            });
          } else {
            showError({
              code: "NO_CONTENT_SCRIPT",
              message:
                "无法自动填充当前页面：请刷新页面或在扩展权限中授予此站点访问权限后重试。",
            });
          }
          return;
        }
        if (
          fillResp.data &&
          !fillResp.data.filledUsername &&
          !fillResp.data.filledPassword &&
          !fillResp.data.filledTotp
        ) {
          showError({
            code: "NO_FORM_FIELDS",
            message: "当前页面未检测到可填充的登录或验证码输入框。",
          });
        }
      });
      actions.appendChild(fillBtn);

      if (item.subtitle) {
        const copyUserBtn = doc.createElement("button");
        copyUserBtn.type = "button";
        copyUserBtn.className = "fw-btn fw-btn-secondary";
        copyUserBtn.textContent = "复制用户名";
        copyUserBtn.addEventListener("click", async () => {
          const ok = await copyText(item.subtitle);
          if (ok && item.id) {
            void sendMessage(runtime, {
              type: "freshwarden:record-item-use",
              id: item.id,
            });
          }
        });
        actions.appendChild(copyUserBtn);
      }

      if (item.has_totp && typeof item.id === "string" && item.id.length > 0) {
        const totpBtn = doc.createElement("button");
        totpBtn.type = "button";
        totpBtn.className = "fw-btn fw-btn-secondary";
        totpBtn.textContent = "获取 TOTP";
        totpBtn.addEventListener("click", async () => {
          const targetUrl = activeTab?.url || "";
          const resp = await sendMessage(runtime, {
            type: "freshwarden:item-totp",
            id: item.id,
            url: targetUrl,
          });
          if (resp?.ok) {
            currentTotpItemId = item.id || null;
            renderTotp(resp.data);
          } else {
            showError(resp?.error);
          }
        });
        actions.appendChild(totpBtn);
      }

      li.appendChild(actions);
      els.matchesList.appendChild(li);
    }
  }

  function renderDefaultPmState(state) {
    if (!els.defaultPmCard) return;
    if (!state?.supported) {
      els.defaultPmCard.hidden = true;
      return;
    }
    els.defaultPmCard.hidden = false;
    if (els.defaultPmToggle) {
      els.defaultPmToggle.checked = Boolean(state.enabled);
      els.defaultPmToggle.disabled = !state.controllable;
    }
    if (els.defaultPmStatus) {
      if (!state.controllable) {
        els.defaultPmStatus.textContent = "受策略限制";
      } else {
        els.defaultPmStatus.textContent = state.enabled ? "已接管" : "未接管";
      }
    }
  }

  async function refreshDefaultPmState() {
    if (!els.defaultPmCard) return;
    const resp = await sendMessage(runtime, {
      type: "freshwarden:get-default-pm-status",
    });
    if (resp?.ok) {
      renderDefaultPmState(resp.data);
    } else {
      els.defaultPmCard.hidden = true;
    }
  }

  async function refreshHostPermissionBanner(url) {
    if (!els.permissionBanner || !permissions) return;
    const originPattern = getInjectableOriginPattern(url);
    if (!originPattern) {
      els.permissionBanner.hidden = true;
      pendingOriginPattern = null;
      return;
    }
    const granted = await callPermissionsApi(
      permissions,
      "contains",
      { origins: [originPattern] },
      runtime,
    );
    if (granted === false) {
      pendingOriginPattern = originPattern;
      if (els.permissionText) {
        els.permissionText.textContent = `需要授予 ${originPattern} 站点权限以启用自动填充和通行密钥。`;
      }
      els.permissionBanner.hidden = false;
    } else {
      els.permissionBanner.hidden = true;
      pendingOriginPattern = null;
    }
  }

  async function refresh() {
    clearBanners();
    stopTotpTimer();
    clearSensitiveState();

    void refreshDefaultPmState();

    activeTab = await queryActiveTab(tabs, runtime);
    const url = activeTab?.url || "";
    if (els.currentUrl) {
      els.currentUrl.textContent = url || "无法读取当前标签页 URL";
    }

    await refreshHostPermissionBanner(url);

    const statusResp = await sendMessage(runtime, { type: "freshwarden:status" });
    if (!statusResp?.ok) {
      setBadge("未连接", "muted");
      if (els.lockedPanel) els.lockedPanel.hidden = true;
      showError(statusResp?.error);
      renderMatches([]);
      return;
    }

    const unlocked = Boolean(statusResp.data?.unlocked);
    if (!unlocked) {
      setBadge("已锁定", "warn");
      if (els.lockedPanel) els.lockedPanel.hidden = false;
      renderMatches([]);
      return;
    }

    setBadge("已解锁", "ok");
    if (els.lockedPanel) els.lockedPanel.hidden = true;

    if (url.startsWith("http://") || url.startsWith("https://")) {
      const matchResp = await sendMessage(runtime, {
        type: "freshwarden:match-uris",
        url,
      });
      if (matchResp?.ok) {
        renderMatches(matchResp.data);
      } else if (matchResp?.error?.code === "LOCKED") {
        setBadge("已锁定", "warn");
        clearSensitiveState();
        if (els.lockedPanel) els.lockedPanel.hidden = false;
        renderMatches([]);
      } else {
        showError(matchResp?.error);
        renderMatches([]);
      }
    } else {
      renderMatches([]);
    }
  }

  async function generatePassword() {
    clearBanners();
    const opts = {
      length: Number(els.genLength?.value ?? 20),
      uppercase: Boolean(els.genUpper?.checked ?? true),
      lowercase: Boolean(els.genLower?.checked ?? true),
      numbers: Boolean(els.genNum?.checked ?? true),
      special: Boolean(els.genSym?.checked ?? true),
      avoid_ambiguous: Boolean(els.genAmbig?.checked ?? false),
    };
    const resp = await sendMessage(runtime, {
      type: "freshwarden:generate-password",
      opts,
    });
    if (resp?.ok && typeof resp.data?.password === "string") {
      currentGenerated = resp.data.password;
      if (els.genOutput) els.genOutput.textContent = currentGenerated;
    } else {
      showError(resp?.error);
    }
  }

  function bindEvents() {
    els.refreshBtn?.addEventListener("click", () => {
      void refresh();
    });
    els.permissionBtn?.addEventListener("click", async () => {
      if (!permissions || !pendingOriginPattern) return;
      const granted = await callPermissionsApi(
        permissions,
        "request",
        { origins: [pendingOriginPattern] },
        runtime,
      );
      if (granted === true) {
        if (els.permissionBanner) els.permissionBanner.hidden = true;
        pendingOriginPattern = null;
      } else {
        showError({
          code: "PERMISSION_DENIED",
          message: "未授予站点权限，自动填充与通行密钥在当前站点将不可用。",
        });
      }
    });
    els.unlockBtn?.addEventListener("click", () => {
      void sendMessage(runtime, {
        type: "freshwarden:request-desktop-unlock",
        reason: "popup_button",
      });
    });
    els.desktopEditBtn?.addEventListener("click", () => {
      const url = activeTab?.url || "";
      let origin = "";
      try {
        origin = new URL(url).origin;
      } catch {
        origin = "";
      }
      void sendMessage(runtime, {
        type: "freshwarden:request-desktop-edit",
        draft: {
          mode: "save",
          url,
          origin,
          title: activeTab?.title || "",
          username: "",
          has_password: false,
        },
      });
    });
    els.totpCopyBtn?.addEventListener("click", async () => {
      const ok = await copyText(currentTotpCode);
      if (ok && currentTotpItemId) {
        void sendMessage(runtime, {
          type: "freshwarden:record-item-use",
          id: currentTotpItemId,
        });
      }
    });
    els.defaultPmToggle?.addEventListener("change", async () => {
      const desired = Boolean(els.defaultPmToggle.checked);
      const resp = await sendMessage(runtime, {
        type: "freshwarden:set-default-pm",
        enabled: desired,
      });
      if (resp?.ok) {
        renderDefaultPmState(resp.data);
      } else {
        showError(resp?.error);
      }
    });
    els.genLength?.addEventListener("input", () => {
      if (els.genLengthLabel) {
        els.genLengthLabel.textContent = String(els.genLength.value);
      }
    });
    els.genBtn?.addEventListener("click", () => {
      void generatePassword();
    });
    els.genCopyBtn?.addEventListener("click", () => {
      void copyText(currentGenerated);
    });
  }

  function init() {
    bindEvents();
    return refresh();
  }

  return { init, refresh, generatePassword, renderTotp };
}

const activeExt =
  typeof globalThis !== "undefined"
    ? globalThis.chrome ?? globalThis.browser
    : null;

if (typeof globalThis.document !== "undefined" && activeExt?.runtime?.sendMessage) {
  const controller = createPopupController({
    doc: globalThis.document,
    runtime: activeExt.runtime,
    tabs: activeExt.tabs,
    permissions: activeExt.permissions ?? null,
  });
  void controller.init();
}
