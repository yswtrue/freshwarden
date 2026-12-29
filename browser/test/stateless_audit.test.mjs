import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { parseResponse } from "../src/protocol.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const browserRoot = path.resolve(__dirname, "..");
const srcDir = path.join(browserRoot, "src");

const FORBIDDEN_PATTERNS = [
  { name: "chrome.storage", regex: /\bchrome\.storage\b/ },
  { name: "browser.storage", regex: /\bbrowser\.storage\b/ },
  { name: "localStorage", regex: /\blocalStorage\b/ },
  { name: "sessionStorage", regex: /\bsessionStorage\b/ },
  { name: "indexedDB", regex: /\bindexedDB\b/ },
  { name: "caches.", regex: /\bcaches\./ },
  { name: "crypto.subtle", regex: /\bcrypto\.subtle\b/ },
  { name: "SubtleCrypto", regex: /\bSubtleCrypto\b/ },
  { name: "document.cookie", regex: /\bdocument\.cookie\b/ },
  { name: "console.", regex: /\bconsole\./ },
  { name: "innerHTML", regex: /\binnerHTML\b/ },
  { name: "outerHTML", regex: /\bouterHTML\b/ },
  { name: "insertAdjacentHTML", regex: /\binsertAdjacentHTML\b/ },
  { name: "document.write", regex: /\bdocument\.write\b/ },
  { name: "eval(", regex: /\beval\s*\(/ },
  { name: "new Function", regex: /\bnew\s+Function\b/ },
  { name: "PEM private key", regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  { name: "AWS access key", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "hardcoded secret token", regex: /\b(?:sk_live|ghp|glpat)-[A-Za-z0-9_]{16,}\b/ },
];

const FORBIDDEN_PERMISSIONS = new Set([
  "storage",
  "unlimitedStorage",
  "cookies",
  "history",
  "bookmarks",
  "downloads",
  "browsingData",
]);

function walkFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

test("test_extension_is_strictly_stateless_and_handles_version_mismatch", () => {
  const srcFiles = walkFiles(srcDir);
  assert.ok(srcFiles.length >= 7, "expected at least 7 files in browser/src/");

  for (const filePath of srcFiles) {
    const content = fs.readFileSync(filePath, "utf8");
    const rel = path.relative(browserRoot, filePath);
    for (const rule of FORBIDDEN_PATTERNS) {
      assert.equal(
        rule.regex.test(content),
        false,
        `${rel} must not contain forbidden pattern: ${rule.name}`,
      );
    }
  }

  const chromeManifest = JSON.parse(
    fs.readFileSync(path.join(browserRoot, "manifest.chrome.json"), "utf8"),
  );
  const firefoxManifest = JSON.parse(
    fs.readFileSync(path.join(browserRoot, "manifest.firefox.json"), "utf8"),
  );

  for (const [label, manifest] of [
    ["chrome", chromeManifest],
    ["firefox", firefoxManifest],
  ]) {
    assert.equal(manifest.manifest_version, 3, `${label} must be Manifest V3`);
    assert.equal(typeof manifest.name, "string");
    assert.equal(typeof manifest.version, "string");
    assert.ok(Array.isArray(manifest.permissions), `${label} permissions must be an array`);
    assert.ok(
      manifest.permissions.includes("nativeMessaging"),
      `${label} must declare nativeMessaging permission`,
    );
    for (const perm of manifest.permissions) {
      assert.equal(
        FORBIDDEN_PERMISSIONS.has(perm),
        false,
        `${label} must not request vault-caching permission: ${perm}`,
      );
    }
    assert.ok(manifest.action?.default_popup, `${label} must define action.default_popup`);
    const csp = manifest.content_security_policy?.extension_pages;
    assert.equal(typeof csp, "string", `${label} must declare explicit content_security_policy.extension_pages`);
    assert.match(csp, /script-src 'self'/, `${label} CSP must restrict script-src to 'self'`);
    assert.match(csp, /object-src 'none'/, `${label} CSP must set object-src 'none'`);
    assert.match(csp, /base-uri 'none'/, `${label} CSP must set base-uri 'none'`);
    assert.ok(
      Array.isArray(manifest.content_scripts) && manifest.content_scripts.length >= 3,
      `${label} must register document_start WebAuthn bridge, MAIN-world WebAuthn script, and content script`,
    );
    const bridgeEntry = manifest.content_scripts.find((cs) =>
      cs.js?.includes("webauthn_bridge.js"),
    );
    assert.ok(bridgeEntry, `${label} must register webauthn_bridge.js`);
    assert.equal(bridgeEntry.run_at, "document_start", `${label} webauthn_bridge.js must run at document_start`);
    assert.notEqual(bridgeEntry.world, "MAIN", `${label} webauthn_bridge.js must run in ISOLATED world`);
    for (const cs of manifest.content_scripts) {
      assert.ok(
        Array.isArray(cs.matches) && cs.matches.includes("http://[::1]/*"),
        `${label} content_scripts matches must include http://[::1]/*`,
      );
    }
  }

  assert.equal(typeof chromeManifest.background?.service_worker, "string");
  assert.ok(
    Array.isArray(firefoxManifest.background?.scripts) &&
      firefoxManifest.background.scripts.length > 0,
  );
  assert.equal(
    firefoxManifest.browser_specific_settings?.gecko?.id,
    "freshwarden@yswtrue.github.io",
  );
  assert.deepEqual(
    firefoxManifest.browser_specific_settings?.gecko?.data_collection_permissions?.required,
    ["none"],
  );

  // Confirm protocol parser reports version mismatch distinctly rather than silently failing
  const mismatch = parseResponse({
    version: 1,
    request_id: 9,
    ok: false,
    error: { code: "BROWSER_VERSION_MISMATCH", message: "mismatch", expected: 1, got: 3 },
  });
  assert.equal(mismatch.ok, false);
  assert.equal(mismatch.error.code, "BROWSER_VERSION_MISMATCH");

  const pkg = JSON.parse(fs.readFileSync(path.join(browserRoot, "package.json"), "utf8"));
  assert.equal(pkg.dependencies, undefined, "browser package must have zero runtime dependencies");
  assert.equal(pkg.devDependencies, undefined, "browser package must have zero dev dependencies");
});
