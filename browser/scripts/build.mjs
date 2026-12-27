import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const browserRoot = path.resolve(__dirname, "..");
const srcDir = path.join(browserRoot, "src");
const distDir = path.join(browserRoot, "dist");

const COPY_FILES = [
  "protocol.mjs",
  "background.mjs",
  "popup.html",
  "popup.css",
  "popup.mjs",
];

const CLASSIC_SCRIPT_ENTRIES = [
  { src: "webauthn_bridge.mjs", out: "webauthn_bridge.js" },
  { src: "content.mjs", out: "content.js" },
  { src: "webauthn_page.mjs", out: "webauthn_page.js" },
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

function assertManifestValid(target, manifest) {
  if (manifest.manifest_version !== 3) {
    throw new Error(`${target}: manifest_version must be 3`);
  }
  if (!Array.isArray(manifest.permissions) || !manifest.permissions.includes("nativeMessaging")) {
    throw new Error(`${target}: permissions must include nativeMessaging`);
  }
  for (const perm of manifest.permissions) {
    if (FORBIDDEN_PERMISSIONS.has(perm)) {
      throw new Error(`${target}: forbidden vault-caching permission "${perm}"`);
    }
  }
  if (target === "chrome") {
    if (typeof manifest.background?.service_worker !== "string") {
      throw new Error("chrome: background.service_worker must be a string");
    }
  } else if (target === "firefox") {
    if (!Array.isArray(manifest.background?.scripts) || manifest.background.scripts.length === 0) {
      throw new Error("firefox: background.scripts must be a non-empty array");
    }
    const gecko = manifest.browser_specific_settings?.gecko;
    if (typeof gecko?.id !== "string" || gecko.id.length === 0) {
      throw new Error("firefox: browser_specific_settings.gecko.id must be a non-empty string");
    }
    if (gecko.id.endsWith(".local")) {
      throw new Error(`firefox: browser_specific_settings.gecko.id must not use placeholder .local domain (${gecko.id})`);
    }
    const requiredDataPerms = gecko.data_collection_permissions?.required;
    if (
      !Array.isArray(requiredDataPerms) ||
      requiredDataPerms.length !== 1 ||
      requiredDataPerms[0] !== "none"
    ) {
      throw new Error(
        'firefox: browser_specific_settings.gecko.data_collection_permissions.required must be ["none"]',
      );
    }
  }
}

function toClassicScript(sourcePath, sourceText) {
  if (/^\s*import\s+/m.test(sourceText)) {
    throw new Error(`${sourcePath}: content/page scripts must stay zero-import for classic MV3 bundling`);
  }
  const stripped = sourceText.replace(/^export\s+(?=(?:async\s+)?function\b|const\b|let\b|class\b)/gm, "");
  if (/^\s*export\s+/m.test(stripped)) {
    throw new Error(`${sourcePath}: unsupported export form encountered during MV3 bundling`);
  }
  const wrapped = `(function () {\n"use strict";\n${stripped}\n})();\n`;
  // Syntax-verify emitted classic script without executing it.
  new vm.Script(wrapped, { filename: path.basename(sourcePath) });
  return wrapped;
}

function verifyReferencedAssets(targetDir, manifest) {
  const referenced = new Set();
  if (manifest.background?.service_worker) referenced.add(manifest.background.service_worker);
  for (const script of manifest.background?.scripts ?? []) referenced.add(script);
  if (manifest.action?.default_popup) referenced.add(manifest.action.default_popup);
  for (const iconPath of Object.values(manifest.icons ?? {})) {
    referenced.add(iconPath);
  }
  const defaultIcon = manifest.action?.default_icon;
  if (typeof defaultIcon === "string") {
    referenced.add(defaultIcon);
  } else if (defaultIcon && typeof defaultIcon === "object") {
    for (const iconPath of Object.values(defaultIcon)) {
      referenced.add(iconPath);
    }
  }
  for (const entry of manifest.content_scripts ?? []) {
    for (const jsFile of entry.js ?? []) referenced.add(jsFile);
    for (const cssFile of entry.css ?? []) referenced.add(cssFile);
  }
  for (const rel of referenced) {
    const full = path.join(targetDir, rel);
    if (!fs.existsSync(full)) {
      throw new Error(`Missing manifest-referenced asset: ${path.relative(browserRoot, full)}`);
    }
  }

  // Verify relative ES module imports from background.mjs and background/*.mjs resolve in dist/.
  const esmQueue = ["background.mjs"];
  const visitedEsm = new Set();
  const importRe = /^\s*(?:import|export)\s+(?:[\s\S]*?\s+from\s+)?["'](\.[^"']+)["']/gm;
  while (esmQueue.length > 0) {
    const rel = esmQueue.pop();
    if (visitedEsm.has(rel)) continue;
    visitedEsm.add(rel);
    const full = path.join(targetDir, rel);
    if (!fs.existsSync(full)) {
      throw new Error(`Missing ES module asset: ${path.relative(browserRoot, full)}`);
    }
    const source = fs.readFileSync(full, "utf8");
    let match;
    while ((match = importRe.exec(source)) !== null) {
      const resolved = path.resolve(path.dirname(full), match[1]);
      if (!fs.existsSync(resolved)) {
        throw new Error(
          `Broken ES module import "${match[1]}" in ${path.relative(browserRoot, full)}`,
        );
      }
      esmQueue.push(path.relative(targetDir, resolved));
    }
  }
}

function buildTarget(target, manifestFilename) {
  const manifestPath = path.join(browserRoot, manifestFilename);
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  assertManifestValid(target, manifest);

  const outDir = path.join(distDir, target);
  fs.mkdirSync(outDir, { recursive: true });

  for (const file of COPY_FILES) {
    fs.copyFileSync(path.join(srcDir, file), path.join(outDir, file));
  }

  const backgroundSrcDir = path.join(srcDir, "background");
  if (fs.existsSync(backgroundSrcDir)) {
    const backgroundOutDir = path.join(outDir, "background");
    fs.mkdirSync(backgroundOutDir, { recursive: true });
    for (const entry of fs.readdirSync(backgroundSrcDir)) {
      if (entry.endsWith(".mjs")) {
        fs.copyFileSync(
          path.join(backgroundSrcDir, entry),
          path.join(backgroundOutDir, entry),
        );
      }
    }
  }

  const iconsSrcDir = path.join(srcDir, "icons");
  if (fs.existsSync(iconsSrcDir)) {
    const iconsOutDir = path.join(outDir, "icons");
    fs.mkdirSync(iconsOutDir, { recursive: true });
    for (const entry of fs.readdirSync(iconsSrcDir)) {
      if (entry.endsWith(".png")) {
        fs.copyFileSync(path.join(iconsSrcDir, entry), path.join(iconsOutDir, entry));
      }
    }
  }

  for (const { src, out } of CLASSIC_SCRIPT_ENTRIES) {
    const sourcePath = path.join(srcDir, src);
    const sourceText = fs.readFileSync(sourcePath, "utf8");
    fs.writeFileSync(path.join(outDir, out), toClassicScript(sourcePath, sourceText), "utf8");
  }

  fs.writeFileSync(
    path.join(outDir, "manifest.json"),
    `${JSON.stringify(manifest, null, 2)}\n`,
    "utf8",
  );

  verifyReferencedAssets(outDir, manifest);
  return outDir;
}

fs.rmSync(distDir, { recursive: true, force: true });
const chromeOut = buildTarget("chrome", "manifest.chrome.json");
const firefoxOut = buildTarget("firefox", "manifest.firefox.json");
console.log(`Built MV3 bundles: ${path.relative(browserRoot, chromeOut)}, ${path.relative(browserRoot, firefoxOut)}`);
