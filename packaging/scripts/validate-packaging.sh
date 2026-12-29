#!/usr/bin/env bash
set -euo pipefail

# Validates FreshWarden cross-platform packaging scripts, manifests, docs, and
# CI/release workflows without requiring macOS Xcode or Windows WiX toolchains.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

ERRORS=0
CHECKS=0

ok() {
  CHECKS=$((CHECKS + 1))
  printf 'OK   %s\n' "$1"
}

fail() {
  CHECKS=$((CHECKS + 1))
  ERRORS=$((ERRORS + 1))
  printf 'FAIL %s\n' "$1" >&2
}

require_file() {
  local rel="$1"
  if [[ -f "${REPO_ROOT}/${rel}" ]]; then
    ok "exists: ${rel}"
  else
    fail "missing required file: ${rel}"
  fi
}

echo "==> FreshWarden packaging & CI validation (${REPO_ROOT})"

REQUIRED_FILES=(
  "packaging/linux/deb/build-deb.sh"
  "packaging/linux/deb/freshwarden.desktop"
  "packaging/linux/appimage/build-appimage.sh"
  "packaging/linux/flatpak/com.freshwarden.FreshWarden.yml"
  "packaging/macos/build-appex.sh"
  "packaging/macos/build-dmg.sh"
  "packaging/windows/freshwarden.wxs"
  "packaging/windows/build-msi.ps1"
  "packaging/windows/AppxManifest.xml"
  "packaging/scripts/validate-packaging.sh"
  "docs/compatibility-matrix.md"
  "docs/browser-store-publishing.md"
  "docs/linux-flatpak-sandbox.md"
  "docs/release-and-updates.md"
  "PRIVACY.md"
  "core/bitwarden-protocol.json"
  "scripts/audit-bitwarden-protocols.py"
  "scripts/sync-bitwarden-sdk.py"
  "scripts/test_bitwarden_tools.py"
  "scripts/publish-browser-extension.py"
  "scripts/test_publish_browser_extension.py"
  "scripts/detect-ci-changes.py"
  "scripts/test_detect_ci_changes.py"
  "scripts/generate-release-notes.py"
  "scripts/test_generate_release_notes.py"
  ".github/workflows/ci.yml"
  ".github/workflows/release.yml"
  "browser/manifest.chrome.json"
  "browser/manifest.firefox.json"
)

for rel in "${REQUIRED_FILES[@]}"; do
  require_file "${rel}"
done

# 1. Validate every shell script under packaging/
echo "==> Checking shell scripts under packaging/"
while IFS= read -r -d '' sh_file; do
  rel="${sh_file#"${REPO_ROOT}/"}"
  if [[ -x "${sh_file}" ]]; then
    ok "executable: ${rel}"
  else
    fail "not executable (expected chmod +x): ${rel}"
  fi

  if bash -n "${sh_file}" 2>/dev/null; then
    ok "bash -n: ${rel}"
  else
    fail "bash -n syntax error: ${rel}"
  fi

  if grep -qE '^set -euo pipefail$' "${sh_file}"; then
    ok "strict mode: ${rel}"
  else
    fail "missing 'set -euo pipefail': ${rel}"
  fi
done < <(find "${REPO_ROOT}/packaging" -type f -name '*.sh' -print0 | sort -z)

# 2. Functional smoke check for build-appex.sh --expand-entitlements, --runner-entitlements & --team-id
echo "==> Checking packaging/macos/build-appex.sh contract"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT
if bash "${REPO_ROOT}/packaging/macos/build-appex.sh" \
  --expand-entitlements "${TMP_DIR}/expanded.entitlements" \
  --team-id "ABCDE12345" >/dev/null 2>&1; then
  if python3 - "${TMP_DIR}/expanded.entitlements" <<'PY'
import plistlib
import sys

with open(sys.argv[1], "rb") as f:
    data = plistlib.load(f)

groups = data.get("com.apple.security.application-groups", [])
kc_groups = data.get("keychain-access-groups", [])
if groups != ["ABCDE12345.group.com.freshwarden.shared"]:
    raise SystemExit(f"unexpected app groups: {groups!r}")
if kc_groups != ["ABCDE12345.com.freshwarden.shared"]:
    raise SystemExit(f"unexpected keychain groups: {kc_groups!r}")
PY
  then
    ok "build-appex.sh --expand-entitlements + --team-id expands plists cleanly"
  else
    fail "build-appex.sh expanded entitlements content invalid"
  fi
else
  fail "build-appex.sh --expand-entitlements failed"
fi

cat > "${TMP_DIR}/custom-runner.entitlements" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.application-groups</key>
  <array>
    <string>$(TeamIdentifierPrefix)group.com.freshwarden.shared</string>
  </array>
  <key>keychain-access-groups</key>
  <array>
    <string>$(AppIdentifierPrefix)com.freshwarden.shared</string>
  </array>
</dict>
</plist>
PLIST
mkdir -p "${TMP_DIR}/expanded-dir"
if bash "${REPO_ROOT}/packaging/macos/build-appex.sh" \
  --runner-entitlements "${TMP_DIR}/custom-runner.entitlements" \
  --expand-entitlements "${TMP_DIR}/expanded-dir" \
  --team-id "ABCDE12345" >/dev/null 2>&1; then
  if python3 - "${TMP_DIR}/expanded-dir/Runner.entitlements" <<'PY'
import plistlib
import sys

with open(sys.argv[1], "rb") as f:
    data = plistlib.load(f)

groups = data.get("com.apple.security.application-groups", [])
kc_groups = data.get("keychain-access-groups", [])
if groups != ["ABCDE12345.group.com.freshwarden.shared"]:
    raise SystemExit(f"unexpected runner app groups: {groups!r}")
if kc_groups != ["ABCDE12345.com.freshwarden.shared"]:
    raise SystemExit(f"unexpected runner keychain groups: {kc_groups!r}")
PY
  then
    ok "build-appex.sh --runner-entitlements expands runner plists cleanly"
  else
    fail "build-appex.sh expanded runner entitlements content invalid"
  fi
else
  fail "build-appex.sh --runner-entitlements expansion failed"
fi

# 3. Validate all XML, plist, entitlements, desktop, service, PowerShell, JSON, YAML, and docs
echo "==> Running structured Python validations"
if python3 - "${REPO_ROOT}" <<'PY'
import configparser
import json
import pathlib
import plistlib
import re
import sys
import xml.etree.ElementTree as ET

root = pathlib.Path(sys.argv[1])
errors = []
checks = 0

def ok(msg):
    global checks
    checks += 1
    print(f"OK   {msg}")

def fail(msg):
    global checks
    checks += 1
    errors.append(msg)
    print(f"FAIL {msg}", file=sys.stderr)

# Hardcoded developer path patterns built dynamically to avoid self-matching.
dev_path_patterns = [
    re.compile(r"/" + r"home/[A-Za-z0-9._-]+"),
    re.compile(r"/" + r"Users/[A-Za-z0-9._-]+"),
    re.compile(r"[A-Za-z]:\\+" + r"Users\\+[A-Za-z0-9._-]+"),
]

def check_no_dev_paths(path: pathlib.Path, allow_regex_self=False):
    if not path.is_file():
        return
    if allow_regex_self:
        return
    text = path.read_text(encoding="utf-8")
    rel = path.relative_to(root)
    for lineno, line in enumerate(text.splitlines(), 1):
        for pat in dev_path_patterns:
            if pat.search(line):
                fail(f"hardcoded developer path in {rel}:{lineno}: {line.strip()}")
                return
    ok(f"no hardcoded developer paths: {rel}")

# Scan packaging scripts/manifests, scripts/, and workflows
for base in [root / "packaging", root / "scripts", root / ".github" / "workflows"]:
    if not base.exists():
        continue
    for p in sorted(base.rglob("*")):
        if p.is_file() and p.suffix in {".sh", ".ps1", ".py", ".wxs", ".xml", ".yml", ".yaml", ".desktop", ".service", ".policy", ".json", ".mjs"}:
            check_no_dev_paths(p, allow_regex_self=(p.name == "validate-packaging.sh"))

# Plists & entitlements under app/macos/
plist_files = sorted(
    p for p in (root / "app" / "macos").rglob("*")
    if p.is_file() and p.suffix in {".plist", ".entitlements"}
)
if not plist_files:
    fail("no .plist or .entitlements files found under app/macos/")
for p in plist_files:
    rel = p.relative_to(root)
    try:
        with p.open("rb") as f:
            data = plistlib.load(f)
        if not isinstance(data, dict):
            fail(f"plist root is not dict: {rel}")
        else:
            ok(f"plist valid: {rel}")
            if str(rel) == "app/macos/AutoFillExtension/Info.plist":
                caps = (
                    data.get("NSExtension", {})
                    .get("NSExtensionAttributes", {})
                    .get("ASCredentialProviderExtensionCapabilities", {})
                )
                if caps.get("ProvidesPasskeys") is True:
                    bridge_path = root / "app/macos/AutoFillExtension/FwFfiBridge.swift"
                    bridge_text = bridge_path.read_text(encoding="utf-8") if bridge_path.is_file() else ""
                    if "fw_ffi_passkey_assert_client_data_hash" in bridge_text:
                        ok("AutoFillExtension/Info.plist enables ProvidesPasskeys = true paired with fw_ffi_passkey_assert_client_data_hash")
                    else:
                        fail("AutoFillExtension/Info.plist sets ProvidesPasskeys=true but FwFfiBridge.swift does not reference fw_ffi_passkey_assert_client_data_hash")
                else:
                    fail(f"AutoFillExtension/Info.plist expected ProvidesPasskeys=true, got {caps.get('ProvidesPasskeys')!r}")
    except Exception as exc:
        fail(f"plist parse error in {rel}: {exc}")

# Browser MV3 manifests
forbidden_perms = {
    "storage",
    "unlimitedStorage",
    "cookies",
    "history",
    "bookmarks",
    "downloads",
    "browsingData",
}
for name in ("manifest.chrome.json", "manifest.firefox.json"):
    p = root / "browser" / name
    rel = p.relative_to(root)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        perms = data.get("permissions", [])
        if data.get("manifest_version") != 3:
            fail(f"{rel}: manifest_version must be 3")
        elif "nativeMessaging" not in perms:
            fail(f"{rel}: missing nativeMessaging permission")
        elif forbidden_perms.intersection(perms):
            fail(f"{rel}: forbidden storage permissions {sorted(forbidden_perms.intersection(perms))}")
        else:
            ok(f"browser manifest valid: {rel}")
    except Exception as exc:
        fail(f"JSON parse error in {rel}: {exc}")

# Cross-layer Native Messaging host name parity (browser JS vs fw-agent Rust)
browser_proto = root / "browser" / "src" / "protocol.mjs"
rust_nm_manifest = root / "core" / "crates" / "fw-agent" / "src" / "nm_manifest.rs"
if browser_proto.is_file() and rust_nm_manifest.is_file():
    js_match = re.search(r'export const NATIVE_HOST_NAME = "([^"]+)";', browser_proto.read_text(encoding="utf-8"))
    rs_host_match = re.search(r'pub const NM_HOST_NAME: &str = "([^"]+)";', rust_nm_manifest.read_text(encoding="utf-8"))
    rs_file_match = re.search(r'pub const NM_MANIFEST_FILE: &str = "([^"]+)";', rust_nm_manifest.read_text(encoding="utf-8"))
    if not js_match or not rs_host_match or not rs_file_match:
        fail("Native Messaging host name constants missing in protocol.mjs or nm_manifest.rs")
    elif js_match.group(1) != rs_host_match.group(1):
        fail(
            f"Native Messaging host name mismatch: browser/src/protocol.mjs={js_match.group(1)!r} "
            f"vs fw-agent/src/nm_manifest.rs={rs_host_match.group(1)!r}"
        )
    elif rs_file_match.group(1) != f"{rs_host_match.group(1)}.json":
        fail(
            f"NM_MANIFEST_FILE mismatch: expected {rs_host_match.group(1) + '.json'!r}, "
            f"got {rs_file_match.group(1)!r}"
        )
    else:
        ok(f"Native Messaging host name parity: {js_match.group(1)} ({rs_file_match.group(1)})")

# Windows XML (.wxs and AppxManifest.xml)
win_binaries = ("freshwarden.exe", "fw-agent.exe", "fw.exe", "fw_frb.dll")
for rel_str in ("packaging/windows/freshwarden.wxs", "packaging/windows/AppxManifest.xml"):
    p = root / rel_str
    if not p.is_file():
        continue
    raw = p.read_text(encoding="utf-8")
    try:
        tree = ET.fromstring(raw)
        ok(f"XML valid: {rel_str} (root={tree.tag})")
    except Exception as exc:
        fail(f"XML parse error in {rel_str}: {exc}")
        continue
    missing = [b for b in win_binaries if b not in raw]
    if missing:
        fail(f"{rel_str}: missing references to {missing}")
    else:
        ok(f"{rel_str}: references all 4 binaries ({', '.join(win_binaries)})")
    if rel_str == "packaging/windows/freshwarden.wxs":
        if 'Root="HKLM"' in raw and 'Root="HKCU"' not in raw:
            ok("freshwarden.wxs: perMachine components use Root=\"HKLM\" (avoids ICE57)")
        else:
            fail("freshwarden.wxs: expected perMachine Root=\"HKLM\" and no Root=\"HKCU\"")

# Windows WiX v4 build script checks
ps1 = root / "packaging/windows/build-msi.ps1"
if ps1.is_file():
    text = ps1.read_text(encoding="utf-8")
    if (
        "ErrorActionPreference" in text
        and "wix build" in text
        and "freshwarden.wxs" in text
        and "Windows Kits\\10\\bin" in text
        and "throw 'signtool.exe not found" in text
    ):
        ok("build-msi.ps1: strict errors, WiX v4 build, Windows Kits signtool probe, and fail-closed signing")
    else:
        fail("build-msi.ps1: missing ErrorActionPreference, 'wix build', freshwarden.wxs, Windows Kits signtool probe, or fail-closed throw")

# Linux .desktop file
desktop = root / "packaging/linux/deb/freshwarden.desktop"
if desktop.is_file():
    cfg = configparser.ConfigParser(interpolation=None)
    cfg.optionxform = str
    try:
        cfg.read_string(desktop.read_text(encoding="utf-8"))
        if not cfg.has_section("Desktop Entry"):
            fail("freshwarden.desktop: missing [Desktop Entry]")
        else:
            entry = cfg["Desktop Entry"]
            req = ("Type", "Name", "Exec", "Icon", "Categories", "Terminal")
            missing = [k for k in req if not entry.get(k, "").strip()]
            if missing:
                fail(f"freshwarden.desktop: missing keys {missing}")
            else:
                ok("freshwarden.desktop: valid [Desktop Entry] with required keys")
    except Exception as exc:
        fail(f"freshwarden.desktop parse error: {exc}")

# Linux .deb and AppImage script content checks
for rel_str, tokens in [
    ("packaging/linux/deb/build-deb.sh", ("freshwarden", "fw-agent", "fw", "libfw_frb.so", "freshwarden.desktop", "native-messaging install-manifest", "--firefox-extension-id")),
    ("packaging/linux/appimage/build-appimage.sh", ("freshwarden", "fw-agent", "fw", "libfw_frb.so", "freshwarden.desktop", "AppRun", "native-messaging install-manifest")),
    ("packaging/macos/build-dmg.sh", ("build-appex.sh", "codesign", "notarytool", "hdiutil", "Release.entitlements", "--dry-run", "APPLE_NOTARY_KEYCHAIN_PROFILE")),
]:
    p = root / rel_str
    if not p.is_file():
        continue
    text = p.read_text(encoding="utf-8")
    missing = [t for t in tokens if t not in text]
    if missing:
        fail(f"{rel_str}: missing expected tokens {missing}")
    else:
        ok(f"{rel_str}: contains expected packaging tokens")

# Lightweight stdlib YAML structural validator (no PyYAML required)
def check_yaml_structure(path: pathlib.Path):
    rel = path.relative_to(root)
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    if not lines:
        fail(f"empty YAML file: {rel}")
        return False
    in_block = False
    block_indent = 0
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        if "\t" in line:
            fail(f"{rel}:{lineno}: tab character not allowed in YAML")
            return False
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)
        if in_block:
            if indent > block_indent:
                continue
            in_block = False
        if stripped.startswith("#"):
            continue
        # Detect literal/folded block scalars (|, |-, |+, >, >-, >+)
        if re.search(r":\s*[|>][+-]?\s*(#.*)?$", stripped):
            in_block = True
            block_indent = indent
            continue
        if stripped.startswith("- "):
            continue
        if re.match(r"^[A-Za-z0-9_.\"-]+\s*:", stripped):
            continue
        # Allow multiline plain string continuation or flow sequence lines inside values
        if indent > 0 and (
            stripped.startswith(("'", '"', "[", "]", "{", "}", "$", "-", "--", "&&", "||", "|"))
            or "=" in stripped
            or stripped.endswith((",", "\\"))
            or re.match(r"^[A-Za-z0-9_./:*@\"'-]", stripped)
        ):
            continue
        fail(f"{rel}:{lineno}: unexpected YAML syntax: {line!r}")
        return False
    ok(f"YAML structure valid: {rel}")
    return True

# Flatpak manifest
flatpak = root / "packaging/linux/flatpak/com.freshwarden.FreshWarden.yml"
if flatpak.is_file() and check_yaml_structure(flatpak):
    text = flatpak.read_text(encoding="utf-8")
    code_lines = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )
    req_keys = (
        "id: com.freshwarden.FreshWarden",
        "runtime: org.gnome.Platform",
        "runtime-version: '47'",
        "sdk: org.gnome.Sdk",
        "command:",
        "finish-args:",
        "modules:",
        "libayatana-appindicator3",
        "libkeybinder-3.0",
    )
    missing = [k for k in req_keys if k not in code_lines]
    if missing:
        fail(f"com.freshwarden.FreshWarden.yml: missing required keys/modules {missing}")
    elif "--filesystem=host" in code_lines or "--filesystem=home" in code_lines:
        fail("com.freshwarden.FreshWarden.yml: should not grant blanket --filesystem=host/home by default")
    elif "com.freshwarden.FreshWarden.png" not in code_lines or "Icon=com.freshwarden.FreshWarden" not in code_lines:
        fail("com.freshwarden.FreshWarden.yml: icon filename and desktop Icon= must match com.freshwarden.FreshWarden")
    else:
        ok("com.freshwarden.FreshWarden.yml: GNOME 47 runtime/SDK, required modules, minimal sandbox, and matching app-ID icon present")

# Docs checks
for rel_str, keywords in [
    ("docs/linux-flatpak-sandbox.md", ("best-effort", "flatpak override --", "--filesystem=", "Native Messaging", "SSH", "Wayland", "Auto-Type")),
    ("docs/release-and-updates.md", ("SemVer", "SHA256", "update", ".deb", "AppImage", "Flatpak", ".dmg", "MSI", "MSIX", "ProvidesPasskeys", "clientDataHash", "Release.entitlements")),
]:
    p = root / rel_str
    if not p.is_file():
        continue
    text = p.read_text(encoding="utf-8")
    if len(text.strip()) < 200:
        fail(f"{rel_str}: content unexpectedly short ({len(text.strip())} chars)")
        continue
    low = text.lower()
    missing = [k for k in keywords if k.lower() not in low]
    if missing:
        fail(f"{rel_str}: missing required topics {missing}")
    else:
        ok(f"{rel_str}: non-empty and covers required topics")

# GitHub workflows checks
wf_dir = root / ".github/workflows"
for wf_name in ("ci.yml", "release.yml", "nix-cache.yml"):
    p = wf_dir / wf_name
    if not p.is_file():
        continue
    if not check_yaml_structure(p):
        continue
    text = p.read_text(encoding="utf-8")
    top_missing = [k for k in ("name:", "on:", "jobs:") if not re.search(rf"^{re.escape(k)}", text, re.M)]
    if top_missing:
        fail(f".github/workflows/{wf_name}: missing top-level keys {top_missing}")
        continue
    ok(f".github/workflows/{wf_name}: top-level keys present")

    if wf_name == "ci.yml":
        top_section = text.split("\njobs:", 1)[0]
        if re.search(r"(?m)^permissions:\s*\n\s+contents:\s*read\s*$", top_section):
            ok("ci.yml: top-level permissions restricted to contents: read")
        else:
            fail("ci.yml: top-level permissions must be contents: read")

        expr_lines = []
        in_run_block = False
        run_indent = 0
        for lineno, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            stripped = line.lstrip(" ")
            indent = len(line) - len(stripped)
            if in_run_block:
                if indent > run_indent:
                    if "${{" in line:
                        expr_lines.append(lineno)
                    continue
                in_run_block = False
            if re.match(r"^run:\s*[|>][+-]?\s*$", stripped):
                in_run_block = True
                run_indent = indent
            elif stripped.startswith("run:") and "${{" in stripped:
                expr_lines.append(lineno)
        if expr_lines:
            fail(f"ci.yml: inline ${{{{ }}}} interpolation inside run: at lines {expr_lines}")
        else:
            ok("ci.yml: zero inline ${{ }} interpolation in run: lines")

        req_ci = (
            "ubuntu-latest",
            "validate-packaging.sh",
            "validate-mobile.sh",
            "ast-grep",
            "cargo fmt",
            "cargo clippy",
            "cargo test",
            "cargo-deny",
            "dart analyze",
            "flutter analyze",
            "flutter test",
            "node-version: \"24\"",
            "scripts/build.mjs",
            "node --test",
        )
        missing = [t for t in req_ci if t not in text]
        if missing:
            fail(f"ci.yml: missing required static/test checks {missing}")
        else:
            ok("ci.yml: covers static checks and unit tests")

        if "flutter build " in text:
            fail("ci.yml: must stay static-checks/unit-tests only (no flutter build)")
        else:
            ok("ci.yml: excludes full flutter build jobs")

    if wf_name == "nix-cache.yml":
        top_section = text.split("\njobs:", 1)[0]
        if re.search(r"(?m)^permissions:\s*\n\s+contents:\s*read\s*$", top_section):
            ok("nix-cache.yml: top-level permissions restricted to contents: read")
        else:
            fail("nix-cache.yml: top-level permissions must be contents: read")

        expr_lines = []
        in_run_block = False
        run_indent = 0
        for lineno, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            stripped = line.lstrip(" ")
            indent = len(line) - len(stripped)
            if in_run_block:
                if indent > run_indent:
                    if "${{" in line:
                        expr_lines.append(lineno)
                    continue
                in_run_block = False
            if re.match(r"^run:\s*[|>][+-]?\s*$", stripped):
                in_run_block = True
                run_indent = indent
            elif stripped.startswith("run:") and "${{" in stripped:
                expr_lines.append(lineno)
        if expr_lines:
            fail(f"nix-cache.yml: inline ${{{{ }}}} interpolation inside run: at lines {expr_lines}")
        else:
            ok("nix-cache.yml: zero inline ${{ }} interpolation in run: lines")

    if wf_name == "release.yml":
        req_rel = (
            "'v*'",
            "upload-artifact",
            "build-deb.sh",
            "build-appimage.sh",
            "build-dmg.sh",
            "build-msi.ps1",
            "build-android",
            "build-apple",
            "publish-apple",
            "publish-browser",
            "CHROME_EXTENSION_ID",
            "EDGE_PRODUCT_ID",
            "AMO_JWT_ISSUER",
            "aarch64-apple-darwin",
            "build-ios",
            "APPLE_CODESIGN_IDENTITY",
            "APPLE_NOTARY_KEYCHAIN_PROFILE",
            "WINDOWS_SIGN_CERT_BASE64",
            "APPIMAGETOOL_SHA256",
            "sha256sum -c",
            "softprops/action-gh-release",
            "generate-release-notes.py",
            "body_path: release-notes.md",
            "gh release upload",
            "SHA256SUMS",
        )
        missing = [t for t in req_rel if t not in text]
        if missing:
            fail(f"release.yml: missing required release steps/guards {missing}")
        else:
            ok("release.yml: tag trigger, platform builds, secret guards, and release publish present")

        # Least-privilege permissions check: top-level contents: read, publish-release contents: write
        top_section = text.split("\njobs:", 1)[0]
        if re.search(r"(?m)^permissions:\s*\n\s+contents:\s*read\s*$", top_section):
            ok("release.yml: top-level permissions restricted to contents: read")
        else:
            fail("release.yml: top-level permissions must be contents: read")

        pub_section = text.split("\n  publish-release:", 1)
        if len(pub_section) == 2 and re.search(r"(?m)^    permissions:\s*\n      contents:\s*write\s*$", pub_section[1]):
            ok("release.yml: publish-release grants contents: write")
        else:
            fail("release.yml: publish-release job must declare permissions: contents: write")

        # Guard against inline version expression interpolation inside run: lines
        inline_exprs = []
        in_run_block = False
        run_indent = 0
        for lineno, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            stripped = line.lstrip(" ")
            indent = len(line) - len(stripped)
            if in_run_block:
                if indent > run_indent:
                    if "needs.validate.outputs.version" in line:
                        inline_exprs.append(lineno)
                    continue
                in_run_block = False
            if re.match(r"^run:\s*[|>][+-]?\s*$", stripped):
                in_run_block = True
                run_indent = indent
            elif stripped.startswith("run:") and "needs.validate.outputs.version" in stripped:
                inline_exprs.append(lineno)
        if inline_exprs:
            fail(f"release.yml: inline needs.validate.outputs.version inside run: at lines {inline_exprs}")
        else:
            ok("release.yml: version passed via env: instead of inline run: interpolation")

# Firefox manifest publishing checks
ff_manifest_path = root / "browser" / "manifest.firefox.json"
if ff_manifest_path.is_file():
    ff_manifest = json.loads(ff_manifest_path.read_text(encoding="utf-8"))
    gecko = ff_manifest.get("browser_specific_settings", {}).get("gecko", {})
    gecko_id = gecko.get("id", "")
    data_req = gecko.get("data_collection_permissions", {}).get("required")
    if not isinstance(gecko_id, str) or not gecko_id or gecko_id.endswith(".local"):
        fail(f"browser/manifest.firefox.json: invalid or placeholder gecko.id {gecko_id!r}")
    else:
        ok(f"browser/manifest.firefox.json: gecko.id is {gecko_id}")
    if data_req != ["none"]:
        fail(f"browser/manifest.firefox.json: data_collection_permissions.required must be ['none'], got {data_req!r}")
    else:
        ok("browser/manifest.firefox.json: data_collection_permissions.required == ['none']")

# Cross-manifest version parity across Cargo.toml, pubspec.yaml, browser manifests, and AppxManifest.xml
cargo_toml_text = (root / "Cargo.toml").read_text(encoding="utf-8")
cargo_ver_match = re.search(
    r'(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"', cargo_toml_text
)
if not cargo_ver_match:
    fail("Cargo.toml: could not parse [workspace.package].version for parity check")
else:
    cargo_ver = cargo_ver_match.group(1)
    base_ver_match = re.match(r"^([0-9]+\.[0-9]+\.[0-9]+)", cargo_ver)
    if not base_ver_match:
        fail(f"Cargo.toml: invalid SemVer version {cargo_ver!r}")
    else:
        base_ver = base_ver_match.group(1)
        parity_errors = []

        pubspec_path = root / "app" / "pubspec.yaml"
        pubspec_text = pubspec_path.read_text(encoding="utf-8")
        pubspec_match = re.search(r"(?m)^version:\s*([^\s#]+)", pubspec_text)
        if not pubspec_match:
            parity_errors.append("app/pubspec.yaml: missing version field")
        else:
            pubspec_semver = pubspec_match.group(1).split("+", 1)[0]
            if pubspec_semver != cargo_ver:
                parity_errors.append(
                    f"app/pubspec.yaml version {pubspec_match.group(1)!r} (semver {pubspec_semver!r}) != Cargo.toml {cargo_ver!r}"
                )

        for manifest_name in ("manifest.chrome.json", "manifest.firefox.json"):
            m_path = root / "browser" / manifest_name
            m_ver = json.loads(m_path.read_text(encoding="utf-8")).get("version", "")
            if m_ver != base_ver:
                parity_errors.append(
                    f"browser/{manifest_name} version {m_ver!r} != expected {base_ver!r} (from Cargo.toml {cargo_ver!r})"
                )

        browser_pkg_path = root / "browser" / "package.json"
        if browser_pkg_path.is_file():
            bp_ver = json.loads(browser_pkg_path.read_text(encoding="utf-8")).get("version", "")
            if bp_ver != base_ver:
                parity_errors.append(
                    f"browser/package.json version {bp_ver!r} != expected {base_ver!r} (from Cargo.toml {cargo_ver!r})"
                )

        appx_path = root / "packaging" / "windows" / "AppxManifest.xml"
        appx_root = ET.fromstring(appx_path.read_text(encoding="utf-8"))
        appx_identity = None
        for elem in appx_root.iter():
            if elem.tag.endswith("}Identity") or elem.tag == "Identity":
                appx_identity = elem
                break
        if appx_identity is None or not appx_identity.attrib.get("Version"):
            parity_errors.append("packaging/windows/AppxManifest.xml: missing Identity/@Version")
        else:
            appx_ver = appx_identity.attrib["Version"]
            appx_match = re.match(r"^([0-9]+\.[0-9]+\.[0-9]+)\.[0-9]+$", appx_ver)
            if not appx_match or appx_match.group(1) != base_ver:
                parity_errors.append(
                    f"packaging/windows/AppxManifest.xml Version={appx_ver!r} != {base_ver}.* (from Cargo.toml {cargo_ver!r})"
                )

        if parity_errors:
            for perr in parity_errors:
                fail(f"version parity: {perr}")
        else:
            ok(
                f"cross-manifest version parity: Cargo.toml={cargo_ver}, pubspec.yaml, browser manifests, and AppxManifest.xml aligned ({base_ver})"
            )

# Compatibility matrix version parity & test traceability check
matrix_path = root / "docs" / "compatibility-matrix.md"
if matrix_path.is_file():
    matrix_text = matrix_path.read_text(encoding="utf-8")
    if "```mermaid" in matrix_text:
        ok("compatibility-matrix.md: contains Mermaid diagram")
    else:
        fail("compatibility-matrix.md: missing ```mermaid diagram block")

    req_markers = (
        "Login",
        "SecureNote",
        "Card",
        "Identity",
        "SshKey",
        "BankAccount",
        "DriversLicense",
        "Passport",
        "SealedCipherBlob",
        "partialData",
    )
    missing_markers = [m for m in req_markers if m not in matrix_text]
    if missing_markers:
        fail(f"compatibility-matrix.md: missing required markers {missing_markers}")
    else:
        ok("compatibility-matrix.md: covers all 8 cipher types and key carrier markers")

    cargo_text = (root / "Cargo.toml").read_text(encoding="utf-8")
    ver_match = re.search(
        r'(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"', cargo_text
    )
    if ver_match:
        cargo_ver = ver_match.group(1)
        if re.search(rf"(?m)^\|\s*`?v{re.escape(cargo_ver)}`?\s*\|", matrix_text):
            ok(f"compatibility-matrix.md: contains release history row for v{cargo_ver}")
        else:
            fail(
                f"compatibility-matrix.md: missing release history row for v{cargo_ver} (Cargo.toml)"
            )
    else:
        fail("Cargo.toml: could not parse [workspace.package].version")

    known_tests = set()
    for rs_file in (root / "core" / "crates").rglob("*.rs"):
        rs_text = rs_file.read_text(encoding="utf-8")
        known_tests.update(re.findall(r"\bfn\s+(test_[A-Za-z0-9_]+)\s*\(", rs_text))
    for dart_file in (root / "app" / "test").rglob("*.dart"):
        dart_text = dart_file.read_text(encoding="utf-8")
        known_tests.update(
            re.findall(r"\btest(?:Widgets)?\(\s*['\"]([^'\"]+)['\"]", dart_text)
        )
    browser_test_dir = root / "browser" / "test"
    if browser_test_dir.is_dir():
        for js_file in browser_test_dir.rglob("*.mjs"):
            js_text = js_file.read_text(encoding="utf-8")
            known_tests.update(
                re.findall(r"\btest\(\s*['\"]([^'\"]+)['\"]", js_text)
            )

    # Strip fenced code blocks before extracting backticked test names.
    prose_text = re.sub(r"```.*?```", "", matrix_text, flags=re.DOTALL)
    referenced_tests = sorted(set(re.findall(r"`(test_[a-z0-9_]+)`", prose_text)))
    if len(referenced_tests) < 20:
        fail(
            f"compatibility-matrix.md: expected >= 20 unique referenced tests, found {len(referenced_tests)}"
        )
    else:
        unknown_refs = [t for t in referenced_tests if t not in known_tests]
        if unknown_refs:
            fail(
                f"compatibility-matrix.md: references missing test(s): {unknown_refs}"
            )
        else:
            ok(
                f"compatibility-matrix.md: all {len(referenced_tests)} referenced tests exist in codebase"
            )

if errors:
    print(f"\nPython validation failed: {len(errors)} error(s) across {checks} check(s).", file=sys.stderr)
    sys.exit(1)
print(f"Python validation passed: {checks} check(s).")
PY
then
  ok "structured Python validation suite"
else
  fail "structured Python validation suite"
fi

echo "==> Checking Bitwarden SDK protocol audit and tooling unit tests"
if python3 "${REPO_ROOT}/scripts/audit-bitwarden-protocols.py" --allow-missing-checkout; then
  ok "audit-bitwarden-protocols.py (--allow-missing-checkout)"
else
  fail "audit-bitwarden-protocols.py failed"
fi

if python3 -m unittest "${REPO_ROOT}/scripts/test_bitwarden_tools.py"; then
  ok "scripts/test_bitwarden_tools.py unit tests"
else
  fail "scripts/test_bitwarden_tools.py failed"
fi

if python3 -m unittest "${REPO_ROOT}/scripts/test_publish_browser_extension.py"; then
  ok "scripts/test_publish_browser_extension.py unit tests"
else
  fail "scripts/test_publish_browser_extension.py failed"
fi

if python3 -m unittest "${REPO_ROOT}/scripts/test_detect_ci_changes.py"; then
  ok "scripts/test_detect_ci_changes.py unit tests"
else
  fail "scripts/test_detect_ci_changes.py failed"
fi

if python3 -m unittest "${REPO_ROOT}/scripts/test_generate_release_notes.py"; then
  ok "scripts/test_generate_release_notes.py unit tests"
else
  fail "scripts/test_generate_release_notes.py failed"
fi

if [[ "${ERRORS}" -gt 0 ]]; then
  echo "" >&2
  echo "FAILED: ${ERRORS} error(s) across ${CHECKS} shell check(s)." >&2
  exit 1
fi

echo ""
echo "PASS: all ${CHECKS} packaging & CI checks succeeded."
