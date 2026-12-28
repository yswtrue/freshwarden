#!/usr/bin/env bash
set -euo pipefail

# Validates FreshWarden Milestone 4 mobile packaging scripts, Android XML
# manifests, iOS/macOS plists & entitlements, fw-ffi C ABI parity,
# com.freshwarden/mobile_platform MethodChannel parity, mobile docs, and
# .github/workflows/ci.yml and .github/workflows/release.yml without requiring Android NDK or macOS Xcode.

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

echo "==> FreshWarden mobile & M4 CI validation (${REPO_ROOT})"

REQUIRED_FILES=(
  "packaging/android/build-android.sh"
  "packaging/ios/build-ios.sh"
  "packaging/scripts/validate-mobile.sh"
  "core/crates/fw-ffi/include/freshwarden_ffi.h"
  "app/android/app/src/main/AndroidManifest.xml"
  "app/android/app/src/main/res/xml/autofill_service.xml"
  "app/android/app/src/main/res/xml/credential_provider.xml"
  "app/android/app/src/main/res/xml/data_extraction_rules.xml"
  "app/android/app/src/main/assets/privileged_browsers.json"
  "app/android/app/src/main/cpp/fw_ffi_jni.c"
  "app/android/app/src/main/kotlin/com/freshwarden/FreshWardenFfi.kt"
  "app/android/app/src/main/kotlin/com/freshwarden/MobilePlatformChannel.kt"
  "app/ios/Runner/Info.plist"
  "app/ios/Runner/Runner.entitlements"
  "app/ios/Runner/AppDelegate.swift"
  "app/ios/AutoFillExtension/Info.plist"
  "app/ios/AutoFillExtension/AutoFillExtension.entitlements"
  "app/ios/AutoFillExtension/FwFfiBridge.swift"
  "app/macos/AutoFillExtension/Info.plist"
  "app/macos/AutoFillExtension/AutoFillExtension.entitlements"
  "app/macos/AutoFillExtension/FwFfiBridge.swift"
  "app/lib/features/mobile/mobile_platform_channel.dart"
  "docs/mobile-architecture-and-signing.md"
  ".github/workflows/ci.yml"
  ".github/workflows/release.yml"
)

for rel in "${REQUIRED_FILES[@]}"; do
  require_file "${rel}"
done

# 1. Validate mobile shell scripts (executable +x, bash -n, set -euo pipefail)
echo "==> Checking mobile shell scripts"
MOBILE_SCRIPTS=(
  "packaging/android/build-android.sh"
  "packaging/ios/build-ios.sh"
  "packaging/scripts/validate-mobile.sh"
)

for rel in "${MOBILE_SCRIPTS[@]}"; do
  sh_file="${REPO_ROOT}/${rel}"
  if [[ ! -f "${sh_file}" ]]; then
    continue
  fi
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
done

# 2. Functional dry-run & entitlement expansion smoke checks
echo "==> Running mobile build script smoke checks"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

if ANDROID_DRY_RUN="$(bash "${REPO_ROOT}/packaging/android/build-android.sh" --dry-run --abi arm64-v8a 2>&1)"; then
  ok "build-android.sh --dry-run --abi arm64-v8a succeeds"
  if grep -qF 'cargo ndk --platform 26' <<< "${ANDROID_DRY_RUN}" && ! grep -qE 'cargo ndk (-p|--package) [0-9]+' <<< "${ANDROID_DRY_RUN}"; then
    ok "build-android.sh uses cargo-ndk v4 --platform 26 flag"
  else
    fail "build-android.sh must use 'cargo ndk --platform 26' (cargo-ndk v4 removed '-p' for platform)"
  fi
else
  fail "build-android.sh --dry-run --abi arm64-v8a failed"
fi

if bash "${REPO_ROOT}/packaging/ios/build-ios.sh" --dry-run --team-id "ABCDE12345" >/dev/null 2>&1; then
  ok "build-ios.sh --dry-run --team-id ABCDE12345 succeeds"
else
  fail "build-ios.sh --dry-run --team-id ABCDE12345 failed"
fi

mkdir -p "${TMP_DIR}/ios-entitlements"
if bash "${REPO_ROOT}/packaging/ios/build-ios.sh" \
  --expand-entitlements "${TMP_DIR}/ios-entitlements" \
  --team-id "ABCDE12345" \
  --bundle-id "com.freshwarden.app" >/dev/null 2>&1; then
  if python3 - "${TMP_DIR}/ios-entitlements" <<'PY'
import pathlib
import plistlib
import sys

out_dir = pathlib.Path(sys.argv[1])
expected_kc = {
    "Runner.entitlements": [
        "ABCDE12345.com.freshwarden.app",
        "ABCDE12345.com.freshwarden.shared",
    ],
    "AutoFillExtension.entitlements": ["ABCDE12345.com.freshwarden.shared"],
}
for name, want_kc in expected_kc.items():
    raw_text = (out_dir / name).read_text(encoding="utf-8")
    if "$(" in raw_text:
        raise SystemExit(f"{name}: unresolved Xcode macro token remained in expanded plist")
    with (out_dir / name).open("rb") as f:
        data = plistlib.load(f)
    if data.get("com.apple.developer.authentication-services.autofill-credential-provider") is not True:
        raise SystemExit(f"{name}: missing autofill-credential-provider=true")
    if data.get("com.apple.security.application-groups") != ["group.com.freshwarden.shared"]:
        raise SystemExit(f"{name}: unexpected app groups {data.get('com.apple.security.application-groups')!r}")
    if data.get("keychain-access-groups") != want_kc:
        raise SystemExit(f"{name}: unexpected keychain groups {data.get('keychain-access-groups')!r}")
PY
  then
    ok "build-ios.sh --expand-entitlements --bundle-id expands Runner and AutoFillExtension entitlements cleanly"
  else
    fail "build-ios.sh expanded entitlements content invalid"
  fi
else
  fail "build-ios.sh --expand-entitlements --bundle-id failed"
fi

# Verify CFBundleIdentifier resolution from --app-bundle/Info.plist
mkdir -p "${TMP_DIR}/FakeRunner.app" "${TMP_DIR}/ios-entitlements-from-app"
cat > "${TMP_DIR}/FakeRunner.app/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>com.freshwarden.fromplist</string>
</dict>
</plist>
EOF
if bash "${REPO_ROOT}/packaging/ios/build-ios.sh" \
  --expand-entitlements "${TMP_DIR}/ios-entitlements-from-app" \
  --team-id "ABCDE12345" \
  --app-bundle "${TMP_DIR}/FakeRunner.app" >/dev/null 2>&1; then
  if python3 - "${TMP_DIR}/ios-entitlements-from-app/Runner.entitlements" <<'PY'
import pathlib
import plistlib
import sys

p = pathlib.Path(sys.argv[1])
if "$(" in p.read_text(encoding="utf-8"):
    raise SystemExit("unresolved token remained")
with p.open("rb") as f:
    data = plistlib.load(f)
want = ["ABCDE12345.com.freshwarden.fromplist", "ABCDE12345.com.freshwarden.shared"]
if data.get("keychain-access-groups") != want:
    raise SystemExit(f"unexpected keychain groups: {data.get('keychain-access-groups')!r}")
PY
  then
    ok "build-ios.sh --expand-entitlements reads CFBundleIdentifier from --app-bundle/Info.plist"
  else
    fail "build-ios.sh --app-bundle Info.plist expansion produced unexpected output"
  fi
else
  fail "build-ios.sh --expand-entitlements --app-bundle failed"
fi

# Verify fail-closed behavior when $(CFBundleIdentifier) or any $(...) token remains unexpanded
mkdir -p "${TMP_DIR}/ios-entitlements-unexpanded"
if bash "${REPO_ROOT}/packaging/ios/build-ios.sh" \
  --expand-entitlements "${TMP_DIR}/ios-entitlements-unexpanded" \
  --team-id "ABCDE12345" >/dev/null 2>&1; then
  fail "build-ios.sh --expand-entitlements must fail closed when CFBundleIdentifier is unexpanded"
elif [[ -f "${TMP_DIR}/ios-entitlements-unexpanded/Runner.entitlements" ]]; then
  fail "build-ios.sh left unexpanded Runner.entitlements behind after failing closed"
else
  ok 'build-ios.sh fails closed when $(CFBundleIdentifier) is unexpanded'
fi

mkdir -p "${TMP_DIR}/MacroRunner.app" "${TMP_DIR}/ios-entitlements-macro"
cat > "${TMP_DIR}/MacroRunner.app/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
</dict>
</plist>
EOF
if bash "${REPO_ROOT}/packaging/ios/build-ios.sh" \
  --expand-entitlements "${TMP_DIR}/ios-entitlements-macro" \
  --team-id "ABCDE12345" \
  --app-bundle "${TMP_DIR}/MacroRunner.app" >/dev/null 2>&1; then
  fail "build-ios.sh must fail closed when Info.plist CFBundleIdentifier is still an Xcode macro"
else
  ok "build-ios.sh fails closed when Info.plist CFBundleIdentifier contains an unresolved macro"
fi

cat > "${TMP_DIR}/unknown-macro.entitlements" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>keychain-access-groups</key>
  <array>
    <string>$(AppIdentifierPrefix)$(UnknownToken)</string>
  </array>
</dict>
</plist>
EOF
if bash "${REPO_ROOT}/packaging/ios/build-ios.sh" \
  --expand-entitlements "${TMP_DIR}/unknown-macro-out.entitlements" \
  --entitlements "${TMP_DIR}/unknown-macro.entitlements" \
  --team-id "ABCDE12345" \
  --bundle-id "com.freshwarden.app" >/dev/null 2>&1; then
  fail 'build-ios.sh must fail closed when an arbitrary $(...) token remains unexpanded'
elif [[ -f "${TMP_DIR}/unknown-macro-out.entitlements" ]]; then
  fail "build-ios.sh left output file behind after failing closed on unknown macro"
else
  ok 'build-ios.sh fails closed when any unresolved $(...) token remains'
fi

# 3. Structured Python validations
echo "==> Running structured mobile Python validations"
if python3 - "${REPO_ROOT}" <<'PY'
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

def strip_c_like_comments(text: str) -> str:
    """Strips // and /* */ comments while preserving string and char literals."""
    out = []
    i = 0
    n = len(text)
    in_str = None
    in_block = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                out.append("  ")
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if in_str is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            in_block = True
            out.append("  ")
            i += 2
            continue
        if ch in ('"', "'"):
            in_str = ch
        out.append(ch)
        i += 1
    return "".join(out)

# --- Android XML validation ---
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
manifest_path = root / "app/android/app/src/main/AndroidManifest.xml"
autofill_xml_path = root / "app/android/app/src/main/res/xml/autofill_service.xml"
cred_xml_path = root / "app/android/app/src/main/res/xml/credential_provider.xml"
rules_xml_path = root / "app/android/app/src/main/res/xml/data_extraction_rules.xml"

if manifest_path.is_file():
    try:
        manifest_root = ET.fromstring(manifest_path.read_text(encoding="utf-8"))
        ok("XML valid: app/android/app/src/main/AndroidManifest.xml")
        app_el = manifest_root.find("application")
        if app_el is None:
            fail("AndroidManifest.xml: missing <application> element")
        else:
            if app_el.get(f"{ANDROID_NS}allowBackup") == "false":
                ok("AndroidManifest.xml: android:allowBackup=\"false\"")
            else:
                fail(
                    "AndroidManifest.xml: expected android:allowBackup=\"false\", "
                    f"got {app_el.get(f'{ANDROID_NS}allowBackup')!r}"
                )
            rules_ref = app_el.get(f"{ANDROID_NS}dataExtractionRules")
            if rules_ref == "@xml/data_extraction_rules":
                ok("AndroidManifest.xml: android:dataExtractionRules=\"@xml/data_extraction_rules\"")
            else:
                fail(
                    "AndroidManifest.xml: expected android:dataExtractionRules=\"@xml/data_extraction_rules\", "
                    f"got {rules_ref!r}"
                )
            if app_el.get(f"{ANDROID_NS}fullBackupContent") == "false":
                ok("AndroidManifest.xml: android:fullBackupContent=\"false\"")
            else:
                fail("AndroidManifest.xml: expected android:fullBackupContent=\"false\"")

            services = app_el.findall("service")
            def has_service(permission: str, action: str) -> bool:
                for svc in services:
                    if svc.get(f"{ANDROID_NS}permission") != permission:
                        continue
                    for intent in svc.findall("intent-filter"):
                        for act in intent.findall("action"):
                            if act.get(f"{ANDROID_NS}name") == action:
                                return True
                return False

            if has_service("android.permission.BIND_AUTOFILL_SERVICE", "android.service.autofill.AutofillService"):
                ok("AndroidManifest.xml: AutofillService protected by BIND_AUTOFILL_SERVICE")
            else:
                fail("AndroidManifest.xml: missing service with BIND_AUTOFILL_SERVICE + AutofillService intent")

            if has_service(
                "android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE",
                "android.service.credentials.CredentialProviderService",
            ):
                ok("AndroidManifest.xml: CredentialProviderService protected by BIND_CREDENTIAL_PROVIDER_SERVICE")
            else:
                fail("AndroidManifest.xml: missing service with BIND_CREDENTIAL_PROVIDER_SERVICE + CredentialProviderService intent")
    except Exception as exc:
        fail(f"XML parse error in AndroidManifest.xml: {exc}")

if autofill_xml_path.is_file():
    try:
        el = ET.fromstring(autofill_xml_path.read_text(encoding="utf-8"))
        if el.tag == "autofill-service" and el.get(f"{ANDROID_NS}settingsActivity"):
            ok("XML valid: autofill_service.xml (<autofill-service> with settingsActivity)")
        else:
            fail("autofill_service.xml: expected root <autofill-service> with android:settingsActivity")
    except Exception as exc:
        fail(f"XML parse error in autofill_service.xml: {exc}")

if cred_xml_path.is_file():
    try:
        el = ET.fromstring(cred_xml_path.read_text(encoding="utf-8"))
        caps = [c.get("name") for c in el.findall("./capabilities/capability")]
        if el.tag == "credential-provider" and "androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL" in caps:
            ok("XML valid: credential_provider.xml (TYPE_PUBLIC_KEY_CREDENTIAL capability)")
        else:
            fail(f"credential_provider.xml: expected TYPE_PUBLIC_KEY_CREDENTIAL capability, got {caps!r}")
    except Exception as exc:
        fail(f"XML parse error in credential_provider.xml: {exc}")

if rules_xml_path.is_file():
    try:
        el = ET.fromstring(rules_xml_path.read_text(encoding="utf-8"))
        expected_domains = {"sharedpref", "file", "database", "root"}
        missing_sections = []
        for sec in ("cloud-backup", "device-transfer"):
            sec_el = el.find(sec)
            if sec_el is None:
                missing_sections.append(f"<{sec}>")
                continue
            excluded = {
                e.get("domain")
                for e in sec_el.findall("exclude")
                if e.get("path") == "."
            }
            if not expected_domains.issubset(excluded):
                missing_sections.append(f"<{sec}> missing {sorted(expected_domains - excluded)}")
        if el.tag == "data-extraction-rules" and not missing_sections:
            ok("XML valid: data_extraction_rules.xml excludes sharedpref/file/database/root")
        else:
            fail(f"data_extraction_rules.xml invalid: {missing_sections}")
    except Exception as exc:
        fail(f"XML parse error in data_extraction_rules.xml: {exc}")

# --- Android privileged browser allowlist validation ---
priv_browsers_path = root / "app/android/app/src/main/assets/privileged_browsers.json"
if priv_browsers_path.is_file():
    try:
        pb_data = json.loads(priv_browsers_path.read_text(encoding="utf-8"))
        apps = pb_data.get("apps") if isinstance(pb_data, dict) else None
        if not isinstance(apps, list) or len(apps) == 0:
            fail("privileged_browsers.json: expected non-empty top-level 'apps' list")
        else:
            fp_re = re.compile(r"^[0-9A-F]{2}(:[0-9A-F]{2}){31}$")
            bad_entries = []
            for idx, entry in enumerate(apps):
                if not isinstance(entry, dict) or entry.get("type") != "android":
                    bad_entries.append(f"apps[{idx}]: invalid type")
                    continue
                info = entry.get("info")
                if not isinstance(info, dict):
                    bad_entries.append(f"apps[{idx}]: missing info")
                    continue
                pkg = info.get("package_name")
                sigs = info.get("signatures")
                if not isinstance(pkg, str) or not pkg.strip() or not isinstance(sigs, list) or not sigs:
                    bad_entries.append(f"apps[{idx}]: invalid package_name/signatures")
                    continue
                for s_idx, sig in enumerate(sigs):
                    fp = sig.get("cert_fingerprint_sha256") if isinstance(sig, dict) else None
                    if not isinstance(fp, str) or not fp_re.match(fp):
                        bad_entries.append(f"apps[{idx}].signatures[{s_idx}]: invalid SHA-256 fingerprint")
            if bad_entries:
                fail(f"privileged_browsers.json invalid entries: {bad_entries[:5]}")
            else:
                ok(f"JSON valid: privileged_browsers.json ({len(apps)} privileged browser entries)")
    except Exception as exc:
        fail(f"JSON parse error in privileged_browsers.json: {exc}")

# --- iOS & macOS plist / entitlements validation ---
for platform_dir in ("app/ios", "app/macos"):
    base = root / platform_dir
    if not base.exists():
        fail(f"missing directory: {platform_dir}")
        continue
    plists = sorted(p for p in base.rglob("*") if p.is_file() and p.suffix in {".plist", ".entitlements"})
    if not plists:
        fail(f"no .plist/.entitlements files found under {platform_dir}")
        continue
    for p in plists:
        rel = p.relative_to(root)
        try:
            with p.open("rb") as f:
                data = plistlib.load(f)
            if not isinstance(data, dict):
                fail(f"plist root is not dict: {rel}")
                continue
            ok(f"plist valid: {rel}")
            if str(rel) in ("app/ios/AutoFillExtension/Info.plist", "app/macos/AutoFillExtension/Info.plist"):
                caps = (
                    data.get("NSExtension", {})
                    .get("NSExtensionAttributes", {})
                    .get("ASCredentialProviderExtensionCapabilities", {})
                )
                if caps.get("ProvidesPasswords") is True and caps.get("ProvidesPasskeys") is True:
                    bridge_rel = str(p.parent.relative_to(root) / "FwFfiBridge.swift")
                    bridge_path = root / bridge_rel
                    bridge_code = strip_c_like_comments(bridge_path.read_text(encoding="utf-8")) if bridge_path.is_file() else ""
                    if "fw_ffi_passkey_assert_client_data_hash" in bridge_code:
                        ok(f"{rel}: ProvidesPasskeys=true paired with fw_ffi_passkey_assert_client_data_hash in {bridge_rel}")
                    else:
                        fail(f"{rel}: ProvidesPasskeys=true but {bridge_rel} does not reference fw_ffi_passkey_assert_client_data_hash")
                else:
                    fail(
                        f"{rel}: expected ProvidesPasswords=true and ProvidesPasskeys=true, "
                        f"got ProvidesPasswords={caps.get('ProvidesPasswords')!r}, ProvidesPasskeys={caps.get('ProvidesPasskeys')!r}"
                    )
        except Exception as exc:
            fail(f"plist parse error in {rel}: {exc}")

expected_ios_entitlements = {
    "app/ios/Runner/Runner.entitlements": [
        "$(AppIdentifierPrefix)$(CFBundleIdentifier)",
        "$(AppIdentifierPrefix)com.freshwarden.shared",
    ],
    "app/ios/AutoFillExtension/AutoFillExtension.entitlements": [
        "$(AppIdentifierPrefix)com.freshwarden.shared",
    ],
}
for ent_rel, expected_kc_groups in expected_ios_entitlements.items():
    p = root / ent_rel
    if not p.is_file():
        continue
    with p.open("rb") as f:
        data = plistlib.load(f)
    if (
        data.get("com.apple.developer.authentication-services.autofill-credential-provider") is True
        and data.get("com.apple.security.application-groups") == ["group.com.freshwarden.shared"]
        and data.get("keychain-access-groups") == expected_kc_groups
    ):
        ok(f"iOS entitlements aligned: {ent_rel}")
    else:
        fail(f"iOS entitlements mismatch in {ent_rel}: {data!r}")

# --- Exact fw_ffi_* symbol parity ---
header_path = root / "core/crates/fw-ffi/include/freshwarden_ffi.h"
header_syms = set()
if header_path.is_file():
    header_code = strip_c_like_comments(header_path.read_text(encoding="utf-8"))
    header_syms = set(re.findall(r"\b(fw_ffi_[a-z0-9_]+)\s*\(", header_code))
    if len(header_syms) == 10:
        ok(f"freshwarden_ffi.h declares {len(header_syms)} fw_ffi_* functions")
    else:
        fail(f"expected 10 fw_ffi_* functions in freshwarden_ffi.h, found {len(header_syms)}: {sorted(header_syms)}")

for bridge_rel in (
    "app/android/app/src/main/cpp/fw_ffi_jni.c",
    "app/ios/AutoFillExtension/FwFfiBridge.swift",
    "app/macos/AutoFillExtension/FwFfiBridge.swift",
):
    bp = root / bridge_rel
    if not bp.is_file() or not header_syms:
        continue
    code = strip_c_like_comments(bp.read_text(encoding="utf-8"))
    found = set(re.findall(r"\b(fw_ffi_[a-z0-9_]+)\s*\(", code))
    missing = sorted(header_syms - found)
    extra = sorted(found - header_syms)
    if not missing and not extra:
        ok(f"exact fw_ffi_* parity ({len(found)}/10): {bridge_rel}")
    else:
        fail(f"fw_ffi_* parity mismatch in {bridge_rel}: missing={missing}, extra={extra}")

# Verify Kotlin external fun native* matches JNI exports in fw_ffi_jni.c
jni_path = root / "app/android/app/src/main/cpp/fw_ffi_jni.c"
kt_ffi_path = root / "app/android/app/src/main/kotlin/com/freshwarden/FreshWardenFfi.kt"
if jni_path.is_file() and kt_ffi_path.is_file():
    c_code = strip_c_like_comments(jni_path.read_text(encoding="utf-8"))
    kt_code = strip_c_like_comments(kt_ffi_path.read_text(encoding="utf-8"))
    c_natives = set(re.findall(r"\bJava_com_freshwarden_FreshWardenFfi_(native[A-Za-z0-9_]+)\s*\(", c_code))
    kt_natives = set(re.findall(r"\bexternal\s+fun\s+(native[A-Za-z0-9_]+)\s*\(", kt_code))
    if c_natives and c_natives == kt_natives:
        ok(f"exact JNI native* parity ({len(c_natives)}): fw_ffi_jni.c <-> FreshWardenFfi.kt")
    else:
        fail(
            f"JNI native* mismatch: only_in_c={sorted(c_natives - kt_natives)}, "
            f"only_in_kt={sorted(kt_natives - c_natives)}"
        )

# Forbidden JNI / legacy bridge tokens in app/android/ (non-comment code)
forbidden_android_tokens = ("NewStringUTF", "GetStringUTFChars", "freeNativeString")
android_hits = []
android_src = root / "app/android"
if android_src.exists():
    for p in sorted(android_src.rglob("*")):
        if p.is_file() and p.suffix in {".c", ".h", ".kt", ".java"}:
            code = strip_c_like_comments(p.read_text(encoding="utf-8"))
            for tok in forbidden_android_tokens:
                if tok in code:
                    android_hits.append(f"{p.relative_to(root)}:{tok}")
if not android_hits:
    ok("zero forbidden JNI tokens (NewStringUTF, GetStringUTFChars, freeNativeString) in app/android/")
else:
    fail(f"forbidden JNI tokens found in app/android/: {android_hits}")

# Verify AndroidKeystoreStore purges stale wrapped_uk_* prefs and ACTIVE_ACCOUNT_KEY when recreating USER_KEY_ALIAS
def extract_brace_body(code: str, pattern: str) -> str:
    m = re.search(pattern, code, re.S)
    if not m:
        return ""
    start = m.end() - 1
    depth = 0
    for idx in range(start, len(code)):
        ch = code[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return code[start + 1 : idx]
    return ""

ks_path = root / "app/android/app/src/main/kotlin/com/freshwarden/AndroidKeystoreStore.kt"
if ks_path.is_file():
    ks_code = strip_c_like_comments(ks_path.read_text(encoding="utf-8"))
    recreate_body = extract_brace_body(ks_code, r"fun\s+recreateBiometricEncryptCipher\s*\([^)]*\)\s*:\s*Cipher\s*\{")
    purge_body = extract_brace_body(ks_code, r"fun\s+purgeWrappedUserKeys\s*\([^)]*\)\s*\{")
    combined_body = recreate_body + "\n" + purge_body
    if (
        "deleteEntry(USER_KEY_ALIAS)" in recreate_body
        and ("purgeWrappedUserKeys()" in recreate_body or "WRAPPED_USER_KEY_PREFIX" in recreate_body)
        and ("WRAPPED_USER_KEY_PREFIX" in combined_body or '"wrapped_uk_"' in combined_body)
        and "ACTIVE_ACCOUNT_KEY" in combined_body
        and "editor.remove(" in combined_body
    ):
        ok("AndroidKeystoreStore.recreateBiometricEncryptCipher purges stale wrapped_uk_* keys and ACTIVE_ACCOUNT_KEY")
    else:
        fail("AndroidKeystoreStore.recreateBiometricEncryptCipher must purge wrapped_uk_* prefs and ACTIVE_ACCOUNT_KEY when deleting USER_KEY_ALIAS")

# --- Exact 8-method com.freshwarden/mobile_platform parity ---
EXPECTED_METHODS = {
    "biometricCapability",
    "authenticateBiometrics",
    "copySensitiveClipboard",
    "scanQrCode",
    "drainPendingAutofillUsage",
    "getNoBackupDir",
    "enrollBiometricUserKey",
    "clearBiometricUserKey",
}
CHANNEL_NAME = "com.freshwarden/mobile_platform"

dart_ch_path = root / "app/lib/features/mobile/mobile_platform_channel.dart"
kt_ch_path = root / "app/android/app/src/main/kotlin/com/freshwarden/MobilePlatformChannel.kt"
swift_ch_path = root / "app/ios/Runner/AppDelegate.swift"

if dart_ch_path.is_file():
    dart_code = strip_c_like_comments(dart_ch_path.read_text(encoding="utf-8"))
    dart_methods = set(re.findall(r"invoke(?:Map|List)?Method(?:<[^>]+>)?\(\s*'([A-Za-z0-9_]+)'", dart_code))
    if CHANNEL_NAME in dart_code and dart_methods == EXPECTED_METHODS:
        ok(f"Dart mobile_platform channel parity (8/8): {dart_ch_path.relative_to(root)}")
    else:
        fail(
            f"Dart mobile_platform mismatch: channel_ok={CHANNEL_NAME in dart_code}, "
            f"missing={sorted(EXPECTED_METHODS - dart_methods)}, extra={sorted(dart_methods - EXPECTED_METHODS)}"
        )

if kt_ch_path.is_file():
    kt_code = strip_c_like_comments(kt_ch_path.read_text(encoding="utf-8"))
    kt_methods = set(re.findall(r'"([A-Za-z0-9_]+)"\s*->', kt_code))
    if CHANNEL_NAME in kt_code and kt_methods == EXPECTED_METHODS:
        ok(f"Android mobile_platform channel parity (8/8): {kt_ch_path.relative_to(root)}")
    else:
        fail(
            f"Android mobile_platform mismatch: channel_ok={CHANNEL_NAME in kt_code}, "
            f"missing={sorted(EXPECTED_METHODS - kt_methods)}, extra={sorted(kt_methods - EXPECTED_METHODS)}"
        )

if swift_ch_path.is_file():
    swift_code = strip_c_like_comments(swift_ch_path.read_text(encoding="utf-8"))
    swift_methods = set(re.findall(r'\bcase\s+"([A-Za-z0-9_]+)"\s*:', swift_code))
    if CHANNEL_NAME in swift_code and swift_methods == EXPECTED_METHODS:
        ok(f"iOS mobile_platform channel parity (8/8): {swift_ch_path.relative_to(root)}")
    else:
        fail(
            f"iOS mobile_platform mismatch: channel_ok={CHANNEL_NAME in swift_code}, "
            f"missing={sorted(EXPECTED_METHODS - swift_methods)}, extra={sorted(swift_methods - EXPECTED_METHODS)}"
        )

# --- Zero hardcoded developer paths ---
dev_path_patterns = [
    re.compile(r"/" + r"home/[A-Za-z0-9._-]+"),
    re.compile(r"/" + r"Users/[A-Za-z0-9._-]+"),
    re.compile(r"[A-Za-z]:\\+" + r"Users\\+[A-Za-z0-9._-]+"),
]

scan_ignored_names = {
    "local.properties",
    "Generated.xcconfig",
    "flutter_export_environment.sh",
    "GeneratedPluginRegistrant.java",
    "GeneratedPluginRegistrant.h",
    "GeneratedPluginRegistrant.m",
}
scan_ignored_dirs = {"ephemeral", ".gradle", ".cxx", "build"}
scan_targets = []
for base in (
    root / "packaging/android",
    root / "packaging/ios",
    root / "app/android",
    root / "app/ios",
    root / "app/lib/features/mobile",
):
    if base.exists():
        for p in sorted(base.rglob("*")):
            if (
                p.is_file()
                and p.name not in scan_ignored_names
                and not any(part in scan_ignored_dirs for part in p.parts)
                and p.suffix
                in {
                    ".sh", ".xml", ".kts", ".properties", ".txt", ".c", ".h",
                    ".kt", ".swift", ".plist", ".entitlements", ".md", ".dart",
                }
            ):
                scan_targets.append(p)
for single in (
    root / "docs/mobile-architecture-and-signing.md",
    root / ".github/workflows/ci.yml",
    root / ".github/workflows/release.yml",
):
    if single.is_file():
        scan_targets.append(single)

path_violation = False
for p in scan_targets:
    rel = p.relative_to(root)
    text = p.read_text(encoding="utf-8")
    for lineno, line in enumerate(text.splitlines(), 1):
        for pat in dev_path_patterns:
            if pat.search(line):
                fail(f"hardcoded developer path in {rel}:{lineno}: {line.strip()}")
                path_violation = True
                break
        if path_violation:
            break
if not path_violation:
    ok(f"no hardcoded developer paths across {len(scan_targets)} mobile packaging/host/doc/workflow files")

# --- Mobile architecture & signing docs check ---
doc_path = root / "docs/mobile-architecture-and-signing.md"
if doc_path.is_file():
    doc_text = doc_path.read_text(encoding="utf-8")
    doc_keywords = (
        "EmbeddedCoreClient",
        "DesktopAgentClient",
        "Android Keystore",
        "Play App Signing",
        "assets/privileged_browsers.json",
        "App Group",
        "Keychain Access Group",
        "UserKey",
        "fw-ffi",
        "read-only",
        "WAL",
    )
    missing_kw = [k for k in doc_keywords if k.lower() not in doc_text.lower()]
    if len(doc_text.strip()) < 400:
        fail(f"docs/mobile-architecture-and-signing.md unexpectedly short ({len(doc_text.strip())} chars)")
    elif missing_kw:
        fail(f"docs/mobile-architecture-and-signing.md missing topics: {missing_kw}")
    else:
        ok("docs/mobile-architecture-and-signing.md covers required architecture & signing topics")

# --- .github/workflows/ci.yml & release.yml structural & security validation ---
def check_yaml_structure(path: pathlib.Path) -> bool:
    rel = path.relative_to(root)
    lines = path.read_text(encoding="utf-8").splitlines()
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
        if re.search(r":\s*[|>][+-]?\s*(#.*)?$", stripped):
            in_block = True
            block_indent = indent
            continue
        if stripped.startswith("- "):
            continue
        if re.match(r"^[A-Za-z0-9_.\"-]+\s*:", stripped):
            continue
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

def check_no_inline_run_expr(label: str, wf_text: str) -> None:
    expr_lines = []
    in_run_block = False
    run_indent = 0
    for lineno, line in enumerate(wf_text.splitlines(), 1):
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
        fail(f"{label}: inline ${{{{ }}}} interpolation inside run: at lines {expr_lines}")
    else:
        ok(f"{label}: zero inline ${{ }} interpolation in run: lines")

ci_wf = root / ".github/workflows/ci.yml"
if ci_wf.is_file() and check_yaml_structure(ci_wf):
    wf_text = ci_wf.read_text(encoding="utf-8")
    top_missing = [k for k in ("name:", "on:", "jobs:") if not re.search(rf"^{re.escape(k)}", wf_text, re.M)]
    if top_missing:
        fail(f"ci.yml: missing top-level keys {top_missing}")
    else:
        ok("ci.yml: top-level keys present")
    top_section = wf_text.split("\njobs:", 1)[0]
    if re.search(r"(?m)^permissions:\s*\n\s+contents:\s*read\s*$", top_section):
        ok("ci.yml: top-level permissions restricted to contents: read")
    else:
        fail("ci.yml: top-level permissions must be contents: read")
    check_no_inline_run_expr("ci.yml", wf_text)
    req_ci_tokens = (
        "validate-mobile.sh",
        "cargo clippy",
        "cargo test",
        "cargo-deny",
        "flutter analyze",
        "flutter test",
    )
    missing_ci = [t for t in req_ci_tokens if t not in wf_text]
    if missing_ci:
        fail(f"ci.yml: missing required mobile CI checks/tokens: {missing_ci}")
    else:
        ok("ci.yml: covers mobile validator, Rust, licenses, and Flutter checks")

rel_wf = root / ".github/workflows/release.yml"
if rel_wf.is_file() and check_yaml_structure(rel_wf):
    wf_text = rel_wf.read_text(encoding="utf-8")
    top_section = wf_text.split("\njobs:", 1)[0]
    if re.search(r"(?m)^permissions:\s*\n\s+contents:\s*read\s*$", top_section):
        ok("release.yml: top-level permissions restricted to contents: read")
    else:
        fail("release.yml: top-level permissions must be contents: read")
    check_no_inline_run_expr("release.yml", wf_text)
    req_rel_tokens = (
        "build-android",
        "cargo-ndk",
        "aarch64-linux-android",
        "build-android.sh --abi arm64-v8a",
        "fw_ffi_jni.c",
        "build-apple",
        "build-ios",
        "aarch64-apple-ios",
        "aarch64-apple-ios-sim",
        "build-ios.sh --dry-run --team-id ABCDE12345",
        "swiftc",
        "-typecheck",
        "iphonesimulator",
        "macosx",
        "freshwarden_ffi.h",
        "flutter build ios --release --no-codesign",
    )
    missing_rel = [t for t in req_rel_tokens if t not in wf_text]
    if missing_rel:
        fail(f"release.yml: missing required mobile release tokens: {missing_rel}")
    else:
        ok("release.yml: covers Android build and iOS/macOS Swift typecheck & unsigned iOS bundle")

if errors:
    print(f"\nMobile Python validation failed: {len(errors)} error(s) across {checks} check(s).", file=sys.stderr)
    sys.exit(1)
print(f"Mobile Python validation passed: {checks} check(s).")
PY
then
  ok "structured mobile Python validation suite"
else
  fail "structured mobile Python validation suite"
fi

if [[ "${ERRORS}" -gt 0 ]]; then
  echo "" >&2
  echo "FAILED: ${ERRORS} error(s) across ${CHECKS} shell check(s)." >&2
  exit 1
fi

echo ""
echo "PASS: all ${CHECKS} mobile & M4 CI checks succeeded."
