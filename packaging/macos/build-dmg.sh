#!/usr/bin/env bash
set -euo pipefail

# Packages `FreshWarden.app` (plus `libfw_frb.dylib`, `fw-agent`, `fw`, and
# optional `AutoFillExtension.appex` via `build-appex.sh`) into a compressed macOS
# `.dmg`, with optional Developer ID codesign and `xcrun notarytool` notarization.
#
# When signing/notarization secrets are absent, the script falls back gracefully
# to an unsigned / ad-hoc bundle (or dry-run plan with `--dry-run`).
#
# Runner entitlement parity note:
#   `app/macos/Runner/Release.entitlements` stays non-sandboxed (`app-sandbox = false`)
#   for direct distribution IPC to `fw-agent`. When embedding a signed
#   `AutoFillExtension.appex`, both `Runner` and `AutoFillExtension` must share the
#   same Apple Developer Team ID and provisioning profiles, and `Runner`'s release
#   entitlements must declare:
#     - com.apple.developer.authentication-services.autofill-credential-provider = true
#     - matching App Group (<TEAMID>.group.com.freshwarden.shared)
#     - matching Keychain Access Group (<TEAMID>.com.freshwarden.shared)
#   See docs/release-and-updates.md for full details.
#
# Usage:
#   packaging/macos/build-dmg.sh [--version VER] [--app-bundle PATH]
#                                [--appex-bundle PATH] [--fw-frb-dylib PATH]
#                                [--fw-agent-bin PATH] [--fw-bin PATH]
#                                [--runner-entitlements PATH] [--out-dir DIR]
#                                [--codesign-identity ID] [--team-id TEAM_ID]
#                                [--notarize] [--dry-run] [--help]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

read_workspace_version() {
  python3 - "${REPO_ROOT}/Cargo.toml" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
m = re.search(r'(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"', text)
if not m:
    raise SystemExit("Unable to read workspace.package.version from Cargo.toml")
print(m.group(1))
PY
}

usage() {
  sed -n '22,29p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

VERSION=""
CARGO_TARGET_ROOT="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
APP_BUNDLE="${REPO_ROOT}/app/build/macos/Build/Products/Release/FreshWarden.app"
APPEX_BUNDLE=""
FW_FRB_DYLIB="${CARGO_TARGET_ROOT}/release/libfw_frb.dylib"
FW_FRB_DYLIB_EXPLICIT=0
FW_AGENT_BIN="${CARGO_TARGET_ROOT}/release/fw-agent"
FW_AGENT_BIN_EXPLICIT=0
FW_BIN="${CARGO_TARGET_ROOT}/release/fw"
FW_BIN_EXPLICIT=0
RUNNER_ENTITLEMENTS="${REPO_ROOT}/app/macos/Runner/Release.entitlements"
OUT_DIR="${REPO_ROOT}/dist/macos"
CODESIGN_IDENTITY="${APPLE_CODESIGN_IDENTITY:-${CODESIGN_IDENTITY:-}}"
TEAM_ID="${APPLE_TEAM_ID:-${TEAM_ID:-}}"
DO_NOTARIZE=0
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      VERSION="${2:?--version requires a value}"
      shift 2
      ;;
    --app-bundle)
      APP_BUNDLE="${2:?--app-bundle requires a .app path}"
      shift 2
      ;;
    --appex-bundle)
      APPEX_BUNDLE="${2:?--appex-bundle requires a .appex path}"
      shift 2
      ;;
    --fw-frb-dylib)
      FW_FRB_DYLIB="${2:?--fw-frb-dylib requires a path}"
      FW_FRB_DYLIB_EXPLICIT=1
      shift 2
      ;;
    --fw-agent-bin)
      FW_AGENT_BIN="${2:?--fw-agent-bin requires a path}"
      FW_AGENT_BIN_EXPLICIT=1
      shift 2
      ;;
    --fw-bin)
      FW_BIN="${2:?--fw-bin requires a path}"
      FW_BIN_EXPLICIT=1
      shift 2
      ;;
    --runner-entitlements)
      RUNNER_ENTITLEMENTS="${2:?--runner-entitlements requires a path}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:?--out-dir requires a directory path}"
      shift 2
      ;;
    --codesign-identity)
      CODESIGN_IDENTITY="${2:?--codesign-identity requires an identity}"
      shift 2
      ;;
    --team-id)
      TEAM_ID="${2:?--team-id requires a 10-character Apple Team ID}"
      shift 2
      ;;
    --notarize)
      DO_NOTARIZE=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "${VERSION}" ]]; then
  VERSION="$(read_workspace_version)"
fi

DMG_NAME="FreshWarden-${VERSION}-macos-arm64.dmg"
DMG_PATH="${OUT_DIR}/${DMG_NAME}"

NOTARY_KEYCHAIN_PROFILE="${APPLE_NOTARY_KEYCHAIN_PROFILE:-${APPLE_KEYCHAIN_PROFILE:-}}"

can_notarize() {
  if [[ -n "${NOTARY_KEYCHAIN_PROFILE}" ]]; then
    return 0
  fi
  if [[ -n "${APPLE_ID:-}" && -n "${APPLE_APP_SPECIFIC_PASSWORD:-}" && -n "${TEAM_ID}" ]]; then
    return 0
  fi
  if [[ -n "${APPLE_ASC_KEY_PATH:-}" && -n "${APPLE_ASC_KEY_ID:-}" && -n "${APPLE_ASC_ISSUER_ID:-}" ]]; then
    return 0
  fi
  return 1
}

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "==> [dry-run] macOS DMG plan for ${DMG_PATH}"
  echo "    app-bundle:          ${APP_BUNDLE}"
  echo "    fw-frb-dylib:        ${FW_FRB_DYLIB}"
  echo "    fw-agent:            ${FW_AGENT_BIN}"
  echo "    fw:                  ${FW_BIN}"
  echo "    appex-bundle:        ${APPEX_BUNDLE:-<none>}"
  echo "    runner-entitlements: ${RUNNER_ENTITLEMENTS}"
  if [[ -n "${CODESIGN_IDENTITY}" && "${CODESIGN_IDENTITY}" != "-" ]]; then
    echo "    signing:             Developer ID ('${CODESIGN_IDENTITY}', team='${TEAM_ID:-<unset>}')"
  else
    echo "    signing:             unsigned / ad-hoc fallback"
  fi
  if [[ "${DO_NOTARIZE}" -eq 1 ]] && can_notarize && [[ -n "${CODESIGN_IDENTITY}" && "${CODESIGN_IDENTITY}" != "-" ]]; then
    if [[ -n "${NOTARY_KEYCHAIN_PROFILE}" ]]; then
      echo "    notarization:        enabled (xcrun notarytool --keychain-profile + stapler)"
    elif [[ -n "${APPLE_ID:-}" && -n "${APPLE_APP_SPECIFIC_PASSWORD:-}" && -n "${TEAM_ID}" ]]; then
      echo "    notarization:        enabled (xcrun notarytool --apple-id + stapler)"
    else
      echo "    notarization:        enabled (xcrun notarytool --key + stapler)"
    fi
  else
    echo "    notarization:        skipped (pass --notarize with Apple Developer secrets)"
  fi
  exit 0
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "build-dmg.sh must run on macOS (Darwin) unless --dry-run is passed." >&2
  exit 1
fi

if [[ ! -f "${RUNNER_ENTITLEMENTS}" ]]; then
  echo "Required build input missing: ${RUNNER_ENTITLEMENTS}" >&2
  exit 1
fi
if [[ ! -d "${APP_BUNDLE}" ]]; then
  echo "App bundle not found: ${APP_BUNDLE}" >&2
  exit 1
fi

if [[ "${FW_FRB_DYLIB_EXPLICIT}" -eq 1 || ! -f "${APP_BUNDLE}/Contents/Frameworks/libfw_frb.dylib" ]]; then
  if [[ ! -f "${FW_FRB_DYLIB}" ]]; then
    echo "Required build input missing: ${FW_FRB_DYLIB}" >&2
    exit 1
  fi
fi
if [[ "${FW_AGENT_BIN_EXPLICIT}" -eq 1 || ! -f "${APP_BUNDLE}/Contents/MacOS/fw-agent" ]]; then
  if [[ ! -f "${FW_AGENT_BIN}" ]]; then
    echo "Required build input missing: ${FW_AGENT_BIN}" >&2
    exit 1
  fi
fi
if [[ "${FW_BIN_EXPLICIT}" -eq 1 || ! -f "${APP_BUNDLE}/Contents/MacOS/fw" ]]; then
  if [[ ! -f "${FW_BIN}" ]]; then
    echo "Required build input missing: ${FW_BIN}" >&2
    exit 1
  fi
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

STAGE_DIR="${WORK_DIR}/dmg-root"
STAGED_APP="${STAGE_DIR}/$(basename "${APP_BUNDLE}")"
mkdir -p "${STAGE_DIR}"
cp -R "${APP_BUNDLE}" "${STAGED_APP}"
ln -s /Applications "${STAGE_DIR}/Applications"

mkdir -p "${STAGED_APP}/Contents/Frameworks" "${STAGED_APP}/Contents/MacOS"
if [[ "${FW_FRB_DYLIB_EXPLICIT}" -eq 1 || ! -f "${STAGED_APP}/Contents/Frameworks/libfw_frb.dylib" ]]; then
  cp "${FW_FRB_DYLIB}" "${STAGED_APP}/Contents/Frameworks/libfw_frb.dylib"
fi
if [[ "${FW_AGENT_BIN_EXPLICIT}" -eq 1 || ! -f "${STAGED_APP}/Contents/MacOS/fw-agent" ]]; then
  install -m 0755 "${FW_AGENT_BIN}" "${STAGED_APP}/Contents/MacOS/fw-agent"
fi
if [[ "${FW_BIN_EXPLICIT}" -eq 1 || ! -f "${STAGED_APP}/Contents/MacOS/fw" ]]; then
  install -m 0755 "${FW_BIN}" "${STAGED_APP}/Contents/MacOS/fw"
fi
chmod 0755 "${STAGED_APP}/Contents/MacOS/fw-agent" "${STAGED_APP}/Contents/MacOS/fw"

if command -v install_name_tool >/dev/null 2>&1; then
  FRB_DEST="${STAGED_APP}/Contents/Frameworks/libfw_frb.dylib"
  CURRENT_ID=""
  if command -v otool >/dev/null 2>&1; then
    CURRENT_ID="$(otool -D "${FRB_DEST}" 2>/dev/null | tail -n 1 | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  fi
  if [[ "${CURRENT_ID}" != "@rpath/libfw_frb.dylib" ]]; then
    if command -v codesign >/dev/null 2>&1; then
      codesign --remove-signature "${FRB_DEST}" >/dev/null 2>&1 || true
    fi
    install_name_tool -id "@rpath/libfw_frb.dylib" "${FRB_DEST}"
  fi
fi

sign_nested_frameworks() {
  local frameworks_dir="$1"
  if [[ ! -d "${frameworks_dir}" ]]; then
    return 0
  fi

  # 1. Sign all nested .dylib and Mach-O binaries inside Contents/Frameworks (deepest first).
  while IFS= read -r -d '' bin; do
    if [[ "${bin}" == *.dylib ]] || file -b "${bin}" 2>/dev/null | grep -q 'Mach-O'; then
      codesign "${SIGN_ARGS[@]}" "${bin}"
    fi
  done < <(
    find "${frameworks_dir}" -type f -print0 |
      python3 -c 'import sys; items = [p for p in sys.stdin.buffer.read().split(b"\0") if p]; items.sort(key=lambda p: (p.count(b"/"), p), reverse=True); sys.stdout.buffer.write(b"".join(p + b"\0" for p in items))'
  )

  # 2. Sign all nested .framework bundles inside Contents/Frameworks (deepest first).
  while IFS= read -r -d '' fw; do
    codesign "${SIGN_ARGS[@]}" "${fw}"
  done < <(
    find "${frameworks_dir}" -type d -name '*.framework' -print0 |
      python3 -c 'import sys; items = [p for p in sys.stdin.buffer.read().split(b"\0") if p]; items.sort(key=lambda p: (p.count(b"/"), p), reverse=True); sys.stdout.buffer.write(b"".join(p + b"\0" for p in items))'
  )
}

if [[ -n "${CODESIGN_IDENTITY}" && "${CODESIGN_IDENTITY}" != "-" ]]; then
  SIGN_ARGS=(--force --sign "${CODESIGN_IDENTITY}" --options runtime --timestamp)
else
  echo "WARNING: APPLE_CODESIGN_IDENTITY not set; applying ad-hoc signatures." >&2
  SIGN_ARGS=(--force --sign -)
fi

sign_nested_frameworks "${STAGED_APP}/Contents/Frameworks"
codesign "${SIGN_ARGS[@]}" "${STAGED_APP}/Contents/MacOS/fw-agent"
codesign "${SIGN_ARGS[@]}" "${STAGED_APP}/Contents/MacOS/fw"

if [[ -n "${APPEX_BUNDLE}" ]]; then
  echo "NOTE: When embedding a signed AutoFillExtension.appex, verify ${RUNNER_ENTITLEMENTS}" >&2
  echo "      grants autofill-credential-provider, matching App Group, and Keychain Access Group." >&2
  APPEX_ARGS=(
    --app-bundle "${STAGED_APP}"
    --appex-bundle "${APPEX_BUNDLE}"
    --runner-entitlements "${RUNNER_ENTITLEMENTS}"
  )
  if [[ -n "${CODESIGN_IDENTITY}" && "${CODESIGN_IDENTITY}" != "-" ]]; then
    if [[ -z "${TEAM_ID}" ]]; then
      echo "Non-ad-hoc signing with --appex-bundle requires --team-id <TEAM_ID>." >&2
      exit 1
    fi
    APPEX_ARGS+=(--codesign-identity "${CODESIGN_IDENTITY}" --team-id "${TEAM_ID}")
  else
    APPEX_ARGS+=(--ad-hoc)
    if [[ -n "${TEAM_ID}" ]]; then
      APPEX_ARGS+=(--team-id "${TEAM_ID}")
    fi
  fi
  bash "${SCRIPT_DIR}/build-appex.sh" "${APPEX_ARGS[@]}"
else
  RUNNER_ENTITLEMENTS_TO_SIGN="${RUNNER_ENTITLEMENTS}"
  if [[ -n "${TEAM_ID}" ]]; then
    if [[ ! "${TEAM_ID}" =~ ^[A-Z0-9]{10}$ ]]; then
      echo "Invalid --team-id '${TEAM_ID}': expected 10 uppercase alphanumeric characters (Apple Team ID)." >&2
      exit 1
    fi
    RUNNER_ENTITLEMENTS_TO_SIGN="${WORK_DIR}/Runner.expanded.entitlements"
    sed \
      -e "s|\$(TeamIdentifierPrefix)|${TEAM_ID}.|g" \
      -e "s|\$(AppIdentifierPrefix)|${TEAM_ID}.|g" \
      "${RUNNER_ENTITLEMENTS}" > "${RUNNER_ENTITLEMENTS_TO_SIGN}"
    if grep -qE '\$\([^)]*\)' "${RUNNER_ENTITLEMENTS_TO_SIGN}"; then
      echo "Unresolved entitlement token(s) remained in ${RUNNER_ENTITLEMENTS_TO_SIGN}" >&2
      exit 1
    fi
  fi
  codesign "${SIGN_ARGS[@]}" \
    --entitlements "${RUNNER_ENTITLEMENTS_TO_SIGN}" \
    "${STAGED_APP}"
fi

if [[ -n "${CODESIGN_IDENTITY}" && "${CODESIGN_IDENTITY}" != "-" ]]; then
  codesign --verify --deep --strict --verbose=2 "${STAGED_APP}"
fi

mkdir -p "${OUT_DIR}"
rm -f "${DMG_PATH}"
hdiutil create \
  -volname "FreshWarden" \
  -srcfolder "${STAGE_DIR}" \
  -ov \
  -format UDZO \
  "${DMG_PATH}"

if [[ -n "${CODESIGN_IDENTITY}" && "${CODESIGN_IDENTITY}" != "-" ]]; then
  codesign --force --sign "${CODESIGN_IDENTITY}" --timestamp "${DMG_PATH}"
fi

if [[ "${DO_NOTARIZE}" -eq 1 ]]; then
  if [[ -z "${CODESIGN_IDENTITY}" || "${CODESIGN_IDENTITY}" == "-" ]]; then
    echo "WARNING: Skipping xcrun notarytool because bundle is not Developer ID signed." >&2
  elif [[ -n "${NOTARY_KEYCHAIN_PROFILE}" ]]; then
    xcrun notarytool submit "${DMG_PATH}" \
      --keychain-profile "${NOTARY_KEYCHAIN_PROFILE}" \
      --wait
    xcrun stapler staple "${DMG_PATH}"
  elif [[ -n "${APPLE_ID:-}" && -n "${APPLE_APP_SPECIFIC_PASSWORD:-}" && -n "${TEAM_ID}" ]]; then
    xcrun notarytool submit "${DMG_PATH}" \
      --apple-id "${APPLE_ID}" \
      --password "${APPLE_APP_SPECIFIC_PASSWORD}" \
      --team-id "${TEAM_ID}" \
      --wait
    xcrun stapler staple "${DMG_PATH}"
  elif [[ -n "${APPLE_ASC_KEY_PATH:-}" && -n "${APPLE_ASC_KEY_ID:-}" && -n "${APPLE_ASC_ISSUER_ID:-}" ]]; then
    xcrun notarytool submit "${DMG_PATH}" \
      --key "${APPLE_ASC_KEY_PATH}" \
      --key-id "${APPLE_ASC_KEY_ID}" \
      --issuer "${APPLE_ASC_ISSUER_ID}" \
      --wait
    xcrun stapler staple "${DMG_PATH}"
  else
    echo "WARNING: Skipping xcrun notarytool because Apple notarization secrets are incomplete." >&2
  fi
fi

(cd "${OUT_DIR}" && shasum -a 256 "${DMG_NAME}" > "${DMG_NAME}.sha256")
echo "==> Built macOS DMG: ${DMG_PATH}"
