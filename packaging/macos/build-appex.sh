#!/usr/bin/env bash
set -euo pipefail

# Builds the macOS static library `libfw_ffi.a` (defaults to arm64
# `aarch64-apple-darwin`; override `FW_FFI_MACOS_TARGETS` for multi-arch/universal) for the
# FreshWarden AutoFill & Passkey `.appex` extension and optionally embeds/signs an
# Xcode-built `.appex` bundle inside `FreshWarden.app/Contents/PlugIns/`.
#
# Usage:
#   packaging/macos/build-appex.sh [--profile release|debug] [--out-dir DIR]
#                                  [--app-bundle PATH --appex-bundle PATH]
#                                  [--runner-entitlements PATH]
#                                  [--codesign-identity ID|--ad-hoc]
#                                  [--team-id TEAM_ID]
#                                  [--xcode-workspace PATH --scheme NAME]
#                                  [--expand-entitlements OUT_PLIST|OUT_DIR --team-id TEAM_ID]
#                                  [--help]
#
# Xcode target settings for `AutoFillExtension`:
#   SWIFT_OBJC_BRIDGING_HEADER = AutoFillExtension/AutoFillExtension-Bridging-Header.h
#   HEADER_SEARCH_PATHS        = $(SRCROOT)/../../core/crates/fw-ffi/include
#   LIBRARY_SEARCH_PATHS       = $(SRCROOT)/../../target/macos-appex
#   OTHER_LDFLAGS              = -lfw_ffi
#   CODE_SIGN_ENTITLEMENTS     = AutoFillExtension/AutoFillExtension.entitlements
#   INFOPLIST_PREPROCESS       = YES
#   SKIP_INSTALL               = YES

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
MANIFEST_PATH="${REPO_ROOT}/Cargo.toml"
HEADER_SRC="${REPO_ROOT}/core/crates/fw-ffi/include/freshwarden_ffi.h"
APPEX_ENTITLEMENTS="${REPO_ROOT}/app/macos/AutoFillExtension/AutoFillExtension.entitlements"
RUNNER_ENTITLEMENTS="${REPO_ROOT}/app/macos/Runner/Release.entitlements"

CARGO_TARGET_ROOT="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
PROFILE="${CARGO_PROFILE:-release}"
OUT_DIR="${CARGO_TARGET_ROOT}/macos-appex"
TARGETS_RAW="${FW_FFI_MACOS_TARGETS:-aarch64-apple-darwin}"
APP_BUNDLE=""
APPEX_BUNDLE=""
CODESIGN_IDENTITY="${CODESIGN_IDENTITY:-}"
TEAM_ID="${TEAM_ID:-}"
XCODE_WORKSPACE=""
XCODE_SCHEME=""
EXPAND_OUT_PLIST=""
TMP_ENTITLEMENTS=""
TMP_RUNNER_ENTITLEMENTS=""

cleanup() {
  if [[ -n "${TMP_ENTITLEMENTS}" && -f "${TMP_ENTITLEMENTS}" ]]; then
    rm -f "${TMP_ENTITLEMENTS}"
  fi
  if [[ -n "${TMP_RUNNER_ENTITLEMENTS}" && -f "${TMP_RUNNER_ENTITLEMENTS}" ]]; then
    rm -f "${TMP_RUNNER_ENTITLEMENTS}"
  fi
}
trap cleanup EXIT

usage() {
  sed -n '4,25p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

validate_team_id() {
  local tid="$1"
  if [[ ! "${tid}" =~ ^[A-Z0-9]{10}$ ]]; then
    echo "Invalid --team-id '${tid}': expected 10 uppercase alphanumeric characters (Apple Team ID)." >&2
    exit 1
  fi
}

assert_no_unresolved_entitlement_tokens() {
  local plist_path="$1"
  if grep -qE '\$\([^)]*\)' "${plist_path}"; then
    local unresolved
    unresolved="$(grep -oE '\$\([^)]*\)' "${plist_path}" | sort -u | tr '\n' ' ' || true)"
    echo "Unresolved entitlement token(s) in ${plist_path}: ${unresolved}" >&2
    return 1
  fi
}

expand_entitlements() {
  local src="$1"
  local dst="$2"
  local tid="$3"
  validate_team_id "${tid}"
  if [[ ! -f "${src}" ]]; then
    echo "Entitlements file not found: ${src}" >&2
    exit 1
  fi
  sed \
    -e "s|\$(TeamIdentifierPrefix)|${tid}.|g" \
    -e "s|\$(AppIdentifierPrefix)|${tid}.|g" \
    "${src}" > "${dst}"
  if ! assert_no_unresolved_entitlement_tokens "${dst}"; then
    rm -f "${dst}"
    exit 1
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)
      PROFILE="${2:?--profile requires release or debug}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:?--out-dir requires a directory path}"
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
    --runner-entitlements)
      RUNNER_ENTITLEMENTS="${2:?--runner-entitlements requires a plist path}"
      shift 2
      ;;
    --codesign-identity)
      CODESIGN_IDENTITY="${2:?--codesign-identity requires an identity or '-'}"
      shift 2
      ;;
    --ad-hoc)
      CODESIGN_IDENTITY="-"
      shift
      ;;
    --team-id)
      TEAM_ID="${2:?--team-id requires an Apple Team ID}"
      shift 2
      ;;
    --xcode-workspace)
      XCODE_WORKSPACE="${2:?--xcode-workspace requires a .xcworkspace path}"
      shift 2
      ;;
    --scheme)
      XCODE_SCHEME="${2:?--scheme requires an Xcode scheme name}"
      shift 2
      ;;
    --expand-entitlements)
      EXPAND_OUT_PLIST="${2:?--expand-entitlements requires an output plist path}"
      shift 2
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

if [[ -n "${EXPAND_OUT_PLIST}" ]]; then
  if [[ -z "${TEAM_ID}" ]]; then
    echo "--expand-entitlements requires --team-id <ID> (or TEAM_ID env var)." >&2
    exit 1
  fi
  if [[ -d "${EXPAND_OUT_PLIST}" ]]; then
    expand_entitlements "${RUNNER_ENTITLEMENTS}" "${EXPAND_OUT_PLIST}/Runner.entitlements" "${TEAM_ID}"
    expand_entitlements "${APPEX_ENTITLEMENTS}" "${EXPAND_OUT_PLIST}/AutoFillExtension.entitlements" "${TEAM_ID}"
    echo "==> Expanded Runner.entitlements and AutoFillExtension.entitlements into ${EXPAND_OUT_PLIST}"
  else
    expand_entitlements "${APPEX_ENTITLEMENTS}" "${EXPAND_OUT_PLIST}" "${TEAM_ID}"
    echo "==> Expanded entitlements written to ${EXPAND_OUT_PLIST}"
  fi
  exit 0
fi

if [[ "${PROFILE}" != "release" && "${PROFILE}" != "debug" ]]; then
  echo "Invalid --profile '${PROFILE}': expected 'release' or 'debug'." >&2
  exit 1
fi

if [[ -n "${TEAM_ID}" ]]; then
  validate_team_id "${TEAM_ID}"
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "build-appex.sh must run on macOS (Darwin) to build/lipo macOS targets and sign .appex bundles." >&2
  exit 1
fi

if [[ ! -f "${MANIFEST_PATH}" ]]; then
  echo "Workspace Cargo.toml not found at ${MANIFEST_PATH}" >&2
  exit 1
fi

if [[ ! -f "${HEADER_SRC}" ]]; then
  echo "C ABI header not found at ${HEADER_SRC}" >&2
  exit 1
fi

read -r -a TARGETS <<< "${TARGETS_RAW}"
if [[ "${#TARGETS[@]}" -eq 0 ]]; then
  echo "FW_FFI_MACOS_TARGETS must list at least one Rust target triple." >&2
  exit 1
fi

CARGO_FLAGS=(--manifest-path "${MANIFEST_PATH}" -p fw-ffi)
PROFILE_DIR="debug"
if [[ "${PROFILE}" == "release" ]]; then
  CARGO_FLAGS+=(--release)
  PROFILE_DIR="release"
fi

SKIP_CARGO="${FW_SKIP_CARGO_BUILD:-0}"
BUILT_LIBS=()
for target in "${TARGETS[@]}"; do
  if [[ "${SKIP_CARGO}" == "1" ]]; then
    echo "==> Reusing prebuilt fw-ffi (${PROFILE}) for ${target} (FW_SKIP_CARGO_BUILD=1)"
  else
    echo "==> Building fw-ffi (${PROFILE}) for ${target}"
    cargo build "${CARGO_FLAGS[@]}" --target "${target}"
  fi
  lib_path="${CARGO_TARGET_ROOT}/${target}/${PROFILE_DIR}/libfw_ffi.a"
  if [[ ! -f "${lib_path}" ]]; then
    echo "Expected static library missing: ${lib_path}" >&2
    exit 1
  fi
  BUILT_LIBS+=("${lib_path}")
done

mkdir -p "${OUT_DIR}/include"
cp "${HEADER_SRC}" "${OUT_DIR}/include/freshwarden_ffi.h"

UNIVERSAL_LIB="${OUT_DIR}/libfw_ffi.a"
if [[ "${#BUILT_LIBS[@]}" -eq 1 ]]; then
  cp "${BUILT_LIBS[0]}" "${UNIVERSAL_LIB}"
else
  echo "==> Creating universal static library via lipo: ${UNIVERSAL_LIB}"
  lipo -create "${BUILT_LIBS[@]}" -output "${UNIVERSAL_LIB}"
fi

lipo -info "${UNIVERSAL_LIB}"

if [[ -n "${XCODE_WORKSPACE}" || -n "${XCODE_SCHEME}" ]]; then
  if [[ -z "${XCODE_WORKSPACE}" || -z "${XCODE_SCHEME}" ]]; then
    echo "Both --xcode-workspace and --scheme must be specified together." >&2
    exit 1
  fi
  XCODE_CONFIG="Release"
  if [[ "${PROFILE}" == "debug" ]]; then
    XCODE_CONFIG="Debug"
  fi
  echo "==> Running xcodebuild (${XCODE_SCHEME}, ${XCODE_CONFIG})"
  xcodebuild \
    -workspace "${XCODE_WORKSPACE}" \
    -scheme "${XCODE_SCHEME}" \
    -configuration "${XCODE_CONFIG}" \
    -derivedDataPath "${OUT_DIR}/DerivedData" \
    "LIBRARY_SEARCH_PATHS=\"${OUT_DIR}\" \$(inherited)" \
    "HEADER_SEARCH_PATHS=\"${OUT_DIR}/include\" \$(inherited)" \
    CODE_SIGNING_ALLOWED=NO \
    build
fi

if [[ -n "${APP_BUNDLE}" || -n "${APPEX_BUNDLE}" ]]; then
  if [[ -z "${APP_BUNDLE}" || -z "${APPEX_BUNDLE}" ]]; then
    echo "Both --app-bundle and --appex-bundle must be specified together." >&2
    exit 1
  fi
  if [[ ! -d "${APP_BUNDLE}" ]]; then
    echo "Containing app bundle not found: ${APP_BUNDLE}" >&2
    exit 1
  fi
  if [[ ! -d "${APPEX_BUNDLE}" ]]; then
    echo "Extension bundle not found: ${APPEX_BUNDLE}" >&2
    exit 1
  fi

  PLUGINS_DIR="${APP_BUNDLE}/Contents/PlugIns"
  DEST_APPEX="${PLUGINS_DIR}/$(basename "${APPEX_BUNDLE}")"
  mkdir -p "${PLUGINS_DIR}"
  rm -rf "${DEST_APPEX}"
  cp -R "${APPEX_BUNDLE}" "${DEST_APPEX}"
  echo "==> Embedded ${DEST_APPEX}"

  if [[ -n "${CODESIGN_IDENTITY}" ]]; then
    SIGN_ARGS=(--force --sign "${CODESIGN_IDENTITY}")
    ENTITLEMENTS_TO_SIGN="${APPEX_ENTITLEMENTS}"
    RUNNER_ENTITLEMENTS_TO_SIGN="${RUNNER_ENTITLEMENTS}"

    if [[ "${CODESIGN_IDENTITY}" == "-" ]]; then
      echo "WARNING: Ad-hoc signing cannot satisfy restricted entitlements (autofill-credential-provider, Team-ID App Groups, Data Protection Keychain Access Groups) without a provisioning profile." >&2
      echo "WARNING: Skipping --options runtime for ad-hoc signing." >&2
      if [[ -n "${TEAM_ID}" ]]; then
        TMP_ENTITLEMENTS="$(mktemp "${TMPDIR:-/tmp}/fw-appex-entitlements.XXXXXX")"
        TMP_RUNNER_ENTITLEMENTS="$(mktemp "${TMPDIR:-/tmp}/fw-runner-entitlements.XXXXXX")"
        expand_entitlements "${APPEX_ENTITLEMENTS}" "${TMP_ENTITLEMENTS}" "${TEAM_ID}"
        expand_entitlements "${RUNNER_ENTITLEMENTS}" "${TMP_RUNNER_ENTITLEMENTS}" "${TEAM_ID}"
        ENTITLEMENTS_TO_SIGN="${TMP_ENTITLEMENTS}"
        RUNNER_ENTITLEMENTS_TO_SIGN="${TMP_RUNNER_ENTITLEMENTS}"
      else
        echo "WARNING: --team-id not set; \$(TeamIdentifierPrefix) and \$(AppIdentifierPrefix) remain unexpanded in ${APPEX_ENTITLEMENTS} and ${RUNNER_ENTITLEMENTS}." >&2
      fi
    else
      if [[ -z "${TEAM_ID}" ]]; then
        echo "Non-ad-hoc codesign requires --team-id <ID> (or TEAM_ID env var) because codesign does not expand \$(TeamIdentifierPrefix)/\$(AppIdentifierPrefix)." >&2
        exit 1
      fi
      TMP_ENTITLEMENTS="$(mktemp "${TMPDIR:-/tmp}/fw-appex-entitlements.XXXXXX")"
      TMP_RUNNER_ENTITLEMENTS="$(mktemp "${TMPDIR:-/tmp}/fw-runner-entitlements.XXXXXX")"
      expand_entitlements "${APPEX_ENTITLEMENTS}" "${TMP_ENTITLEMENTS}" "${TEAM_ID}"
      expand_entitlements "${RUNNER_ENTITLEMENTS}" "${TMP_RUNNER_ENTITLEMENTS}" "${TEAM_ID}"
      ENTITLEMENTS_TO_SIGN="${TMP_ENTITLEMENTS}"
      RUNNER_ENTITLEMENTS_TO_SIGN="${TMP_RUNNER_ENTITLEMENTS}"
      SIGN_ARGS+=(--options runtime --timestamp)
    fi

    echo "==> Signing extension bundle with identity '${CODESIGN_IDENTITY}'"
    codesign "${SIGN_ARGS[@]}" \
      --entitlements "${ENTITLEMENTS_TO_SIGN}" \
      "${DEST_APPEX}"

    echo "==> Re-signing containing app bundle with identity '${CODESIGN_IDENTITY}'"
    codesign "${SIGN_ARGS[@]}" \
      --entitlements "${RUNNER_ENTITLEMENTS_TO_SIGN}" \
      "${APP_BUNDLE}"
  else
    echo "==> Skipping codesign (pass --codesign-identity <ID> or --ad-hoc to sign)."
  fi
fi

echo "==> Done: ${UNIVERSAL_LIB}"
