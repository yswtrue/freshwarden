#!/usr/bin/env bash
set -euo pipefail

# Builds the universal macOS static library `libfw_ffi.a` (arm64 + x86_64) for the
# FreshWarden AutoFill & Passkey `.appex` extension and optionally embeds/signs an
# Xcode-built `.appex` bundle inside `freshwarden_app.app/Contents/PlugIns/`.
#
# Usage:
#   packaging/macos/build-appex.sh [--profile release|debug] [--out-dir DIR]
#                                  [--app-bundle PATH --appex-bundle PATH]
#                                  [--codesign-identity ID|--ad-hoc]
#                                  [--xcode-workspace PATH --scheme NAME]
#                                  [--help]
#
# Xcode target settings for `AutoFillExtension`:
#   SWIFT_OBJC_BRIDGING_HEADER = AutoFillExtension/AutoFillExtension-Bridging-Header.h
#   HEADER_SEARCH_PATHS        = $(SRCROOT)/../../core/crates/fw-ffi/include
#   LIBRARY_SEARCH_PATHS       = $(SRCROOT)/../../target/macos-appex
#   OTHER_LDFLAGS              = -lfw_ffi
#   CODE_SIGN_ENTITLEMENTS     = AutoFillExtension/AutoFillExtension.entitlements
#   SKIP_INSTALL               = YES

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
MANIFEST_PATH="${REPO_ROOT}/Cargo.toml"
HEADER_SRC="${REPO_ROOT}/core/crates/fw-ffi/include/freshwarden_ffi.h"
APPEX_ENTITLEMENTS="${REPO_ROOT}/app/macos/AutoFillExtension/AutoFillExtension.entitlements"
RUNNER_ENTITLEMENTS="${REPO_ROOT}/app/macos/Runner/Release.entitlements"

PROFILE="${CARGO_PROFILE:-release}"
OUT_DIR="${REPO_ROOT}/target/macos-appex"
TARGETS_RAW="${FW_FFI_MACOS_TARGETS:-aarch64-apple-darwin x86_64-apple-darwin}"
APP_BUNDLE=""
APPEX_BUNDLE=""
CODESIGN_IDENTITY="${CODESIGN_IDENTITY:-}"
XCODE_WORKSPACE=""
XCODE_SCHEME=""

usage() {
  sed -n '4,21p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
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
    --codesign-identity)
      CODESIGN_IDENTITY="${2:?--codesign-identity requires an identity or '-'}"
      shift 2
      ;;
    --ad-hoc)
      CODESIGN_IDENTITY="-"
      shift
      ;;
    --xcode-workspace)
      XCODE_WORKSPACE="${2:?--xcode-workspace requires a .xcworkspace path}"
      shift 2
      ;;
    --scheme)
      XCODE_SCHEME="${2:?--scheme requires an Xcode scheme name}"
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

if [[ "${PROFILE}" != "release" && "${PROFILE}" != "debug" ]]; then
  echo "Invalid --profile '${PROFILE}': expected 'release' or 'debug'." >&2
  exit 1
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

BUILT_LIBS=()
for target in "${TARGETS[@]}"; do
  echo "==> Building fw-ffi (${PROFILE}) for ${target}"
  cargo build "${CARGO_FLAGS[@]}" --target "${target}"
  lib_path="${REPO_ROOT}/target/${target}/${PROFILE_DIR}/libfw_ffi.a"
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
    LIBRARY_SEARCH_PATHS="${OUT_DIR} \$(inherited)" \
    HEADER_SEARCH_PATHS="${OUT_DIR}/include \$(inherited)" \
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
    SIGN_ARGS=(--force --sign "${CODESIGN_IDENTITY}" --options runtime)
    if [[ "${CODESIGN_IDENTITY}" != "-" ]]; then
      SIGN_ARGS+=(--timestamp)
    fi
    echo "==> Signing extension bundle with identity '${CODESIGN_IDENTITY}'"
    codesign "${SIGN_ARGS[@]}" \
      --entitlements "${APPEX_ENTITLEMENTS}" \
      "${DEST_APPEX}"

    echo "==> Re-signing containing app bundle with identity '${CODESIGN_IDENTITY}'"
    codesign "${SIGN_ARGS[@]}" \
      --entitlements "${RUNNER_ENTITLEMENTS}" \
      "${APP_BUNDLE}"
  else
    echo "==> Skipping codesign (pass --codesign-identity <ID> or --ad-hoc to sign)."
  fi
fi

echo "==> Done: ${UNIVERSAL_LIB}"
