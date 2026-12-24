#!/usr/bin/env bash
set -euo pipefail

# Builds iOS static libraries `libfw_ffi.a` and `libfw_frb.a` for the FreshWarden
# iOS host app (`EmbeddedCoreClient`) and Swift AutoFill/Passkey `.appex` extension.
#
# Because Apple Silicon simulator (`aarch64-apple-ios-sim`) and device
# (`aarch64-apple-ios`) share the arm64 architecture, they cannot be merged with
# `lipo`; per-target outputs are kept under `<out-dir>/<target>/` and packaged
# as XCFrameworks when `xcodebuild` is available.
#
# Usage:
#   packaging/ios/build-ios.sh [--profile release|debug] [--out-dir DIR]
#                              [--targets "aarch64-apple-ios aarch64-apple-ios-sim"]
#                              [--team-id TEAM_ID]
#                              [--expand-entitlements OUT_PATH [--entitlements SRC_PLIST]]
#                              [--xcode-workspace PATH --scheme NAME]
#                              [--app-bundle PATH --appex-bundle PATH]
#                              [--codesign-identity ID|--ad-hoc]
#                              [--dry-run] [--help]
#
# Xcode target settings for `AutoFillExtension`:
#   SWIFT_OBJC_BRIDGING_HEADER = AutoFillExtension/AutoFillExtension-Bridging-Header.h
#   HEADER_SEARCH_PATHS        = $(SRCROOT)/../../core/crates/fw-ffi/include
#   LIBRARY_SEARCH_PATHS       = $(SRCROOT)/../../target/ios/aarch64-apple-ios
#   OTHER_LDFLAGS              = -lfw_ffi
#   CODE_SIGN_ENTITLEMENTS     = AutoFillExtension/AutoFillExtension.entitlements
#   INFOPLIST_PREPROCESS       = YES
#   SKIP_INSTALL               = YES

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
MANIFEST_PATH="${REPO_ROOT}/Cargo.toml"
HEADER_SRC="${REPO_ROOT}/core/crates/fw-ffi/include/freshwarden_ffi.h"
APPEX_ENTITLEMENTS="${REPO_ROOT}/app/ios/AutoFillExtension/AutoFillExtension.entitlements"
RUNNER_ENTITLEMENTS="${REPO_ROOT}/app/ios/Runner/Runner.entitlements"

CARGO_TARGET_ROOT="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
PROFILE="${CARGO_PROFILE:-release}"
OUT_DIR="${CARGO_TARGET_ROOT}/ios"
TARGETS_RAW="${FW_IOS_TARGETS:-aarch64-apple-ios aarch64-apple-ios-sim}"
TEAM_ID="${TEAM_ID:-}"
EXPAND_OUT_PATH=""
EXPAND_SRC_PLIST="${APPEX_ENTITLEMENTS}"
XCODE_WORKSPACE=""
XCODE_SCHEME=""
APP_BUNDLE=""
APPEX_BUNDLE=""
CODESIGN_IDENTITY="${CODESIGN_IDENTITY:-}"
DRY_RUN=0
TMP_APPEX_ENTITLEMENTS=""
TMP_RUNNER_ENTITLEMENTS=""

cleanup() {
  if [[ -n "${TMP_APPEX_ENTITLEMENTS}" && -f "${TMP_APPEX_ENTITLEMENTS}" ]]; then
    rm -f "${TMP_APPEX_ENTITLEMENTS}"
  fi
  if [[ -n "${TMP_RUNNER_ENTITLEMENTS}" && -f "${TMP_RUNNER_ENTITLEMENTS}" ]]; then
    rm -f "${TMP_RUNNER_ENTITLEMENTS}"
  fi
}
trap cleanup EXIT

usage() {
  sed -n '4,29p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

validate_team_id() {
  local tid="$1"
  if [[ ! "${tid}" =~ ^[A-Z0-9]{10}$ ]]; then
    echo "Invalid --team-id '${tid}': expected 10 uppercase alphanumeric characters (Apple Team ID)." >&2
    exit 1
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
    --targets)
      TARGETS_RAW="${2:?--targets requires one or more Rust target triples}"
      shift 2
      ;;
    --team-id)
      TEAM_ID="${2:?--team-id requires an Apple Team ID}"
      shift 2
      ;;
    --expand-entitlements)
      EXPAND_OUT_PATH="${2:?--expand-entitlements requires an output path}"
      shift 2
      ;;
    --entitlements)
      EXPAND_SRC_PLIST="${2:?--entitlements requires a source plist path}"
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

if [[ "${PROFILE}" != "release" && "${PROFILE}" != "debug" ]]; then
  echo "Invalid --profile '${PROFILE}': expected 'release' or 'debug'." >&2
  exit 1
fi

if [[ -n "${TEAM_ID}" ]]; then
  validate_team_id "${TEAM_ID}"
fi

read -r -a TARGETS <<< "${TARGETS_RAW}"
if [[ "${#TARGETS[@]}" -eq 0 ]]; then
  echo "--targets / FW_IOS_TARGETS must list at least one Rust target triple." >&2
  exit 1
fi

if [[ -n "${EXPAND_OUT_PATH}" ]]; then
  if [[ -z "${TEAM_ID}" ]]; then
    echo "--expand-entitlements requires --team-id <ID> (or TEAM_ID env var)." >&2
    exit 1
  fi
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "==> [dry-run] Would expand ${EXPAND_SRC_PLIST} -> ${EXPAND_OUT_PATH} with Team ID ${TEAM_ID}"
    exit 0
  fi
  if [[ -d "${EXPAND_OUT_PATH}" ]]; then
    expand_entitlements "${RUNNER_ENTITLEMENTS}" "${EXPAND_OUT_PATH}/Runner.entitlements" "${TEAM_ID}"
    expand_entitlements "${APPEX_ENTITLEMENTS}" "${EXPAND_OUT_PATH}/AutoFillExtension.entitlements" "${TEAM_ID}"
    echo "==> Expanded Runner.entitlements and AutoFillExtension.entitlements into ${EXPAND_OUT_PATH}"
  else
    mkdir -p "$(dirname "${EXPAND_OUT_PATH}")"
    expand_entitlements "${EXPAND_SRC_PLIST}" "${EXPAND_OUT_PATH}" "${TEAM_ID}"
    echo "==> Expanded entitlements written to ${EXPAND_OUT_PATH}"
  fi
  exit 0
fi

CARGO_FLAGS=(--manifest-path "${MANIFEST_PATH}" -p fw-ffi -p fw-frb)
PROFILE_DIR="debug"
if [[ "${PROFILE}" == "release" ]]; then
  CARGO_FLAGS+=(--release)
  PROFILE_DIR="release"
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "==> [dry-run] iOS build plan (profile=${PROFILE}, out_dir=${OUT_DIR})"
  for target in "${TARGETS[@]}"; do
    echo "    cargo build ${CARGO_FLAGS[*]} --target ${target}"
    echo "    copy ${CARGO_TARGET_ROOT}/${target}/${PROFILE_DIR}/libfw_ffi.a -> ${OUT_DIR}/${target}/libfw_ffi.a"
    echo "    copy ${CARGO_TARGET_ROOT}/${target}/${PROFILE_DIR}/libfw_frb.a -> ${OUT_DIR}/${target}/libfw_frb.a"
  done
  echo "    copy ${HEADER_SRC} -> ${OUT_DIR}/include/freshwarden_ffi.h"
  if [[ "${#TARGETS[@]}" -gt 1 ]]; then
    echo "    xcodebuild -create-xcframework (libfw_ffi.a -> ${OUT_DIR}/FreshWardenFfi.xcframework)"
    echo "    xcodebuild -create-xcframework (libfw_frb.a -> ${OUT_DIR}/FreshWardenFrb.xcframework)"
  fi
  if [[ -n "${TEAM_ID}" ]]; then
    echo "    expand \$(TeamIdentifierPrefix) / \$(AppIdentifierPrefix) -> ${TEAM_ID}."
  fi
  if [[ -n "${XCODE_WORKSPACE}" || -n "${XCODE_SCHEME}" ]]; then
    echo "    xcodebuild -workspace ${XCODE_WORKSPACE} -scheme ${XCODE_SCHEME} CODE_SIGNING_ALLOWED=NO build"
  fi
  if [[ -n "${APP_BUNDLE}" || -n "${APPEX_BUNDLE}" ]]; then
    echo "    embed ${APPEX_BUNDLE} -> ${APP_BUNDLE}/PlugIns/$(basename "${APPEX_BUNDLE}")"
  fi
  if [[ -n "${CODESIGN_IDENTITY}" ]]; then
    echo "    codesign --force --sign ${CODESIGN_IDENTITY} (Runner + AutoFillExtension)"
  fi
  exit 0
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "build-ios.sh must run on macOS (Darwin) unless --dry-run or --expand-entitlements is passed." >&2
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

mkdir -p "${OUT_DIR}/include"
cp "${HEADER_SRC}" "${OUT_DIR}/include/freshwarden_ffi.h"

FFI_XCFRAMEWORK_ARGS=()
FRB_XCFRAMEWORK_ARGS=()

for target in "${TARGETS[@]}"; do
  echo "==> Building fw-ffi and fw-frb (${PROFILE}) for ${target}"
  cargo build "${CARGO_FLAGS[@]}" --target "${target}"

  ffi_src="${CARGO_TARGET_ROOT}/${target}/${PROFILE_DIR}/libfw_ffi.a"
  frb_src="${CARGO_TARGET_ROOT}/${target}/${PROFILE_DIR}/libfw_frb.a"
  if [[ ! -f "${ffi_src}" ]]; then
    echo "Expected static library missing: ${ffi_src}" >&2
    exit 1
  fi
  if [[ ! -f "${frb_src}" ]]; then
    echo "Expected static library missing: ${frb_src}" >&2
    exit 1
  fi

  mkdir -p "${OUT_DIR}/${target}"
  cp "${ffi_src}" "${OUT_DIR}/${target}/libfw_ffi.a"
  cp "${frb_src}" "${OUT_DIR}/${target}/libfw_frb.a"

  FFI_XCFRAMEWORK_ARGS+=(-library "${OUT_DIR}/${target}/libfw_ffi.a" -headers "${OUT_DIR}/include")
  FRB_XCFRAMEWORK_ARGS+=(-library "${OUT_DIR}/${target}/libfw_frb.a")
done

if [[ "${#TARGETS[@]}" -gt 1 ]] && command -v xcodebuild >/dev/null 2>&1; then
  rm -rf "${OUT_DIR}/FreshWardenFfi.xcframework" "${OUT_DIR}/FreshWardenFrb.xcframework"
  echo "==> Creating FreshWardenFfi.xcframework"
  xcodebuild -create-xcframework "${FFI_XCFRAMEWORK_ARGS[@]}" -output "${OUT_DIR}/FreshWardenFfi.xcframework"
  echo "==> Creating FreshWardenFrb.xcframework"
  xcodebuild -create-xcframework "${FRB_XCFRAMEWORK_ARGS[@]}" -output "${OUT_DIR}/FreshWardenFrb.xcframework"
fi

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

  PLUGINS_DIR="${APP_BUNDLE}/PlugIns"
  DEST_APPEX="${PLUGINS_DIR}/$(basename "${APPEX_BUNDLE}")"
  mkdir -p "${PLUGINS_DIR}"
  rm -rf "${DEST_APPEX}"
  cp -R "${APPEX_BUNDLE}" "${DEST_APPEX}"
  echo "==> Embedded ${DEST_APPEX}"

  if [[ -n "${CODESIGN_IDENTITY}" ]]; then
    SIGN_ARGS=(--force --sign "${CODESIGN_IDENTITY}")
    APPEX_ENTITLEMENTS_TO_SIGN="${APPEX_ENTITLEMENTS}"
    RUNNER_ENTITLEMENTS_TO_SIGN="${RUNNER_ENTITLEMENTS}"

    if [[ "${CODESIGN_IDENTITY}" == "-" ]]; then
      echo "WARNING: Ad-hoc signing cannot satisfy restricted entitlements (autofill-credential-provider, App Groups, Keychain Access Groups) on physical iOS devices." >&2
      if [[ -n "${TEAM_ID}" ]]; then
        TMP_APPEX_ENTITLEMENTS="$(mktemp "${TMPDIR:-/tmp}/fw-ios-appex-entitlements.XXXXXX")"
        TMP_RUNNER_ENTITLEMENTS="$(mktemp "${TMPDIR:-/tmp}/fw-ios-runner-entitlements.XXXXXX")"
        expand_entitlements "${APPEX_ENTITLEMENTS}" "${TMP_APPEX_ENTITLEMENTS}" "${TEAM_ID}"
        expand_entitlements "${RUNNER_ENTITLEMENTS}" "${TMP_RUNNER_ENTITLEMENTS}" "${TEAM_ID}"
        APPEX_ENTITLEMENTS_TO_SIGN="${TMP_APPEX_ENTITLEMENTS}"
        RUNNER_ENTITLEMENTS_TO_SIGN="${TMP_RUNNER_ENTITLEMENTS}"
      else
        echo "WARNING: --team-id not set; \$(AppIdentifierPrefix) remains unexpanded in entitlements." >&2
      fi
    else
      if [[ -z "${TEAM_ID}" ]]; then
        echo "Non-ad-hoc codesign requires --team-id <ID> (or TEAM_ID env var) because codesign does not expand \$(TeamIdentifierPrefix)/\$(AppIdentifierPrefix)." >&2
        exit 1
      fi
      TMP_APPEX_ENTITLEMENTS="$(mktemp "${TMPDIR:-/tmp}/fw-ios-appex-entitlements.XXXXXX")"
      TMP_RUNNER_ENTITLEMENTS="$(mktemp "${TMPDIR:-/tmp}/fw-ios-runner-entitlements.XXXXXX")"
      expand_entitlements "${APPEX_ENTITLEMENTS}" "${TMP_APPEX_ENTITLEMENTS}" "${TEAM_ID}"
      expand_entitlements "${RUNNER_ENTITLEMENTS}" "${TMP_RUNNER_ENTITLEMENTS}" "${TEAM_ID}"
      APPEX_ENTITLEMENTS_TO_SIGN="${TMP_APPEX_ENTITLEMENTS}"
      RUNNER_ENTITLEMENTS_TO_SIGN="${TMP_RUNNER_ENTITLEMENTS}"
    fi

    echo "==> Signing iOS extension bundle with identity '${CODESIGN_IDENTITY}'"
    codesign "${SIGN_ARGS[@]}" \
      --entitlements "${APPEX_ENTITLEMENTS_TO_SIGN}" \
      "${DEST_APPEX}"

    echo "==> Re-signing iOS host app bundle with identity '${CODESIGN_IDENTITY}'"
    codesign "${SIGN_ARGS[@]}" \
      --entitlements "${RUNNER_ENTITLEMENTS_TO_SIGN}" \
      "${APP_BUNDLE}"
  else
    echo "==> Skipping codesign (pass --codesign-identity <ID> or --ad-hoc to sign)."
  fi
fi

echo "==> Done: ${OUT_DIR}"
