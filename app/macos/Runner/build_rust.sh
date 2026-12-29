#!/usr/bin/env bash
set -euo pipefail

# Builds matching Debug/Release Rust artifacts (`libfw_frb.dylib` and `fw-agent`)
# and embeds them into the macOS app bundle during Xcode builds.

export PATH="${HOME}/.cargo/bin:${HOME}/.local/share/mise/shims:/opt/homebrew/bin:/usr/local/bin:${PATH}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
  if [[ "${CARGO_TARGET_DIR}" = /* ]]; then
    CARGO_TARGET_ROOT="${CARGO_TARGET_DIR}"
  else
    CARGO_TARGET_ROOT="${REPO_ROOT}/${CARGO_TARGET_DIR}"
  fi
else
  CARGO_TARGET_ROOT="${REPO_ROOT}/target"
fi
export CARGO_TARGET_DIR="${CARGO_TARGET_ROOT}"

CONFIG="${CONFIGURATION:-Debug}"
if [[ "${CONFIG}" == "Debug" ]]; then
  PROFILE_DIR="debug"
  CARGO_PROFILE_FLAGS=()
else
  PROFILE_DIR="release"
  CARGO_PROFILE_FLAGS=(--release)
fi

HOST_ARCH="$(uname -m)"
read -r -a REQUESTED_ARCHS <<< "${ARCHS:-${HOST_ARCH}}"

map_arch_to_triple() {
  case "$1" in
    arm64|aarch64) printf 'aarch64-apple-darwin' ;;
    x86_64) printf 'x86_64-apple-darwin' ;;
    *)
      echo "Unsupported macOS architecture: $1" >&2
      exit 1
      ;;
  esac
}

normalize_arch() {
  case "$1" in
    aarch64) printf 'arm64' ;;
    *) printf '%s' "$1" ;;
  esac
}

HOST_NORM="$(normalize_arch "${HOST_ARCH}")"

FRAMEWORKS_DEST="${BUILT_PRODUCTS_DIR}/${FRAMEWORKS_FOLDER_PATH}"
BIN_DEST="${BUILT_PRODUCTS_DIR}/${EXECUTABLE_FOLDER_PATH}"
mkdir -p "${FRAMEWORKS_DEST}" "${BIN_DEST}"

SKIP_CARGO="${FW_SKIP_CARGO_BUILD:-0}"

if [[ "${#REQUESTED_ARCHS[@]}" -eq 1 ]]; then
  REQ_NORM="$(normalize_arch "${REQUESTED_ARCHS[0]}")"
  TRIPLE="$(map_arch_to_triple "${REQ_NORM}")"
  if [[ -n "${FW_CARGO_TARGET:-}" ]]; then
    USE_TRIPLE="${FW_CARGO_TARGET}"
    if [[ "${SKIP_CARGO}" != "1" ]]; then
      cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --target "${USE_TRIPLE}" -p fw-frb -p fw-agent -p fw-cli ${CARGO_PROFILE_FLAGS[@]+"${CARGO_PROFILE_FLAGS[@]}"}
    fi
    FRB_SRC="${CARGO_TARGET_ROOT}/${USE_TRIPLE}/${PROFILE_DIR}/libfw_frb.dylib"
    AGENT_SRC="${CARGO_TARGET_ROOT}/${USE_TRIPLE}/${PROFILE_DIR}/fw-agent"
    CLI_SRC="${CARGO_TARGET_ROOT}/${USE_TRIPLE}/${PROFILE_DIR}/fw"
  elif [[ "${REQ_NORM}" == "${HOST_NORM}" ]]; then
    if [[ "${SKIP_CARGO}" == "1" && -f "${CARGO_TARGET_ROOT}/${TRIPLE}/${PROFILE_DIR}/libfw_frb.dylib" && ! -f "${CARGO_TARGET_ROOT}/${PROFILE_DIR}/libfw_frb.dylib" ]]; then
      FRB_SRC="${CARGO_TARGET_ROOT}/${TRIPLE}/${PROFILE_DIR}/libfw_frb.dylib"
      AGENT_SRC="${CARGO_TARGET_ROOT}/${TRIPLE}/${PROFILE_DIR}/fw-agent"
      CLI_SRC="${CARGO_TARGET_ROOT}/${TRIPLE}/${PROFILE_DIR}/fw"
    else
      if [[ "${SKIP_CARGO}" != "1" ]]; then
        cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" -p fw-frb -p fw-agent -p fw-cli ${CARGO_PROFILE_FLAGS[@]+"${CARGO_PROFILE_FLAGS[@]}"}
      fi
      FRB_SRC="${CARGO_TARGET_ROOT}/${PROFILE_DIR}/libfw_frb.dylib"
      AGENT_SRC="${CARGO_TARGET_ROOT}/${PROFILE_DIR}/fw-agent"
      CLI_SRC="${CARGO_TARGET_ROOT}/${PROFILE_DIR}/fw"
    fi
  else
    if [[ "${SKIP_CARGO}" != "1" ]]; then
      cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --target "${TRIPLE}" -p fw-frb -p fw-agent -p fw-cli ${CARGO_PROFILE_FLAGS[@]+"${CARGO_PROFILE_FLAGS[@]}"}
    fi
    FRB_SRC="${CARGO_TARGET_ROOT}/${TRIPLE}/${PROFILE_DIR}/libfw_frb.dylib"
    AGENT_SRC="${CARGO_TARGET_ROOT}/${TRIPLE}/${PROFILE_DIR}/fw-agent"
    CLI_SRC="${CARGO_TARGET_ROOT}/${TRIPLE}/${PROFILE_DIR}/fw"
  fi
  for required_artifact in "${FRB_SRC}" "${AGENT_SRC}" "${CLI_SRC}"; do
    if [[ ! -f "${required_artifact}" ]]; then
      echo "Expected macOS Rust artifact missing: ${required_artifact}" >&2
      exit 1
    fi
  done
  cp "${FRB_SRC}" "${FRAMEWORKS_DEST}/libfw_frb.dylib"
  cp "${AGENT_SRC}" "${BIN_DEST}/fw-agent"
  cp "${CLI_SRC}" "${BIN_DEST}/fw"
else
  FRB_INPUTS=()
  AGENT_INPUTS=()
  CLI_INPUTS=()
  for arch in "${REQUESTED_ARCHS[@]}"; do
    TRIPLE="$(map_arch_to_triple "${arch}")"
    if [[ "${SKIP_CARGO}" != "1" ]]; then
      cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --target "${TRIPLE}" -p fw-frb -p fw-agent -p fw-cli ${CARGO_PROFILE_FLAGS[@]+"${CARGO_PROFILE_FLAGS[@]}"}
    fi
    FRB_INPUTS+=("${CARGO_TARGET_ROOT}/${TRIPLE}/${PROFILE_DIR}/libfw_frb.dylib")
    AGENT_INPUTS+=("${CARGO_TARGET_ROOT}/${TRIPLE}/${PROFILE_DIR}/fw-agent")
    CLI_INPUTS+=("${CARGO_TARGET_ROOT}/${TRIPLE}/${PROFILE_DIR}/fw")
  done
  for required_artifact in "${FRB_INPUTS[@]}" "${AGENT_INPUTS[@]}" "${CLI_INPUTS[@]}"; do
    if [[ ! -f "${required_artifact}" ]]; then
      echo "Expected macOS Rust artifact missing: ${required_artifact}" >&2
      exit 1
    fi
  done
  lipo -create "${FRB_INPUTS[@]}" -output "${FRAMEWORKS_DEST}/libfw_frb.dylib"
  lipo -create "${AGENT_INPUTS[@]}" -output "${BIN_DEST}/fw-agent"
  lipo -create "${CLI_INPUTS[@]}" -output "${BIN_DEST}/fw"
fi

if command -v install_name_tool >/dev/null 2>&1; then
  install_name_tool -id "@rpath/libfw_frb.dylib" "${FRAMEWORKS_DEST}/libfw_frb.dylib"
fi
chmod +x "${BIN_DEST}/fw-agent" "${BIN_DEST}/fw"

if command -v codesign >/dev/null 2>&1; then
  SIGN_ID="${EXPANDED_CODE_SIGN_IDENTITY:-}"
  if [[ -z "${SIGN_ID}" ]]; then
    SIGN_ID="-"
  fi
  CODESIGN_EXTRA_FLAGS=()
  if [[ "${SIGN_ID}" != "-" ]]; then
    CODESIGN_EXTRA_FLAGS=(--options runtime --timestamp)
  fi
  codesign --force --sign "${SIGN_ID}" ${CODESIGN_EXTRA_FLAGS[@]+"${CODESIGN_EXTRA_FLAGS[@]}"} "${FRAMEWORKS_DEST}/libfw_frb.dylib"
  codesign --force --sign "${SIGN_ID}" ${CODESIGN_EXTRA_FLAGS[@]+"${CODESIGN_EXTRA_FLAGS[@]}"} "${BIN_DEST}/fw-agent"
  codesign --force --sign "${SIGN_ID}" ${CODESIGN_EXTRA_FLAGS[@]+"${CODESIGN_EXTRA_FLAGS[@]}"} "${BIN_DEST}/fw"
fi
