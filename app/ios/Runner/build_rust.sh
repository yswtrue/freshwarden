#!/usr/bin/env bash
set -euo pipefail

# Builds matching Debug/Release Rust static library (`libfw_frb.a`) for the
# FreshWarden iOS host app (`EmbeddedCoreClient`) during Xcode builds.
#
# Device (`aarch64-apple-ios`) and Apple Silicon simulator (`aarch64-apple-ios-sim`)
# share the arm64 architecture and are never lipo-merged together; multiple simulator
# architectures (arm64 + x86_64) are merged safely.

export PATH="${HOME}/.cargo/bin:${HOME}/.local/share/mise/shims:/opt/homebrew/bin:/usr/local/bin:${PATH}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
MANIFEST_PATH="${REPO_ROOT}/Cargo.toml"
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

PLATFORM="${PLATFORM_NAME:-iphoneos}"
read -r -a REQUESTED_ARCHS <<< "${ARCHS:-arm64}"

map_ios_triple() {
  local platform="$1"
  local arch="$2"
  case "${platform}:${arch}" in
    iphoneos:arm64|iphoneos:aarch64)
      printf 'aarch64-apple-ios'
      ;;
    iphonesimulator:arm64|iphonesimulator:aarch64)
      printf 'aarch64-apple-ios-sim'
      ;;
    iphonesimulator:x86_64)
      printf 'x86_64-apple-ios'
      ;;
    *)
      echo "Unsupported iOS platform/arch combination: ${platform}/${arch}" >&2
      exit 1
      ;;
  esac
}

DEST_LIB="${BUILT_PRODUCTS_DIR}/libfw_frb.a"
mkdir -p "${BUILT_PRODUCTS_DIR}"

SKIP_CARGO="${FW_SKIP_CARGO_BUILD:-0}"
BUILT_LIBS=()

for arch in "${REQUESTED_ARCHS[@]}"; do
  TRIPLE="$(map_ios_triple "${PLATFORM}" "${arch}")"
  if [[ "${SKIP_CARGO}" == "1" ]]; then
    echo "==> Reusing prebuilt fw-frb (${PROFILE_DIR}) for ${TRIPLE} (FW_SKIP_CARGO_BUILD=1)"
  else
    echo "==> Building fw-frb (${PROFILE_DIR}) for ${TRIPLE}"
    cargo build \
      --manifest-path "${MANIFEST_PATH}" \
      --target "${TRIPLE}" \
      -p fw-frb \
      ${CARGO_PROFILE_FLAGS[@]+"${CARGO_PROFILE_FLAGS[@]}"}
  fi
  SRC_LIB="${CARGO_TARGET_ROOT}/${TRIPLE}/${PROFILE_DIR}/libfw_frb.a"
  if [[ ! -f "${SRC_LIB}" ]]; then
    echo "Expected iOS static library missing: ${SRC_LIB}" >&2
    exit 1
  fi
  BUILT_LIBS+=("${SRC_LIB}")
done

if [[ "${#BUILT_LIBS[@]}" -eq 1 ]]; then
  cp "${BUILT_LIBS[0]}" "${DEST_LIB}"
else
  echo "==> Creating simulator universal static library via lipo: ${DEST_LIB}"
  lipo -create "${BUILT_LIBS[@]}" -output "${DEST_LIB}"
fi

echo "==> Staged iOS Rust static library: ${DEST_LIB}"
