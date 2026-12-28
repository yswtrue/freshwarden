#!/usr/bin/env bash
set -euo pipefail

# Builds FreshWarden Android Rust artifacts (`libfw_frb.so` and `libfw_ffi.a`)
# using `cargo-ndk` and stages them for Gradle + CMake (`libfw_ffi.so`).
#
# Usage:
#   packaging/android/build-android.sh [--abi arm64-v8a|x86_64|all]
#                                      [--release]
#                                      [--dry-run]
#                                      [--help]
#
# Outputs:
#   app/android/app/src/main/jniLibs/<abi>/libfw_frb.so
#   app/android/app/src/main/rust-libs/<abi>/libfw_ffi.a
#
# CMake (app/android/app/CMakeLists.txt) compiles `fw_ffi_jni.c` and links it
# against `libfw_ffi.a` to produce `libfw_ffi.so`.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
MANIFEST_PATH="${REPO_ROOT}/Cargo.toml"
HEADER_SRC="${REPO_ROOT}/core/crates/fw-ffi/include/freshwarden_ffi.h"
ANDROID_DIR="${REPO_ROOT}/app/android"
JNI_LIBS_DIR="${ANDROID_DIR}/app/src/main/jniLibs"
RUST_LIBS_DIR="${ANDROID_DIR}/app/src/main/rust-libs"
CARGO_TARGET_ROOT="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"

ABI_ARG="all"
RELEASE=0
DRY_RUN=0

usage() {
  sed -n '4,18p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

run_cmd() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    printf '[dry-run]'
    for arg in "$@"; do
      printf ' %q' "${arg}"
    done
    printf '\n'
    return 0
  fi
  "$@"
}

abi_to_rust_target() {
  case "$1" in
    arm64-v8a) printf 'aarch64-linux-android' ;;
    x86_64) printf 'x86_64-linux-android' ;;
    *)
      echo "Unsupported Android ABI: $1 (expected arm64-v8a, x86_64, or all)." >&2
      exit 1
      ;;
  esac
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --abi)
      ABI_ARG="${2:?--abi requires arm64-v8a, x86_64, or all}"
      shift 2
      ;;
    --release)
      RELEASE=1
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

case "${ABI_ARG}" in
  arm64-v8a) ABIS=("arm64-v8a") ;;
  x86_64) ABIS=("x86_64") ;;
  all) ABIS=("arm64-v8a" "x86_64") ;;
  *)
    echo "Invalid --abi '${ABI_ARG}': expected arm64-v8a, x86_64, or all." >&2
    exit 1
    ;;
esac

if [[ ! -f "${MANIFEST_PATH}" ]]; then
  echo "Workspace Cargo.toml not found at ${MANIFEST_PATH}" >&2
  exit 1
fi

if [[ ! -f "${HEADER_SRC}" ]]; then
  echo "C ABI header not found at ${HEADER_SRC}" >&2
  exit 1
fi

if [[ ! -f "${ANDROID_DIR}/settings.gradle.kts" ]]; then
  echo "Android host project not found at ${ANDROID_DIR}" >&2
  exit 1
fi

if [[ "${DRY_RUN}" -eq 0 ]]; then
  if ! command -v cargo-ndk >/dev/null 2>&1; then
    echo "cargo-ndk not found. Install with: cargo install cargo-ndk" >&2
    exit 1
  fi
fi

PROFILE_DIR="debug"
PROFILE_FLAGS=()
if [[ "${RELEASE}" -eq 1 ]]; then
  PROFILE_DIR="release"
  PROFILE_FLAGS+=(--release)
fi

FRB_RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }-C link-arg=-Wl,-z,max-page-size=16384"

for abi in "${ABIS[@]}"; do
  rust_target="$(abi_to_rust_target "${abi}")"
  echo "==> Building fw-frb (${PROFILE_DIR}) for ${abi} (${rust_target})"
  run_cmd env "RUSTFLAGS=${FRB_RUSTFLAGS}" cargo ndk --platform 26 -t "${abi}" -o "${JNI_LIBS_DIR}" \
    build --manifest-path "${MANIFEST_PATH}" -p fw-frb ${PROFILE_FLAGS[@]+"${PROFILE_FLAGS[@]}"}

  echo "==> Building fw-ffi staticlib (${PROFILE_DIR}) for ${abi} (${rust_target})"
  run_cmd cargo ndk --platform 26 -t "${abi}" \
    build --manifest-path "${MANIFEST_PATH}" -p fw-ffi ${PROFILE_FLAGS[@]+"${PROFILE_FLAGS[@]}"}

  src_lib="${CARGO_TARGET_ROOT}/${rust_target}/${PROFILE_DIR}/libfw_ffi.a"
  dst_dir="${RUST_LIBS_DIR}/${abi}"
  dst_lib="${dst_dir}/libfw_ffi.a"
  run_cmd mkdir -p "${dst_dir}"
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    run_cmd cp "${src_lib}" "${dst_lib}"
  else
    if [[ ! -f "${src_lib}" ]]; then
      echo "Expected static library missing: ${src_lib}" >&2
      exit 1
    fi
    cp "${src_lib}" "${dst_lib}"
  fi
done

echo "==> Android Rust artifacts staged (${PROFILE_DIR}): ${ABIS[*]}"
echo "    libfw_frb.so -> ${JNI_LIBS_DIR}/<abi>/libfw_frb.so"
echo "    libfw_ffi.a  -> ${RUST_LIBS_DIR}/<abi>/libfw_ffi.a"
echo "    Note: CMake links fw_ffi_jni.c + libfw_ffi.a into libfw_ffi.so during Gradle build."
