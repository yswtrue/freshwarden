#!/usr/bin/env bash
set -euo pipefail

# Builds a Linux AppImage bundling:
#   - freshwarden (Flutter Linux release bundle + libfw_frb.so)
#   - fw-agent (background vault & SSH Agent daemon)
#   - fw (CLI + Native Messaging host bridge)
#   - desktop entry, icon, browser/dist/{chrome,firefox}
#
# Usage:
#   packaging/linux/appimage/build-appimage.sh [--version VER] [--arch x86_64|aarch64]
#                                              [--flutter-bundle DIR] [--bin-dir DIR]
#                                              [--browser-dist DIR] [--out-dir DIR]
#                                              [--appimagetool PATH] [--stage-only]
#                                              [--help]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"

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
  sed -n '4,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

VERSION=""
ARCH="$(uname -m)"
FLUTTER_BUNDLE=""
BIN_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}/release"
BROWSER_DIST="${REPO_ROOT}/browser/dist"
OUT_DIR="${REPO_ROOT}/dist/linux"
APPIMAGETOOL="${APPIMAGETOOL:-}"
STAGE_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      VERSION="${2:?--version requires a value}"
      shift 2
      ;;
    --arch)
      ARCH="${2:?--arch requires a value}"
      shift 2
      ;;
    --flutter-bundle)
      FLUTTER_BUNDLE="${2:?--flutter-bundle requires a directory path}"
      shift 2
      ;;
    --bin-dir)
      BIN_DIR="${2:?--bin-dir requires a directory path}"
      shift 2
      ;;
    --browser-dist)
      BROWSER_DIST="${2:?--browser-dist requires a directory path}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:?--out-dir requires a directory path}"
      shift 2
      ;;
    --appimagetool)
      APPIMAGETOOL="${2:?--appimagetool requires a path}"
      shift 2
      ;;
    --stage-only)
      STAGE_ONLY=1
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
if [[ -z "${FLUTTER_BUNDLE}" ]]; then
  if [[ "${ARCH}" == "aarch64" || "${ARCH}" == "arm64" ]]; then
    FLUTTER_BUNDLE="${REPO_ROOT}/app/build/linux/arm64/release/bundle"
  else
    FLUTTER_BUNDLE="${REPO_ROOT}/app/build/linux/x64/release/bundle"
  fi
fi
if [[ "${ARCH}" == "arm64" ]]; then
  ARCH="aarch64"
fi

DESKTOP_SRC="${REPO_ROOT}/packaging/linux/deb/freshwarden.desktop"
ICON_SRC="${REPO_ROOT}/app/assets/icons/tray_icon.png"
ICON_256_SRC="${REPO_ROOT}/app/assets/icons/app_icon_256.png"

for req in \
  "${FLUTTER_BUNDLE}/freshwarden" \
  "${FLUTTER_BUNDLE}/lib/libfw_frb.so" \
  "${BIN_DIR}/fw-agent" \
  "${BIN_DIR}/fw" \
  "${DESKTOP_SRC}" \
  "${ICON_SRC}"; do
  if [[ ! -f "${req}" ]]; then
    echo "Required build input missing: ${req}" >&2
    exit 1
  fi
done

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

APPDIR="${WORK_DIR}/FreshWarden.AppDir"
APP_DEST="${APPDIR}/usr/lib/freshwarden"

mkdir -p \
  "${APP_DEST}" \
  "${APPDIR}/usr/bin" \
  "${APPDIR}/usr/share/applications" \
  "${APPDIR}/usr/share/icons/hicolor/32x32/apps" \
  "${APPDIR}/usr/share/icons/hicolor/256x256/apps" \
  "${APPDIR}/usr/share/freshwarden"

cp -a "${FLUTTER_BUNDLE}/." "${APP_DEST}/"
install -m 0755 "${BIN_DIR}/fw-agent" "${APP_DEST}/fw-agent"
install -m 0755 "${BIN_DIR}/fw" "${APP_DEST}/fw"
chmod 0755 "${APP_DEST}/freshwarden"

ln -sf "../lib/freshwarden/freshwarden" "${APPDIR}/usr/bin/freshwarden"
ln -sf "../lib/freshwarden/fw-agent" "${APPDIR}/usr/bin/fw-agent"
ln -sf "../lib/freshwarden/fw" "${APPDIR}/usr/bin/fw"

install -m 0644 "${DESKTOP_SRC}" "${APPDIR}/usr/share/applications/com.freshwarden.FreshWarden.desktop"
install -m 0644 "${DESKTOP_SRC}" "${APPDIR}/freshwarden.desktop"
install -m 0644 "${ICON_SRC}" "${APPDIR}/usr/share/icons/hicolor/32x32/apps/freshwarden.png"
install -m 0644 "${ICON_SRC}" "${APPDIR}/usr/share/icons/hicolor/32x32/apps/com.freshwarden.FreshWarden.png"
if [[ -f "${ICON_256_SRC}" ]]; then
  install -m 0644 "${ICON_256_SRC}" "${APPDIR}/usr/share/icons/hicolor/256x256/apps/freshwarden.png"
  install -m 0644 "${ICON_256_SRC}" "${APPDIR}/usr/share/icons/hicolor/256x256/apps/com.freshwarden.FreshWarden.png"
  install -m 0644 "${ICON_256_SRC}" "${APPDIR}/freshwarden.png"
  install -m 0644 "${ICON_256_SRC}" "${APPDIR}/com.freshwarden.FreshWarden.png"
else
  install -m 0644 "${ICON_SRC}" "${APPDIR}/freshwarden.png"
  install -m 0644 "${ICON_SRC}" "${APPDIR}/com.freshwarden.FreshWarden.png"
fi
ln -sf "freshwarden.png" "${APPDIR}/.DirIcon"

if [[ -d "${BROWSER_DIST}/chrome" || -d "${BROWSER_DIST}/firefox" ]]; then
  mkdir -p "${APPDIR}/usr/share/freshwarden/browser"
  if [[ -d "${BROWSER_DIST}/chrome" ]]; then
    cp -a "${BROWSER_DIST}/chrome" "${APPDIR}/usr/share/freshwarden/browser/chrome"
  fi
  if [[ -d "${BROWSER_DIST}/firefox" ]]; then
    cp -a "${BROWSER_DIST}/firefox" "${APPDIR}/usr/share/freshwarden/browser/firefox"
  fi
fi

cat > "${APPDIR}/usr/share/freshwarden/POST_INSTALL.txt" <<'EOF'
FreshWarden AppImage Notes
==========================

AppImage mounts under an ephemeral directory at runtime. For persistent browser
Native Messaging host registration, prefer the native `.deb` package, or extract
the AppImage (`--appimage-extract`) into a stable directory before running:
  fw native-messaging install-manifest --browser chrome --extension-id <CHROME_EXTENSION_ID>
  fw native-messaging install-manifest --browser firefox --extension-id freshwarden@yswtrue.github.io

Built-in SSH Agent:
  eval "$(fw ssh-agent env)"
EOF

cat > "${APPDIR}/AppRun" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_ROOT="${HERE}/usr/lib/freshwarden"
export LD_LIBRARY_PATH="${APP_ROOT}/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
export PATH="${APP_ROOT}:${PATH}"

case "${1:-}" in
  fw|fw-agent)
    tool="$1"
    shift
    exec "${APP_ROOT}/${tool}" "$@"
    ;;
  *)
    exec "${APP_ROOT}/freshwarden" "$@"
    ;;
esac
EOF
chmod 0755 "${APPDIR}/AppRun"

if [[ "${STAGE_ONLY}" -eq 1 ]]; then
  echo "==> Stage-only verification passed for FreshWarden AppDir ${VERSION} (${ARCH})."
  exit 0
fi

if [[ -z "${APPIMAGETOOL}" ]]; then
  APPIMAGETOOL="$(command -v appimagetool || true)"
fi
if [[ -z "${APPIMAGETOOL}" || ! -x "${APPIMAGETOOL}" ]]; then
  echo "appimagetool not found. Pass --appimagetool PATH, set APPIMAGETOOL, or use --stage-only." >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
OUT_APPIMAGE="${OUT_DIR}/FreshWarden-${VERSION}-${ARCH}.AppImage"
ARCH="${ARCH}" "${APPIMAGETOOL}" --no-appstream "${APPDIR}" "${OUT_APPIMAGE}"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "${OUT_DIR}" && sha256sum "$(basename "${OUT_APPIMAGE}")" > "$(basename "${OUT_APPIMAGE}").sha256")
elif command -v shasum >/dev/null 2>&1; then
  (cd "${OUT_DIR}" && shasum -a 256 "$(basename "${OUT_APPIMAGE}")" > "$(basename "${OUT_APPIMAGE}").sha256")
else
  echo "WARNING: neither sha256sum nor shasum found; skipping .sha256 checksum." >&2
fi

echo "==> Built AppImage: ${OUT_APPIMAGE}"
