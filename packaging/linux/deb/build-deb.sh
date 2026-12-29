#!/usr/bin/env bash
set -euo pipefail

# Builds a Debian/Ubuntu `.deb` package bundling:
#   - freshwarden (Flutter Linux release bundle + libfw_frb.so)
#   - fw-agent (background vault & SSH Agent daemon)
#   - fw (CLI + Native Messaging host bridge)
#   - desktop entry, 32x32 icon
#   - browser/dist/{chrome,firefox} (when present)
#
# Usage:
#   packaging/linux/deb/build-deb.sh [--version VER] [--arch amd64|arm64]
#                                    [--flutter-bundle DIR] [--bin-dir DIR]
#                                    [--browser-dist DIR] [--out-dir DIR]
#                                    [--stage-only] [--help]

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

detect_deb_arch() {
  if command -v dpkg >/dev/null 2>&1; then
    dpkg --print-architecture
    return
  fi
  case "$(uname -m)" in
    x86_64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      echo "Unsupported architecture '$(uname -m)'; pass --arch explicitly." >&2
      exit 1
      ;;
  esac
}

usage() {
  sed -n '4,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

VERSION=""
ARCH=""
FLUTTER_BUNDLE=""
BIN_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}/release"
BROWSER_DIST="${REPO_ROOT}/browser/dist"
OUT_DIR="${REPO_ROOT}/dist/linux"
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
if [[ -z "${ARCH}" ]]; then
  ARCH="$(detect_deb_arch)"
fi
if [[ -z "${FLUTTER_BUNDLE}" ]]; then
  if [[ "${ARCH}" == "arm64" ]]; then
    FLUTTER_BUNDLE="${REPO_ROOT}/app/build/linux/arm64/release/bundle"
  else
    FLUTTER_BUNDLE="${REPO_ROOT}/app/build/linux/x64/release/bundle"
  fi
fi

ICON_SRC="${REPO_ROOT}/app/assets/icons/tray_icon.png"
ICON_256_SRC="${REPO_ROOT}/app/assets/icons/app_icon_256.png"
DESKTOP_SRC="${SCRIPT_DIR}/freshwarden.desktop"
POLKIT_POLICY_SRC="${REPO_ROOT}/packaging/linux/com.freshwarden.unlock.policy"

for req in \
  "${FLUTTER_BUNDLE}/freshwarden" \
  "${FLUTTER_BUNDLE}/lib/libfw_frb.so" \
  "${BIN_DIR}/fw-agent" \
  "${BIN_DIR}/fw" \
  "${ICON_SRC}" \
  "${DESKTOP_SRC}"; do
  if [[ ! -f "${req}" ]]; then
    echo "Required build input missing: ${req}" >&2
    exit 1
  fi
done

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

STAGE="${WORK_DIR}/freshwarden_${VERSION}_${ARCH}"
APP_DEST="${STAGE}/usr/lib/freshwarden"

mkdir -p \
  "${STAGE}/DEBIAN" \
  "${APP_DEST}" \
  "${STAGE}/usr/bin" \
  "${STAGE}/usr/share/applications" \
  "${STAGE}/usr/share/polkit-1/actions" \
  "${STAGE}/usr/share/icons/hicolor/32x32/apps" \
  "${STAGE}/usr/share/icons/hicolor/256x256/apps" \
  "${STAGE}/usr/share/doc/freshwarden"

cp -a "${FLUTTER_BUNDLE}/." "${APP_DEST}/"
install -m 0755 "${BIN_DIR}/fw-agent" "${APP_DEST}/fw-agent"
install -m 0755 "${BIN_DIR}/fw" "${APP_DEST}/fw"
chmod 0755 "${APP_DEST}/freshwarden"

# Keep freshwarden, fw-agent, and fw co-located under /usr/lib/freshwarden
# so current_exe()-based sibling lookup works reliably, while exposing PATH symlinks.
ln -sf "../lib/freshwarden/freshwarden" "${STAGE}/usr/bin/freshwarden"
ln -sf "../lib/freshwarden/fw-agent" "${STAGE}/usr/bin/fw-agent"
ln -sf "../lib/freshwarden/fw" "${STAGE}/usr/bin/fw"

install -m 0644 "${DESKTOP_SRC}" "${STAGE}/usr/share/applications/com.freshwarden.FreshWarden.desktop"
if [[ -f "${POLKIT_POLICY_SRC}" ]]; then
  install -m 0644 "${POLKIT_POLICY_SRC}" "${STAGE}/usr/share/polkit-1/actions/com.freshwarden.unlock.policy"
fi
install -m 0644 "${ICON_SRC}" "${STAGE}/usr/share/icons/hicolor/32x32/apps/freshwarden.png"
install -m 0644 "${ICON_SRC}" "${STAGE}/usr/share/icons/hicolor/32x32/apps/com.freshwarden.FreshWarden.png"
if [[ -f "${ICON_256_SRC}" ]]; then
  install -m 0644 "${ICON_256_SRC}" "${STAGE}/usr/share/icons/hicolor/256x256/apps/freshwarden.png"
  install -m 0644 "${ICON_256_SRC}" "${STAGE}/usr/share/icons/hicolor/256x256/apps/com.freshwarden.FreshWarden.png"
fi

if [[ -d "${BROWSER_DIST}/chrome" || -d "${BROWSER_DIST}/firefox" ]]; then
  mkdir -p "${STAGE}/usr/share/freshwarden/browser"
  if [[ -d "${BROWSER_DIST}/chrome" ]]; then
    cp -a "${BROWSER_DIST}/chrome" "${STAGE}/usr/share/freshwarden/browser/chrome"
  fi
  if [[ -d "${BROWSER_DIST}/firefox" ]]; then
    cp -a "${BROWSER_DIST}/firefox" "${STAGE}/usr/share/freshwarden/browser/firefox"
  fi
fi

cat > "${STAGE}/usr/share/doc/freshwarden/POST_INSTALL.txt" <<'EOF'
FreshWarden Post-Install Steps
==============================

1. Browser Native Messaging host manifest registration:
   Load the unpacked MV3 bundle from /usr/share/freshwarden/browser/{chrome,firefox}
   (or install from the browser store), then register the Native Messaging host:
     fw native-messaging install-manifest --browser chrome --extension-id <CHROME_EXTENSION_ID>
     fw native-messaging install-manifest --browser firefox --extension-id freshwarden@yswtrue.github.io
     # Or register all supported browsers at once:
     fw native-messaging install-manifest --browser all --extension-id <CHROME_EXTENSION_ID> --firefox-extension-id freshwarden@yswtrue.github.io

2. Built-in SSH Agent:
     eval "$(fw ssh-agent env)"
EOF

INSTALLED_SIZE_KB="$(du -sk "${STAGE}/usr" | awk '{print $1}')"
DEB_VERSION="${VERSION//-/\~}"

cat > "${STAGE}/DEBIAN/control" <<EOF
Package: freshwarden
Version: ${DEB_VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE_KB}
Depends: libc6, libgtk-3-0, libglib2.0-0, libsecret-1-0, libayatana-appindicator3-1, libkeybinder-3.0-0, wl-clipboard | xclip, xdotool
Recommends: wl-clipboard, xclip, grim, slurp, maim
Suggests: ydotool, fprintd
Maintainer: FreshWarden Maintainers <maintainers@freshwarden.local>
Description: Bitwarden-compatible cross-platform password manager
 Includes the FreshWarden Flutter desktop application, fw-agent background
 daemon (with built-in SSH Agent), and fw CLI with Native Messaging bridge.
EOF

cat > "${STAGE}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi

cat <<'MSG'
FreshWarden installed.
  * Browser Native Messaging:
      fw native-messaging install-manifest --browser chrome --extension-id <CHROME_EXT_ID>
      fw native-messaging install-manifest --browser firefox --extension-id freshwarden@yswtrue.github.io
  * Built-in SSH Agent:
      eval "$(fw ssh-agent env)"
MSG
EOF
chmod 0755 "${STAGE}/DEBIAN/postinst"

cat > "${STAGE}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
# No background service is managed by the .deb package.
exit 0
EOF
chmod 0755 "${STAGE}/DEBIAN/prerm"

if [[ "${STAGE_ONLY}" -eq 1 ]]; then
  echo "==> Stage-only verification passed for FreshWarden ${VERSION} (${ARCH})."
  exit 0
fi

if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "dpkg-deb not found. Install dpkg or re-run with --stage-only." >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
DEB_PATH="${OUT_DIR}/freshwarden_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "${STAGE}" "${DEB_PATH}"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "${OUT_DIR}" && sha256sum "$(basename "${DEB_PATH}")" > "$(basename "${DEB_PATH}").sha256")
elif command -v shasum >/dev/null 2>&1; then
  (cd "${OUT_DIR}" && shasum -a 256 "$(basename "${DEB_PATH}")" > "$(basename "${DEB_PATH}").sha256")
else
  echo "WARNING: neither sha256sum nor shasum found; skipping .sha256 checksum." >&2
fi

echo "==> Built Debian package: ${DEB_PATH}"
