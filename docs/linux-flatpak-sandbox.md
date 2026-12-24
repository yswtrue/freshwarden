# Linux Flatpak Sandbox & Manual Overrides

FreshWarden's primary full-feature Linux packages are the native **`.deb`** and **AppImage** builds. Per architecture decision (§8 / §9.2 #6), the Flatpak manifest (`packaging/linux/flatpak/com.freshwarden.FreshWarden.yml`, app ID `com.freshwarden.FreshWarden`) is provided as a **best-effort standalone GUI** package.

By default, the Flatpak manifest requests **minimal sandbox permissions** (IPC, network, X11 fallback, Wayland, DRI, Secret Service, tray StatusNotifierWatcher, and Desktop Portal) and intentionally omits blanket `--filesystem=host` or `--filesystem=home`. Automated cross-sandbox bridging is deferred to a future release.

If you need browser Native Messaging or SSH Agent integration inside Flatpak, apply only the targeted overrides below.

## 1. Browser Native Messaging Host Setup

A browser running **outside** Flatpak cannot directly launch executables isolated inside the Flatpak sandbox, and a sandboxed `fw` cannot write host browser manifest directories without explicit access.

Grant targeted access to your host runtime directory and browser Native Messaging host directories:

```bash
# Share fw-agent's runtime socket directory ($XDG_RUNTIME_DIR/freshwarden)
flatpak override --user --filesystem=xdg-run/freshwarden:rw com.freshwarden.FreshWarden

# Expose Native Messaging manifest directories for the browsers you use
flatpak override --user --filesystem=xdg-config/google-chrome/NativeMessagingHosts:rw com.freshwarden.FreshWarden
flatpak override --user --filesystem=xdg-config/chromium/NativeMessagingHosts:rw com.freshwarden.FreshWarden
flatpak override --user --filesystem=xdg-config/microsoft-edge/NativeMessagingHosts:rw com.freshwarden.FreshWarden
flatpak override --user --filesystem=xdg-config/BraveSoftware/Brave-Browser/NativeMessagingHosts:rw com.freshwarden.FreshWarden
flatpak override --user --filesystem=~/.mozilla/native-messaging-hosts:rw com.freshwarden.FreshWarden
```

Notes:
- When registering a host manifest for a **host-installed** browser, point the manifest wrapper script to `flatpak run --command=fw com.freshwarden.FreshWarden native-messaging` (or install the native `.deb` package, which avoids sandbox mismatches entirely).
- If the browser itself is **also** installed as a Flatpak, both sandboxes must share `xdg-run/freshwarden` and use matching Native Messaging portals/overrides; the `.deb` package is strongly recommended instead.

## 2. SSH Agent Socket (`SSH_AUTH_SOCK`)

`fw-agent` exposes its built-in SSH Agent Unix socket at `$XDG_RUNTIME_DIR/freshwarden/ssh-agent.sock` (mode `0600` inside a `0700` directory).

Allow the Flatpak to share that runtime directory with host shells:

```bash
flatpak override --user --filesystem=xdg-run/freshwarden:rw com.freshwarden.FreshWarden
```

Verify the socket path and export it in your host shell:

```bash
flatpak run --command=fw com.freshwarden.FreshWarden ssh-agent status
eval "$(flatpak run --command=fw com.freshwarden.FreshWarden ssh-agent env)"
```

If you prefer managing `fw-agent` outside the sandbox, leave the Flatpak GUI pointing at the same shared `xdg-run/freshwarden` directory (`fw-agent.service` from the native `.deb` package binds to `$XDG_RUNTIME_DIR/freshwarden/agent.sock`).

## 3. Wayland Auto-Type, Global Hotkeys & Clipboard Caveats

- **Auto-Type on Wayland**: Native X11 synthetic typing (`xdotool` / XTest) does not work across pure Wayland windows for security isolation reasons. Outside X11/XWayland, Auto-Type requires compositor support (e.g. `ydotool` daemon with host input-device permissions, which the Flatpak intentionally does **not** grant) or falls back to copy-to-clipboard with an in-app notice.
- **Global Hotkeys (Quick Access)**: Under Wayland, FreshWarden prefers the `org.freedesktop.portal.GlobalShortcuts` portal. If your compositor lacks GlobalShortcuts Portal support, bind a desktop environment shortcut to focus the app (`flatpak run com.freshwarden.FreshWarden`, or `freshwarden_app` on native `.deb`/AppImage installs) and invoke Quick Access from the window or tray menu.
- **Sensitive Clipboard Auto-Clear**: Some Wayland compositors restrict background clipboard ownership when the main window is hidden. Keep the tray icon active or verify auto-clear behavior under your compositor.

## 4. Reviewing and Resetting Overrides

Inspect current overrides:

```bash
flatpak override --user --show com.freshwarden.FreshWarden
```

Remove all manual overrides and return to the default standalone GUI sandbox:

```bash
flatpak override --user --reset com.freshwarden.FreshWarden
```
