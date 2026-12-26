{ pkgs, ... }:

{
  # Linux desktop native toolchain and system libraries for Flutter + Rust (FRB v2).
  # Cross-platform CLI tools (flutter, ast-grep, cargo-deny, flutter_rust_bridge_codegen)
  # are managed by mise.toml; the Rust toolchain is pinned by rust-toolchain.toml.
  packages = with pkgs; [
    clang
    cmake
    ninja
    pkg-config
    libsysprof-capture
    pcre2
    llvmPackages.libclang

    # GTK3 & desktop UI stack required by Flutter Linux desktop builds
    gtk3
    glib
    gdk-pixbuf
    cairo
    pango
    atk
    harfbuzz
    libepoxy
    fontconfig
    wayland

    # System tray, global hotkey, Secret Service keyring, clipboard, and X11 Auto-Type support
    libayatana-appindicator
    keybinder3
    libsecret
    wl-clipboard
    xclip
    xdotool
    xorg.libX11
    xorg.libXi
    xorg.libXtst
    xorg.libXext
  ];

  env = {
    CC = "${pkgs.clang}/bin/clang";
    CXX = "${pkgs.clang}/bin/clang++";
    LIBCLANG_PATH = "${pkgs.llvmPackages.libclang.lib}/lib";
  };

  enterShell = ''
    # Flutter's Dart hooks_runner strips PKG_CONFIG_PATH when running native build hooks
    # (e.g. cnativeapi). Provide a thin pkg-config shim on PATH that preserves devenv's
    # PKG_CONFIG_PATH whenever a build sandbox strips it.
    _fw_shim_dir="$DEVENV_STATE/fw-shims"
    mkdir -p "$_fw_shim_dir"
    _real_pkg_config="${pkgs.pkg-config}/bin/pkg-config"
    printf '#!%s\nexport PKG_CONFIG_PATH="''${PKG_CONFIG_PATH:-%s}"\nexec "%s" "$@"\n' \
      "${pkgs.bash}/bin/bash" "$PKG_CONFIG_PATH" "$_real_pkg_config" > "$_fw_shim_dir/pkg-config"
    chmod +x "$_fw_shim_dir/pkg-config"
    # Ensure our pkg-config shim and Nix clang wrapper precede unwrapped tools on PATH.
    export PATH="$_fw_shim_dir:${pkgs.clang}/bin:$PATH"
    # Expose transitive GTK/Flutter shared libraries for ld.bfd -rpath-link resolution and runtime execution.
    export LD_LIBRARY_PATH="${pkgs.lib.makeLibraryPath (with pkgs; [
      gtk3
      glib
      gdk-pixbuf
      cairo
      pango
      atk
      harfbuzz
      libepoxy
      fontconfig
      freetype
      wayland
      libayatana-appindicator
      keybinder3
      libsecret
      xorg.libX11
      xorg.libXi
      xorg.libXtst
      xorg.libXext
    ])}''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    echo "FreshWarden Linux desktop devenv ready (clang, cmake, ninja, gtk3, appindicator, keybinder3, libsecret)."
  '';
}
