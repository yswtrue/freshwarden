{ pkgs, ... }:

{
  # Linux desktop native toolchain and system libraries for Flutter + Rust (FRB v2).
  # Cross-platform CLI tools (flutter, rust, cargo-deny, flutter_rust_bridge_codegen)
  # are managed by mise.toml.
  packages = with pkgs; [
    clang
    cmake
    ninja
    pkg-config
    llvmPackages.libclang

    # GTK3 & desktop UI stack required by Flutter Linux desktop builds
    gtk3
    glib
    gdk-pixbuf
    cairo
    pango
    atk
    harfbuzz

    # System tray, Secret Service keyring, and X11 Auto-Type support
    libayatana-appindicator
    libsecret
    xdotool
    xorg.libX11
    xorg.libXi
    xorg.libXtst
    xorg.libXext
  ];

  env = {
    CC = "clang";
    CXX = "clang++";
    LIBCLANG_PATH = "${pkgs.llvmPackages.libclang.lib}/lib";
  };

  enterShell = ''
    echo "FreshWarden Linux desktop devenv ready (clang, cmake, ninja, gtk3, appindicator, libsecret)."
  '';
}
