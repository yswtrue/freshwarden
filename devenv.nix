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

    # System tray, global hotkey, Secret Service keyring, and X11 Auto-Type support
    libayatana-appindicator
    keybinder3
    libsecret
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
    # Ensure the Nix clang wrapper precedes any unwrapped clang on PATH for CMake/Flutter Linux builds.
    export PATH="${pkgs.clang}/bin:$PATH"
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
