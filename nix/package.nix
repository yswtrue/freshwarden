{
  lib,
  stdenv,
  rustPlatform,
  flutter,
  clang,
  cmake,
  ninja,
  pkg-config,
  bash,
  gtk3,
  glib,
  gdk-pixbuf,
  cairo,
  pango,
  atk,
  harfbuzz,
  libepoxy,
  fontconfig,
  freetype,
  wayland,
  libayatana-appindicator,
  keybinder3,
  libsecret,
  xdotool,
  ydotool,
  wl-clipboard,
  xclip,
  grim,
  slurp,
  maim,
  coreutils,
  libx11,
  libxi,
  libxtst,
  libxext,
  pcre2,
  libsysprof-capture,
  sqlite,
}:

let
  cargoToml = builtins.fromTOML (builtins.readFile ../Cargo.toml);
  version = cargoToml.workspace.package.version;

  fwRust = rustPlatform.buildRustPackage {
    pname = "freshwarden-rust";
    inherit version;

    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../Cargo.toml
        ../Cargo.lock
        ../core
      ];
    };

    cargoLock = {
      lockFile = ../Cargo.lock;
      outputHashes = {
        "bitwarden-crypto-4.0.0" = "sha256-z+0Jg/XIowkzFyed+9ly4Ha7wBa0Szjbh9tyIbfSbnA=";
      };
    };

    cargoBuildFlags = [
      "-p"
      "fw-frb"
      "-p"
      "fw-agent"
      "-p"
      "fw-cli"
    ];

    nativeBuildInputs = [ pkg-config ];
    buildInputs = [ sqlite ];

    doCheck = false;

    installPhase = ''
      runHook preInstall
      mkdir -p "$out/bin" "$out/lib"
      target_dir="target/${stdenv.hostPlatform.rust.cargoShortTarget}/release"
      if [ ! -d "$target_dir" ]; then
        target_dir="target/release"
      fi
      install -m 0755 "$target_dir/fw-agent" "$out/bin/fw-agent"
      install -m 0755 "$target_dir/fw" "$out/bin/fw"
      install -m 0755 "$target_dir/libfw_frb.so" "$out/lib/libfw_frb.so"
      runHook postInstall
    '';

    meta = with lib; {
      description = "FreshWarden Rust core library, background agent, and CLI";
      homepage = "https://github.com/yswtrue/freshwarden";
      license = licenses.gpl3Only;
      platforms = [
        "x86_64-linux"
        "aarch64-linux"
      ];
    };
  };

  runtimeBins = [
    xdotool
    ydotool
    wl-clipboard
    xclip
    grim
    slurp
    maim
    coreutils
  ];

  runtimeLibs = [
    libayatana-appindicator
    keybinder3
    libsecret
    libepoxy
    wayland
    libx11
    libxi
    libxtst
    libxext
  ];
in
flutter.buildFlutterApplication {
  pname = "freshwarden";
  inherit version;

  src = lib.fileset.toSource {
    root = ../app;
    fileset = ../app;
  };

  autoPubspecLock = ../app/pubspec.lock;

  dontUseCmakeConfigure = true;
  dontUseNinjaBuild = true;
  dontUseNinjaInstall = true;
  dontUseNinjaCheck = true;

  nativeBuildInputs = [
    clang
    cmake
    ninja
    pkg-config
  ];

  buildInputs = [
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
    libx11
    libxi
    libxtst
    libxext
    pcre2
    libsysprof-capture
  ];

  preBuild = ''
    export FW_SKIP_CARGO_BUILD=1
    export CC="${clang}/bin/clang"
    export CXX="${clang}/bin/clang++"

    # CMakeLists.txt resolves FW_WORKSPACE_ROOT to ../.. from app/linux (i.e. /build),
    # so placing the prebuilt Rust artifacts at ../target/release matches exactly.
    mkdir -p ../target/release
    cp "${fwRust}/lib/libfw_frb.so" ../target/release/libfw_frb.so
    cp "${fwRust}/bin/fw-agent" ../target/release/fw-agent
    cp "${fwRust}/bin/fw" ../target/release/fw
    chmod +w ../target/release/libfw_frb.so ../target/release/fw-agent ../target/release/fw

    # Dart's hooks_runner strips PKG_CONFIG_PATH when running native build hooks
    # (e.g. cnativeapi). Shim pkg-config so it preserves PKG_CONFIG_PATH.
    _fw_shim_dir="$TMPDIR/fw-shims"
    mkdir -p "$_fw_shim_dir"
    _real_pkg_config="${pkg-config}/bin/pkg-config"
    printf '#!%s\nexport PKG_CONFIG_PATH="''${PKG_CONFIG_PATH:-%s}"\nexec "%s" "$@"\n' \
      "${bash}/bin/bash" "$PKG_CONFIG_PATH" "$_real_pkg_config" > "$_fw_shim_dir/pkg-config"
    chmod +x "$_fw_shim_dir/pkg-config"
    export PATH="$_fw_shim_dir:${clang}/bin:$PATH"
  '';

  postInstall = ''
    install -Dm0644 "${../packaging/linux/deb/freshwarden.desktop}" \
      "$out/share/applications/com.freshwarden.FreshWarden.desktop"
    install -Dm0644 "${../packaging/linux/com.freshwarden.unlock.policy}" \
      "$out/share/polkit-1/actions/com.freshwarden.unlock.policy"
    install -Dm0644 "${../app/assets/icons/tray_icon.png}" \
      "$out/share/icons/hicolor/32x32/apps/freshwarden.png"
    install -Dm0644 "${../app/assets/icons/tray_icon.png}" \
      "$out/share/icons/hicolor/32x32/apps/com.freshwarden.FreshWarden.png"
    install -Dm0644 "${../app/assets/icons/app_icon_256.png}" \
      "$out/share/icons/hicolor/256x256/apps/freshwarden.png"
    install -Dm0644 "${../app/assets/icons/app_icon_256.png}" \
      "$out/share/icons/hicolor/256x256/apps/com.freshwarden.FreshWarden.png"
  '';

  extraWrapProgramArgs = [
    "--suffix"
    "PATH"
    ":"
    (lib.makeBinPath runtimeBins)
    "--prefix"
    "LD_LIBRARY_PATH"
    ":"
    (lib.makeLibraryPath runtimeLibs)
  ];

  passthru = {
    inherit fwRust;
  };

  meta = with lib; {
    description = "FreshWarden — pure open-source Bitwarden / Vaultwarden client";
    homepage = "https://github.com/yswtrue/freshwarden";
    license = licenses.gpl3Only;
    mainProgram = "freshwarden";
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
    ];
  };
}
