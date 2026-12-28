fn main() {
    println!("cargo:rerun-if-changed=src/platform/macos_clipboard.m");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new()
            .file("src/platform/macos_clipboard.m")
            .flag("-fobjc-arc")
            .compile("fw_macos_clipboard");
        println!("cargo:rustc-link-lib=framework=AppKit");
    }
}
