//! With the `capi` feature, record the toolchain and target in `BINB_ARM64_ABI`
//! so separately built Python extensions can verify that they agree on the
//! layout of `Cpu` before sharing it.

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var_os("CARGO_FEATURE_CAPI").is_none() {
        return;
    }
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let version = Command::new(rustc)
        .arg("-V")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .unwrap_or_default();
    println!(
        "cargo:rustc-env=BINB_ARM64_ABI=binb-arm64 {} | {} | {}",
        std::env::var("CARGO_PKG_VERSION").unwrap(),
        version.trim(),
        std::env::var("TARGET").unwrap(),
    );
}
