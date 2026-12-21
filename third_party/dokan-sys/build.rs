//! Hopdir's build script for dokan-sys (replaces the published one; see
//! HOPDIR-VENDORED.md).
//!
//! The published script compiles and runs a C program to read Dokan's
//! version, then builds `dokan2.dll` from the bundled Dokany sources. That
//! cannot work when checking the Windows target from Linux or macOS, and
//! Hopdir never ships a self-built Dokan DLL: it links dynamically against
//! the signed `dokan2.dll` that the Dokany installer puts in System32
//! (LGPL). So this script:
//!
//! - writes the version constants directly (Dokan 2.0.6);
//! - on an MSVC target, makes only the import library `dokan2.lib` from
//!   the export list `dokan2.def` with `lib.exe`, compiling no C code;
//! - when cross-checking (no `lib.exe`), skips the import library: `cargo
//!   check` and `clippy` do not link.

use std::{env, fs, path::PathBuf};

const VERSION: &str = "\
pub const DOKAN_VERSION: u32 = 206;
pub const DOKAN_MINIMUM_COMPATIBLE_VERSION: u32 = 200;
pub const DOKAN_DRIVER_NAME: &str = \"dokan2.sys\";
pub const DOKAN_NP_NAME: &str = \"Dokan2\";
pub const DOKAN_MAJOR_API_VERSION: &str = \"2\";
";

fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    fs::write(out.join("version.rs"), VERSION).expect("write version.rs");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=dokan2.def");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    println!("cargo:rustc-link-lib=dylib=dokan2");
    let target = env::var("TARGET").expect("TARGET");
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }
    let Some(mut lib) = cc::windows_registry::find(&target, "lib.exe") else {
        // Cross-checking from another OS: nothing is linked.
        return;
    };
    let machine = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => "X64",
        Ok("x86") => "X86",
        Ok("aarch64") => "ARM64",
        other => panic!("unsupported target architecture {other:?}"),
    };
    let def =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest dir")).join("dokan2.def");
    let status = lib
        .arg("/NOLOGO")
        .arg(format!("/DEF:{}", def.display()))
        .arg(format!("/MACHINE:{machine}"))
        .arg(format!("/OUT:{}", out.join("dokan2.lib").display()))
        .status()
        .expect("run lib.exe");
    assert!(status.success(), "lib.exe failed to make dokan2.lib");
    println!("cargo:rustc-link-search=native={}", out.display());
}
