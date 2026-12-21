//! Records the Rust target, so updates pick this build's files (ADR 0038).

fn main() {
    let target = std::env::var("TARGET").unwrap_or_default();
    println!("cargo:rustc-env=HOPDIR_TARGET={target}");
    println!("cargo:rerun-if-env-changed=HOPDIR_UPDATE_KEY");
}
