# Vendored dokan-sys 0.3.1+dokan206 (patched)

These are the Rust FFI bindings for [Dokan](https://github.com/dokan-dev/dokany), from [dokan-rust](https://github.com/dokan-dev/dokan-rust) on crates.io (MIT). The `dokan` crate (used unchanged from crates.io) wraps them. Hopdir uses them only on Windows, for the read-only mount (milestone 10, ADR 0030).

## Changes from the published crate

1. **New build script.** The published `build.rs` compiles and runs a C program (`generate_version.c`) to read Dokan's version, then builds `dokan2.dll` from the bundled Dokany C sources unless `DokanLibrary2_LibraryPath_<arch>` is set. Running a Windows program fails when the Windows target is checked from Linux or macOS (`scripts/check.sh`), and Hopdir must not ship a self-built Dokan DLL: it links dynamically against the signed, unmodified `dokan2.dll` that the Dokany installer puts in System32 (LGPL-3.0, README §16). The new script writes the version constants for Dokan 2.0.6 directly and, on an MSVC target, makes only the import library `dokan2.lib` from the export list with `lib.exe`. It compiles no C code.
2. **Trimmed:** the bundled Dokany source tree (about 4.5 MB) is removed. Only the export list `src/dokany/dokan/dokan.def` is kept, as `dokan2.def`, with Dokany's license texts. `src/win32.rs` is unchanged.
3. **One lint allowed** in `src/lib.rs`: `#![allow(unsupported_calling_conventions)]`. The bindings declare callbacks `extern "stdcall"`, which Rust now warns about on x86_64 (where it means "C") and plans to make an error. They cannot switch to `extern "system"` alone, because the `dokan` crate builds the same function pointer types with `"stdcall"`. When that warning becomes an error, both crates need `"system"` (upstream, or vendor `dokan` too).

## Updating

Copy `src/lib.rs` and `src/win32.rs` from `~/.cargo/registry/src/*/dokan-sys-<version>/`, copy `src/dokany/dokan/dokan.def` to `dokan2.def`, and update the constants in `build.rs` from `src/dokany/dokan/dokan.h` (`DOKAN_VERSION`, `DOKAN_MINIMUM_COMPATIBLE_VERSION`). Keep the `dokan` crate's version in step. The installed Dokany must be at least `DOKAN_MINIMUM_COMPATIBLE_VERSION`.

## License

dokan-sys and dokan are MIT (see `license` in `Cargo.toml`), copyright DDoSolitary and the dokan-rust contributors; the published crates ship no license file, and the full text is in the upstream repository. `dokan2.def` comes from Dokany, whose user-mode library is LGPL-3.0 and whose headers are also offered under MIT (`license.lgpl.txt`, `license.mit.txt`). Hopdir only names the DLL's exports and loads the installed DLL at run time.
