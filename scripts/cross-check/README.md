# Cross-target check headers

`scripts/check.sh` and `scripts/check.ps1` lint the workspace for the desktop targets other than the host (`cargo clippy --target …`). Some dependencies, such as `ring` (pulled in by iroh), compile C code in their build scripts even for `cargo check` and `cargo clippy`. That C code needs a C compiler for the foreign target and that target's libc headers, which a normal machine does not have.

A cross-target check never links anything, so the compiled C objects are thrown away. The check scripts therefore compile that C code with **clang**, with system includes turned off (`-nostdlibinc`), against the minimal stub headers in `include/`. clang supplies the freestanding headers itself (`stdint.h`, `stddef.h`, `intrin.h`, …).

These stubs are **only for the cross-target check**. They are never used for a real build, a test run or a release; those use the platform's real toolchain. See ADR 0016.

If a new dependency needs another libc header, add a minimal stub here. Declarations are enough; nothing is linked.
