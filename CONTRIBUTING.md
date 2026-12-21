# Contributing to Hopdir

Thank you for looking. Bug reports, fixes and measurements are welcome. Bugs go in a GitHub issue; questions can also go to [support@hopdir.com](mailto:support@hopdir.com). A security problem goes to that address too, never to a public issue: see [SECURITY.md](SECURITY.md).

By sending a change you agree that it is licensed under the license of the code it changes: Apache 2.0, or the AGPL for `crates/coordinator` (see [LICENSE](LICENSE)).

## Running the checks

There is no hosted CI yet. The local check script is the quality gate. The pre-commit hook runs it before **every** commit once it is installed, in its quick form (steps 1 and 2). Run it with `--full` before you send a change.

Its steps, in order (3 only with `--tests` or `--full`, 4 only with `--cross`):

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets --locked -- -D warnings` for the host
3. The workspace's tests, through `node scripts/run-tests.mjs`: it builds them like `cargo test --workspace --locked`, then runs the test programs 8 at a time (slowest first) plus the doc tests, and prints the full output of any that fail.
4. `cargo clippy ... --target <t> -- -D warnings` for each of the other desktop targets, so code behind `#[cfg(windows)]` or `#[cfg(target_os = "macos")]` gets linted too.

Desktop targets: `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`, `aarch64-apple-darwin`.

### One-time setup (all OSes)

1. Install [rustup](https://rustup.rs). On Windows, also install the Visual Studio Build Tools with the "Desktop development with C++" workload (needed for the MSVC linker).
2. Install **clang and llvm-ar** for the cross-target pass. Some dependencies compile C code even when only checking, and this compiles it for the other OSes:
   - Linux: `sudo apt install clang llvm` (or your distribution's equivalent).
   - macOS: `brew install llvm`. Keg-only is fine; the script finds it.
   - Windows: `winget install LLVM.LLVM`. The script also looks in `C:\Program Files\LLVM\bin`.
   - If yours have other names, set `HOPDIR_CROSS_CC` and `HOPDIR_CROSS_AR`.
3. Install **Node.js** for the test runner.
4. Clone the repository. The first `cargo` command in it reads `rust-toolchain.toml` and installs the pinned toolchain, `rustfmt`, `clippy` and the three targets automatically.
5. Install the git hook (below).

### Linux and macOS

```bash
scripts/install-hooks.sh   # once per clone
scripts/check.sh           # quick: rustfmt and clippy, or nothing when only docs changed
scripts/check.sh --full    # every step and the tests: run it before sending a change
scripts/check.sh --cross   # plus clippy for the other OS targets
```

### Windows (PowerShell)

```powershell
.\scripts\install-hooks.ps1   # once per clone
.\scripts\check.ps1           # quick
.\scripts\check.ps1 -Full     # every step and the tests
.\scripts\check.ps1 -Cross    # plus clippy for the other OS targets
```

If scripts are blocked by the execution policy, run them with `powershell -ExecutionPolicy Bypass -File .\scripts\check.ps1`. The hook does this itself.

### Notes

- The hook checks the **working tree**, not only the staged changes. Unstaged edits that break the build therefore block a commit too.
- Cross-target checks only compile. Tests run on the host only.
- In the cross-target pass, C code in dependencies is compiled with clang against the stub headers in `scripts/cross-check/include/`. The objects are never linked; see `scripts/cross-check/README.md`.

### Network simulation tests (Linux)

`crates/testnet` runs simulated devices, NAT routers and a relay in Linux network namespaces with [patchbay](https://github.com/n0-computer/patchbay). They are part of `cargo test` and take about a minute.

- They need unprivileged user namespaces, `tc` (package `iproute2`) and `nft` (package `nftables`). If any is missing, they print `SKIPPED` and pass.
- Set `HOPDIR_NETSIM_REQUIRED=1` to make a missing prerequisite fail instead.
- Run one scenario with `cargo test -p hopdir-testnet --test netsim -- <name-substring>`; list them with `-- --list`. `NETSIM_DEBUG=1` prints link state during recovery.
- On Windows and macOS the crate compiles to nothing. Networking there is covered by the loopback tests in `crates/net`.

## Code comments

Comments mention decision records such as "ADR 0025" and sections of the design document such as "README §9". Both are kept with the apps and are not published here yet.
