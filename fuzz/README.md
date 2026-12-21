# Fuzzing

Fuzz targets for the protocol parser and the serving request handler (milestone 03), and for names that come from other devices (milestone 14). They use [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer) and need a nightly toolchain. They are **not** part of `scripts/check.sh` and live outside the workspace.

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz run frames -- -max_total_time=600   # parser, 10 minutes
cargo +nightly fuzz run serve  -- -max_total_time=600   # request handler
cargo +nightly fuzz run names  -- -max_total_time=600   # names from other devices
```

| Target | What it feeds | What it checks |
|---|---|---|
| `frames` | arbitrary bytes as a control stream | frame and body decoding never panics; frames re-encode identically |
| `names` | lists of arbitrary names, as another device could send them | a copy's local name is one valid component on Unix and on Windows (never `.`, `..`, a device name or a separator); names a mount shows are valid on Windows and never equal to each other as the OS compares them |
| `serve` | sequences of structured and raw requests against a real temporary share with links leaving it | no panic or hang; nothing outside the share is served; write requests are always refused; the share is unchanged |

Linux and macOS only (libFuzzer). Crashes are saved under `fuzz/artifacts/`; the corpus under `fuzz/corpus/` (both git-ignored).
