#!/usr/bin/env bash
# Local quality gate (ADR 0014, ADR 0015, ADR 0084). The pre-commit hook runs
# it as it is: rustfmt and clippy for this computer, or nothing when only
# docs changed. Usage: scripts/check.sh [--all] [--tests] [--cross] [--full]
#   --all    run every step whatever changed
#   --tests  also run the tests for this computer
#   --cross  also lint the other desktop targets (Windows, Linux, macOS)
#   --full   --all and --tests: run it before sending a change
set -euo pipefail

cd "$(dirname "$0")/.."

# Every target we ship desktop binaries for; must match rust-toolchain.toml.
TARGETS=(x86_64-unknown-linux-gnu x86_64-pc-windows-msvc aarch64-apple-darwin)

tests=0
cross=0
all=0
for arg in "$@"; do
  case "$arg" in
    --tests) tests=1 ;;
    --cross) cross=1 ;;
    --full) all=1; tests=1 ;;
    --all) all=1 ;;
    --fast) ;; # the default now
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

# What to check: Rust, unless only docs changed. A clean tree checks everything.
rust=0
changed="$( { git diff --name-only HEAD; git ls-files --others --exclude-standard; } 2>/dev/null | sort -u)"
[ -z "$changed" ] && all=1
if [ "$all" -eq 0 ]; then
  while IFS= read -r f; do
    case "$f" in
      docs/*|*.md|LICENSE*) ;;
      *) rust=1 ;;
    esac
  done <<< "$changed"
fi
[ "$all" -eq 1 ] && rust=1
[ "$rust" -eq 0 ] && { echo "Only docs changed: nothing to check."; exit 0; }

# Each step prints how long the one before it took.
started=$SECONDS; last=$SECONDS; last_name=""
step() {
  [ -n "$last_name" ] && printf '    (%s: %ds)\n' "$last_name" "$((SECONDS - last))"
  last=$SECONDS; last_name="$*"
  printf '\n==> %s\n' "$*"
}

# C toolchain for the cross-target pass (ADR 0016): clang plus llvm-ar, with the
# stub headers in scripts/cross-check/include. Override with HOPDIR_CROSS_CC /
# HOPDIR_CROSS_AR if your clang or llvm-ar has another name or path.
find_tool() {
  local override="$1"; shift
  if [ -n "$override" ]; then echo "$override"; return 0; fi
  local dirs=("")
  if command -v brew >/dev/null 2>&1; then
    local llvm; llvm="$(brew --prefix llvm 2>/dev/null || true)"
    [ -n "$llvm" ] && [ -d "$llvm/bin" ] && dirs=("$llvm/bin/" "")
  fi
  local d n
  for d in "${dirs[@]}"; do
    for n in "$@"; do
      if command -v "$d$n" >/dev/null 2>&1; then echo "$d$n"; return 0; fi
    done
  done
  return 1
}

setup_cross_c() {
  local t="$1" var
  var="$(echo "$t" | tr '-' '_')"
  export "CC_$var=$CROSS_CC"
  export "AR_$var=$CROSS_AR"
  export "CFLAGS_$var=-nostdlibinc -isystem '$PWD/scripts/cross-check/include'"
}

host="$(rustc -vV | sed -n 's/^host: //p')"

# Shell-style parsing of CFLAGS, so a checkout path with spaces still works in
# the cross-target pass. Set for every step: C build scripts (ring, zstd-sys)
# rerun when it changes, and host-side macros share them, so setting it only
# for the cross pass rebuilt them on every run.
export CC_SHELL_ESCAPED_FLAGS=1

if [ "$rust" -eq 1 ]; then
step "rustfmt"
cargo fmt --all -- --check

step "clippy (host: $host)"
cargo clippy --workspace --all-targets --locked -- -D warnings

# The test programs run side by side (scripts/run-tests.mjs); many of them wait
# on real timers, so one after another took several times longer.
if [ "$tests" -eq 1 ]; then
step "tests"
node scripts/run-tests.mjs
fi

if [ "$cross" -eq 1 ]; then
  CROSS_CC="$(find_tool "${HOPDIR_CROSS_CC:-}" clang clang-20 clang-19 clang-18 clang-17)" || {
    echo "clang not found; it is needed for the cross-target pass (see CONTRIBUTING.md)." >&2; exit 1; }
  CROSS_AR="$(find_tool "${HOPDIR_CROSS_AR:-}" llvm-ar llvm-ar-20 llvm-ar-19 llvm-ar-18 llvm-ar-17)" || {
    echo "llvm-ar not found; it is needed for the cross-target pass (see CONTRIBUTING.md)." >&2; exit 1; }
  for t in "${TARGETS[@]}"; do
    # The host target is already covered above. Hosts such as x86_64 macOS or
    # aarch64 Linux are not in the list, so they check all three targets.
    [ "$t" = "$host" ] && continue
    step "clippy (cross-target check: $t)"
    setup_cross_c "$t"
    # hopdir-server is checked on the host only: SQLite's C source cannot be
    # built against the stub headers, and the server runs on Linux (ADR 0025).
    # The cfg drops the core test that embeds it.
    RUSTFLAGS="${RUSTFLAGS:-} --cfg hopdir_cross_check" \
      cargo clippy --workspace --exclude hopdir-coordinator --all-targets --locked --target "$t" -- -D warnings
  done
fi

fi

step done
printf '\nAll checks passed in %ds.\n' "$((SECONDS - started))"
