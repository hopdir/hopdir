#!/usr/bin/env bash
# LAN benchmark for milestone 04: two machines on wired gigabit Ethernet.
# (Windows: scripts/bench-lan.ps1.)
#
# On both machines, start the daemon from this checkout (milestone 05):
#   cargo build --release -p hopdir-cli -p hopdir-daemon
#   target/release/hopdird run        # or: target/release/hopdir service install
#
# On the machine that shares (the owner):
#   scripts/bench-lan.sh prepare /path/to/bench-folder   # ~4.5 GB of test data
#   hopdir share /path/to/bench-folder --name bench
#   hopdir id                                           # copy this id
#   hopdir devices add client <id of the other machine>
#
# On the other machine (the client):
#   hopdir devices add owner <id of the owner> [--addr <owner-ip>:<port>]
#   scripts/bench-lan.sh run owner /path/to/empty/scratch-folder
#
# `hopdir` is target/release/hopdir. Paste the output into the milestone 04
# notes or send it to whoever records it.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release -q -p hopdir-cli -p hopdir-daemon
hopdir="$PWD/target/release/hopdir"

prepare() {
  local dir=$1
  mkdir -p "$dir/many" "$dir/small"
  local mib=${BENCH_BIG_MIB:-4096} # smaller only for trying the script out
  echo "writing $dir/big-4g.bin ($mib MiB)..."
  head -c $((mib * 1048576)) /dev/urandom > "$dir/big-4g.bin"
  echo "writing $dir/many (10,000 entries in one folder)..."
  for i in $(seq -w 0 9999); do : > "$dir/many/f$i"; done
  echo "writing $dir/small (10,000 files of 4-100 KB in 200 folders)..."
  for d in $(seq -w 0 199); do
    mkdir -p "$dir/small/d$d"
    for f in $(seq -w 0 49); do
      head -c $(( (RANDOM % 97 + 4) * 1024 )) /dev/urandom > "$dir/small/d$d/f$f"
    done
  done
  echo "done. Now, with hopdird running: hopdir share $dir --name bench"
}

run() {
  local device=$1 scratch=$2
  mkdir -p "$scratch"
  echo "== listing $device/bench/many (3 runs)"
  for _ in 1 2 3; do
    "$hopdir" ls --timing "$device/bench/many" > /dev/null
  done
  echo "== copying big-4g.bin (2 runs)"
  for _ in 1 2; do
    rm -f "$scratch/big-4g.bin"
    "$hopdir" cp --no-resume --json "$device/bench/big-4g.bin" "$scratch/" | grep -E '"(bytes|seconds|mb_per_s)"'
  done
  echo "== copying the small-files tree"
  rm -rf "$scratch/small"
  "$hopdir" cp -r --no-resume --json "$device/bench/small" "$scratch/small" | grep -E '"(files|bytes|seconds|mb_per_s)"'
  echo "== interrupting a copy after 3 s, then resuming"
  # Killing the client cancels the copy in the daemon; the part file stays.
  rm -f "$scratch/big-4g.bin"
  "$hopdir" cp "$device/bench/big-4g.bin" "$scratch/" > /dev/null 2>&1 &
  local pid=$!
  sleep 3
  kill "$pid" 2> /dev/null || true
  wait "$pid" 2> /dev/null || true
  "$hopdir" status | head -n 1
  "$hopdir" cp --json "$device/bench/big-4g.bin" "$scratch/" | grep -E '"(resumed_bytes|seconds|mb_per_s)"'
  rm -rf "$scratch/big-4g.bin" "$scratch/small"
}

case "${1:-}" in
  prepare) prepare "${2:?folder}" ;;
  run) run "${2:?device name}" "${3:?scratch folder}" ;;
  *) sed -n '2,20p' "$0"; exit 2 ;;
esac
