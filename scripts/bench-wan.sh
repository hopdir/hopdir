#!/usr/bin/env bash
# Copy and listing speed over the reference WAN (50 ms round trip,
# 100/20 Mbit/s, 0.5% loss), emulated in user space (milestone 04).
#
#   scripts/bench-wan.sh [MiB] [in_flight,...] [bbr|cubic|newreno]
#
# With IPv6 on loopback (Windows, macOS, most Linux), the benchmark isolates
# the two devices by address family and needs nothing else; this script
# just runs it. Without IPv6 (some Linux containers), it runs the benchmark
# in a private network namespace (unprivileged user namespace) where an
# nftables rule drops UDP that does not go through the emulator's ports.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release -q -p hopdir-testnet --example wan_cp
bin=target/release/examples/wan_cp

if [ "$(uname -s)" = Linux ] && ! python3 -c 'import socket; socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).bind(("::1", 0))' 2>/dev/null; then
  exec unshare --user --map-root-user --net sh -euc '
    ip link set lo up
    nft -f - <<NFT
table inet emu {
  chain out {
    type filter hook output priority 0; policy accept;
    udp sport { 47000, 47001 } accept
    udp dport { 47000, 47001 } accept
    meta l4proto udp drop
  }
}
NFT
    exec "$0" "$@"
  ' "$bin" "$@"
fi
exec "$bin" "$@"
