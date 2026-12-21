# Vendored patchbay 0.8.0 (patched)

This is [patchbay](https://github.com/n0-computer/patchbay) 0.8.0 from crates.io (MIT OR Apache-2.0), used only by `crates/testnet`, the Linux network-simulation test harness. It is never part of a shipped binary. See ADR 0019.

## Changes from the published crate

1. **Works on kernels without IPv6.** The lab's root namespace always enabled IPv6 forwarding and put an IPv6 address on its bridge. On a kernel without IPv6 (no `/proc/sys/net/ipv6`), creating any lab failed with "sysctl write net/ipv6/conf/all/forwarding: No such file or directory", then "Operation not supported". Both steps now run only when the kernel has IPv6. The exact diff is in [`../patchbay-no-ipv6.patch`](../patchbay-no-ipv6.patch). Routers in our tests are IPv4-only, so IPv6 is not otherwise touched.
2. **Trimmed:** the crate's own tests, examples and dev-dependencies are removed, along with the `mod tests;` line in `src/lib.rs` that included them.

## Updating

Copy the new release from `~/.cargo/registry/src/*/patchbay-<version>/`, re-apply change 1 if upstream has not fixed it, repeat the trimming, and run the netsim tests (`cargo test -p hopdir-testnet`). If upstream fixes the IPv6 issue, delete this directory and the `[patch.crates-io]` entry in the root `Cargo.toml`.

## License

patchbay is licensed `MIT OR Apache-2.0` (see `license` in `Cargo.toml`), copyright its authors at number 0 (n0-computer). The published crate ships no license files; the full texts are in the upstream repository, https://github.com/n0-computer/patchbay. It is used only in test code and never ships in a Hopdir binary.
