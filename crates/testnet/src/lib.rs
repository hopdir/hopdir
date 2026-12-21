//! Network simulation tests for Hopdir (ADR 0019).
//!
//! The library holds only [`emulator`], a user-space link emulator that
//! works on every OS (milestone 04). The Linux harness and scenarios live in
//! `tests/netsim/`, so their heavy dependencies stay dev-dependencies. They
//! build Linux network namespaces with [patchbay](https://github.com/n0-computer/patchbay)
//! (vendored in `third_party/patchbay`): routers with NAT, a relay server,
//! devices, and link conditions such as latency, bandwidth limits and loss.
//!
//! Run them with `cargo test -p hopdir-testnet`. They need Linux with
//! unprivileged user namespaces, `tc` (iproute2) and `nft` (nftables). If
//! those are missing, the tests are skipped with a message, unless
//! `HOPDIR_NETSIM_REQUIRED=1` is set, which turns the skip into a failure.

pub mod emulator;
