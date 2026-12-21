# iroh-mdns-address-lookup 0.6.1, patched

Upstream: https://crates.io/crates/iroh-mdns-address-lookup (MIT OR Apache-2.0).

One change, in `src/lib.rs` (search for "Hopdir:"): whenever the endpoint's
addresses change, every local IPv4 address is added to swarm-discovery as a
multicast interface (`add_interface_v4`), and ones that went away are removed.
Upstream sends and joins the mDNS group only on the default interface; on
Windows with Hyper-V that is the virtual switch, so other computers on the LAN
never hear the device (ADR 0088). Drop this copy once upstream does the same.
