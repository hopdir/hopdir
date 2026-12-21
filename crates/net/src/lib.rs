//! Peer-to-peer networking between a user's devices (README §6, ADR 0004, ADR 0018).
//!
//! Built on iroh: devices dial each other by public key over QUIC with TLS
//! 1.3, punch through NATs, and fall back to our own relay. On top of that,
//! this crate adds the device key file, the allow-list, the Hopdir
//! handshake, the control/data stream model and reconnection.

/// Name of this crate.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

mod allow;
mod config;
mod conn;
mod key;
mod link;
mod node;

pub use allow::AllowList;
pub use config::{
    Congestion, DEFAULT_RELAY_QUIC_PORT, DEFAULT_RELAY_URL, NetConfig, RelayServer, RelaySetting,
    Timing, TlsRoots, software_version,
};
pub use conn::{ConnError, IncomingData, IncomingRequest, PathKind, PeerConnection};
pub use iroh::{EndpointAddr, PublicKey, RelayUrl};
pub use key::{DeviceKey, KeyError};
pub use link::{Backoff, LinkState, PeerLink};
pub use node::{BindError, ConnectError, LanEvent, MDNS_SERVICE, Node, PAIR_ALPN};

/// QUIC connection close codes used by Hopdir.
pub mod close_code {
    use iroh::endpoint::VarInt;

    /// Normal close.
    pub const NORMAL: VarInt = VarInt::from_u32(0);
    /// The remote device is not in the allow-list.
    pub const NOT_ALLOWED: VarInt = VarInt::from_u32(1);
    /// No common protocol version.
    pub const VERSION_MISMATCH: VarInt = VarInt::from_u32(2);
    /// Malformed or unexpected protocol data.
    pub const PROTOCOL_ERROR: VarInt = VarInt::from_u32(3);
    /// The device was removed from the account.
    pub const REVOKED: VarInt = VarInt::from_u32(4);
}
