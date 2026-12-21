//! Networking configuration (ADR 0018).

use std::time::Duration;

use hopdir_proto::Offer;
use iroh::RelayUrl;
use rustls_pki_types::CertificateDer;

use crate::{AllowList, DeviceKey};

/// The hosted relay used when nothing else is configured (README §5.6). Never
/// a third-party public relay.
pub const DEFAULT_RELAY_URL: &str = "https://relay.hopdir.com";

/// Everything a [`crate::Node`] needs to start.
#[derive(Debug, Clone)]
pub struct NetConfig {
    /// The device key pair; its public key is the device id.
    pub key: DeviceKey,
    /// Devices allowed to connect, by public key. Shared and updatable at runtime.
    pub allow: AllowList,
    /// Relay servers used as a fallback path and for NAT traversal.
    pub relay: RelaySetting,
    /// Find devices on the local network with mDNS, so LAN paths win (README §6.2).
    pub lan_discovery: bool,
    /// UDP port to bind on IPv4 and IPv6. `0` lets the OS pick. Ignored
    /// when [`Self::bind_addrs`] is set.
    pub port: u16,
    /// Exact local addresses to listen on, instead of every interface.
    /// Empty (the default) means all interfaces on IPv4 and IPv6. Tests use
    /// it to keep two devices on one machine from reaching each other
    /// except through a link emulator.
    pub bind_addrs: Vec<std::net::SocketAddr>,
    /// Congestion controller for every connection.
    pub congestion: Congestion,
    /// What this device offers in the protocol handshake. Tests override
    /// it to simulate other versions.
    pub offer: Offer,
    /// QUIC timing.
    pub timing: Timing,
}

impl NetConfig {
    /// A configuration with the default relay, LAN discovery on and an empty allow-list.
    pub fn new(key: DeviceKey) -> Self {
        Self {
            key,
            allow: AllowList::default(),
            relay: RelaySetting::default(),
            lan_discovery: true,
            port: 0,
            bind_addrs: Vec::new(),
            congestion: Congestion::default(),
            offer: Offer::ours(software_version()),
            timing: Timing::default(),
        }
    }
}

/// `hopdir <version>`, sent in the handshake.
pub fn software_version() -> String {
    format!("hopdir {}", env!("CARGO_PKG_VERSION"))
}

/// Which relays to use.
#[derive(Debug, Clone)]
pub enum RelaySetting {
    /// No relay: only direct paths. Devices behind two NATs may not connect.
    Disabled,
    /// These relays, with their TLS trust settings.
    Relays {
        /// The relay servers.
        servers: Vec<RelayServer>,
        /// Which certificates to trust for the relays' HTTPS.
        roots: TlsRoots,
    },
}

impl Default for RelaySetting {
    fn default() -> Self {
        Self::Relays {
            servers: vec![RelayServer {
                // A compile-time constant URL; parsing cannot fail.
                url: DEFAULT_RELAY_URL
                    .parse()
                    .unwrap_or_else(|_| unreachable!("valid default relay URL")),
                quic_port: Some(DEFAULT_RELAY_QUIC_PORT),
            }],
            roots: TlsRoots::WebPki,
        }
    }
}

/// The relay's QUIC address-discovery port (iroh's default).
pub const DEFAULT_RELAY_QUIC_PORT: u16 = 7842;

/// One relay server.
#[derive(Debug, Clone)]
pub struct RelayServer {
    /// HTTPS URL of the relay.
    pub url: RelayUrl,
    /// UDP port of its QUIC address discovery, or `None` to skip it.
    pub quic_port: Option<u16>,
}

/// TLS trust anchors for relay connections.
#[derive(Debug, Clone)]
pub enum TlsRoots {
    /// The Mozilla root store compiled into the binary.
    WebPki,
    /// Only these certificates, e.g. a self-hosted relay's self-signed certificate.
    Custom(Vec<CertificateDer<'static>>),
}

/// QUIC liveness timing. Short keep-alives let a dead path or connection be
/// noticed in seconds, which drives reconnects (milestone 02 acceptance: < 5 s)
/// and removes a vanished device from the mount (milestone 09: < 10 s,
/// ADR 0029).
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// How often an idle connection sends a keep-alive.
    pub keep_alive: Duration,
    /// How long a connection may go without hearing from the peer before it is closed.
    pub idle_timeout: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            keep_alive: Duration::from_secs(1),
            idle_timeout: Duration::from_secs(6),
        }
    }
}

/// QUIC congestion controller.
///
/// Cubic is the default (ADR 0072). BBR is faster on links with random loss
/// (ADR 0022), but noq's BBRv3 (1.6.0 and 1.7.0) drops to about 50 KB/s once
/// a connection has been idle or has sent a few MiB in single reads, and does
/// not recover. `wan_idle` in `hopdir-testnet` shows it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Congestion {
    /// BBR version 3: paces to the measured bottleneck rate and round trip.
    Bbr,
    /// Cubic (iroh's default).
    #[default]
    Cubic,
    /// NewReno.
    NewReno,
}
