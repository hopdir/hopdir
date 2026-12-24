//! A device's network endpoint (ADR 0018).

use std::{
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use hopdir_proto::{
    ALPN, Frame, HandshakeError, Hello, MessageKind, Offer, PHONE_ALPN, StreamKind,
};
use iroh::{
    Endpoint, EndpointAddr, PublicKey, RelayConfig, RelayMap, RelayMode,
    address_lookup::MemoryLookup,
    endpoint::{Connection, QuicTransportConfig, WeakConnectionHandle, presets},
    tls::CaTlsConfig,
};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use iroh_relay::RelayQuicConfig;
use tokio::{sync::mpsc, task::JoinHandle};

use crate::{
    AllowList, Congestion, NetConfig, PeerConnection, RelaySetting, TlsRoots,
    allow::AllowHook,
    close_code,
    conn::{ConnError, read_frame, write_frame},
};

/// mDNS service name, so Hopdir devices only see each other on the LAN.
pub const MDNS_SERVICE: &str = "hopdir";

/// ALPN of pairing connections (ADR 0086): accepted from any device while
/// the pairing window is open, and used for nothing but pairing.
pub const PAIR_ALPN: &[u8] = b"hopdir/pair/1";

/// What a device on the LAN announces while its pairing window is open:
/// this prefix and its name.
const PAIR_PREFIX: &str = "pair:";

/// A device seen on the LAN by mDNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanEvent {
    /// Seen, or its announcement changed. `pairing` is its name while its
    /// pairing window is open.
    Seen {
        /// The device.
        key: PublicKey,
        /// Its name, while it is pairing.
        pairing: Option<String>,
    },
    /// No longer seen.
    Gone {
        /// The device.
        key: PublicKey,
    },
}

/// How long the handshake may take once QUIC is up.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Errors starting a node.
#[derive(Debug, thiserror::Error)]
pub enum BindError {
    /// Invalid configuration.
    #[error("invalid network configuration: {0}")]
    Config(String),
    /// The endpoint could not start.
    #[error("could not start networking: {0}")]
    Endpoint(String),
}

/// Errors connecting to or accepting a device.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    /// QUIC/TLS connection failed (unreachable, not allowed, no addresses, ...).
    #[error("could not connect to {peer}: {reason}")]
    Connect {
        /// The other device.
        peer: String,
        /// Why.
        reason: String,
    },
    /// The Hopdir handshake failed, e.g. a protocol version mismatch.
    #[error(transparent)]
    Handshake(#[from] HandshakeError),
    /// The connection failed during the handshake.
    #[error(transparent)]
    Conn(#[from] ConnError),
    /// The handshake took too long.
    #[error("handshake with {peer} timed out")]
    Timeout {
        /// The other device.
        peer: String,
    },
}

impl ConnectError {
    /// Whether retrying soon is pointless (the cause will not go away by
    /// itself, e.g. a version mismatch).
    pub fn is_permanent(&self) -> bool {
        matches!(self, Self::Handshake(_))
    }
}

/// This device's endpoint: dials and accepts connections to other devices.
/// Cheap to clone.
#[derive(Clone, Debug)]
pub struct Node {
    inner: Arc<NodeInner>,
}

#[derive(Debug)]
struct NodeInner {
    endpoint: Endpoint,
    offer: Offer,
    allow: AllowList,
    memory: MemoryLookup,
    registry: Registry,
    /// Relays in use (iroh does not list them).
    relays: Mutex<Vec<iroh::RelayUrl>>,
    incoming: tokio::sync::Mutex<mpsc::Receiver<Result<PeerConnection, ConnectError>>>,
    /// Incoming pairing connections (ADR 0086).
    pairs: tokio::sync::Mutex<mpsc::Receiver<Connection>>,
    /// Incoming connections of phones and TVs (ADR 0095).
    phones: tokio::sync::Mutex<mpsc::Receiver<Connection>>,
    /// LAN discovery, when on.
    mdns: Option<MdnsAddressLookup>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for NodeInner {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// Weak handles to live connections, so revocation can close them.
type Registry = Arc<Mutex<Vec<(PublicKey, WeakConnectionHandle)>>>;

impl Node {
    /// Replaces the relays this device uses (none: direct paths only).
    pub async fn set_relays(&self, servers: &[crate::RelayServer]) {
        let ep = &self.inner.endpoint;
        let new: Vec<_> = servers.iter().map(|s| s.url.clone()).collect();
        let current = std::mem::replace(
            &mut *self
                .inner
                .relays
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            new,
        );
        for url in current {
            if !servers.iter().any(|s| s.url == url) {
                ep.remove_relay(&url).await;
            }
        }
        for s in servers {
            let cfg = RelayConfig::new(s.url.clone(), s.quic_port.map(RelayQuicConfig::new));
            ep.insert_relay(s.url.clone(), Arc::new(cfg)).await;
        }
    }

    /// Starts the endpoint. Must be called inside a tokio runtime.
    pub async fn bind(config: NetConfig) -> Result<Self, BindError> {
        let memory = MemoryLookup::new();
        let idle = config
            .timing
            .idle_timeout
            .try_into()
            .map_err(|_| BindError::Config("idle timeout out of range".into()))?;
        let congestion: Arc<dyn iroh::endpoint::ControllerFactory + Send + Sync> =
            match config.congestion {
                Congestion::Bbr => Arc::new(noq_proto::congestion::Bbr3Config::default()),
                Congestion::Cubic => Arc::new(noq_proto::congestion::CubicConfig::default()),
                Congestion::NewReno => Arc::new(noq_proto::congestion::NewRenoConfig::default()),
            };
        let transport = QuicTransportConfig::builder()
            .congestion_controller_factory(congestion)
            .keep_alive_interval(config.timing.keep_alive)
            .default_path_keep_alive_interval(config.timing.keep_alive)
            .max_idle_timeout(Some(idle))
            .build();

        // `Minimal`: crypto provider only. No n0 relays, no n0 DNS/pkarr
        // publishing; nothing reaches third-party infrastructure (ADR 0018).
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(config.key.secret().clone())
            .alpns(vec![ALPN.to_vec(), PAIR_ALPN.to_vec(), PHONE_ALPN.to_vec()])
            .hooks(AllowHook(config.allow.clone()))
            .transport_config(transport)
            .address_lookup(memory.clone());

        builder = match &config.relay {
            // An empty relay map rather than `Disabled`, so a relay handed
            // out later (by the coordinator) can be added at run time.
            RelaySetting::Disabled => builder
                .relay_mode(RelayMode::Custom(RelayMap::empty()))
                .ca_tls_config(CaTlsConfig::embedded()),
            RelaySetting::Relays { servers, roots } => {
                let map: RelayMap = servers
                    .iter()
                    .map(|s| RelayConfig::new(s.url.clone(), s.quic_port.map(RelayQuicConfig::new)))
                    .collect();
                let tls = match roots {
                    TlsRoots::WebPki => CaTlsConfig::embedded(),
                    TlsRoots::Custom(certs) => CaTlsConfig::custom_roots(certs.iter().cloned()),
                };
                builder
                    .relay_mode(RelayMode::Custom(map))
                    .ca_tls_config(tls)
            }
        };

        if !config.bind_addrs.is_empty() {
            builder = builder.clear_ip_transports();
            for a in &config.bind_addrs {
                builder = builder
                    .bind_addr(*a)
                    .map_err(|e| BindError::Config(e.to_string()))?;
            }
        } else if config.port != 0 {
            builder = builder
                .bind_addr((std::net::Ipv4Addr::UNSPECIFIED, config.port))
                .map_err(|e| BindError::Config(e.to_string()))?;
        }

        let endpoint = builder
            .bind()
            .await
            .map_err(|e| BindError::Endpoint(e.to_string()))?;
        // Kept, to see which devices on the LAN are pairing.
        let mdns = if config.lan_discovery {
            let mdns = MdnsAddressLookup::builder()
                .service_name(MDNS_SERVICE)
                .build(endpoint.id())
                .map_err(|e| BindError::Endpoint(e.to_string()))?;
            endpoint
                .address_lookup()
                .map_err(|e| BindError::Endpoint(e.to_string()))?
                .add(mdns.clone());
            Some(mdns)
        } else {
            None
        };

        let registry: Registry = Arc::default();
        let (in_tx, in_rx) = mpsc::channel(64);
        let (pair_tx, pair_rx) = mpsc::channel(8);
        let (phone_tx, phone_rx) = mpsc::channel(8);
        let accept_task = tokio::spawn(accept_loop(
            endpoint.clone(),
            config.offer.clone(),
            registry.clone(),
            in_tx,
            pair_tx,
            phone_tx,
        ));
        let revoke_task = tokio::spawn(revocation_loop(config.allow.clone(), registry.clone()));

        Ok(Self {
            inner: Arc::new(NodeInner {
                endpoint,
                offer: config.offer,
                allow: config.allow,
                memory,
                registry,
                relays: Mutex::new(match &config.relay {
                    RelaySetting::Disabled => Vec::new(),
                    RelaySetting::Relays { servers, .. } => {
                        servers.iter().map(|s| s.url.clone()).collect()
                    }
                }),
                incoming: tokio::sync::Mutex::new(in_rx),
                pairs: tokio::sync::Mutex::new(pair_rx),
                phones: tokio::sync::Mutex::new(phone_rx),
                mdns,
                tasks: vec![accept_task, revoke_task],
            }),
        })
    }

    /// This device's id (its public key).
    pub fn id(&self) -> PublicKey {
        self.inner.endpoint.id()
    }

    /// This device's currently known addresses (relay URL and direct addresses).
    pub fn addr(&self) -> EndpointAddr {
        self.inner.endpoint.addr()
    }

    /// Remembers addresses for a device, e.g. from the coordinator or a test.
    pub fn add_peer_addr(&self, addr: EndpointAddr) {
        self.inner.memory.add_endpoint_info(addr);
    }

    /// The allow-list this node enforces.
    pub fn allow(&self) -> &AllowList {
        &self.inner.allow
    }

    /// Waits until the node is reachable through its home relay. Never
    /// resolves when relays are disabled.
    pub async fn online(&self) {
        self.inner.endpoint.online().await;
    }

    /// The underlying iroh endpoint, for diagnostics and tests.
    pub fn endpoint(&self) -> &Endpoint {
        &self.inner.endpoint
    }

    /// Connects to `peer` and runs the handshake.
    pub async fn connect(&self, peer: PublicKey) -> Result<PeerConnection, ConnectError> {
        let conn = self
            .inner
            .endpoint
            .connect(EndpointAddr::new(peer), ALPN)
            .await
            .map_err(|e| ConnectError::Connect {
                peer: peer.fmt_short().to_string(),
                reason: e.to_string(),
            })?;
        let short = peer.fmt_short().to_string();
        let result = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            dial_handshake(conn.clone(), &self.inner.offer),
        )
        .await;
        match result {
            Ok(Ok(pc)) => {
                register(&self.inner.registry, &conn);
                Ok(pc)
            }
            Ok(Err(e)) => {
                let code = match e {
                    ConnectError::Handshake(HandshakeError::VersionMismatch { .. }) => {
                        close_code::VERSION_MISMATCH
                    }
                    _ => close_code::PROTOCOL_ERROR,
                };
                conn.close(code, b"handshake failed");
                Err(e)
            }
            Err(_) => {
                conn.close(close_code::PROTOCOL_ERROR, b"handshake timeout");
                Err(ConnectError::Timeout { peer: short })
            }
        }
    }

    /// The next incoming connection, after its handshake. Failed handshakes
    /// are reported too, so the caller can show them. `None` once the node is closed.
    pub async fn accept(&self) -> Option<Result<PeerConnection, ConnectError>> {
        self.inner.incoming.lock().await.recv().await
    }

    /// Opens the pairing window, announcing `name` on the LAN, or closes it
    /// with `None` (ADR 0086).
    pub fn set_pairing(&self, name: Option<&str>) {
        self.inner.allow.set_pairing(name.is_some());
        let data = name.and_then(|n| {
            let mut s = format!("{PAIR_PREFIX}{n}");
            while s.len() > iroh::address_lookup::UserData::MAX_LENGTH {
                s.pop();
            }
            s.parse().ok()
        });
        self.inner.endpoint.set_user_data_for_address_lookup(data);
    }

    /// Devices appearing on and leaving the LAN, with whether they are
    /// pairing. `None` without LAN discovery.
    pub async fn lan_events(
        &self,
    ) -> Option<impl futures_util::Stream<Item = LanEvent> + Unpin + use<>> {
        use futures_util::StreamExt;
        use iroh_mdns_address_lookup::DiscoveryEvent;
        let mdns = self.inner.mdns.as_ref()?;
        Some(mdns.subscribe().await.filter_map(|e| {
            std::future::ready(match e {
                DiscoveryEvent::Discovered { endpoint_info, .. } => Some(LanEvent::Seen {
                    key: endpoint_info.endpoint_id,
                    pairing: endpoint_info.data.user_data().and_then(|d| {
                        let d: &str = d.as_ref();
                        d.strip_prefix(PAIR_PREFIX).map(str::to_owned)
                    }),
                }),
                DiscoveryEvent::Expired { endpoint_id } => {
                    Some(LanEvent::Gone { key: endpoint_id })
                }
                _ => None,
            })
        }))
    }

    /// Opens a pairing connection to `peer`. Our pairing window must be open.
    pub async fn dial_pair(&self, peer: PublicKey) -> Result<Connection, ConnectError> {
        self.inner
            .endpoint
            .connect(EndpointAddr::new(peer), PAIR_ALPN)
            .await
            .map_err(|e| ConnectError::Connect {
                peer: peer.fmt_short().to_string(),
                reason: e.to_string(),
            })
    }

    /// The next incoming pairing connection. `None` once the node is closed.
    pub async fn accept_pair(&self) -> Option<Connection> {
        self.inner.pairs.lock().await.recv().await
    }

    /// The next connection of a phone or TV app let in with
    /// [`AllowList::allow_phone`]. `None` once the node is closed. Only one
    /// caller may wait at a time; without one, phones are turned away.
    pub async fn accept_phone(&self) -> Option<Connection> {
        self.inner.phones.lock().await.recv().await
    }

    /// Closes the endpoint and every connection.
    pub async fn close(&self) {
        self.inner.endpoint.close().await;
    }
}

fn register(registry: &Registry, conn: &Connection) {
    let mut r = registry.lock().unwrap_or_else(PoisonError::into_inner);
    r.retain(|(_, w)| w.upgrade().is_some());
    r.push((conn.remote_id(), conn.weak_handle()));
}

async fn dial_handshake(conn: Connection, offer: &Offer) -> Result<PeerConnection, ConnectError> {
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| ConnError::Closed(e.to_string()))?;
    let hello = Frame::request(0, &offer.hello()).map_err(ConnError::from)?;
    let mut first = vec![StreamKind::CONTROL.0];
    first.extend_from_slice(&hello.encode());
    send.write_all(&first)
        .await
        .map_err(|e| ConnError::Stream(e.to_string()))?;
    let answer = read_frame(&mut recv)
        .await?
        .ok_or_else(|| ConnError::Closed("no handshake answer".into()))?;
    let session = offer.read_answer(&answer)?;
    tracing::debug!(peer = %conn.remote_id().fmt_short(), version = %session.version, "connected");
    Ok(PeerConnection::start(conn, session, send, recv))
}

async fn listen_handshake(conn: Connection, offer: &Offer) -> Result<PeerConnection, ConnectError> {
    let (mut send, mut recv) = conn
        .accept_bi()
        .await
        .map_err(|e| ConnError::Closed(e.to_string()))?;
    let mut kind = [0u8; 1];
    recv.read_exact(&mut kind)
        .await
        .map_err(|e| ConnError::Stream(e.to_string()))?;
    if StreamKind(kind[0]) != StreamKind::CONTROL {
        return Err(ConnError::Stream("first stream is not a control stream".into()).into());
    }
    let frame = read_frame(&mut recv)
        .await?
        .ok_or_else(|| ConnError::Closed("no hello".into()))?;
    if frame.kind != MessageKind::HELLO {
        return Err(ConnError::from(hopdir_proto::ProtoError::UnexpectedKind {
            expected: MessageKind::HELLO,
            got: frame.kind,
        })
        .into());
    }
    let hello: Hello = frame.decode().map_err(ConnError::from)?;
    match offer.answer(&hello) {
        Ok((accept, session)) => {
            write_frame(
                &mut send,
                &Frame::request(0, &accept).map_err(ConnError::from)?,
            )
            .await?;
            tracing::debug!(peer = %conn.remote_id().fmt_short(), version = %session.version, "accepted");
            Ok(PeerConnection::start(conn, session, send, recv))
        }
        Err((reject, err)) => {
            write_frame(
                &mut send,
                &Frame::request(0, &reject).map_err(ConnError::from)?,
            )
            .await?;
            let _ = send.finish();
            // Let the dialer read the reject and close; then close ourselves.
            let _ = tokio::time::timeout(Duration::from_secs(3), conn.closed()).await;
            conn.close(close_code::VERSION_MISMATCH, b"protocol version mismatch");
            Err(err.into())
        }
    }
}

async fn accept_loop(
    endpoint: Endpoint,
    offer: Offer,
    registry: Registry,
    tx: mpsc::Sender<Result<PeerConnection, ConnectError>>,
    pair_tx: mpsc::Sender<Connection>,
    phone_tx: mpsc::Sender<Connection>,
) {
    while let Some(incoming) = endpoint.accept().await {
        let offer = offer.clone();
        let registry = registry.clone();
        let tx = tx.clone();
        let pair_tx = pair_tx.clone();
        let phone_tx = phone_tx.clone();
        tokio::spawn(async move {
            // The allow-list hook has already run when this resolves.
            let conn = match incoming.await {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!(error = %e, "incoming connection failed");
                    return;
                }
            };
            if conn.alpn() == PAIR_ALPN {
                let _ = pair_tx.send(conn).await;
                return;
            }
            if conn.alpn() == PHONE_ALPN {
                register(&registry, &conn);
                if phone_tx.try_send(conn.clone()).is_err() {
                    conn.close(close_code::NOT_ALLOWED, b"no phones here");
                }
                return;
            }
            let peer = conn.remote_id().fmt_short().to_string();
            let result = match tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                listen_handshake(conn.clone(), &offer),
            )
            .await
            {
                Ok(Ok(pc)) => {
                    register(&registry, &conn);
                    Ok(pc)
                }
                Ok(Err(e)) => {
                    tracing::warn!(%peer, error = %e, "handshake failed");
                    conn.close(close_code::PROTOCOL_ERROR, b"handshake failed");
                    Err(e)
                }
                Err(_) => {
                    conn.close(close_code::PROTOCOL_ERROR, b"handshake timeout");
                    Err(ConnectError::Timeout { peer })
                }
            };
            let _ = tx.send(result).await;
        });
    }
}

async fn revocation_loop(allow: AllowList, registry: Registry) {
    let mut changes = allow.subscribe();
    while changes.changed().await.is_ok() {
        let mut r = registry.lock().unwrap_or_else(PoisonError::into_inner);
        r.retain(|(peer, weak)| {
            let Some(conn) = weak.upgrade() else {
                return false;
            };
            let allowed = if conn.alpn() == PHONE_ALPN {
                allow.phone_gateway(peer).is_some()
            } else {
                allow.contains(peer)
            };
            if allowed {
                true
            } else {
                tracing::info!(peer = %peer.fmt_short(), "device revoked; closing its connection");
                conn.close(close_code::REVOKED, b"device revoked");
                false
            }
        });
    }
}
