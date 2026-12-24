//! The direct way from the phone and TV apps to a computer, from any network
//! (ADR 0095).
//!
//! The apps speak HTTP, with `fetch` and the system's video player. This
//! listens on 127.0.0.1, which only the phone itself can reach, and carries
//! every connection as one stream of a QUIC connection to the computer
//! ([`hopdir_proto::PHONE_ALPN`]), whose phone server answers it. It holds no
//! logic of Hopdir's own: who the computers are comes from the app, and the
//! computer checks every request as on its home network.
//!
//! **Only direct connections are used.** The relay introduces the two and
//! nothing more: if they find no direct path in time, or lose it later, the
//! link closes and the app goes on through the server, which is faster than
//! the relay.
//!
//! [`ffi`] is the C interface for the apps' native module.

pub mod ffi;

use std::{
    collections::HashMap,
    fmt,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use hopdir_proto::PHONE_ALPN;
use iroh::{
    Endpoint, EndpointAddr, PublicKey, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey,
    endpoint::{Connection, QuicTransportConfig, presets},
    tls::CaTlsConfig,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::OnceCell,
    task::{AbortHandle, JoinSet},
};

/// How long reaching a computer may take, through the relay or directly.
const CONNECT: Duration = Duration::from_secs(8);
/// How long the two then have to find a direct path.
const FIND_DIRECT: Duration = Duration::from_secs(6);
/// How long a link may be without its direct path before it closes.
const LOST_DIRECT: Duration = Duration::from_secs(5);
/// How often the path is looked at.
const LOOK: Duration = Duration::from_millis(100);
/// Silence after which the computer counts as gone.
const IDLE: Duration = Duration::from_secs(8);
const KEEP_ALIVE: Duration = Duration::from_secs(2);

/// Why a computer is not reached directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkError {
    /// What the server said about the computer makes no sense.
    Route(&'static str),
    /// Networking on this device failed.
    Local(String),
    /// The computer did not answer.
    Connect(String),
    /// It answered, but only through the relay.
    NotDirect,
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Route(what) => write!(f, "the computer's {what} is not valid"),
            Self::Local(e) => write!(f, "cannot start networking: {e}"),
            Self::Connect(e) => write!(f, "the computer did not answer: {e}"),
            Self::NotDirect => write!(f, "no direct path to the computer"),
        }
    }
}

impl std::error::Error for LinkError {}

/// Where a computer is (`hopdir_ipc::app::FarRoute`).
#[derive(Debug, Clone)]
pub struct Computer {
    addr: EndpointAddr,
}

impl Computer {
    /// From the computer's public key, relay and addresses. Addresses that
    /// cannot be read are left out: a newer computer may know other kinds.
    pub fn new<'a>(
        node: &str,
        relay: Option<&str>,
        addresses: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, LinkError> {
        let node: PublicKey = node.parse().map_err(|_| LinkError::Route("key"))?;
        let mut addr = EndpointAddr::new(node);
        if let Some(r) = relay {
            let url: RelayUrl = r.parse().map_err(|_| LinkError::Route("relay"))?;
            addr = addr.with_relay_url(url);
        }
        for a in addresses {
            if let Ok(a) = a.parse::<SocketAddr>() {
                addr = addr.with_ip_addr(a);
            }
        }
        Ok(Self { addr })
    }
}

/// This device's side: one endpoint, and an open link per computer.
#[derive(Debug)]
pub struct Links {
    key: SecretKey,
    roots: CaTlsConfig,
    endpoint: OnceCell<Endpoint>,
    open: Arc<Mutex<HashMap<u16, AbortHandle>>>,
}

impl Default for Links {
    fn default() -> Self {
        Self::new()
    }
}

impl Links {
    /// With a new key: it means nothing until the app has told the server
    /// about it, and is never stored. Networking starts with the first
    /// [`Self::open`].
    pub fn new() -> Self {
        Self::with_roots(CaTlsConfig::embedded())
    }

    /// Like [`Self::new`], trusting `roots` for the relay's certificate.
    pub fn with_roots(roots: CaTlsConfig) -> Self {
        Self {
            key: SecretKey::generate(),
            roots,
            endpoint: OnceCell::new(),
            open: Arc::default(),
        }
    }

    /// The public key computers will see (hex).
    pub fn key(&self) -> String {
        self.key.public().to_string()
    }

    async fn endpoint(&self) -> Result<&Endpoint, LinkError> {
        self.endpoint
            .get_or_try_init(|| async {
                let idle = IDLE
                    .try_into()
                    .map_err(|_| LinkError::Local("idle timeout".into()))?;
                let transport = QuicTransportConfig::builder()
                    .keep_alive_interval(KEEP_ALIVE)
                    .default_path_keep_alive_interval(KEEP_ALIVE)
                    .max_idle_timeout(Some(idle))
                    .build();
                // `Minimal`: no third-party relay or DNS (ADR 0018).
                Endpoint::builder(presets::Minimal)
                    .secret_key(self.key.clone())
                    .transport_config(transport)
                    .relay_mode(RelayMode::Custom(RelayMap::empty()))
                    .ca_tls_config(self.roots.clone())
                    .bind()
                    .await
                    .map_err(|e| LinkError::Local(e.to_string()))
            })
            .await
    }

    /// Connects to `computer` and answers with the port on 127.0.0.1 that
    /// leads to its phone server, once there is a direct path.
    pub async fn open(&self, computer: Computer) -> Result<u16, LinkError> {
        let endpoint = self.endpoint().await?;
        for url in computer.addr.relay_urls() {
            // Its address discovery tells this device its public address.
            let relay = RelayConfig::new(url.clone(), Some(Default::default()));
            endpoint.insert_relay(url.clone(), Arc::new(relay)).await;
        }
        let conn = tokio::time::timeout(CONNECT, endpoint.connect(computer.addr, PHONE_ALPN))
            .await
            .map_err(|_| LinkError::Connect("timed out".into()))?
            .map_err(|e| LinkError::Connect(e.to_string()))?;
        if !direct_within(&conn, FIND_DIRECT).await {
            let why = conn.close_reason();
            conn.close(0u32.into(), b"not direct");
            return Err(why.map_or(LinkError::NotDirect, |e| LinkError::Connect(e.to_string())));
        }
        let local = |e: std::io::Error| LinkError::Local(e.to_string());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(local)?;
        let port = listener.local_addr().map_err(local)?.port();
        let mut links = lock(&self.open);
        let forget = Forget(Arc::clone(&self.open), port);
        let task = tokio::spawn(async move {
            let _forget = forget;
            carry(listener, conn).await;
        });
        links.insert(port, task.abort_handle());
        Ok(port)
    }

    /// Closes the link at `port`, with everything on it.
    pub fn close(&self, port: u16) {
        let task = lock(&self.open).remove(&port);
        if let Some(t) = task {
            t.abort();
        }
    }

    /// The device may be on another network, or was asleep.
    pub async fn network_changed(&self) {
        if let Some(e) = self.endpoint.get() {
            e.network_change().await;
        }
    }
}

type Open = Arc<Mutex<HashMap<u16, AbortHandle>>>;

fn lock(open: &Open) -> std::sync::MutexGuard<'_, HashMap<u16, AbortHandle>> {
    open.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Takes a link that ended by itself off the list. Its port is free only
/// after that, so a new link cannot be taken for it.
struct Forget(Open, u16);

impl Drop for Forget {
    fn drop(&mut self) {
        lock(&self.0).remove(&self.1);
    }
}

fn is_direct(conn: &Connection) -> bool {
    conn.paths().iter().any(|p| p.is_selected() && p.is_ip())
}

async fn direct_within(conn: &Connection, wait: Duration) -> bool {
    let found = async {
        while !is_direct(conn) {
            tokio::select! {
                _ = conn.closed() => return false,
                () = tokio::time::sleep(LOOK) => {}
            }
        }
        true
    };
    tokio::time::timeout(wait, found).await.unwrap_or(false)
}

/// Resolves when `conn` has been without a direct path for [`LOST_DIRECT`].
async fn direct_lost(conn: &Connection) {
    loop {
        tokio::time::sleep(LOOK * 5).await;
        if !is_direct(conn) && !direct_within(conn, LOST_DIRECT).await {
            return;
        }
    }
}

/// Closes a connection when its link ends, also when that is aborted.
struct CloseOnDrop(Connection);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close(0u32.into(), b"");
    }
}

/// Carries every local connection until the direct path or the computer is
/// gone. The port closes with it, so the app notices at once.
async fn carry(listener: TcpListener, conn: Connection) {
    let conn = CloseOnDrop(conn);
    // Ends with this function.
    let mut streams = JoinSet::new();
    let lost = direct_lost(&conn.0);
    tokio::pin!(lost);
    loop {
        tokio::select! {
            _ = conn.0.closed() => return,
            () = &mut lost => {
                tracing::info!("the direct path was lost");
                return;
            }
            Some(_) = streams.join_next() => {}
            accepted = listener.accept() => match accepted {
                Ok((tcp, _)) => {
                    streams.spawn(carry_one(tcp, conn.0.clone()));
                }
                // iOS takes the socket away from a suspended app.
                Err(e) => {
                    tracing::info!(error = %e, "the local port was lost");
                    return;
                }
            }
        }
    }
}

async fn carry_one(mut tcp: TcpStream, conn: Connection) {
    let _ = tcp.set_nodelay(true);
    let Ok((send, recv)) = conn.open_bi().await else {
        return;
    };
    let mut far = tokio::io::join(recv, send);
    let _ =
        tokio::io::copy_bidirectional_with_sizes(&mut tcp, &mut far, 64 * 1024, 256 * 1024).await;
}
