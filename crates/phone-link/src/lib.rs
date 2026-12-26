//! The way from the phone and TV apps to a computer, from any network
//! (ADR 0095, ADR 0106).
//!
//! The apps speak HTTP, with `fetch` and the system's video player. This
//! listens on 127.0.0.1, which only the phone itself can reach, and carries
//! every connection as one stream of a QUIC connection to the computer
//! ([`hopdir_proto::PHONE_ALPN`]), whose phone server answers it. It holds no
//! logic of Hopdir's own: who the computers are comes from the app.
//!
//! The key that opens the computers is made here and kept by the app on the
//! device; nobody else ever has it. The connection starts through the relay
//! and moves to a direct path as soon as there is one. Without one it stays
//! on the relay (ADR 0105), which carries only encrypted packets. There is no
//! other way: nothing goes through the server.
//!
//! [`share`] serves one video to a TV at home, for AirPlay.
//!
//! [`ffi`] is the C interface for the native module on iOS and tvOS, and
//! `android` the one for Android.

#[cfg(target_os = "android")]
pub mod android;
pub mod ffi;
pub mod share;
mod trust;

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use hopdir_proto::{PHONE_ALPN, PHONE_TOKEN_LEN, on_one_network};
use iroh::{
    Endpoint, EndpointAddr, PublicKey, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey,
    TransportAddr,
    endpoint::{Connection, LocalTransportAddr, QuicTransportConfig, presets},
    tls::CaTlsConfig,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::OnceCell,
    task::{AbortHandle, JoinSet},
};

/// How long reaching a computer may take, through the relay or directly.
const CONNECT: Duration = Duration::from_secs(8);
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
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Route(what) => write!(f, "the computer's {what} is not valid"),
            Self::Local(e) => write!(f, "cannot start networking: {e}"),
            Self::Connect(e) => write!(f, "the computer did not answer: {e}"),
        }
    }
}

impl std::error::Error for LinkError {}

/// Where a computer is (`hopdir_ipc::app::Computer`).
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

/// How a link reaches its computer now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// Through the relay, which cannot read it.
    Relay,
    /// Directly, over the internet.
    Direct,
    /// Directly, on one network.
    SameNetwork,
}

impl Way {
    /// As the apps get it: 0 through the relay, 1 directly, 2 directly on one
    /// network, -1 if there is no link.
    pub(crate) fn number(way: Option<Self>) -> i32 {
        match way {
            None => -1,
            Some(Self::Relay) => 0,
            Some(Self::Direct) => 1,
            Some(Self::SameNetwork) => 2,
        }
    }
}

/// This device's side: one endpoint, and an open link per computer.
#[derive(Debug)]
pub struct Links {
    key: SecretKey,
    token: String,
    share: Mutex<Option<share::Share>>,
    roots: CaTlsConfig,
    relay_only: bool,
    endpoint: OnceCell<Endpoint>,
    open: Open,
}

/// An open link, by its local port in [`Links`].
#[derive(Debug)]
struct Link {
    task: AbortHandle,
    conn: Connection,
}

impl Default for Links {
    fn default() -> Self {
        Self::new()
    }
}

impl Links {
    /// With a new key, which the app keeps ([`Self::secret`]) and tells the
    /// server the public half of. Networking starts with the first
    /// [`Self::open`].
    pub fn new() -> Self {
        Self::with_key(SecretKey::generate())
    }

    /// With the key the app kept; `None` if `secret` is not one.
    pub fn from_secret(secret: &str) -> Option<Self> {
        Some(Self::with_key(SecretKey::from_bytes(&unhex(secret)?)))
    }

    fn with_key(key: SecretKey) -> Self {
        Self {
            key,
            // As random as a key, and as long as the token must be.
            token: random_hex(),
            share: Mutex::default(),
            roots: CaTlsConfig::embedded(),
            relay_only: false,
            endpoint: OnceCell::new(),
            open: Arc::default(),
        }
    }

    /// Trusts `roots` for the relay's certificate; call it before the first
    /// [`Self::open`].
    #[must_use]
    pub fn trusting(mut self, roots: CaTlsConfig) -> Self {
        self.roots = roots;
        self
    }

    /// Never takes a direct path, as on a network that blocks UDP. For tests
    /// and measurements; call it before the first [`Self::open`].
    #[must_use]
    pub fn relay_only(mut self) -> Self {
        self.relay_only = true;
        self
    }

    /// The public key computers will see (hex).
    pub fn key(&self) -> String {
        self.key.public().to_string()
    }

    /// The key itself (hex), for the device's secure storage only.
    pub fn secret(&self) -> String {
        hex(&self.key.to_bytes())
    }

    /// Signs `message` (hex): proof to the server that the app has the key.
    pub fn sign(&self, message: &[u8]) -> String {
        hex(&self.key.sign(message).to_bytes())
    }

    /// One step of confirming devices (ADR 0107): `keeper` is what the last
    /// step answered under that name, `input` what happened, both JSON.
    pub fn trust(&self, keeper: Option<&str>, input: &str) -> String {
        trust::step(&self.key, keeper, input)
    }

    /// The bearer token of every request over the links. It is new with every
    /// start of the app and only the computers are told: without it, another
    /// app on this device gets nothing from the local ports.
    pub fn token(&self) -> &str {
        &self.token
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
                let mut builder = Endpoint::builder(presets::Minimal)
                    .secret_key(self.key.clone())
                    .transport_config(transport)
                    .relay_mode(RelayMode::Custom(RelayMap::empty()))
                    .ca_tls_config(self.roots.clone());
                if self.relay_only {
                    builder = builder.clear_ip_transports();
                }
                builder
                    .bind()
                    .await
                    .map_err(|e| LinkError::Local(e.to_string()))
            })
            .await
    }

    /// Connects to `computer` and answers with the port on 127.0.0.1 that
    /// leads to its phone server.
    pub async fn open(&self, computer: Computer) -> Result<u16, LinkError> {
        let endpoint = self.endpoint().await?;
        for url in computer.addr.relay_urls() {
            // Its address discovery tells this device its public address.
            let relay = RelayConfig::new(url.clone(), Some(Default::default()));
            endpoint.insert_relay(url.clone(), Arc::new(relay)).await;
        }
        let connect = async {
            let conn = endpoint
                .connect(computer.addr, PHONE_ALPN)
                .await
                .map_err(|e| e.to_string())?;
            let mut s = conn.open_uni().await.map_err(|e| e.to_string())?;
            s.write_all(self.token.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            s.finish().map_err(|e| e.to_string())?;
            Ok(conn)
        };
        let conn = tokio::time::timeout(CONNECT, connect)
            .await
            .map_err(|_| LinkError::Connect("timed out".into()))?
            .map_err(LinkError::Connect)?;
        let local = |e: std::io::Error| LinkError::Local(e.to_string());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(local)?;
        let port = listener.local_addr().map_err(local)?.port();
        let mut links = lock(&self.open);
        let forget = Forget(Arc::clone(&self.open), port);
        let task = tokio::spawn({
            let conn = conn.clone();
            async move {
                let _forget = forget;
                carry(listener, conn).await;
            }
        });
        let task = task.abort_handle();
        links.insert(port, Link { task, conn });
        Ok(port)
    }

    /// Closes the link at `port`, with everything on it.
    pub fn close(&self, port: u16) {
        let link = lock(&self.open).remove(&port);
        if let Some(l) = link {
            l.task.abort();
        }
    }

    /// How the link at `port` reaches its computer now; `None` if there is no
    /// such link.
    pub fn way(&self, port: u16) -> Option<Way> {
        let conn = lock(&self.open).get(&port)?.conn.clone();
        let paths = conn.paths();
        let Some(p) = paths.iter().find(|p| p.is_selected()) else {
            return Some(Way::Relay);
        };
        let near = match p.local_addr() {
            LocalTransportAddr::Ip(ip) => *ip,
            _ => None,
        };
        Some(match p.remote_addr() {
            TransportAddr::Ip(far) if on_one_network(far.ip(), near) => Way::SameNetwork,
            TransportAddr::Ip(_) => Way::Direct,
            _ => Way::Relay,
        })
    }

    /// Serves what `path` names on the link at `port` to a TV on the network
    /// where this device is `on`, and answers with the address for the
    /// player. Ends the share before it. See [`share`].
    pub async fn share(&self, port: u16, path: &str, on: IpAddr) -> Result<String, LinkError> {
        if !lock(&self.open).contains_key(&port) {
            return Err(LinkError::Connect("the connection has ended".into()));
        }
        self.unshare();
        let s = share::Share::start(port, path, &self.token, on).await?;
        let url = s.url().to_owned();
        *self.share.lock().unwrap_or_else(PoisonError::into_inner) = Some(s);
        Ok(url)
    }

    /// Ends the share, if there is one.
    pub fn unshare(&self) {
        self.share
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }

    /// The device may be on another network, or was asleep.
    pub async fn network_changed(&self) {
        if let Some(e) = self.endpoint.get() {
            e.network_change().await;
        }
    }
}

impl Drop for Links {
    fn drop(&mut self) {
        // With another key, or none, nothing of this one stays open.
        for (_, l) in lock(&self.open).drain() {
            l.task.abort();
        }
    }
}

/// 32 random bytes, hex.
fn random_hex() -> String {
    hex(&SecretKey::generate().to_bytes())
}

const _: () = assert!(PHONE_TOKEN_LEN == 64, "the token is 32 bytes, hex");

fn hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0; 32];
    for (o, i) in out.iter_mut().zip((0..64).step_by(2)) {
        *o = u8::from_str_radix(&s[i..i + 2], 16).ok()?;
    }
    Some(out)
}

type Open = Arc<Mutex<HashMap<u16, Link>>>;

fn lock(open: &Open) -> std::sync::MutexGuard<'_, HashMap<u16, Link>> {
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

/// Closes a connection when its link ends, also when that is aborted.
struct CloseOnDrop(Connection);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close(0u32.into(), b"");
    }
}

/// Carries every local connection until the computer is gone. The port closes with it, so the app notices at once.
async fn carry(listener: TcpListener, conn: Connection) {
    let conn = CloseOnDrop(conn);
    // Ends with this function.
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            _ = conn.0.closed() => return,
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
