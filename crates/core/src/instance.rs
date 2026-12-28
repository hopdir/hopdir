//! A running Hopdir device: its node, known devices, optional serving, and
//! connections to other devices (README §4).
//!
//! Until the daemon exists (milestone 05), the CLI runs one of these itself.

use std::{
    collections::HashMap,
    num::NonZeroUsize,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use hopdir_net::{
    Backoff, BindError, ConnectError, DeviceKey, LinkState, NetConfig, Node, PathKind,
    PeerConnection, PeerLink, RelaySetting,
};
use hopdir_serve::{Server, ShareError, ShareRegistry};
use iroh::PublicKey;
use serde::{Deserialize, Serialize};

use crate::{
    client::RemoteFs,
    devices::{DeviceBook, DeviceError},
    home::Home,
};

/// Optional settings from `config.toml`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// UDP port to listen on; 0 or absent lets the OS choose.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub port: u16,
    /// Relay URL, or absent for none. The coordinator supplies it from
    /// milestone 06 on; until then relays are opt-in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// Find devices on the local network (default on).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_discovery: Option<bool>,
    /// Keep the computer awake while the daemon runs (default off, README §11).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keep_awake: bool,
    /// Local cache size in MiB (default 10240; 0 turns the cache off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_mib: Option<u64>,
    /// Cache folder (default: `cache` in the configuration folder).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_dir: Option<std::path::PathBuf>,
    /// Keep the cache key in a file next to the device key instead of the
    /// OS keychain (headless machines; tests).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cache_key_in_file: bool,
    /// Where the combined file system is mounted; the daemon mounts it
    /// again when it starts. Set by `hopdir mount`, cleared by `unmount`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount: Option<std::path::PathBuf>,
    /// What AI agents may see through `hopdir mcp` (off by default).
    #[serde(default, skip_serializing_if = "is_default")]
    pub agents: hopdir_ipc::AgentAccess,
    /// HTTPS port of the phone server on the home network (default 47843;
    /// the certificate is served on the next port while pairing). 0 lets
    /// the OS choose (tests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone_port: Option<u16>,
    /// Count this installation (default on, ADR 0085): a random id, the
    /// system and the version, once a day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats: Option<bool>,
    /// Check for updates once a day (default on, ADR 0038).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_check: Option<bool>,
    /// `stable` (default) or `beta`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_channel: Option<String>,
    /// Where manifests are served (default `https://releases.hopdir.com`).
    /// They must still be signed with the release key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_url: Option<String>,
    /// This device's name as other devices show it (ADR 0041). Default:
    /// its name in the account, else the host name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// ffmpeg and ffprobe for playing any video on the phone (ADR 0070).
    #[serde(default, skip_serializing_if = "is_default")]
    pub media: hopdir_serve::media::ToolsSettings,
    /// A folder for what other devices delete here, instead of the system's
    /// Trash: for machines without one. On the same disk as the shares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trash_dir: Option<std::path::PathBuf>,
}

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

impl Settings {
    /// The cache limit in bytes; 0 means off.
    pub fn cache_limit(&self) -> u64 {
        self.cache_mib
            .map_or(hopdir_cache::DEFAULT_LIMIT, |m| m.saturating_mul(1 << 20))
    }

    /// The cache folder.
    pub fn cache_dir(&self, home: &Home) -> std::path::PathBuf {
        self.cache_dir.clone().unwrap_or_else(|| home.cache_dir())
    }
}

impl Settings {
    /// Reads `config.toml`; missing means defaults.
    pub fn load(home: &Home) -> Result<Self, StartError> {
        match std::fs::read_to_string(home.config_file()) {
            Ok(t) => toml::from_str(&t).map_err(|e| StartError::Config(e.to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(StartError::Config(e.to_string())),
        }
    }

    /// Writes `config.toml`.
    pub fn save(&self, home: &Home) -> Result<(), StartError> {
        let text = toml::to_string(self).map_err(|e| StartError::Config(e.to_string()))?;
        home.ensure()
            .and_then(|()| crate::devices::write_atomic(&home.config_file(), text.as_bytes()))
            .map_err(|e| StartError::Config(e.to_string()))
    }
}

fn is_zero(n: &u16) -> bool {
    *n == 0
}

/// How to start.
#[derive(Clone, Debug, Default)]
pub struct StartOptions {
    /// Serve the folders in `shares.toml` to known devices.
    pub serve: bool,
    /// Overrides the port from `config.toml`.
    pub port: Option<u16>,
}

/// What decides the icon of a computer (ADR 0112).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Look {
    /// Its operating system (`windows`, `macos`, `linux`), if known.
    pub os: Option<String>,
    /// The icon its user chose, if any.
    pub icon: Option<String>,
}

/// A running device.
#[derive(Clone)]
pub struct Instance {
    node: Node,
    devices: Arc<RwLock<DeviceBook>>,
    server: Option<Server>,
    conns: Arc<Mutex<HashMap<PublicKey, PeerConnection>>>,
    /// Connections other devices opened to this one (for their state: a
    /// device that reaches us is online even if we cannot reach it).
    inbound: Arc<Mutex<HashMap<PublicKey, PeerConnection>>>,
    /// Kept-open links to every known device (daemon mode).
    links: Option<Arc<Mutex<HashMap<PublicKey, PeerLink>>>>,
    /// The local block cache, if on (milestone 07).
    cache: Arc<RwLock<Option<Arc<hopdir_cache::Cache>>>>,
    /// This device's own name, for local access to its shares (ADR 0037).
    self_name: Arc<RwLock<Option<String>>>,
    /// The in-process session that answers local access.
    local: Arc<std::sync::OnceLock<Arc<hopdir_serve::ServeSession>>>,
    /// How the account's devices look, this one included.
    looks: Arc<RwLock<HashMap<PublicKey, Look>>>,
    /// Names other devices gave themselves, cleaned (ADR 0041).
    names: Arc<Mutex<HashMap<PublicKey, String>>>,
    /// Counts changes of `names`.
    names_changed: tokio::sync::watch::Sender<u64>,
}

/// What this device knows about another one right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceState {
    /// Name from `devices.toml`.
    pub name: String,
    /// Its key.
    pub key: PublicKey,
    /// Connected now.
    pub online: bool,
    /// How the connection runs, if online.
    pub path: PathKind,
    /// Directly, over a network both are on.
    pub same_network: bool,
    /// Round trip of the path in use, if online.
    pub rtt: Option<Duration>,
    /// Why the last attempt to reach it failed, if it did.
    pub last_error: Option<String>,
}

impl std::fmt::Debug for Instance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Instance")
            .field("id", &self.node.id())
            .finish()
    }
}

impl Instance {
    /// Loads the key, devices and (if serving) shares from `home`, and starts.
    pub async fn start(home: &Home, opts: StartOptions) -> Result<Self, StartError> {
        home.ensure()
            .map_err(|e| StartError::Config(e.to_string()))?;
        let settings = Settings::load(home)?;
        let key = DeviceKey::load_or_create(&home.key_file())
            .map_err(|e| StartError::Key(e.to_string()))?;
        let devices = DeviceBook::load(&home.devices_file())?;
        let mut config = NetConfig::new(key);
        config.port = opts.port.unwrap_or(settings.port);
        config.lan_discovery = settings.lan_discovery.unwrap_or(true);
        config.relay = match &settings.relay {
            None => RelaySetting::Disabled,
            Some(url) => RelaySetting::Relays {
                servers: vec![hopdir_net::RelayServer {
                    url: url
                        .parse()
                        .map_err(|e| StartError::Config(format!("relay {url:?}: {e}")))?,
                    quic_port: Some(hopdir_net::DEFAULT_RELAY_QUIC_PORT),
                }],
                roots: hopdir_net::TlsRoots::WebPki,
            },
        };
        let server = if opts.serve {
            let shares = ShareRegistry::load(&home.shares_file())?;
            let threads = NonZeroUsize::new(2).unwrap_or(NonZeroUsize::MIN);
            let trash = settings.trash_dir.clone().map_or(
                hopdir_serve::TrashBin::System,
                hopdir_serve::TrashBin::Folder,
            );
            let server = Server::with_trash(shares, threads, trash)
                .map_err(|e| StartError::Config(e.to_string()))?;
            // Before anyone can connect.
            let access = crate::access::AccessBook::load(home)
                .map_err(|e| StartError::Config(e.to_string()))?;
            server.set_writers(access.writers());
            Some(server)
        } else {
            None
        };
        Self::with_parts(config, devices, server).await
    }

    /// Starts from explicit parts (tests, embedding).
    pub async fn with_parts(
        config: NetConfig,
        devices: DeviceBook,
        server: Option<Server>,
    ) -> Result<Self, StartError> {
        for d in devices.iter() {
            config.allow.insert(d.key);
        }
        let node = Node::bind(config).await?;
        for d in devices.iter() {
            if !d.addrs.is_empty() {
                node.add_peer_addr(d.endpoint_addr());
            }
        }
        let me = Self {
            node,
            devices: Arc::new(RwLock::new(devices)),
            server,
            conns: Arc::default(),
            inbound: Arc::default(),
            links: None,
            cache: Arc::default(),
            self_name: Arc::default(),
            local: Arc::default(),
            looks: Arc::default(),
            names: Arc::default(),
            names_changed: tokio::sync::watch::Sender::new(0),
        };
        if me.server.is_some() {
            tokio::spawn(me.clone().accept_loop());
        }
        Ok(me)
    }

    async fn accept_loop(self) {
        let Some(server) = self.server.clone() else {
            return;
        };
        while let Some(incoming) = self.node.accept().await {
            match incoming {
                Ok(conn) => {
                    let server = server.clone();
                    tracing::info!(peer = %conn.peer(), "device connected");
                    lock(&self.inbound).insert(conn.peer(), conn.clone());
                    if let Some(name) = self.self_name() {
                        send_name(&conn, &name);
                    }
                    tokio::spawn(async move { server.serve(conn).await });
                }
                Err(e) => tracing::debug!(error = %e, "incoming connection failed"),
            }
        }
    }

    /// This device's id.
    pub fn id(&self) -> PublicKey {
        self.node.id()
    }

    /// The network node.
    pub fn node(&self) -> &Node {
        &self.node
    }

    /// Keeps a connection open to every known device, reconnecting with
    /// backoff, so their state is known at all times (the daemon does this).
    #[must_use]
    pub fn keep_connected(mut self) -> Self {
        let links: HashMap<PublicKey, PeerLink> = self
            .devices()
            .iter()
            .map(|d| (d.key, self.spawn_link(d.key)))
            .collect();
        self.links = Some(Arc::new(Mutex::new(links)));
        self
    }

    /// Known devices (a snapshot), each under the name it gave itself if
    /// known (ADR 0041).
    pub fn devices(&self) -> DeviceBook {
        let book = self.devices_as_set();
        let names = lock(&self.names);
        if names.is_empty() {
            book
        } else {
            book.with_names(&names)
        }
    }

    /// Known devices under the names they were given with
    /// [`Self::set_devices`].
    fn devices_as_set(&self) -> DeviceBook {
        self.devices
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The names other devices gave themselves (ADR 0041), cleaned.
    pub fn learned_names(&self) -> HashMap<PublicKey, String> {
        lock(&self.names).clone()
    }

    /// Changes whenever another device's name is learned or changes.
    pub fn names_changed(&self) -> tokio::sync::watch::Receiver<u64> {
        self.names_changed.subscribe()
    }

    /// Tells every device connected to this one this device's name, after
    /// it changed (ADR 0041).
    pub fn announce_name(&self) {
        let Some(name) = self.self_name() else {
            return;
        };
        for c in lock(&self.inbound).values().filter(|c| !c.is_closed()) {
            send_name(c, &name);
        }
    }

    fn spawn_link(&self, key: PublicKey) -> PeerLink {
        let link = PeerLink::spawn(self.node.clone(), key, Backoff::default());
        tokio::spawn(learn_name(
            link.watch(),
            key,
            Arc::clone(&self.names),
            self.names_changed.clone(),
        ));
        link
    }

    /// Replaces the known devices: who may connect, where to find them, and
    /// (with [`Self::keep_connected`]) which links to keep. Removed devices
    /// are disconnected at once (README §11).
    pub fn set_devices(&self, book: DeviceBook) {
        self.node.allow().replace(book.iter().map(|d| d.key));
        for d in book.iter() {
            if !d.addrs.is_empty() {
                self.node.add_peer_addr(d.endpoint_addr());
            }
        }
        lock(&self.conns).retain(|k, _| book.by_key(k).is_some());
        lock(&self.inbound).retain(|k, c| {
            let keep = book.by_key(k).is_some();
            if !keep {
                c.close();
            }
            keep
        });
        if let Some(links) = &self.links {
            let mut links = lock(links);
            links.retain(|k, _| book.by_key(k).is_some());
            for d in book.iter() {
                links.entry(d.key).or_insert_with(|| self.spawn_link(d.key));
            }
        }
        *self
            .devices
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = book;
    }

    /// Replaces the account's phones and TVs (ADR 0106). They reach the phone
    /// server and nothing else, and are not dialed or listed.
    pub fn set_phones(&self, keys: Vec<PublicKey>) {
        self.node.allow().set_phones(keys);
    }

    /// Whether `key` is a phone of the account now.
    pub fn is_phone(&self, key: &PublicKey) -> bool {
        self.node.allow().is_phone(key)
    }

    /// Whether `device` lets this one change files on it, as far as known
    /// without asking: `false` while it is not connected.
    pub fn writable(&self, device: &str) -> bool {
        if let Some(fs) = self.local_fs(device) {
            return fs.writable();
        }
        let Some(key) = self.devices().get(device).map(|d| d.key) else {
            return false;
        };
        self.links
            .as_ref()
            .and_then(|l| lock(l).get(&key).and_then(PeerLink::current))
            .or_else(|| lock(&self.conns).get(&key).cloned())
            .filter(|c| !c.is_closed())
            .is_some_and(|c| RemoteFs::new(c).writable())
    }

    /// The state of every known device. Cheap: no network traffic.
    pub fn device_states(&self) -> Vec<DeviceState> {
        let links = self.links.as_ref().map(|l| lock(l));
        let conns = lock(&self.conns);
        let inbound = lock(&self.inbound);
        self.devices()
            .iter()
            .map(|d| {
                let (conn, last_error) = match links.as_ref().and_then(|l| l.get(&d.key)) {
                    Some(link) => match &*link.watch().borrow() {
                        LinkState::Connected(c) => (Some(c.clone()), None),
                        LinkState::Connecting { last_error, .. } => (None, last_error.clone()),
                    },
                    None => (conns.get(&d.key).cloned(), None),
                };
                let conn = conn
                    .filter(|c| !c.is_closed())
                    .or_else(|| inbound.get(&d.key).filter(|c| !c.is_closed()).cloned());
                DeviceState {
                    name: d.name.clone(),
                    key: d.key,
                    online: conn.is_some(),
                    path: conn
                        .as_ref()
                        .map_or(PathKind::None, PeerConnection::path_kind),
                    same_network: conn.as_ref().is_some_and(PeerConnection::same_network),
                    rtt: conn.as_ref().and_then(PeerConnection::rtt),
                    last_error,
                }
            })
            .collect()
    }

    /// Reads from other devices go through `cache` (or not, with `None`).
    pub fn set_cache(&self, cache: Option<Arc<hopdir_cache::Cache>>) {
        *self
            .cache
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = cache;
    }

    /// The cache, if on.
    pub fn cache(&self) -> Option<Arc<hopdir_cache::Cache>> {
        self.cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The server, if serving.
    pub fn server(&self) -> Option<&Server> {
        self.server.as_ref()
    }

    /// File access on a device by name, connecting if needed.
    pub async fn remote(&self, device: &str) -> Result<RemoteFs, StartError> {
        if let Some(fs) = self.local_fs(device) {
            return Ok(fs);
        }
        let key = self
            .devices()
            .get(device)
            .ok_or_else(|| StartError::UnknownDevice(device.to_owned()))?
            .key;
        if let Some(c) = self
            .links
            .as_ref()
            .and_then(|l| lock(l).get(&key).and_then(PeerLink::current))
            .filter(|c| !c.is_closed())
        {
            return Ok(RemoteFs::new(c).with_cache(self.cache()));
        }
        if let Some(c) = lock(&self.conns).get(&key).filter(|c| !c.is_closed()) {
            return Ok(RemoteFs::new(c.clone()).with_cache(self.cache()));
        }
        let conn = tokio::time::timeout(Duration::from_secs(15), self.node.connect(key))
            .await
            .map_err(|_| StartError::Unreachable(device.to_owned()))?
            .map_err(|e| StartError::Connect(device.to_owned(), e))?;
        lock(&self.conns).insert(key, conn.clone());
        Ok(RemoteFs::new(conn).with_cache(self.cache()))
    }

    /// Names this device, so that `remote(name)` reads its own shares in
    /// process (the phone's home route, ADR 0037). `None` turns that off.
    /// Devices already connected to this one hear the new name (ADR 0041).
    pub fn set_self_name(&self, name: Option<String>) {
        let changed = {
            let mut cur = self.self_name.write().unwrap_or_else(|e| e.into_inner());
            let changed = *cur != name;
            *cur = name;
            changed
        };
        if changed {
            self.announce_name();
        }
    }

    /// Tells how the account's devices look, as far as is known.
    pub fn set_looks(&self, looks: HashMap<PublicKey, Look>) {
        *self.looks.write().unwrap_or_else(|e| e.into_inner()) = looks;
    }

    /// How `device` looks (this one's name included). Devices paired without
    /// an account do not tell.
    pub fn look_of(&self, device: &str) -> Look {
        let me = self.self_name().as_deref() == Some(device);
        let key = if me {
            Some(self.id())
        } else {
            self.devices().get(device).map(|d| d.key)
        };
        let looks = self.looks.read().unwrap_or_else(|e| e.into_inner());
        let look = key.and_then(|k| looks.get(&k).cloned());
        let mut look = look.unwrap_or_default();
        if me {
            look.os = Some(crate::coord::os_name().to_owned());
        }
        look
    }

    /// This device's own name, if set.
    pub fn self_name(&self) -> Option<String> {
        self.self_name
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Its own shares as a [`RemoteFs`], if `device` is this device's name
    /// and it serves: the same request handling and path checks as for
    /// another device, without the network.
    fn local_fs(&self, device: &str) -> Option<RemoteFs> {
        let server = self.server.as_ref()?;
        if self.self_name().as_deref() != Some(device) {
            return None;
        }
        let session = self.local.get_or_init(|| {
            // Change notifications have no listener here.
            let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
            Arc::new(server.session(tx))
        });
        Some(RemoteFs::local(Arc::clone(session)))
    }

    /// Closes connections and the node.
    pub async fn shutdown(&self) {
        if let Some(links) = &self.links {
            lock(links).clear();
        }
        for (_, c) in lock(&self.conns).drain().chain(lock(&self.inbound).drain()) {
            c.close();
        }
        self.node.close().await;
    }
}

/// Sends this device's name on a connection another device opened.
fn send_name(conn: &PeerConnection, name: &str) {
    let body = hopdir_proto::fs::DeviceName {
        name: name.to_owned(),
    };
    match hopdir_proto::Frame::new(hopdir_proto::MessageKind::DEVICE_NAME, 0, &body) {
        Ok(f) => {
            let _ = conn.send_event(f);
        }
        Err(e) => tracing::warn!(error = %e, "device name not sent"),
    }
}

/// Records the names a device gives itself on the link's connections,
/// for as long as the link exists. Holding each connection's session keeps
/// its events read even when nothing is browsed.
async fn learn_name(
    mut state: tokio::sync::watch::Receiver<LinkState>,
    key: PublicKey,
    names: Arc<Mutex<HashMap<PublicKey, String>>>,
    changed: tokio::sync::watch::Sender<u64>,
) {
    loop {
        let conn = match &*state.borrow_and_update() {
            LinkState::Connected(c) if !c.is_closed() => Some(c.clone()),
            _ => None,
        };
        if let Some(conn) = conn {
            let session = crate::session::ClientSession::of(&conn);
            let mut rx = session.peer_name();
            loop {
                let raw = rx.borrow_and_update().clone();
                if let Some(name) = raw.as_deref().and_then(crate::devices::clean_name) {
                    let mut all = lock(&names);
                    if all.get(&key) != Some(&name) {
                        tracing::info!(peer = %key.fmt_short(), %name, "device name");
                        all.insert(key, name);
                        drop(all);
                        changed.send_modify(|n| *n += 1);
                    }
                }
                if session.is_closed() {
                    break;
                }
                tokio::select! {
                    r = rx.changed() => if r.is_err() { break },
                    r = state.changed() => {
                        if r.is_err() {
                            return;
                        }
                        break;
                    }
                }
            }
            if session.is_closed() && state.changed().await.is_err() {
                return;
            }
        } else if state.changed().await.is_err() {
            return;
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Why the device could not start or reach another device.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// Bad `config.toml` or folder.
    #[error("configuration: {0}")]
    Config(String),
    /// The device key could not be read or created.
    #[error("device key: {0}")]
    Key(String),
    /// Bad `devices.toml`.
    #[error(transparent)]
    Devices(#[from] DeviceError),
    /// Bad `shares.toml`.
    #[error(transparent)]
    Shares(#[from] ShareError),
    /// The network could not start.
    #[error(transparent)]
    Bind(#[from] BindError),
    /// The device is not in `devices.toml`.
    #[error("unknown device {0:?}; add it with `hopdir devices add`")]
    UnknownDevice(String),
    /// No answer from the device.
    #[error("{0} is not reachable (offline, or not on this network)")]
    Unreachable(String),
    /// The connection failed.
    #[error("cannot connect to {0}: {1}")]
    Connect(String, ConnectError),
    /// A new version failed to start; the old one is back (ADR 0038).
    #[error("{0}")]
    RolledBack(String),
}
