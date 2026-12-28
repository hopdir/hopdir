//! What `hopdird` runs: a device that serves its shares, keeps links to
//! the user's other devices, and answers the local API (README §5.1,
//! ADR 0023). When signed in to a coordinator (ADR 0025) the account's
//! devices are added to those in `devices.toml`, and kept current.
//! The `hopdird` binary only adds logging and signals.

use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use hopdir_cache::{Cache, CacheKey, KeySource};
use hopdir_ipc::{
    Access, AccountInfo, ApiError, CacheInfo, DeviceAccess, DeviceInfo, Endpoint, Event, Events,
    Handler, Listener, MediaInfo, Request, Response, ShareInfo, Status,
};
use hopdir_net::{DeviceKey, PathKind};
use hopdir_proto::coord::{DeviceList, TrustKind};
use hopdir_serve::media::{Tools, ToolsError};
use iroh::{EndpointAddr, PublicKey};
use tokio::sync::{Notify, mpsc};

use crate::{
    CopyOptions, Device, DeviceBook, Home, Instance, Settings, StartError, StartOptions,
    access::AccessBook,
    account::{Account, DEFAULT_SERVER},
    coord::{self, SyncEvent},
    instance::DeviceState,
    keep_awake::KeepAwake,
    ops::{self, Refused},
    phone::PhoneClient,
    sharing,
};

mod trust;

/// What hosts the daemon's logic (ADR 0035).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Role {
    /// `hopdird` on a computer: serves shares, mounts, answers the local
    /// API socket.
    #[default]
    Desktop,
    /// A client called in-process, such as one inside another program
    /// (ADR 0035). Serves nothing, mounts nothing, and neither writes nor
    /// reads files on its own machine. What it may change on the user's
    /// computers, each of them decides (ADR 0076).
    Client,
}

impl Role {
    /// Why this host does not take `request`, if it does not.
    pub fn refuses(self, request: &Request) -> Option<&'static str> {
        match (self, request) {
            (_, Request::Hello { .. }) => Some("already connected"),
            (
                Self::Client,
                Request::Share { .. }
                | Request::Unshare { .. }
                | Request::Mount { .. }
                | Request::Unmount
                | Request::SetIcon { .. }
                | Request::SetKeepAwake { .. }
                | Request::SetStats { .. }
                | Request::PairStart
                | Request::PairStop
                | Request::PairAnswer { .. }
                | Request::SetName { .. }
                | Request::Agents
                | Request::SetAgents { .. }
                | Request::Agent { .. }
                | Request::Copy { .. }
                | Request::Put { .. }
                | Request::Access
                | Request::SetAccess { .. }
                | Request::Login { .. }
                | Request::Logout
                | Request::PhonePair
                | Request::Phones
                | Request::RemovePhone { .. }
                | Request::Stop,
            ) => Some("not available to a phone's client"),
            _ => None,
        }
    }
}

/// How often subscribers' device states are compared.
const DEVICE_POLL: Duration = Duration::from_millis(500);

/// The coordinator side of the daemon.
#[derive(Debug, Default)]
struct Cloud {
    account: Option<Account>,
    /// The account's other devices, from the last list.
    devices: Vec<Device>,
    /// Keys of those devices, to tell them apart from manual ones.
    keys: Vec<PublicKey>,
    /// What the server last said of each: connected now, and when it was
    /// last seen (Unix seconds).
    seen: Vec<(PublicKey, bool, Option<i64>)>,
    /// The account's phones and TVs, with their names: they may connect to
    /// the phone server, and are never dialed or listed.
    phones: Vec<(PublicKey, String)>,
    /// The server's last list, and whether it is the copy from disk.
    last: Option<(DeviceList, bool)>,
    /// The channel and the task that applies its events.
    tasks: Vec<tokio::task::JoinHandle<()>>,
    /// The account's plan, on a server that charges (ADR 0083).
    plan: Option<hopdir_proto::coord::Plan>,
    /// Why the server refuses the account now: its trial or subscription
    /// has ended (ADR 0083).
    ended: Option<String>,
}

/// How long a change waits for the one in progress before it gives up.
const EDIT_WAIT: Duration = Duration::from_secs(30);

/// A running daemon.
#[derive(Debug)]
pub struct Daemon {
    home: Home,
    inst: Instance,
    key: DeviceKey,
    started: Instant,
    log_file: Option<PathBuf>,
    keep_awake: Mutex<Option<KeepAwake>>,
    /// Serializes edits of the configuration files and sign-in; holds what
    /// the current edit is, so one that waits too long can say what it
    /// waits for.
    edit: tokio::sync::Mutex<&'static str>,
    /// The edit in progress, readable while [`Self::edit`] is held.
    editing: Mutex<&'static str>,
    /// A sign-in is waiting for its code to be approved.
    logging_in: AtomicBool,
    /// The pairing window and its offers (ADR 0086).
    pairing: crate::pair::Pairing,
    cloud: Mutex<Cloud>,
    cloud_connected: AtomicBool,
    /// The name last sent to the account after it was found to differ, so
    /// that it is sent once and not with every list.
    name_sent: Mutex<Option<String>>,
    /// Which devices of the account this one believes in (ADR 0107), while
    /// signed in. Locked after `cloud`, never before it.
    trust: Mutex<Option<hopdir_trust::Keeper>>,
    /// Held while something about it is sent.
    trust_turn: tokio::sync::Mutex<()>,
    /// Held while the devices are worked out and given to the node, so that
    /// an older answer never lands on a newer one.
    applying: Mutex<()>,
    /// Where the cache key is kept, if the cache is on.
    cache_key: Mutex<Option<KeySource>>,
    /// Every AI agent call (README §11a).
    agent_log: crate::agents::AccessLog,
    /// The combined file system, if mounted (README §9).
    mounted: tokio::sync::Mutex<Option<crate::mount::Mounted>>,
    /// Paused (ADR 0033): the node knows no devices, so it connects to none
    /// and accepts none. Not saved.
    paused: AtomicBool,
    /// The same, for the channel to the server.
    pause_told: tokio::sync::watch::Sender<bool>,
    /// Every known device, paused or not (for status while paused).
    book: Mutex<DeviceBook>,
    /// What other devices may do here (ADR 0076).
    access: Mutex<AccessBook>,
    role: Role,
    /// Byte-range streaming of remote files (ADR 0035).
    streamer: Arc<crate::stream::Streamer>,
    /// Loopback media streaming, started on first use.
    stream: tokio::sync::Mutex<Option<crate::stream::StreamServer>>,
    /// The phones' home-network server (ADR 0037), while a phone is paired.
    phone: tokio::sync::Mutex<Option<crate::phone::PhoneServer>>,
    /// ffmpeg for playing any video on the phone (ADR 0070): none until
    /// looked for.
    media: Mutex<Option<Result<Tools, ToolsError>>>,
    /// Videos adapted by computers, relayed to players (ADR 0070).
    relay: crate::media_relay::MediaRelay,
    stop: Notify,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Daemon {
    /// Starts the device from `home`: serving, links to every known device,
    /// the coordinator channel if signed in, and keep-awake if configured.
    pub async fn start(home: Home, log_file: Option<PathBuf>) -> Result<Arc<Self>, StartError> {
        Self::start_as(home, log_file, Role::Desktop).await
    }

    /// Starts as `role`: a client serves nothing and mounts nothing.
    pub async fn start_as(
        home: Home,
        log_file: Option<PathBuf>,
        role: Role,
    ) -> Result<Arc<Self>, StartError> {
        Self::start_on(home, log_file, role, None).await
    }

    /// Like [`Self::start_as`], listening on UDP `port` instead of the one
    /// in `config.toml` (for hosts that run several).
    pub async fn start_on(
        home: Home,
        log_file: Option<PathBuf>,
        role: Role,
        port: Option<u16>,
    ) -> Result<Arc<Self>, StartError> {
        let trial = if role == Role::Desktop {
            match crate::update::on_start(&home, crate::update::VERSION) {
                crate::update::Startup::RolledBack(why) => return Err(StartError::RolledBack(why)),
                s => s == crate::update::Startup::Trial,
            }
        } else {
            false
        };
        let agent_log = crate::agents::AccessLog::new(home.agent_log());
        let inst = Instance::start(
            &home,
            StartOptions {
                serve: role == Role::Desktop,
                port,
            },
        )
        .await?
        .keep_connected();
        let streamer = Arc::new(crate::stream::Streamer::new(inst.clone()));
        let key = DeviceKey::load_or_create(&home.key_file())
            .map_err(|e| StartError::Key(e.to_string()))?;
        let settings = Settings::load(&home)?;
        let access = AccessBook::load(&home).map_err(|e| StartError::Config(e.to_string()))?;
        let account = Account::load(&home).map_err(|e| StartError::Config(e.to_string()))?;
        let book = inst.devices();
        let me = Arc::new(Self {
            home,
            inst,
            key,
            started: Instant::now(),
            log_file,
            keep_awake: Mutex::new(None),
            edit: tokio::sync::Mutex::new(""),
            editing: Mutex::new(""),
            logging_in: AtomicBool::new(false),
            pairing: crate::pair::Pairing::default(),
            agent_log,
            cloud: Mutex::default(),
            cloud_connected: AtomicBool::new(false),
            name_sent: Mutex::new(None),
            trust: Mutex::new(None),
            trust_turn: tokio::sync::Mutex::new(()),
            applying: Mutex::new(()),
            cache_key: Mutex::new(None),
            mounted: tokio::sync::Mutex::new(None),
            paused: AtomicBool::new(false),
            pause_told: tokio::sync::watch::Sender::new(false),
            book: Mutex::new(book),
            access: Mutex::new(access),
            role,
            streamer,
            stream: tokio::sync::Mutex::new(None),
            phone: tokio::sync::Mutex::new(None),
            media: Mutex::new(None),
            relay: crate::media_relay::MediaRelay::default(),
            stop: Notify::new(),
        });
        me.refresh_self_name();
        if role == Role::Desktop {
            let mut changed = me.inst.names_changed();
            let weak = Arc::downgrade(&me);
            tokio::spawn(async move {
                while changed.changed().await.is_ok() {
                    let Some(d) = weak.upgrade() else { break };
                    d.save_learned_names().await;
                }
            });
        }
        if trial {
            let home = me.home.clone();
            tokio::spawn(async move {
                tokio::time::sleep(crate::update::HEALTHY_AFTER).await;
                if let Some(p) = crate::update::Pending::load(&home)
                    && p.to == crate::update::VERSION
                {
                    crate::update::Pending::clear(&home);
                    tracing::info!(from = %p.from, to = %p.to, "update healthy");
                }
            });
        }
        if role == Role::Desktop && settings.update_check != Some(false) {
            tokio::spawn(daily_update_check(me.home.clone(), Arc::downgrade(&me)));
        }
        if role == Role::Desktop {
            tokio::spawn(crate::stats::daily(me.home.clone(), Arc::downgrade(&me)));
            tokio::spawn(watch_lan_pairing(Arc::downgrade(&me)));
            tokio::spawn(accept_pairings(Arc::downgrade(&me)));
        }
        if let Some(server) = me.inst.server() {
            server.enable_media(me.home.media_dir());
            tokio::spawn(accept_phones(me.inst.node().clone(), Arc::downgrade(&me)));
            tokio::spawn(recheck_missing_shares(Arc::downgrade(&me)));
            tokio::spawn(look_for_media_tools(Arc::downgrade(&me)));
        }
        me.open_cache(&settings).await;
        if settings.keep_awake {
            me.apply_keep_awake(true);
        }
        if let Some(a) = account {
            me.trust_begin(&a, false);
            me.start_cloud(a);
        }
        if role == Role::Desktop
            && crate::phone::phones_in(&me.phone_dir()).is_ok_and(|p| !p.is_empty())
            && let Err(e) = me.phone_server().await
        {
            tracing::warn!(error = %e, "cannot start the phone server");
        }
        if let Some(path) = settings.mount.as_ref().filter(|_| role == Role::Desktop) {
            match crate::mount::mount(&me.inst, path).await {
                Ok(m) => *me.mounted.lock().await = Some(m),
                Err(e) => tracing::warn!(error = %e, "cannot mount again"),
            }
        }
        Ok(me)
    }

    /// The device.
    pub fn instance(&self) -> &Instance {
        &self.inst
    }

    /// Answers the local API until [`Request::Stop`] or until `shutdown`
    /// resolves, then closes connections. Fails at once if another daemon
    /// already runs on this configuration folder.
    pub async fn run(
        self: Arc<Self>,
        shutdown: impl std::future::Future<Output = ()>,
    ) -> std::io::Result<()> {
        let endpoint = Endpoint::generate(self.home.dir());
        if let Ok(old) = Endpoint::load(self.home.dir())
            && hopdir_ipc::transport::connect(&old.address).await.is_ok()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("another hopdird is already running (pid {})", old.pid),
            ));
        }
        let listener = Listener::bind(&endpoint.address).await?;
        endpoint.save(self.home.dir())?;
        tracing::info!(id = %self.inst.id(), "daemon ready");
        let result = tokio::select! {
            r = hopdir_ipc::serve(listener, endpoint.clone(), Arc::new(Api(Arc::clone(&self)))) => r,
            () = self.stop.notified() => Ok(()),
            () = shutdown => Ok(()),
        };
        endpoint.remove(self.home.dir());
        self.shutdown().await;
        result
    }

    /// Unmounts, stops streaming and the coordinator channel, and closes
    /// every connection. [`Self::run`] does this when it returns; an
    /// in-process host calls it itself.
    pub async fn shutdown(&self) {
        if let Some(m) = self.mounted.lock().await.take()
            && let Err(e) = m.unmount().await
        {
            tracing::warn!(error = %e, "unmount at exit");
        }
        self.stream.lock().await.take();
        self.phone.lock().await.take();
        lock(&self.keep_awake).take();
        self.stop_cloud();
        // Otherwise ffmpeg would go on after the app is gone.
        if let Some(media) = self.inst.server().and_then(|s| s.media()) {
            media.close_all().await;
        }
        self.inst.shutdown().await;
        tracing::info!("daemon stopped");
    }

    /// Answers one local-API request in-process (ADR 0035), passing its
    /// events to `on_event` until the answer. The same handling as over the
    /// socket, minus the hello.
    pub async fn call(
        self: &Arc<Self>,
        request: Request,
        mut on_event: impl FnMut(Event) + Send,
    ) -> Result<Response, ApiError> {
        if let Some(why) = self.role.refuses(&request) {
            return Err(ApiError::new(why));
        }
        let (tx, mut rx) = mpsc::unbounded_channel();
        let answer = self.answer(request, Events::new(0, tx));
        tokio::pin!(answer);
        let result = loop {
            tokio::select! {
                biased;
                Some(msg) = rx.recv() => {
                    if let hopdir_ipc::ServerMsg::Event { event, .. } = msg {
                        on_event(event);
                    }
                }
                r = &mut answer => break r,
            }
        };
        while let Ok(hopdir_ipc::ServerMsg::Event { event, .. }) = rx.try_recv() {
            on_event(event);
        }
        result.map_err(ApiError::new)
    }

    /// Streams `remote` (`device/share/path`) for a host with its own HTTP
    /// server: a `GET` or `HEAD` with an optional `Range` header.
    pub async fn stream(
        &self,
        method: &hyper::Method,
        remote: &str,
        range: Option<&str>,
    ) -> hyper::Response<crate::stream::Body> {
        match crate::remote::RemotePath::parse(remote) {
            Ok(r) => self.streamer.respond(method, &r, range).await,
            Err(_) => crate::stream::empty(hyper::StatusCode::NOT_FOUND),
        }
    }

    // ---- phones on the home network (ADR 0037) ------------------------------

    fn phone_dir(&self) -> PathBuf {
        self.home.dir().join("phone")
    }

    /// This computer's name (ADR 0041): the `name` setting, else its name
    /// in the account, else the host name.
    fn computer_name(&self) -> String {
        if let Some(n) = Settings::load(&self.home)
            .ok()
            .and_then(|s| s.name)
            .as_deref()
            .and_then(crate::devices::clean_name)
        {
            return n;
        }
        lock(&self.cloud)
            .account
            .as_ref()
            .map(|a| a.device_name.clone())
            .unwrap_or_else(crate::devices::default_name)
    }

    /// Sets this device's name and tells the connected devices and the
    /// account: phones ask for this computer by its name there (ADR 0114).
    async fn set_name(&self, raw: &str) -> Result<Response, String> {
        let name = crate::devices::clean_name(raw).ok_or("the name is empty")?;
        let _edit = self.edit("renaming this device").await?;
        let account = lock(&self.cloud).account.clone();
        if let Some(a) = account {
            match self.name_in_account(&a, &name).await {
                Ok(()) => {}
                // The two names must not differ, so it stays as it was.
                Err(e @ (coord::CoordError::Refused(_) | coord::CoordError::Version(_))) => {
                    return Err(e.to_string());
                }
                // Sent when the server answers again (`match_account_name`).
                Err(e) => {
                    tracing::warn!(error = %e, "the account hears the new name later");
                    *lock(&self.name_sent) = None;
                }
            }
        }
        let mut s = Settings::load(&self.home).map_err(|e| e.to_string())?;
        s.name = Some(name.clone());
        s.save(&self.home).map_err(|e| e.to_string())?;
        self.refresh_self_name();
        Ok(Response::Done)
    }

    /// Gives this device `name` in `account`.
    async fn name_in_account(
        &self,
        account: &Account,
        name: &str,
    ) -> Result<(), coord::CoordError> {
        coord::Coordinator::new(&account.server)
            .set_name(&account.token, name)
            .await?;
        self.note_account_name(name);
        Ok(())
    }

    /// Remembers the name this device has in the account.
    fn note_account_name(&self, name: &str) {
        let mut cloud = lock(&self.cloud);
        if let Some(a) = cloud.account.as_mut()
            && a.device_name != name
        {
            name.clone_into(&mut a.device_name);
            if let Err(e) = a.save(&self.home) {
                tracing::warn!(error = %e, "cannot save account.toml");
            }
        }
    }

    /// Makes the name this device goes by and the one it has in the account
    /// (`listed`) the same: it may have been renamed while the server did
    /// not answer, or by a version that did not tell it. If another device
    /// of the account has the name, this one goes by `listed`.
    async fn match_account_name(&self, listed: String) {
        let _edit = self.edit_wait("matching this device's name").await;
        self.note_account_name(&listed);
        let name = self.computer_name();
        if name == listed || lock(&self.name_sent).replace(name.clone()) == Some(name.clone()) {
            return;
        }
        let Some(account) = lock(&self.cloud).account.clone() else {
            return;
        };
        match self.name_in_account(&account, &name).await {
            Ok(()) => tracing::info!(%name, was = %listed, "the account has the new name"),
            Err(coord::CoordError::Refused(why)) => {
                tracing::warn!(%name, %listed, %why, "going by the name in the account");
                let saved = Settings::load(&self.home).and_then(|mut s| {
                    s.name = None;
                    s.save(&self.home)
                });
                if let Err(e) = saved {
                    tracing::warn!(error = %e, "cannot save the name");
                }
                self.refresh_self_name();
            }
            Err(e @ coord::CoordError::Version(_)) => {
                tracing::warn!(error = %e, "the account keeps the old name");
            }
            Err(e) => {
                tracing::warn!(error = %e, "the account hears the new name later");
                *lock(&self.name_sent) = None;
            }
        }
    }

    /// The server keeps the choice and tells the account's devices, this one
    /// included.
    async fn set_icon(&self, icon: Option<String>) -> Result<Response, String> {
        if let Some(i) = &icon
            && !hopdir_proto::coord::COMPUTER_ICONS.contains(&i.as_str())
        {
            return Err(format!("there is no icon {i:?}"));
        }
        let Some(account) = lock(&self.cloud).account.clone() else {
            return Err("sign in first: your account tells your other devices the icon".into());
        };
        coord::Coordinator::new(&account.server)
            .set_icon(&account.token, icon)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Response::Done)
    }

    /// Saves the names that manually paired devices gave themselves in
    /// `devices.toml`, so paths keep working while they are offline.
    async fn save_learned_names(&self) {
        let learned = self.inst.learned_names();
        let _edit = self.edit_wait("saving device names").await;
        let file = self.home.devices_file();
        let Ok(book) = DeviceBook::load(&file) else {
            return;
        };
        let named = book.with_names(&learned);
        if named != book {
            if let Err(e) = named.save(&file) {
                tracing::warn!(error = %e, "cannot save device names");
            }
            if let Err(e) = self.apply_devices() {
                tracing::warn!(error = %e, "cannot apply device names");
            }
        }
    }

    /// Lets the phone server read this computer's own shares by its name.
    fn refresh_self_name(&self) {
        if self.role == Role::Desktop {
            self.inst.set_self_name(Some(self.computer_name()));
        }
    }

    /// Opens the pairing window for [`crate::pair::WINDOW`] (ADR 0086).
    fn pair_open(self: &Arc<Self>) {
        let generation = self.pairing.open();
        let name = self
            .inst
            .self_name()
            .unwrap_or_else(|| self.computer_name());
        self.inst.node().set_pairing(Some(&name));
        tracing::info!("pairing window open");
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep(crate::pair::WINDOW).await;
            if let Some(d) = weak.upgrade() {
                d.pair_close(Some(generation));
            }
        });
        self.pair_dial();
    }

    /// Closes the pairing window (if `generation` is still current).
    fn pair_close(&self, generation: Option<u64>) {
        if self.pairing.close(generation) {
            self.inst.node().set_pairing(None);
            tracing::info!("pairing window closed");
        }
    }

    /// Dials the devices on the LAN that are pairing too.
    fn pair_dial(self: &Arc<Self>) {
        let me = self.inst.id();
        let known = self.inst.devices();
        for key in self.pairing.to_dial(&me, |k| known.by_key(k).is_some()) {
            let d = Arc::clone(self);
            tokio::spawn(async move {
                match d.inst.node().dial_pair(key).await {
                    Ok(conn) => d.pair_with(conn, true).await,
                    Err(e) => {
                        tracing::info!(peer = %key.fmt_short(), error = %e, "cannot reach a pairing device");
                        d.pairing.untry(&key);
                    }
                }
            });
        }
    }

    /// Runs one pairing; adds the other device when both accepted.
    async fn pair_with(self: Arc<Self>, conn: iroh::endpoint::Connection, dialer: bool) {
        let key = conn.remote_id();
        if !self.pairing.begin(&key) {
            conn.close(0u32.into(), b"busy");
            return;
        }
        let me = self
            .inst
            .self_name()
            .unwrap_or_else(|| self.computer_name());
        let mut offer = None;
        let result = crate::pair::run(conn, dialer, &self.inst.id(), &me, |peer| {
            let (id, rx) = self.pairing.offer(peer);
            offer = Some(id);
            rx
        })
        .await;
        if let Some(id) = offer {
            self.pairing.done(id);
        }
        self.pairing.end(&key);
        match result {
            Ok(Some(peer)) => {
                match self
                    .add_device(peer.name.clone(), &key.to_string(), &[])
                    .await
                {
                    Ok(()) => {
                        tracing::info!(peer = %key.fmt_short(), name = %peer.name, "paired");
                        self.pair_close(None);
                    }
                    Err(e) => tracing::warn!(error = %e, "paired, but cannot add the device"),
                }
            }
            Ok(None) => tracing::info!(peer = %key.fmt_short(), "pairing declined"),
            Err(e) => {
                tracing::info!(peer = %key.fmt_short(), error = %e, "pairing failed");
                self.pairing.untry(&key);
            }
        }
    }

    /// Starts the phone server if it is not running.
    async fn phone_server(
        self: &Arc<Self>,
    ) -> Result<tokio::sync::MutexGuard<'_, Option<crate::phone::PhoneServer>>, String> {
        let mut slot = self.phone.lock().await;
        if slot
            .as_ref()
            .is_some_and(crate::phone::PhoneServer::running)
        {
            return Ok(slot);
        }
        let port = Settings::load(&self.home)
            .map_err(|e| e.to_string())?
            .phone_port
            .unwrap_or(crate::phone::DEFAULT_PORT);
        slot.take();
        let server =
            crate::phone::PhoneServer::start(self, self.phone_dir(), port, &self.computer_name())
                .await
                .map_err(|e| format!("cannot start the phone server on port {port}: {e}"))?;
        *slot = Some(server);
        Ok(slot)
    }

    async fn phone_pair(self: &Arc<Self>) -> Result<Response, String> {
        let slot = self.phone_server().await?;
        let Some(server) = slot.as_ref() else {
            return Err("the phone server is not running".into());
        };
        server
            .pair(&self.computer_name())
            .await
            .map(Response::PhonePairing)
            .map_err(|e| format!("cannot open pairing: {e}"))
    }

    async fn phones(&self) -> Result<Response, String> {
        let slot = self.phone.lock().await;
        let phones = match slot.as_ref().filter(|s| s.running()) {
            Some(s) => s.phones(),
            None => crate::phone::phones_in(&self.phone_dir()).map_err(|e| e.to_string())?,
        };
        Ok(Response::Phones { phones })
    }

    async fn remove_phone(&self, name: &str) -> Result<Response, String> {
        let slot = self.phone.lock().await;
        let existed = match slot.as_ref().filter(|s| s.running()) {
            Some(s) => {
                let existed = s.remove(name).map_err(|e| e.to_string())?;
                s.stop_if_idle();
                existed
            }
            None => crate::phone::remove_in(&self.phone_dir(), name).map_err(|e| e.to_string())?,
        };
        if existed {
            tracing::info!(phone = %name, "phone removed");
        }
        Ok(Response::Removed { existed })
    }

    /// What a phone on the home network lists: this computer, then the
    /// user's other online devices. Nothing while paused.
    pub(crate) fn phone_devices(&self, phone: &PhoneClient) -> hopdir_ipc::app::Devices {
        let account = lock(&self.cloud)
            .account
            .as_ref()
            .map(|a| a.email.clone())
            .unwrap_or_default();
        if self.paused.load(Ordering::SeqCst) {
            return hopdir_ipc::app::Devices {
                account,
                devices: vec![],
            };
        }
        let write = self.phone_access(phone) == Access::Full;
        let me = self.inst.self_name().unwrap_or_default();
        let look = self.inst.look_of(&me);
        let mut devices = vec![hopdir_ipc::app::Device {
            name: me.clone(),
            // Seen on the phone: the computer it is paired with.
            path: "paired with this phone".into(),
            rtt_ms: None,
            writable: write,
            os: look.os,
            icon: look.icon,
        }];
        // A phone of the account reaches the others itself.
        if matches!(phone, PhoneClient::Paired { .. }) {
            devices.extend(
                self.device_infos()
                    .into_iter()
                    .filter(|d| d.online && d.name != me)
                    .map(|d| hopdir_ipc::app::Device {
                        name: d.name,
                        path: d.path,
                        rtt_ms: d.rtt_ms,
                        writable: write && d.writable,
                        os: d.os,
                        icon: d.icon,
                    }),
            );
        }
        hopdir_ipc::app::Devices { account, devices }
    }

    fn phone_access(&self, phone: &PhoneClient) -> Access {
        match phone {
            PhoneClient::Paired { id } => lock(&self.access).of(id),
            PhoneClient::Account(key) => lock(&self.access).of(&key.to_string()),
        }
    }

    /// `path` as this phone may use it: a phone of the account opens this
    /// computer's own folders only, whatever name it knows it by.
    pub(crate) fn phone_path(&self, phone: &PhoneClient, path: &str) -> Result<String, Refused> {
        if self.paused.load(Ordering::SeqCst) {
            return Err(Refused::new(404, "This computer is paused."));
        }
        let path = path.trim_matches('/');
        Ok(match phone {
            PhoneClient::Paired { .. } => path.to_owned(),
            PhoneClient::Account(_) => {
                let me = self.inst.self_name().unwrap_or_default();
                match path.split_once('/') {
                    Some((_, rest)) => format!("{me}/{rest}"),
                    None => me,
                }
            }
        })
    }

    /// [`Self::phone_path`] for a change, which a read-only phone is
    /// refused.
    pub(crate) fn phone_change(&self, phone: &PhoneClient, path: &str) -> Result<String, Refused> {
        if self.phone_access(phone) != Access::Full {
            return Err(Refused::new(
                403,
                format!(
                    "{} lets this phone only read its files; to change that, open Hopdir on it, then Devices",
                    self.inst.self_name().unwrap_or_default()
                ),
            ));
        }
        self.phone_path(phone, path)
    }

    /// `GET /v1/app/list` for a phone on the home network.
    pub(crate) async fn phone_list(
        &self,
        remote: &str,
    ) -> Result<Vec<hopdir_ipc::EntryInfo>, String> {
        ops::list(&self.inst, remote).await
    }

    // ---- changing files for the phone app (ADR 0075) --------------------------

    /// `POST /v1/app/mkdir`.
    pub async fn app_mkdir(&self, path: &str) -> Result<(), Refused> {
        ops::make_dir(&self.inst, path).await
    }

    /// `POST /v1/app/rename`.
    pub async fn app_rename(&self, from: &str, to: &str) -> Result<(), Refused> {
        ops::rename(&self.inst, from, to).await
    }

    /// `POST /v1/app/trash`.
    pub async fn app_trash(&self, path: &str) -> Result<(), Refused> {
        ops::trash(&self.inst, path).await
    }

    /// `POST /v1/app/upload`: begins taking a file.
    pub async fn app_upload(&self, path: &str, replace: bool) -> Result<String, Refused> {
        ops::upload_start(&self.inst, path, replace).await
    }

    /// `PUT /v1/app/upload`: a piece of it.
    pub async fn app_upload_piece(
        &self,
        path: &str,
        id: &str,
        offset: u64,
        data: bytes::Bytes,
    ) -> Result<(), Refused> {
        ops::upload_piece(&self.inst, path, id, offset, data).await
    }

    /// `POST /v1/app/upload/finish`.
    pub async fn app_upload_finish(
        &self,
        done: &hopdir_ipc::app::UploadFinish,
    ) -> Result<(), Refused> {
        ops::upload_finish(&self.inst, done).await
    }

    /// `DELETE /v1/app/upload`.
    pub async fn app_upload_cancel(&self, path: &str, id: &str) -> Result<(), Refused> {
        ops::upload_cancel(&self.inst, path, id).await
    }

    // ---- what other devices may do here (ADR 0076) ----------------------------

    /// Every device and phone that can connect, with its access.
    async fn access_list(&self) -> Result<Vec<DeviceAccess>, String> {
        let phones = self.phone_entries().await?;
        // Under the names they gave themselves, as everywhere else (ADR 0041).
        let book = lock(&self.book).with_names(&self.inst.learned_names());
        let mut all: Vec<(String, String, &str)> = book
            .iter()
            .map(|d| (d.key.to_string(), d.name.clone(), "computer"))
            .collect();
        all.sort_by(|a, b| a.1.cmp(&b.1));
        let mut mobile: Vec<(String, String, &str)> = lock(&self.cloud)
            .phones
            .iter()
            .map(|(k, name)| (k.to_string(), name.clone(), "phone"))
            .chain(phones.into_iter().map(|(id, name)| (id, name, "phone")))
            .collect();
        mobile.sort_by(|a, b| a.1.cmp(&b.1));
        all.extend(mobile);
        let access = lock(&self.access);
        Ok(all
            .into_iter()
            .map(|(id, name, kind)| DeviceAccess {
                access: access.of(&id),
                id,
                name,
                kind: kind.to_owned(),
            })
            .collect())
    }

    async fn set_access(&self, device: &str, to: Access) -> Result<Vec<DeviceAccess>, String> {
        let _edit = self.edit("changing what a device may do").await?;
        let list = self.access_list().await?;
        let found: Vec<&DeviceAccess> = match list.iter().find(|d| d.id == device) {
            Some(d) => vec![d],
            None => list.iter().filter(|d| d.name == device).collect(),
        };
        let [d] = found[..] else {
            return Err(if found.is_empty() {
                format!("no device named {device:?}; see `hopdir access`")
            } else {
                format!("several devices are named {device:?}; give the id from `hopdir access`")
            });
        };
        let mut next = lock(&self.access).clone();
        next.set(&d.id, &d.name, to);
        // Saved first: a choice that would be lost at a restart fails.
        next.save(&self.home)
            .map_err(|e| format!("cannot save access.toml: {e}"))?;
        if let Some(server) = self.inst.server() {
            server.set_writers(next.writers());
        }
        *lock(&self.access) = next;
        tracing::info!(device = %d.name, access = ?to, "access changed");
        self.access_list().await
    }

    /// The phones paired on the home network: id and name.
    async fn phone_entries(&self) -> Result<Vec<(String, String)>, String> {
        let slot = self.phone.lock().await;
        match slot.as_ref().filter(|s| s.running()) {
            Some(s) => Ok(s.entries()),
            None => crate::phone::entries_in(&self.phone_dir()).map_err(|e| e.to_string()),
        }
    }

    // ---- videos adapted while they play (ADR 0070) ---------------------------

    fn media_paused(&self) -> Result<(), crate::media_relay::MediaFail> {
        if self.paused.load(Ordering::SeqCst) {
            return Err(crate::media_relay::MediaFail {
                status: 503,
                message: "This computer is paused.".into(),
            });
        }
        Ok(())
    }

    /// `GET /v1/app/media/info`: what the video at `remote` contains.
    pub async fn media_info(
        &self,
        remote: &str,
    ) -> Result<hopdir_ipc::app::MediaInfo, crate::media_relay::MediaFail> {
        self.media_paused()?;
        self.relay.info(&self.inst, remote).await
    }

    /// `POST /v1/app/media/open`: starts adapting a video.
    pub async fn media_open(
        &self,
        req: hopdir_ipc::app::MediaOpen,
    ) -> Result<hopdir_ipc::app::MediaOpened, crate::media_relay::MediaFail> {
        self.media_paused()?;
        self.relay.open(&self.inst, req).await
    }

    /// `GET /v1/app/media/s/<id>/<name>`: a file of a session, with its
    /// content type.
    pub async fn media_fetch(
        &self,
        id: &str,
        name: &str,
    ) -> Result<(&'static str, Vec<u8>), crate::media_relay::MediaFail> {
        self.media_paused()?;
        self.relay.fetch(&self.inst, id, name).await
    }

    /// `DELETE /v1/app/media/s/<id>`: ends a session.
    pub async fn media_close(&self, id: &str) {
        self.relay.close(&self.inst, id).await;
    }

    /// A file for a phone on the home network.
    pub(crate) async fn phone_stream(
        &self,
        method: &hyper::Method,
        remote: &str,
        range: Option<&str>,
    ) -> hyper::Response<crate::stream::Body> {
        if self.paused.load(Ordering::SeqCst) {
            return crate::stream::empty(hyper::StatusCode::SERVICE_UNAVAILABLE);
        }
        self.stream(method, remote, range).await
    }

    async fn stream_url(&self, remote: &str) -> Result<Response, String> {
        let remote = crate::remote::RemotePath::parse(remote).map_err(|e| e.to_string())?;
        if remote.share.is_none() {
            return Err("give a file as device/share/path".into());
        }
        let mut slot = self.stream.lock().await;
        if slot.is_none() {
            *slot = Some(
                crate::stream::StreamServer::start(Arc::clone(&self.streamer))
                    .await
                    .map_err(|e| format!("cannot start streaming: {e}"))?,
            );
        }
        let url = slot.as_ref().map(|s| s.url(&remote)).unwrap_or_default();
        Ok(Response::StreamUrl { url })
    }

    /// Opens the block cache (README §8.1) unless it is off (size 0). A
    /// cache that cannot open is logged and left off: reads still work.
    async fn open_cache(&self, settings: &Settings) {
        let limit = settings.cache_limit();
        if limit == 0 {
            return;
        }
        let dir = settings.cache_dir(&self.home);
        let key_file = self.home.cache_key_file();
        let id = self.inst.id().to_string();
        let in_file = settings.cache_key_in_file;
        let opened = tokio::task::spawn_blocking(move || {
            let key = if in_file {
                CacheKey::load_or_create_file_only(&key_file)
            } else {
                CacheKey::load_or_create(&id, &key_file)
            }
            .map_err(|e| e.to_string())?;
            let cache = Cache::open(&dir, &key, limit).map_err(|e| e.to_string())?;
            Ok::<_, String>((Arc::new(cache), key.source()))
        })
        .await;
        match opened {
            Ok(Ok((cache, source))) => {
                tracing::info!(dir = %cache.dir().display(), key = source.as_str(), limit, "cache open");
                *lock(&self.cache_key) = Some(source);
                self.inst.set_cache(Some(cache));
            }
            Ok(Err(e)) => tracing::warn!(error = %e, "cache off: cannot open it"),
            Err(e) => tracing::warn!(error = %e, "cache off"),
        }
    }

    /// Deletes the cache and its key (README §11: a revoked device keeps no
    /// copies of other devices' files), then starts an empty one.
    ///
    /// Also when no cache is open (it failed to open, or is off): the files
    /// and the key of the configured folder go all the same.
    /// Starts an edit, waiting at most [`EDIT_WAIT`] for the one in
    /// progress: a stuck edit then shows as an error naming it, instead of
    /// every later change hanging without a word.
    async fn edit(
        &self,
        what: &'static str,
    ) -> Result<tokio::sync::MutexGuard<'_, &'static str>, String> {
        match tokio::time::timeout(EDIT_WAIT, self.edit.lock()).await {
            Ok(mut g) => {
                *g = what;
                *lock(&self.editing) = what;
                Ok(g)
            }
            Err(_) => {
                let busy = *lock(&self.editing);
                tracing::error!(waiting = what, busy, "an edit is stuck");
                Err(format!(
                    "Hopdir is still busy {busy}; try again, or restart Hopdir if this stays"
                ))
            }
        }
    }

    /// Starts an edit for background work, which may wait.
    async fn edit_wait(&self, what: &'static str) -> tokio::sync::MutexGuard<'_, &'static str> {
        let mut g = self.edit.lock().await;
        *g = what;
        *lock(&self.editing) = what;
        g
    }

    async fn wipe_cache(&self) {
        let settings = Settings::load(&self.home).ok();
        let dir = match self.inst.cache() {
            Some(cache) => {
                self.inst.set_cache(None);
                // Readers still holding it finish first; the files go
                // regardless.
                cache.dir().to_owned()
            }
            None => match &settings {
                Some(s) => s.cache_dir(&self.home),
                None => self.home.cache_dir(),
            },
        };
        let (id, key_file) = (self.inst.id().to_string(), self.home.cache_key_file());
        let wiped = tokio::task::spawn_blocking(move || {
            CacheKey::delete(&id, &key_file);
            Cache::wipe(&dir)
        })
        .await;
        match wiped {
            Ok(Ok(())) => tracing::warn!("cache wiped"),
            Ok(Err(e)) => tracing::error!(error = %e, "cache wipe failed"),
            Err(e) => tracing::error!(error = %e, "cache wipe failed"),
        }
        *lock(&self.cache_key) = None;
        if let Some(settings) = settings {
            self.open_cache(&settings).await;
        }
    }

    fn cache_info(&self) -> Option<CacheInfo> {
        let cache = self.inst.cache()?;
        let u = cache.usage();
        Some(CacheInfo {
            dir: cache.dir().display().to_string(),
            bytes: u.bytes,
            limit: u.limit,
            key: lock(&self.cache_key)
                .map_or("none", KeySource::as_str)
                .to_owned(),
        })
    }

    fn apply_keep_awake(&self, on: bool) -> Option<String> {
        let mut slot = lock(&self.keep_awake);
        if !on {
            slot.take();
            return None;
        }
        if slot.is_none() {
            match KeepAwake::start() {
                Ok(k) => *slot = Some(k),
                Err(e) => {
                    tracing::warn!(error = %e, "cannot keep the computer awake");
                    return Some(e.to_string());
                }
            }
        }
        None
    }

    // ---- devices: devices.toml plus the account's -------------------------

    /// Applies `devices.toml` plus the account's devices to the node. A
    /// manual entry wins over an account device with the same key or name.
    fn apply_devices(&self) -> Result<(), String> {
        let _alone = lock(&self.applying);
        self.apply_devices_now()
    }

    /// Only with `applying` held.
    fn apply_devices_now(&self) -> Result<(), String> {
        let mut book = DeviceBook::load(&self.home.devices_file()).map_err(|e| e.to_string())?;
        let cloud = lock(&self.cloud);
        for d in &cloud.devices {
            if book.by_key(&d.key).is_some() {
                continue;
            }
            if let Err(e) = book.insert(d.clone()) {
                tracing::warn!(device = %d.name, error = %e, "account device skipped");
            }
        }
        let phones = cloud.phones.iter().map(|(k, _)| *k).collect();
        drop(cloud);
        *lock(&self.book) = book.clone();
        if self.paused.load(Ordering::SeqCst) {
            self.inst.set_phones(Vec::new());
            self.inst.set_devices(DeviceBook::default());
        } else {
            self.inst.set_phones(phones);
            self.inst.set_devices(book);
        }
        Ok(())
    }

    /// Takes the account's device list. `saved` is the copy from disk, used
    /// while the server cannot be reached: its devices are dialed at their
    /// last known addresses, and nothing is said of when they were seen.
    ///
    /// The server says who is signed in and where; whom to let in and connect
    /// to is not its decision (ADR 0107).
    fn on_device_list(&self, list: &DeviceList, saved: bool) {
        let _alone = lock(&self.applying);
        self.on_device_list_now(list, saved);
    }

    /// Only with `applying` held.
    fn on_device_list_now(&self, list: &DeviceList, saved: bool) {
        let me = self.inst.id();
        let allows = self.trust_allows();
        let mut devices = Vec::new();
        let phones = list
            .phones
            .iter()
            .filter(|p| allows.has(&p.public_key, TrustKind::Phone))
            .filter_map(|p| Some((p.public_key.parse().ok()?, p.name.clone())))
            .collect();
        let mut seen = Vec::new();
        let mut looks = std::collections::HashMap::new();
        for d in &list.devices {
            let Ok(key) = d.public_key.parse::<PublicKey>() else {
                continue;
            };
            let look = crate::instance::Look {
                os: Some(d.os.clone()),
                icon: d.icon.clone(),
            };
            if key == me {
                looks.insert(key, look);
                continue;
            }
            // An older server's way to read files for a phone: not let in
            // (ADR 0106).
            if !d.kind.is_device() {
                continue;
            }
            if !allows.has(&d.public_key, TrustKind::Computer) {
                tracing::info!(device = %d.name, "not approved in this account; left out");
                continue;
            }
            looks.insert(key, look);
            if !saved {
                seen.push((key, d.online, d.last_seen));
            }
            let addrs = d.addrs.iter().filter_map(|a| a.parse().ok()).collect();
            let dev = Device {
                name: d.name.clone(),
                key,
                addrs,
            };
            // Tell the node every way to reach it, the home relay included.
            let mut ea: EndpointAddr = dev.endpoint_addr();
            if let Some(r) = d.relay_url.as_deref().and_then(|r| r.parse().ok()) {
                ea = ea.with_relay_url(r);
            }
            if d.online || saved {
                self.inst.node().add_peer_addr(ea);
            }
            devices.push(dev);
        }
        self.inst.set_looks(looks);
        {
            let mut cloud = lock(&self.cloud);
            cloud.keys = devices.iter().map(|d| d.key).collect();
            cloud.seen = seen;
            cloud.devices = devices;
            cloud.phones = phones;
            cloud.last = Some((list.clone(), saved));
        }
        if let Err(e) = self.apply_devices_now() {
            tracing::warn!(error = %e, "applying the account's devices failed");
        }
    }

    /// The same list again, after what this device believes has changed.
    fn apply_last_list(&self) {
        let _alone = lock(&self.applying);
        let last = lock(&self.cloud).last.clone();
        if let Some((list, saved)) = last {
            self.on_device_list_now(&list, saved);
        }
    }

    // ---- coordinator ------------------------------------------------------

    fn start_cloud(self: &Arc<Self>, account: Account) {
        lock(&self.cloud).account = Some(account.clone());
        // The last list first, so the account's devices are reachable on the
        // home network before the server answers, or when it never does.
        if let Some(list) = account.saved_devices(&self.home) {
            self.on_device_list(&list, true);
        }
        let (tx, mut rx) = mpsc::unbounded_channel();
        let c = coord::Coordinator::new(&account.server);
        let sync = tokio::spawn(coord::sync(
            c,
            account.token.clone(),
            self.inst.node().clone(),
            self.pause_told.subscribe(),
            tx,
        ));
        let me = Arc::downgrade(self);
        let relay_fixed = Settings::load(&self.home).is_ok_and(|s| s.relay.is_some());
        let consumer = tokio::spawn(async move {
            let mut relay: Option<String> = None;
            while let Some(ev) = rx.recv().await {
                let Some(d) = me.upgrade() else { break };
                match ev {
                    SyncEvent::Connected(up) => {
                        d.cloud_connected.store(up, Ordering::Relaxed);
                        tracing::info!(connected = up, "coordinator channel");
                    }
                    SyncEvent::Devices(list) => {
                        {
                            let mut cloud = lock(&d.cloud);
                            cloud.plan.clone_from(&list.plan);
                            cloud.ended = None;
                        }
                        if !relay_fixed && list.relay != relay {
                            relay.clone_from(&list.relay);
                            d.use_relay(relay.as_deref()).await;
                        }
                        if let Some(view) = list.trust.clone() {
                            d.trust_heard(view);
                        }
                        d.on_device_list(&list, false);
                        let me = d.inst.id().to_string();
                        if let Some(own) = list.devices.iter().find(|x| x.public_key == me) {
                            let (d, listed) = (Arc::clone(&d), own.name.clone());
                            tokio::spawn(async move { d.match_account_name(listed).await });
                        }
                        if let Some(a) = lock(&d.cloud).account.clone()
                            && let Err(e) = a.save_devices(&d.home, &list)
                        {
                            tracing::warn!(error = %e, "cannot save the account's devices");
                        }
                    }
                    SyncEvent::Ended(why) => {
                        // The home network keeps working: the account's
                        // devices stay known at their last addresses.
                        tracing::warn!(reason = %why, "the server refuses this account");
                        d.cloud_connected.store(false, Ordering::Relaxed);
                        let mut cloud = lock(&d.cloud);
                        cloud.plan = None;
                        cloud.ended = Some(why);
                    }
                    SyncEvent::Revoked => {
                        tracing::warn!("this device was removed from the account; signed out");
                        d.forget_account();
                        d.wipe_cache().await;
                        break;
                    }
                }
            }
        });
        {
            let mut cloud = lock(&self.cloud);
            for old in std::mem::replace(&mut cloud.tasks, vec![sync, consumer]) {
                old.abort();
            }
        }
        self.refresh_self_name();
    }

    async fn use_relay(&self, url: Option<&str>) {
        let servers: Vec<_> = url
            .and_then(|u| u.parse().ok())
            .map(|url| hopdir_net::RelayServer {
                url,
                quic_port: Some(hopdir_net::DEFAULT_RELAY_QUIC_PORT),
            })
            .into_iter()
            .collect();
        tracing::info!(relay = ?url, "relay from the coordinator");
        self.inst.node().set_relays(&servers).await;
    }

    fn stop_cloud(&self) {
        for t in std::mem::take(&mut lock(&self.cloud).tasks) {
            t.abort();
        }
        self.cloud_connected.store(false, Ordering::Relaxed);
    }

    /// Forgets the account here: file, devices, channel.
    fn forget_account(&self) {
        if let Err(e) = Account::remove(&self.home) {
            tracing::warn!(error = %e, "cannot delete account.toml");
        }
        if let Err(e) = Account::remove_devices(&self.home) {
            tracing::warn!(error = %e, "cannot delete account-devices.json");
        }
        {
            let mut cloud = lock(&self.cloud);
            cloud.account = None;
            cloud.devices.clear();
            cloud.keys.clear();
            cloud.seen.clear();
            cloud.phones.clear();
            cloud.last = None;
            cloud.plan = None;
            cloud.ended = None;
        }
        self.inst.set_looks(std::collections::HashMap::new());
        self.trust_forget();
        self.refresh_self_name();
        self.cloud_connected.store(false, Ordering::Relaxed);
        if let Err(e) = self.apply_devices() {
            tracing::warn!(error = %e, "applying devices failed");
        }
    }

    async fn login(
        self: &Arc<Self>,
        server: Option<String>,
        name: Option<String>,
        events: &Events,
    ) -> Result<Response, String> {
        let signed_in = || {
            lock(&self.cloud).account.as_ref().map(|a| {
                format!(
                    "already signed in as {} on {}; run `hopdir logout` first",
                    a.email, a.server
                )
            })
        };
        if let Some(e) = signed_in() {
            return Err(e);
        }
        // Waiting for the code to be approved can take minutes: it must not
        // hold the edit lock, or every other change waits with it.
        if self.logging_in.swap(true, Ordering::SeqCst) {
            return Err("a sign-in is already waiting for its code to be approved".into());
        }
        // Cleared also when the caller goes away and this is dropped.
        struct Waiting<'a>(&'a AtomicBool);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let waiting = Waiting(&self.logging_in);
        let account = self.login_wait(server, name, events).await?;
        drop(waiting);
        let _edit = self.edit("signing in").await?;
        if let Some(e) = signed_in() {
            return Err(e);
        }
        account
            .save(&self.home)
            .map_err(|e| format!("cannot save account.toml: {e}"))?;
        tracing::info!(account = %account.email, device = %account.device_name, "signed in");
        let info = AccountInfo {
            email: account.email.clone(),
            server: account.server.clone(),
            device_name: account.device_name.clone(),
            connected: false,
            plan: None,
            trust: self.trust_state(),
            ended: None,
        };
        self.trust_begin(&account, true);
        self.start_cloud(account);
        Ok(Response::LoggedIn(info))
    }

    /// Asks the server for a sign-in code and waits until it is approved.
    async fn login_wait(
        &self,
        server: Option<String>,
        name: Option<String>,
        events: &Events,
    ) -> Result<Account, String> {
        let server = server.unwrap_or_else(|| DEFAULT_SERVER.to_owned());
        let name = name.unwrap_or_else(crate::devices::default_name);
        let c = coord::Coordinator::new(&server);
        c.login(&self.key, &name, |s| {
            events.send(Event::LoginCode {
                code: s.user_code.clone(),
                url: s.verification_uri.clone(),
                url_complete: s.verification_uri_complete.clone(),
            });
        })
        .await
        .map_err(|e| e.to_string())
    }

    async fn logout(&self) -> Result<Response, String> {
        let _edit = self.edit("signing out").await?;
        let Some(account) = lock(&self.cloud).account.clone() else {
            return Err("not signed in".into());
        };
        self.stop_cloud();
        let notified = match coord::Coordinator::new(&account.server)
            .logout(&account.token)
            .await
        {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(error = %e, "could not tell the coordinator");
                false
            }
        };
        self.forget_account();
        self.wipe_cache().await;
        Ok(Response::LoggedOut {
            server_notified: notified,
        })
    }

    // ---- state ------------------------------------------------------------

    fn device_infos(&self) -> Vec<DeviceInfo> {
        if self.paused.load(Ordering::SeqCst) {
            return self.paused_device_infos();
        }
        let book = self.inst.devices();
        let (cloud_keys, seen) = {
            let cloud = lock(&self.cloud);
            (cloud.keys.clone(), cloud.seen.clone())
        };
        let manual = DeviceBook::load(&self.home.devices_file()).unwrap_or_default();
        let now = unix_now();
        self.inst
            .device_states()
            .into_iter()
            .map(|s| {
                let account = cloud_keys.contains(&s.key) && manual.by_key(&s.key).is_none();
                let source = if account { "account" } else { "manual" };
                let mut info = device_info(&s, book.by_key(&s.key), source);
                info.writable = info.online && self.inst.writable(&info.name);
                let look = self.inst.look_of(&info.name);
                (info.os, info.icon) = (look.os, look.icon);
                // The server knows it is not connected: say since when,
                // rather than how the last attempt to reach it failed.
                if account
                    && !info.online
                    && let Some((_, false, last)) = seen.iter().find(|(k, ..)| *k == s.key)
                {
                    info.last_error = Some(last_seen(*last, now));
                }
                info
            })
            .collect()
    }

    /// Every known device as offline, because Hopdir is paused.
    fn paused_device_infos(&self) -> Vec<DeviceInfo> {
        let book = lock(&self.book).clone();
        let cloud_keys = lock(&self.cloud).keys.clone();
        let manual = DeviceBook::load(&self.home.devices_file()).unwrap_or_default();
        book.iter()
            .map(|d| {
                let source = if cloud_keys.contains(&d.key) && manual.by_key(&d.key).is_none() {
                    "account"
                } else {
                    "manual"
                };
                let state = DeviceState {
                    name: d.name.clone(),
                    key: d.key,
                    online: false,
                    path: PathKind::None,
                    same_network: false,
                    rtt: None,
                    last_error: Some("paused".to_owned()),
                };
                device_info(&state, Some(d), source)
            })
            .collect()
    }

    /// Pauses or resumes (ADR 0033).
    async fn set_paused(&self, on: bool) -> Result<Response, String> {
        let _edit = self.edit("pausing").await?;
        if self.paused.swap(on, Ordering::SeqCst) == on {
            return Ok(Response::Done);
        }
        self.pause_told.send_replace(on);
        tracing::info!(paused = on, "pause changed");
        self.apply_devices().map(|()| Response::Done)
    }

    /// Sets the cache size and saves it; 0 turns the cache off and deletes
    /// it, a size from 0 opens a new one.
    async fn set_cache_size(&self, mib: u64) -> Result<Response, String> {
        let _edit = self.edit("resizing the cache").await?;
        let mut settings = Settings::load(&self.home).map_err(|e| e.to_string())?;
        settings.cache_mib = Some(mib);
        settings.save(&self.home).map_err(|e| e.to_string())?;
        let limit = settings.cache_limit();
        match self.inst.cache() {
            // `wipe_cache` reopens from the saved settings: size 0 stays off.
            Some(_) if limit == 0 => self.wipe_cache().await,
            Some(cache) => tokio::task::spawn_blocking(move || cache.set_limit(limit))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?,
            None if limit > 0 => {
                self.open_cache(&settings).await;
                if self.inst.cache().is_none() {
                    return Err("saved, but the cache cannot open now (see the log)".into());
                }
            }
            None => {}
        }
        Ok(Response::Done)
    }

    fn account_info(&self) -> Option<AccountInfo> {
        let cloud = lock(&self.cloud);
        cloud.account.as_ref().map(|a| AccountInfo {
            email: a.email.clone(),
            server: a.server.clone(),
            device_name: a.device_name.clone(),
            connected: self.cloud_connected.load(Ordering::Relaxed),
            plan: cloud.plan.clone(),
            trust: self.trust_state(),
            ended: cloud.ended.clone(),
        })
    }

    async fn mount(&self, path: Option<String>) -> Result<Response, String> {
        let path = match path {
            Some(p) => PathBuf::from(p),
            None => crate::mount::default_mount_point()
                .ok_or("no home folder; give the folder to mount on")?,
        };
        let _edit = self.edit("mounting the drive").await?;
        let mut slot = self.mounted.lock().await;
        if let Some(m) = slot.as_ref() {
            return if m.path() == path {
                Ok(Response::Mounted {
                    path: path.display().to_string(),
                })
            } else {
                Err(format!(
                    "already mounted on {}; run `hopdir unmount` first",
                    m.path().display()
                ))
            };
        }
        let m = crate::mount::mount(&self.inst, &path).await?;
        let shown = m.path().display().to_string();
        let saved = Settings::load(&self.home).and_then(|mut s| {
            s.mount = Some(m.path().to_owned());
            s.save(&self.home)
        });
        *slot = Some(m);
        if let Err(e) = saved {
            tracing::warn!(error = %e, "mounted, but cannot remember it in config.toml");
        }
        tracing::info!(path = %shown, "mounted");
        Ok(Response::Mounted { path: shown })
    }

    async fn unmount(&self) -> Result<Response, String> {
        let _edit = self.edit("unmounting the drive").await?;
        let Settings { mount: saved, .. } =
            Settings::load(&self.home).map_err(|e| e.to_string())?;
        if saved.is_some() {
            Settings::load(&self.home)
                .and_then(|mut s| {
                    s.mount = None;
                    s.save(&self.home)
                })
                .map_err(|e| e.to_string())?;
        }
        let Some(m) = self.mounted.lock().await.take() else {
            return Ok(Response::Removed {
                existed: saved.is_some(),
            });
        };
        m.unmount().await?;
        tracing::info!("unmounted");
        Ok(Response::Removed { existed: true })
    }

    fn status(&self) -> Status {
        let look = self
            .inst
            .look_of(&self.inst.self_name().unwrap_or_default());
        Status {
            version: format!("hopdir {}", env!("CARGO_PKG_VERSION")),
            id: self.inst.id().to_string(),
            name: self
                .inst
                .self_name()
                .unwrap_or_else(|| self.computer_name()),
            os: Some(crate::coord::os_name().to_owned()),
            icon: look.icon,
            pid: std::process::id(),
            uptime_s: self.started.elapsed().as_secs(),
            shares: self.inst.server().map_or(0, |s| s.shares().len()),
            devices: self.device_infos(),
            keep_awake: lock(&self.keep_awake).is_some(),
            stats_off: !crate::stats::enabled(&Settings::load(&self.home).unwrap_or_default()),
            pairing: self.pairing.left().map(|left| hopdir_ipc::PairingStatus {
                seconds_left: left.as_secs(),
                offers: self
                    .pairing
                    .offers()
                    .into_iter()
                    .map(|o| hopdir_ipc::PairOffer {
                        id: o.id,
                        name: o.peer.name,
                        device_id: o.peer.key.to_string(),
                        code: o.peer.code,
                    })
                    .collect(),
            }),
            log_file: self.log_file.as_ref().map(|p| p.display().to_string()),
            account: self.account_info().map(Box::new),
            cache: self.cache_info(),
            mount: self
                .mounted
                .try_lock()
                .ok()
                .and_then(|m| m.as_ref().map(|m| m.path().display().to_string())),
            paused: self.paused.load(Ordering::SeqCst),
            update: crate::update::LastCheck::load(&self.home)
                .and_then(|c| c.newer().map(str::to_owned)),
            build_date: crate::update::BUILD_DATE.map(str::to_owned),
            media: self.media_tools_info(),
        }
    }

    /// ffmpeg as `status` shows it.
    fn media_tools_info(&self) -> Option<Box<MediaInfo>> {
        Some(Box::new(match lock(&self.media).as_ref()? {
            Ok(t) => MediaInfo {
                ffmpeg: Some(t.ffmpeg.display().to_string()),
                version: Some(t.version.clone()),
                hardware: t
                    .hardware
                    .iter()
                    .map(|e| format!("{} ({})", e.kind, e.name))
                    .collect(),
                problem: None,
            },
            Err(e) => MediaInfo {
                ffmpeg: None,
                version: None,
                hardware: Vec::new(),
                problem: Some(e.to_string()),
            },
        }))
    }

    /// ffmpeg and ffprobe, if found and working (ADR 0070).
    pub fn media_tools(&self) -> Option<Tools> {
        lock(&self.media).as_ref()?.as_ref().ok().cloned()
    }

    async fn add_device(&self, name: String, id: &str, addrs: &[String]) -> Result<(), String> {
        let key: PublicKey = id.trim().parse().map_err(|e| format!("invalid id: {e}"))?;
        let addrs = addrs
            .iter()
            .map(|a| {
                a.parse()
                    .map_err(|_| format!("invalid address {a:?} (expected ip:port)"))
            })
            .collect::<Result<_, _>>()?;
        // Without a name, the start of its id until it says its own.
        let name = match crate::devices::clean_name(&name) {
            Some(n) => n,
            None => crate::devices::placeholder_name(&key),
        };
        let _edit = self.edit("adding a device").await?;
        let mut book = DeviceBook::load(&self.home.devices_file()).map_err(|e| e.to_string())?;
        book.insert(Device { name, key, addrs })
            .map_err(|e| e.to_string())?;
        book.save(&self.home.devices_file())
            .map_err(|e| e.to_string())?;
        self.apply_devices()
    }

    async fn remove_device(&self, name: &str) -> Result<bool, String> {
        let _edit = self.edit("removing a device").await?;
        let mut book = DeviceBook::load(&self.home.devices_file()).map_err(|e| e.to_string())?;
        // The list shows the name a device gave itself, which can differ
        // from the one it was added with until that is saved: find it by
        // its key then.
        let shown = self.inst.devices().get(name).map(|d| d.key);
        let existed =
            book.remove(name).is_some() || shown.is_some_and(|k| book.remove_key(&k).is_some());
        if existed {
            book.save(&self.home.devices_file())
                .map_err(|e| e.to_string())?;
            self.apply_devices()?;
        } else if lock(&self.cloud).devices.iter().any(|d| d.name == name) {
            return Err(format!(
                "{name:?} comes from your account; remove it on the web page (your server's /devices)"
            ));
        }
        Ok(existed)
    }

    async fn reload_shares(&self) -> Result<(), String> {
        let shares = sharing::shares(&self.home).map_err(|e| e.to_string())?;
        if let Some(server) = self.inst.server() {
            server.set_shares(shares);
        }
        Ok(())
    }

    async fn subscribe(&self, events: &Events) {
        let mut last: Vec<DeviceInfo> = Vec::new();
        loop {
            let now = self.device_infos();
            for d in &now {
                let changed = last
                    .iter()
                    .find(|o| o.id == d.id)
                    .is_none_or(|o| o.online != d.online || o.path != d.path || o.name != d.name);
                if changed && !events.send(Event::DeviceChanged(d.clone())) {
                    return;
                }
            }
            last = now;
            tokio::time::sleep(DEVICE_POLL).await;
        }
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// When an offline device was last connected to the server, for people:
/// `last seen 5 min ago`.
fn last_seen(last: Option<i64>, now: i64) -> String {
    let Some(last) = last else {
        return "never connected".to_owned();
    };
    let ago = (now - last).max(0);
    match ago {
        0..60 => "last seen just now".to_owned(),
        60..3600 => format!("last seen {} min ago", ago / 60),
        3600..86_400 => format!("last seen {} h ago", ago / 3600),
        _ => match ago / 86_400 {
            1 => "last seen yesterday".to_owned(),
            days => format!("last seen {days} days ago"),
        },
    }
}

fn device_info(s: &DeviceState, d: Option<&Device>, source: &str) -> DeviceInfo {
    DeviceInfo {
        name: s.name.clone(),
        id: s.key.to_string(),
        addrs: d.map_or_else(Vec::new, |d| {
            d.addrs.iter().map(ToString::to_string).collect()
        }),
        online: s.online,
        path: match s.path {
            PathKind::Direct => "direct",
            PathKind::Relay => "relay",
            PathKind::None => "none",
        }
        .to_owned(),
        same_network: s.same_network,
        rtt_ms: s.rtt.map(|r| r.as_secs_f64() * 1e3),
        last_error: s.last_error.clone(),
        source: source.to_owned(),
        writable: false,
        os: None,
        icon: None,
    }
}

fn done(r: Result<(), Refused>) -> Result<Response, String> {
    r.map(|()| Response::Done).map_err(|e| e.message)
}

/// Serves the phones that reach this computer directly (ADR 0095).
async fn accept_phones(node: hopdir_net::Node, daemon: std::sync::Weak<Daemon>) {
    while let Some(conn) = node.accept_phone().await {
        let Some(d) = daemon.upgrade() else { return };
        match d.phone_server().await {
            Ok(slot) => {
                if let Some(s) = slot.as_ref() {
                    s.serve(conn);
                }
            }
            Err(e) => tracing::warn!(error = %e, "cannot serve a phone"),
        }
    }
}

/// How often a missing share's folder is looked for again.
const MISSING_SHARE_CHECK: Duration = Duration::from_secs(30);

/// Serves a missing share again once its folder is back, such as a drive
/// plugged in again, without waiting for a restart. Looks only while some
/// share is missing.
async fn recheck_missing_shares(alive: std::sync::Weak<Daemon>) {
    loop {
        tokio::time::sleep(MISSING_SHARE_CHECK).await;
        let Some(d) = alive.upgrade() else { return };
        let Some(server) = d.inst.server() else {
            return;
        };
        let missing: Vec<std::path::PathBuf> = server
            .shares()
            .missing()
            .map(|m| m.entry.path.clone())
            .collect();
        if missing.is_empty() {
            continue;
        }
        // A folder on a disconnected drive can be slow to look at.
        let back = tokio::task::spawn_blocking(move || missing.iter().any(|p| p.is_dir()))
            .await
            .unwrap_or(false);
        if !back {
            continue;
        }
        let _edit = d.edit_wait("serving a folder that came back").await;
        match d.reload_shares().await {
            Ok(()) => tracing::info!("a missing shared folder is back; serving it again"),
            Err(e) => tracing::warn!(error = %e, "cannot reload the shares"),
        }
    }
}

/// How often to look for ffmpeg again while it is missing, so that
/// installing it needs no restart.
const MEDIA_TOOLS_CHECK: Duration = Duration::from_secs(60);

/// Looks for ffmpeg at start, then again every minute while it is missing
/// or broken (ADR 0070).
async fn look_for_media_tools(alive: std::sync::Weak<Daemon>) {
    loop {
        let Some(d) = alive.upgrade() else { return };
        let settings = Settings::load(&d.home).map(|s| s.media).unwrap_or_default();
        drop(d);
        let found = Tools::find(&settings).await;
        match &found {
            Ok(t) => tracing::info!(
                ffmpeg = %t.ffmpeg.display(),
                version = %t.version,
                hardware = ?t.hardware.iter().map(|e| &e.name).collect::<Vec<_>>(),
                "ffmpeg found"
            ),
            Err(e) => tracing::info!(error = %e, "no ffmpeg; videos play only as they are"),
        }
        let missing = found.is_err();
        let Some(d) = alive.upgrade() else { return };
        if let Some(media) = d.inst.server().and_then(|s| s.media()) {
            media.set_tools(found.as_ref().ok().cloned());
        }
        *lock(&d.media) = Some(found);
        drop(d);
        if !missing {
            return;
        }
        tokio::time::sleep(MEDIA_TOOLS_CHECK).await;
    }
}

/// Checks the update channel a minute after start, then once a day, while
/// the daemon runs (ADR 0038).
async fn daily_update_check(home: Home, alive: std::sync::Weak<Daemon>) {
    let Some(key) = crate::update::release_key() else {
        return;
    };
    let mut wait = Duration::from_secs(60);
    loop {
        tokio::time::sleep(wait).await;
        if alive.upgrade().is_none() {
            return;
        }
        wait = Duration::from_secs(24 * 3600);
        let settings = Settings::load(&home).unwrap_or_default();
        if settings.update_check == Some(false) {
            continue;
        }
        let base = settings
            .update_url
            .unwrap_or_else(|| crate::update::releases_url().to_owned());
        let channel = settings
            .update_channel
            .unwrap_or_else(|| "stable".to_owned());
        match crate::update::fetch(&base, &channel, key).await {
            Ok(m) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let source = std::env::current_exe()
                    .ok()
                    .and_then(|exe| exe.parent().map(crate::update::InstallSource::detect))
                    .unwrap_or(crate::update::InstallSource::Archive);
                let check = crate::update::LastCheck::of(m, now, &source, crate::update::TARGET);
                if let Some(v) = check.newer() {
                    tracing::info!(version = v, "an update is available");
                }
                if let Err(e) = check.save(&home) {
                    tracing::warn!(error = %e, "cannot save the update check");
                }
            }
            Err(e) => tracing::info!(error = %e, "update check failed"),
        }
    }
}

/// The local API. Holds an `Arc` because signing in starts a background
/// task that keeps the daemon.
struct Api(Arc<Daemon>);

impl Handler for Api {
    async fn handle(&self, request: Request, events: Events) -> Result<Response, ApiError> {
        let this = &self.0;
        this.answer(request, events).await.map_err(ApiError::new)
    }
}

impl Daemon {
    async fn answer(
        self: &Arc<Self>,
        request: Request,
        events: Events,
    ) -> Result<Response, String> {
        match request {
            Request::Hello { .. } => Err("already said hello".to_owned()),
            Request::Status => Ok(Response::Status(self.status())),
            Request::Devices => Ok(Response::Devices {
                devices: self.device_infos(),
            }),
            Request::AddDevice { name, id, addrs } => self
                .add_device(name, &id, &addrs)
                .await
                .map(|()| Response::Done),
            Request::RemoveDevice { name } => self
                .remove_device(&name)
                .await
                .map(|existed| Response::Removed { existed }),
            Request::Shares => sharing::shares(&self.home)
                .map(|reg| {
                    let mut shares: Vec<ShareInfo> = reg
                        .iter()
                        .map(|s| ShareInfo {
                            name: s.name.clone(),
                            path: sharing::display_path(s.root.path()),
                            missing: None,
                            drive: s.root.is_drive(),
                        })
                        .chain(reg.missing().map(|m| ShareInfo {
                            name: m.entry.name.clone(),
                            path: sharing::display_path(&m.entry.path),
                            missing: Some(m.error.clone()),
                            drive: m.entry.path.parent().is_none(),
                        }))
                        .collect();
                    shares.sort_by(|a, b| a.name.cmp(&b.name));
                    Response::Shares { shares }
                })
                .map_err(|e| e.to_string()),
            Request::Share { path, name } => {
                let _edit = self.edit("sharing a folder").await?;
                // Other computers' files are theirs to share, and sharing
                // the mount would show it inside itself.
                if let Some(m) = self.mounted.lock().await.as_ref()
                    && sharing::is_inside(std::path::Path::new(&path), m.path())
                {
                    return Err(format!(
                        "{path} is Hopdir's own view of your computers; share the folder on the \
                         computer it is on"
                    ));
                }
                match sharing::add_share(&self.home, std::path::Path::new(&path), name.as_deref()) {
                    Ok(name) => self
                        .reload_shares()
                        .await
                        .map(|()| Response::Shared { name }),
                    Err(e) => Err(e.to_string()),
                }
            }
            Request::Unshare { name } => {
                let _edit = self.edit("unsharing a folder").await?;
                match sharing::remove_share(&self.home, &name) {
                    Ok(existed) => self
                        .reload_shares()
                        .await
                        .map(|()| Response::Removed { existed }),
                    Err(e) => Err(e.to_string()),
                }
            }
            Request::List { remote } => ops::list(&self.inst, &remote)
                .await
                .map(|entries| Response::Entries { entries }),
            Request::Copy {
                remote,
                local,
                recursive,
                resume,
                in_flight,
                chunk,
            } => {
                let defaults = CopyOptions::default();
                let opts = CopyOptions {
                    chunk: chunk.unwrap_or(defaults.chunk).max(4096),
                    in_flight: in_flight.map_or(defaults.in_flight, |n| n.clamp(1, 256) as usize),
                    resume,
                };
                ops::copy(
                    &self.inst,
                    &remote,
                    PathBuf::from(local),
                    recursive,
                    opts,
                    |file, p| {
                        events.send(Event::CopyProgress {
                            file: file.to_owned(),
                            done: p.done,
                            total: p.total,
                        });
                    },
                )
                .await
                .map(Response::Copied)
            }
            Request::Put {
                local,
                remote,
                recursive,
                replace,
            } => ops::put(
                &self.inst,
                std::path::Path::new(&local),
                &remote,
                recursive,
                replace,
                |file, p| {
                    events.send(Event::CopyProgress {
                        file: file.to_owned(),
                        done: p.done,
                        total: p.total,
                    });
                },
            )
            .await
            .map(Response::Copied),
            Request::MakeDir { remote } => done(ops::make_dir(&self.inst, &remote).await),
            Request::Rename { from, to } => done(ops::rename(&self.inst, &from, &to).await),
            Request::Trash { remote } => done(ops::trash(&self.inst, &remote).await),
            Request::Access => self
                .access_list()
                .await
                .map(|devices| Response::Access { devices }),
            Request::SetAccess { device, access } => self
                .set_access(&device, access)
                .await
                .map(|devices| Response::Access { devices }),
            Request::SetName { name } => self.set_name(&name).await,
            Request::SetIcon { icon } => self.set_icon(icon).await,
            Request::SetKeepAwake { on } => {
                let _edit = self.edit("changing keep-awake").await?;
                let saved = Settings::load(&self.home).and_then(|mut s| {
                    s.keep_awake = on;
                    s.save(&self.home)
                });
                match (saved, self.apply_keep_awake(on)) {
                    (Err(e), _) => Err(e.to_string()),
                    (Ok(()), Some(e)) => Err(format!("saved, but cannot keep awake now: {e}")),
                    (Ok(()), None) => Ok(Response::Done),
                }
            }
            Request::SetStats { on } => {
                let _edit = self.edit("changing counting").await?;
                Settings::load(&self.home)
                    .and_then(|mut s| {
                        s.stats = (!on).then_some(false);
                        s.save(&self.home)
                    })
                    .map(|()| Response::Done)
                    .map_err(|e| e.to_string())
            }
            Request::PairStart => {
                self.pair_open();
                Ok(Response::Done)
            }
            Request::PairStop => {
                self.pair_close(None);
                Ok(Response::Done)
            }
            Request::PairAnswer { id, accept } => {
                if self.pairing.answer(id, accept) {
                    Ok(Response::Done)
                } else {
                    Err("that pairing offer is gone; open the pairing window again".to_owned())
                }
            }
            Request::SetPaused { on } => self.set_paused(on).await,
            Request::StreamUrl { remote } => self.stream_url(&remote).await,
            Request::SetCacheSize { mib } => self.set_cache_size(mib).await,
            Request::Subscribe => {
                self.subscribe(&events).await;
                Ok(Response::Done)
            }
            Request::Stop => {
                self.stop.notify_one();
                Ok(Response::Done)
            }
            Request::Login { server, name } => self.login(server, name, &events).await,
            Request::Logout => self.logout().await,
            Request::Trust { act } => self.trust_act(act).await,
            Request::Mount { path } => self.mount(path).await,
            Request::Unmount => self.unmount().await,
            Request::PhonePair => self.phone_pair().await,
            Request::UpdateSource => crate::update::app_source(&self.home)
                .map(|(url, tauri_pubkey)| Response::UpdateSource { url, tauri_pubkey })
                .map_err(|e| e.to_string()),
            Request::Phones => self.phones().await,
            Request::RemovePhone { name } => self.remove_phone(&name).await,
            Request::Agents => self.agents_reply(),
            Request::SetAgents { settings } => self.set_agents(settings).await,
            Request::Agent { call } => {
                let access = Settings::load(&self.home)
                    .map(|s| s.agents)
                    .map_err(|e| e.to_string())?;
                let outcome = crate::agents::call(&self.inst, &access, &call).await;
                // An access that cannot be logged is not served.
                if let Err(e) = self.agent_log.record(&call, &outcome) {
                    tracing::error!(error = %e, "cannot write the agent access log");
                    return Err(format!(
                        "refused: the access log {} cannot be written: {e}",
                        self.agent_log.path().display()
                    ));
                }
                outcome.map(|reply| Response::Agent { reply })
            }
        }
    }

    fn agents_reply(&self) -> Result<Response, String> {
        let settings = Settings::load(&self.home)
            .map_err(|e| e.to_string())?
            .agents;
        Ok(Response::Agents {
            settings,
            log: self.agent_log.path().display().to_string(),
        })
    }

    async fn set_agents(&self, mut new: hopdir_ipc::AgentAccess) -> Result<Response, String> {
        for s in &new.shares {
            if crate::agents::split_share(s).is_none() {
                return Err(format!("{s:?}: give a share as device/share"));
            }
        }
        for d in &new.copy_dirs {
            let p = std::path::Path::new(d);
            if !p.is_absolute() || !p.is_dir() {
                return Err(format!("{d}: give an existing folder as an absolute path"));
            }
        }
        if let Some(m) = new.read_max
            && !(1..=hopdir_ipc::AGENT_READ_MAX).contains(&m)
        {
            return Err(format!(
                "read limit must be 1 to {} bytes",
                hopdir_ipc::AGENT_READ_MAX
            ));
        }
        new.shares.sort();
        new.shares.dedup();
        new.copy_dirs.sort();
        new.copy_dirs.dedup();
        {
            let _edit = self.edit("changing what AI agents may see").await?;
            let mut settings = Settings::load(&self.home).map_err(|e| e.to_string())?;
            settings.agents = new;
            settings.save(&self.home).map_err(|e| e.to_string())?;
        }
        self.agents_reply()
    }
}

/// Follows which devices on the LAN are pairing, and dials them while our
/// pairing window is open (ADR 0086).
async fn watch_lan_pairing(weak: std::sync::Weak<Daemon>) {
    use futures_util::StreamExt;
    let Some(d) = weak.upgrade() else { return };
    let Some(mut events) = d.inst.node().lan_events().await else {
        return;
    };
    drop(d);
    while let Some(e) = events.next().await {
        let Some(d) = weak.upgrade() else { return };
        d.pairing.seen(&e);
        d.pair_dial();
    }
}

/// Takes pairing connections while the window is open (ADR 0086).
async fn accept_pairings(weak: std::sync::Weak<Daemon>) {
    loop {
        let Some(d) = weak.upgrade() else { return };
        let node = d.inst.node().clone();
        drop(d);
        let Some(conn) = node.accept_pair().await else {
            return;
        };
        let Some(d) = weak.upgrade() else { return };
        let known = d.inst.devices().by_key(&conn.remote_id()).is_some();
        if d.pairing.left().is_none() || known {
            conn.close(0u32.into(), b"not pairing");
            continue;
        }
        tokio::spawn(d.pair_with(conn, false));
    }
}

#[cfg(test)]
mod tests {
    use super::last_seen;

    #[test]
    fn last_seen_reads_naturally() {
        let now = 1_000_000;
        assert_eq!(last_seen(None, now), "never connected");
        assert_eq!(last_seen(Some(now - 5), now), "last seen just now");
        // A clock a little ahead of ours.
        assert_eq!(last_seen(Some(now + 30), now), "last seen just now");
        assert_eq!(last_seen(Some(now - 300), now), "last seen 5 min ago");
        assert_eq!(last_seen(Some(now - 7_200), now), "last seen 2 h ago");
        assert_eq!(last_seen(Some(now - 90_000), now), "last seen yesterday");
        assert_eq!(
            last_seen(Some(now - 3 * 86_400), now),
            "last seen 3 days ago"
        );
    }
}
