//! Answering requests from other devices (README §7). Requests that change
//! files are refused first, whatever else is wrong with them, when the device
//! may only read (ADR 0076).

use std::{
    collections::{HashMap, HashSet},
    io,
    num::NonZeroUsize,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use bytes::Bytes;
use hopdir_net::PeerConnection;
use hopdir_proto::{
    Body, Capabilities, ErrorBody, ErrorCode, Frame, MessageKind,
    fs::{
        AttrReply, CHUNK_HASHES_MAX_FILE, ChunkHashes, ChunkList, Close, Closed, DirEntry, DirPage,
        GetAttr, LeaseAcquire, LeaseRecall, LeaseRelease, Leased, ListShares, Lookup, MAX_LEASES,
        NodePath, Open, Opened, READ_MAX_LEN, READDIR_MAX_ENTRIES, Read, ReadDirPlus, Released,
        ShareInfo, SharesList, Watch, Watching,
    },
    media::{
        MAX_MEDIA_NAME, MediaClose, MediaClosed, MediaFetch, MediaOpen, MediaOpened, MediaProbe,
        MediaProbed,
    },
    write::{
        Access, Create, Done, Fsync, GetHomeRoute, GetPhoneRoute, HomeRoute, MkDir, PART_PREFIX,
        PhoneRoute, Rename, SetAttr, Trash, Trashed, WRITE_MAX_LEN, Write,
    },
};
use iroh::PublicKey;
use tokio::sync::{Semaphore, mpsc};

use crate::{
    attr::{attr_of, root_attr},
    delta::{ChunkCache, chunk_file},
    io::{CHUNK, Io, OpenFile, READS_IN_FLIGHT},
    media::{Media, MediaError, ProbeError, SessionError},
    pack::Packer,
    path::PathError,
    shares::{Share, ShareRegistry},
    trash::TrashBin,
    watch::WatchHub,
    write,
};

/// Most files one connection may hold open.
pub const MAX_HANDLES: usize = 1024;

/// Most requests from one connection handled at the same time. More wait.
pub const MAX_CONCURRENT_REQUESTS: usize = 256;

/// Serves a set of shares to any number of connections.
#[derive(Clone, Debug)]
pub struct Server {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    shares: std::sync::RwLock<Arc<ShareRegistry>>,
    io: Io,
    watch: WatchHub,
    chunks: ChunkCache,
    /// Videos adapted into HLS (ADR 0070), once the host enables them.
    media: std::sync::OnceLock<Arc<Media>>,
    /// Devices that may change files (ADR 0076). Every other one may only
    /// read.
    writers: tokio::sync::watch::Sender<Arc<HashSet<PublicKey>>>,
    /// Held while a path is checked and used; by renames alone, so that no
    /// folder changes place in between (see [`crate::path`]).
    tree: tokio::sync::RwLock<()>,
    trash: TrashBin,
    home_route: std::sync::OnceLock<HomeRouteHook>,
    phone_route: std::sync::OnceLock<PhoneRouteHook>,
}

/// Answers a phone gateway's `HOME_ROUTE` (ADR 0077): the host runs the
/// phone server, this crate does not.
pub struct HomeRouteHook(
    #[allow(clippy::type_complexity)]
    pub  Box<
        dyn Fn(PublicKey) -> Pin<Box<dyn Future<Output = Option<HomeRoute>> + Send>> + Send + Sync,
    >,
);

impl std::fmt::Debug for HomeRouteHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HomeRouteHook")
    }
}

/// Answers a phone gateway's `PHONE_ROUTE` (ADR 0095) for the phone with the
/// given key.
pub struct PhoneRouteHook(
    #[allow(clippy::type_complexity)]
    pub  Box<
        dyn Fn(PublicKey, PublicKey) -> Pin<Box<dyn Future<Output = Option<PhoneRoute>> + Send>>
            + Send
            + Sync,
    >,
);

impl std::fmt::Debug for PhoneRouteHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PhoneRouteHook")
    }
}

impl Server {
    /// A server for `shares`, with `io_threads` disk I/O threads.
    /// Deleted files go to the system's Trash.
    pub fn new(shares: ShareRegistry, io_threads: NonZeroUsize) -> io::Result<Self> {
        Self::with_trash(shares, io_threads, TrashBin::System)
    }

    /// Like [`Self::new`], with another place for deleted files.
    pub fn with_trash(
        shares: ShareRegistry,
        io_threads: NonZeroUsize,
        trash: TrashBin,
    ) -> io::Result<Self> {
        Ok(Self {
            inner: Arc::new(Inner {
                shares: std::sync::RwLock::new(Arc::new(shares)),
                io: Io::new(io_threads)?,
                watch: WatchHub::default(),
                chunks: ChunkCache::default(),
                media: std::sync::OnceLock::new(),
                writers: tokio::sync::watch::Sender::default(),
                tree: tokio::sync::RwLock::default(),
                trash,
                home_route: std::sync::OnceLock::new(),
                phone_route: std::sync::OnceLock::new(),
            }),
        })
    }

    /// The shares being served.
    pub fn shares(&self) -> Arc<ShareRegistry> {
        Arc::clone(
            &self
                .inner
                .shares
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Replaces the shares. A removed share stops at once: new requests
    /// get `NOT_FOUND`, files already open from it refuse further reads,
    /// and its watcher stops.
    pub fn set_shares(&self, shares: ShareRegistry) {
        let shares = Arc::new(shares);
        *self
            .inner
            .shares
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::clone(&shares);
        self.inner
            .watch
            .retain(|name, root| shares.get(name).is_some_and(|s| s.root.path() == root));
    }

    /// Sets which devices may change files; the rest may only read, as all
    /// may until this is called.
    /// Applies to their next request, and connected ones are told.
    pub fn set_writers(&self, writers: HashSet<PublicKey>) {
        self.inner.writers.send_if_modified(|cur| {
            let changed = **cur != writers;
            if changed {
                *cur = Arc::new(writers);
            }
            changed
        });
    }

    /// Whether `peer` may change files.
    pub fn may_write(&self, peer: &PublicKey) -> bool {
        self.inner.writers.borrow().contains(peer)
    }

    /// Answers `HOME_ROUTE` with `hook`; once. Without one it is refused.
    pub fn set_home_route(&self, hook: HomeRouteHook) {
        let _ = self.inner.home_route.set(hook);
    }

    /// Answers `PHONE_ROUTE` with `hook`; once. Without one it is refused.
    pub fn set_phone_route(&self, hook: PhoneRouteHook) {
        let _ = self.inner.phone_route.set(hook);
    }

    /// Enables the media requests (ADR 0070), with temporary files in
    /// `cache_dir`; once. Call within a Tokio runtime: it starts the
    /// housekeeping. Until [`Media::set_tools`] gets an ffmpeg, the
    /// requests are answered `NO_MEDIA_TOOLS`.
    pub fn enable_media(&self, cache_dir: PathBuf) -> Arc<Media> {
        self.inner
            .media
            .get_or_init(|| {
                let m = Arc::new(Media::new(cache_dir));
                tokio::spawn(Media::tick_while(Arc::downgrade(&m)));
                m
            })
            .clone()
    }

    /// The media requests, if enabled.
    pub fn media(&self) -> Option<&Arc<Media>> {
        self.inner.media.get()
    }

    /// Whether `name` is still shared from `root`.
    fn still_shared(&self, name: &str, root: &std::path::Path) -> bool {
        self.shares()
            .get(name)
            .is_some_and(|s| s.root.path() == root)
    }

    /// State for one connection of this device itself: it may do everything.
    /// Events it produces (change notifications) go to `events`.
    pub fn session(&self, events: mpsc::UnboundedSender<Frame>) -> ServeSession {
        self.session_for(None, events)
    }

    /// State for one connection of `peer`, with the rights it has now and
    /// later (ADR 0076). `None` is this device itself.
    pub fn session_for(
        &self,
        peer: Option<PublicKey>,
        events: mpsc::UnboundedSender<Frame>,
    ) -> ServeSession {
        ServeSession {
            server: self.clone(),
            peer,
            handles: Mutex::default(),
            next_handle: AtomicU64::new(1),
            events,
            watches: Mutex::default(),
            leases: Arc::default(),
            lease_watches: Mutex::default(),
            next_lease: AtomicU64::new(1),
        }
    }

    /// Answers requests and data streams on `conn` until it closes.
    pub async fn serve(&self, conn: PeerConnection) {
        let (events_tx, mut events_rx) = mpsc::unbounded_channel::<Frame>();
        let tell = conn
            .session()
            .capabilities
            .contains(Capabilities::WRITE)
            .then(|| events_tx.clone());
        let session = Arc::new(self.session_for(Some(conn.peer()), events_tx));
        let limit = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));

        let events = {
            let conn = conn.clone();
            async move {
                while let Some(frame) = events_rx.recv().await {
                    if conn.send_event(frame).is_err() {
                        break;
                    }
                }
            }
        };
        let access = {
            let (server, peer) = (self.clone(), conn.peer());
            async move {
                let Some(events) = tell else {
                    return std::future::pending().await;
                };
                let mut changed = server.inner.writers.subscribe();
                let mut told = None;
                loop {
                    let write = changed.borrow_and_update().contains(&peer);
                    if told != Some(write) {
                        told = Some(write);
                        if let Ok(f) = Frame::new(MessageKind::ACCESS, 0, &Access { write })
                            && events.send(f).is_err()
                        {
                            return;
                        }
                    }
                    if changed.changed().await.is_err() {
                        return;
                    }
                }
            }
        };
        let requests = {
            let (conn, session, limit) = (conn.clone(), session.clone(), limit.clone());
            async move {
                while let Some(req) = conn.next_request().await {
                    if req.frame.request_id == 0 {
                        // A one-way event from the client: none are defined.
                        continue;
                    }
                    let Ok(permit) = limit.clone().acquire_owned().await else {
                        break;
                    };
                    let session = session.clone();
                    tokio::spawn(async move {
                        let reply = session.handle(&req.frame).await;
                        let _ = req.respond(reply);
                        drop(permit);
                    });
                }
            }
        };
        let data = {
            let (conn, session) = (conn.clone(), session.clone());
            async move {
                while let Some(mut d) = conn.next_data().await {
                    let Ok(permit) = limit.clone().acquire_owned().await else {
                        break;
                    };
                    let session = session.clone();
                    tokio::spawn(async move {
                        let done = if d.frame.kind == MessageKind::WRITE {
                            session.receive(&d.frame, &mut d.recv, &mut d.send).await
                        } else {
                            session.handle_data(&d.frame, &mut d.send).await
                        };
                        match done {
                            Ok(()) => {
                                let _ = d.send.finish();
                            }
                            Err(code) => {
                                let _ = d
                                    .send
                                    .reset(iroh::endpoint::VarInt::from_u32(u32::from(code.0)));
                            }
                        }
                        drop(permit);
                    });
                }
            }
        };
        tokio::select! {
            () = events => {}
            () = access => {}
            () = requests => {}
            () = data => {}
            _ = conn.closed() => {}
        }
        session.shutdown();
    }
}

/// Where `READ` data goes: a QUIC send stream, or a buffer in tests.
pub trait DataSink: Send {
    /// Writes one chunk.
    fn write(&mut self, data: Bytes) -> impl Future<Output = io::Result<()>> + Send;
}

impl DataSink for iroh::endpoint::SendStream {
    async fn write(&mut self, data: Bytes) -> io::Result<()> {
        self.write_chunk(data).await.map_err(io::Error::other)
    }
}

impl DataSink for Vec<u8> {
    async fn write(&mut self, data: Bytes) -> io::Result<()> {
        self.extend_from_slice(&data);
        Ok(())
    }
}

/// Leases by id: the share and path each covers.
type LeaseMap = HashMap<u64, (String, Vec<String>)>;

/// One connection's state: open handles and watches.
#[derive(Debug)]
pub struct ServeSession {
    server: Server,
    /// Whose requests these are; `None` for this device itself.
    peer: Option<PublicKey>,
    /// Open files.
    handles: Mutex<HashMap<u64, Handle>>,
    next_handle: AtomicU64,
    events: mpsc::UnboundedSender<Frame>,
    watches: Mutex<HashMap<String, tokio::task::AbortHandle>>,
    /// Leases by id: share and path.
    leases: Arc<Mutex<LeaseMap>>,
    /// One watcher subscription per share with leases.
    lease_watches: Mutex<HashMap<String, tokio::task::AbortHandle>>,
    next_lease: AtomicU64,
}

/// An open file, the share (name, root) it came from, and its local path.
#[derive(Clone, Debug)]
struct Handle {
    file: OpenFile,
    share: String,
    root: PathBuf,
    local: PathBuf,
}

/// Leases recalled by a change: those on a changed node, under a changed
/// folder, or on a folder whose contents changed.
fn recalled(leases: &LeaseMap, msg: &hopdir_proto::fs::Changed) -> Vec<u64> {
    leases
        .iter()
        .filter(|(_, (share, path))| {
            *share == msg.share
                && (msg.overflow
                    || msg
                        .paths
                        .iter()
                        .any(|p| p.starts_with(path) || path.starts_with(p)))
        })
        .map(|(id, _)| *id)
        .collect()
}

/// An error answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Machine-readable code.
    pub code: ErrorCode,
    /// For people.
    pub message: String,
}

impl Refusal {
    pub(crate) fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

type Answer = Result<Frame, Refusal>;

impl ServeSession {
    /// Answers one control-stream request. Never fails: problems become an
    /// `ERROR` response. The returned frame carries the request's id and
    /// the response kind.
    pub async fn handle(&self, frame: &Frame) -> Frame {
        let answer = self.answer(frame).await;
        let mut out = match answer {
            Ok(f) => f,
            Err(r) => error_frame(&r),
        };
        out.request_id = frame.request_id;
        out.kind = out.kind.response();
        out
    }

    async fn answer(&self, frame: &Frame) -> Answer {
        let kind = frame.kind;
        // Anything in the write range is refused first, whatever else is
        // wrong with it, when this device may only read.
        if kind.is_write() && !self.may_write() {
            return Err(read_only());
        }
        if kind.is_response() {
            return Err(Refusal::new(
                ErrorCode::BAD_REQUEST,
                "a response is not a request",
            ));
        }
        match kind {
            MessageKind::LIST_SHARES => {
                decode::<ListShares>(frame)?;
                self.list_shares().await
            }
            MessageKind::LOOKUP => {
                let req = decode::<Lookup>(frame)?;
                let mut node = req.dir;
                node.path.push(req.name);
                let attr = self.stat(node).await?;
                reply_as(MessageKind::LOOKUP, &AttrReply { attr })
            }
            MessageKind::GETATTR => {
                let req = decode::<GetAttr>(frame)?;
                let attr = self.stat(req.node).await?;
                reply(&AttrReply { attr })
            }
            MessageKind::READDIRPLUS => {
                let req = decode::<ReadDirPlus>(frame)?;
                self.readdir(req).await
            }
            MessageKind::OPEN => {
                let req = decode::<Open>(frame)?;
                self.open(req.node).await
            }
            MessageKind::READ => Err(Refusal::new(
                ErrorCode::BAD_REQUEST,
                "READ is sent on a data stream",
            )),
            MessageKind::LEASE_ACQUIRE => {
                let req = decode::<LeaseAcquire>(frame)?;
                self.lease(req.node).await
            }
            MessageKind::LEASE_RELEASE => {
                let req = decode::<LeaseRelease>(frame)?;
                let mut leases = lock(&self.leases);
                for id in req.leases {
                    leases.remove(&id);
                }
                drop(leases);
                reply(&Released {})
            }
            MessageKind::CHUNK_HASHES => {
                let req = decode::<ChunkHashes>(frame)?;
                self.chunk_hashes(req.handle).await
            }
            MessageKind::CLOSE => {
                let req = decode::<Close>(frame)?;
                let removed = lock(&self.handles).remove(&req.handle);
                match removed {
                    Some(_) => reply(&Closed {}),
                    None => Err(bad_handle()),
                }
            }
            MessageKind::WATCH => {
                let req = decode::<Watch>(frame)?;
                self.watch(req).await?;
                reply(&Watching {})
            }
            MessageKind::CREATE => {
                let req = decode::<Create>(frame)?;
                self.change(req.node.clone(), move |root, path| {
                    write::create(root, path, &req)
                })
                .await
            }
            MessageKind::FSYNC => {
                let req = decode::<Fsync>(frame)?;
                self.change(req.node, write::fsync).await
            }
            MessageKind::MKDIR => {
                let req = decode::<MkDir>(frame)?;
                self.change(req.node, write::mkdir).await
            }
            MessageKind::SETATTR => {
                let req = decode::<SetAttr>(frame)?;
                self.change(req.node.clone(), move |root, path| {
                    write::setattr(root, path, &req)
                })
                .await
            }
            MessageKind::RENAME => {
                let req = decode::<Rename>(frame)?;
                let (from, a) = self.resolve(&req.from)?;
                let (to, b) = self.resolve(&req.to)?;
                // Alone: see `Inner::tree`.
                let _alone = self.server.inner.tree.write().await;
                let attr =
                    blocking(move || write::rename((&from.root, &a), (&to.root, &b), req.replace))
                        .await??;
                reply_as(MessageKind::RENAME, &Done { attr })
            }
            MessageKind::TRASH => {
                let req = decode::<Trash>(frame)?;
                let (share, path) = self.resolve(&req.node)?;
                let bin = self.server.inner.trash.clone();
                let _tree = self.server.inner.tree.read().await;
                blocking(move || write::trash(&share.root, &path, req.empty_dir_only, &bin))
                    .await??;
                reply(&Trashed {})
            }
            MessageKind::WRITE => Err(Refusal::new(
                ErrorCode::BAD_REQUEST,
                "WRITE is sent on a data stream",
            )),
            MessageKind::HOME_ROUTE => {
                decode::<GetHomeRoute>(frame)?;
                let route = match (self.server.inner.home_route.get(), self.peer) {
                    (Some(hook), Some(peer)) => (hook.0)(peer).await,
                    _ => None,
                };
                let route = route.ok_or_else(|| {
                    Refusal::new(
                        ErrorCode::PERMISSION_DENIED,
                        "no home route for this device",
                    )
                })?;
                reply(&route)
            }
            MessageKind::PHONE_ROUTE => {
                let req = decode::<GetPhoneRoute>(frame)?;
                let key = PublicKey::from_bytes(&req.key)
                    .map_err(|_| Refusal::new(ErrorCode::BAD_REQUEST, "not a key"))?;
                let route = match (self.server.inner.phone_route.get(), self.peer) {
                    (Some(hook), Some(peer)) => (hook.0)(peer, key).await,
                    _ => None,
                };
                let route = route.ok_or_else(|| {
                    Refusal::new(
                        ErrorCode::PERMISSION_DENIED,
                        "no phone route for this device",
                    )
                })?;
                reply(&route)
            }
            MessageKind::MEDIA_PROBE => {
                let req = decode::<MediaProbe>(frame)?;
                let (media, share) = (self.media()?, self.share(&req.node.share)?);
                let info = media
                    .probe(&share.root, &req.node.path)
                    .await
                    .map_err(media_refusal)?;
                reply(&MediaProbed { info })
            }
            MessageKind::MEDIA_OPEN => {
                let req = decode::<MediaOpen>(frame)?;
                let (media, share) = (self.media()?, self.share(&req.node.share)?);
                let (session, duration_ms) = media
                    .open(&share.name, &share.root, req)
                    .await
                    .map_err(media_refusal)?;
                reply(&MediaOpened {
                    session,
                    duration_ms,
                })
            }
            MessageKind::MEDIA_CLOSE => {
                let req = decode::<MediaClose>(frame)?;
                if req.session.len() <= MAX_MEDIA_NAME {
                    self.media()?.close(&req.session).await;
                }
                reply(&MediaClosed {})
            }
            MessageKind::MEDIA_FETCH => Err(Refusal::new(
                ErrorCode::BAD_REQUEST,
                "MEDIA_FETCH is sent on a data stream",
            )),
            other => Err(Refusal::new(
                ErrorCode::UNSUPPORTED,
                format!("unsupported request {:#06x} ({})", other.0, other.name()),
            )),
        }
    }

    /// Answers a data-stream request by writing raw bytes to `out`. On
    /// `Err`, the caller resets the stream with the code.
    pub async fn handle_data(
        &self,
        frame: &Frame,
        out: &mut impl DataSink,
    ) -> Result<(), ErrorCode> {
        if frame.kind.is_write() {
            // `WRITE` goes through `receive`, with its bytes.
            return Err(if self.may_write() {
                ErrorCode::BAD_REQUEST
            } else {
                ErrorCode::READ_ONLY
            });
        }
        let packed = match frame.kind {
            MessageKind::READ => false,
            MessageKind::READ_PACKED => true,
            MessageKind::MEDIA_FETCH => return self.media_fetch(frame, out).await,
            _ => return Err(ErrorCode::UNSUPPORTED),
        };
        // `ReadPacked` has the same body as `Read`.
        let req: Read = frame.decode_body().map_err(|_| ErrorCode::BAD_REQUEST)?;
        if req.len > READ_MAX_LEN {
            return Err(ErrorCode::LIMIT);
        }
        let h = lock(&self.handles)
            .get(&req.handle)
            .cloned()
            .ok_or(ErrorCode::BAD_HANDLE)?;
        if !self.server.still_shared(&h.share, &h.root) {
            return Err(ErrorCode::NOT_FOUND);
        }
        let file = h.file;
        let mut packer = packed.then(|| Packer::new(&h.local));

        let end = req.offset.saturating_add(u64::from(req.len));
        let mut next = req.offset;
        let mut pending = std::collections::VecDeque::with_capacity(READS_IN_FLIGHT);
        loop {
            while pending.len() < READS_IN_FLIGHT && next < end {
                let n = usize::try_from((end - next).min(CHUNK as u64)).unwrap_or(CHUNK);
                pending.push_back((n, file.read(next, n)));
                next += n as u64;
            }
            let Some((wanted, read)) = pending.pop_front() else {
                return Ok(());
            };
            let data = read.wait().await.map_err(|e| io_code(&e))?;
            let short = data.len() < wanted;
            let data = match packer.take() {
                Some(mut p) if !data.is_empty() => {
                    let (p, block) = tokio::task::spawn_blocking(move || {
                        let block = p.pack(&data);
                        (p, block)
                    })
                    .await
                    .map_err(|_| ErrorCode::INTERNAL)?;
                    packer = Some(p);
                    block
                }
                p => {
                    packer = p;
                    data
                }
            };
            if !data.is_empty() && out.write(data).await.is_err() {
                // The peer went away or cancelled; nothing left to tell it.
                return Ok(());
            }
            if short {
                return Ok(());
            }
        }
    }

    /// Whether this device may change files now.
    fn may_write(&self) -> bool {
        self.peer.is_none_or(|p| self.server.may_write(&p))
    }

    /// Runs `op` on the share and path of `node`, and answers with the
    /// attributes it returns.
    async fn change(
        &self,
        node: NodePath,
        op: impl FnOnce(&crate::ShareRoot, &[String]) -> Result<hopdir_proto::fs::Attr, Refusal>
        + Send
        + 'static,
    ) -> Answer {
        let (share, path) = self.resolve(&node)?;
        let _tree = self.server.inner.tree.read().await;
        let attr = blocking(move || op(&share.root, &path)).await??;
        reply(&Done { attr })
    }

    /// `WRITE` from the network: checks it before taking its bytes.
    async fn receive(
        &self,
        frame: &Frame,
        from: &mut iroh::endpoint::RecvStream,
        out: &mut impl DataSink,
    ) -> Result<(), ErrorCode> {
        let refuse = |from: &mut iroh::endpoint::RecvStream, code: ErrorCode| {
            let _ = from.stop(iroh::endpoint::VarInt::from_u32(u32::from(code.0)));
            Err(code)
        };
        if !self.may_write() {
            return refuse(from, ErrorCode::READ_ONLY);
        }
        let len = match frame.decode_body::<Write>() {
            Ok(w) if w.len <= WRITE_MAX_LEN => w.len as usize,
            Ok(_) => return refuse(from, ErrorCode::LIMIT),
            Err(_) => return refuse(from, ErrorCode::BAD_REQUEST),
        };
        // A stream that ends early or late was not a whole write.
        let data = from
            .read_to_end(len)
            .await
            .map_err(|_| ErrorCode::BAD_REQUEST)?;
        let done = self.write(frame, data.into()).await?;
        let _ = out.write(done).await;
        Ok(())
    }

    /// `WRITE` with its bytes; the answer is a [`Done`] in postcard form.
    pub async fn write(&self, frame: &Frame, data: Bytes) -> Result<Bytes, ErrorCode> {
        if !self.may_write() {
            return Err(ErrorCode::READ_ONLY);
        }
        let req: Write = frame.decode_body().map_err(|_| ErrorCode::BAD_REQUEST)?;
        if req.len > WRITE_MAX_LEN {
            return Err(ErrorCode::LIMIT);
        }
        if data.len() != req.len as usize {
            return Err(ErrorCode::BAD_REQUEST);
        }
        let done = self
            .change(req.node, move |root, path| {
                write::write(root, path, req.offset, &data)
            })
            .await
            .map_err(|r| r.code)?;
        Ok(done.body)
    }

    fn media(&self) -> Result<Arc<Media>, Refusal> {
        self.server.media().cloned().ok_or_else(|| {
            Refusal::new(
                ErrorCode::UNSUPPORTED,
                "this computer does not adapt videos",
            )
        })
    }

    async fn media_fetch(&self, frame: &Frame, out: &mut impl DataSink) -> Result<(), ErrorCode> {
        let req: MediaFetch = frame.decode_body().map_err(|_| ErrorCode::BAD_REQUEST)?;
        if req.session.len() > MAX_MEDIA_NAME || req.name.len() > MAX_MEDIA_NAME {
            return Err(ErrorCode::BAD_REQUEST);
        }
        let media = self.media().map_err(|r| r.code)?;
        let server = &self.server;
        let chunks = media
            .fetch(&req.session, &req.name, |share, root| {
                server.still_shared(share, root)
            })
            .await
            .map_err(|e| media_refusal(e).code)?;
        for c in chunks {
            if out.write(c).await.is_err() {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Drops open files and watches.
    pub fn shutdown(&self) {
        lock(&self.handles).clear();
        lock(&self.leases).clear();
        for (_, task) in lock(&self.watches)
            .drain()
            .chain(lock(&self.lease_watches).drain())
        {
            task.abort();
        }
    }

    /// Number of leases held (tests).
    pub fn lease_count(&self) -> usize {
        lock(&self.leases).len()
    }

    async fn lease(&self, node: NodePath) -> Answer {
        if lock(&self.leases).len() >= MAX_LEASES {
            return Err(Refusal::new(
                ErrorCode::LIMIT,
                format!("more than {MAX_LEASES} leases"),
            ));
        }
        // Watch first, then read the attributes: a change in between
        // recalls the lease at once instead of being missed.
        self.watch_for_leases(&node.share).await?;
        let id = self.next_lease.fetch_add(1, Ordering::Relaxed);
        lock(&self.leases).insert(id, (node.share.clone(), node.path.clone()));
        match self.stat(node).await {
            Ok(attr) => reply(&Leased { lease: id, attr }),
            Err(e) => {
                lock(&self.leases).remove(&id);
                Err(e)
            }
        }
    }

    /// Recalls this session's leases on a share when it changes.
    async fn watch_for_leases(&self, name: &str) -> Result<(), Refusal> {
        let share = self.share(name)?;
        if lock(&self.lease_watches).contains_key(&share.name) {
            return Ok(());
        }
        let hub = self.server.inner.watch.clone();
        let watched = share.clone();
        let mut rx = blocking(move || hub.subscribe(&watched))
            .await?
            .map_err(|e| Refusal::new(ErrorCode::IO, format!("cannot watch: {e}")))?;
        let (events, leases, share_name) =
            (self.events.clone(), self.leases.clone(), share.name.clone());
        let task = tokio::spawn(async move {
            use tokio::sync::broadcast::error::RecvError;
            loop {
                let (msg, closed) = match rx.recv().await {
                    Ok(m) => ((*m).clone(), false),
                    // Lagged: unknown changes. Closed: no longer shared.
                    Err(e) => (
                        hopdir_proto::fs::Changed {
                            share: share_name.clone(),
                            paths: Vec::new(),
                            overflow: true,
                        },
                        matches!(e, RecvError::Closed),
                    ),
                };
                let ids = {
                    let mut leases = lock(&leases);
                    let ids = recalled(&leases, &msg);
                    for id in &ids {
                        leases.remove(id);
                    }
                    ids
                };
                if !ids.is_empty() {
                    tracing::debug!(share = %share_name, n = ids.len(), "leases recalled");
                    let Ok(frame) =
                        Frame::new(MessageKind::LEASE_RECALL, 0, &LeaseRecall { leases: ids })
                    else {
                        continue;
                    };
                    if events.send(frame).is_err() {
                        break;
                    }
                }
                if closed {
                    break;
                }
            }
        });
        match lock(&self.lease_watches).entry(share.name) {
            // Two LEASE_ACQUIRE requests raced; keep the first forwarder.
            std::collections::hash_map::Entry::Occupied(_) => task.abort(),
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(task.abort_handle());
            }
        }
        Ok(())
    }

    async fn chunk_hashes(&self, handle: u64) -> Answer {
        let h = lock(&self.handles)
            .get(&handle)
            .cloned()
            .ok_or_else(bad_handle)?;
        if !self.server.still_shared(&h.share, &h.root) {
            return Err(Refusal::new(ErrorCode::NOT_FOUND, "no longer shared"));
        }
        let server = self.server.clone();
        let list = blocking(move || -> Result<ChunkList, Refusal> {
            let before = std::fs::metadata(&h.local).map_err(|e| io_refusal(&e))?;
            if before.len() > CHUNK_HASHES_MAX_FILE {
                return Err(Refusal::new(ErrorCode::LIMIT, "file too large to hash"));
            }
            let version = attr_of(&before).version;
            let chunks = match server.inner.chunks.get(&h.local, version) {
                Some(c) => c,
                None => {
                    let c = Arc::new(chunk_file(&h.local).map_err(|e| io_refusal(&e))?);
                    let after = std::fs::metadata(&h.local).map_err(|e| io_refusal(&e))?;
                    if attr_of(&after).version != version {
                        return Err(Refusal::new(ErrorCode::IO, "the file changed while hashed"));
                    }
                    server
                        .inner
                        .chunks
                        .put(h.local.clone(), version, Arc::clone(&c));
                    c
                }
            };
            Ok(ChunkList {
                version,
                chunks: (*chunks).clone(),
            })
        })
        .await??;
        reply(&list)
    }

    fn share(&self, name: &str) -> Result<Share, Refusal> {
        self.server
            .shares()
            .get(name)
            .cloned()
            .ok_or_else(|| Refusal::new(ErrorCode::NOT_FOUND, format!("no share named {name:?}")))
    }

    fn resolve(&self, node: &NodePath) -> Result<(Share, Vec<String>), Refusal> {
        Ok((self.share(&node.share)?, node.path.clone()))
    }

    async fn list_shares(&self) -> Answer {
        let shares: Vec<Share> = self.server.shares().iter().cloned().collect();
        let list = blocking(move || {
            shares
                .into_iter()
                .filter_map(|s| {
                    let meta = std::fs::metadata(s.root.path()).ok()?;
                    Some(ShareInfo {
                        name: s.name,
                        attr: root_attr(&s.root, &meta),
                    })
                })
                .collect::<Vec<_>>()
        })
        .await?;
        reply(&SharesList { shares: list })
    }

    async fn stat(&self, node: NodePath) -> Result<hopdir_proto::fs::Attr, Refusal> {
        let (share, path) = self.resolve(&node)?;
        let _tree = self.server.inner.tree.read().await;
        blocking(move || {
            let local = share.root.resolve(&path).map_err(path_refusal)?;
            let meta = std::fs::metadata(local).map_err(|e| io_refusal(&e))?;
            Ok(if path.is_empty() {
                root_attr(&share.root, &meta)
            } else {
                attr_of(&meta)
            })
        })
        .await?
    }

    async fn readdir(&self, req: ReadDirPlus) -> Answer {
        let (share, path) = self.resolve(&req.dir)?;
        let _tree = self.server.inner.tree.read().await;
        let page = blocking(move || -> Result<DirPage, Refusal> {
            let dir = share.root.resolve(&path).map_err(path_refusal)?;
            let dir_meta = std::fs::metadata(&dir).map_err(|e| io_refusal(&e))?;
            if !dir_meta.is_dir() {
                return Err(Refusal::new(ErrorCode::NOT_A_DIRECTORY, "not a directory"));
            }
            let mut names: Vec<(std::ffi::OsString, bool)> = std::fs::read_dir(&dir)
                .map_err(|e| io_refusal(&e))?
                .filter_map(Result::ok)
                .map(|e| {
                    let link = e.file_type().is_ok_and(|t| t.is_symlink());
                    (e.file_name(), link)
                })
                .collect();
            names.sort_by(|a, b| a.0.as_encoded_bytes().cmp(b.0.as_encoded_bytes()));
            let max = req.max_entries.clamp(1, READDIR_MAX_ENTRIES) as usize;
            let start = usize::try_from(req.cookie).unwrap_or(usize::MAX);
            let mut entries = Vec::with_capacity(max.min(names.len()));
            let mut visible = 0usize;
            let mut next = None;
            for (name, link) in &names {
                let Some((name, local)) = share.root.resolve_entry(&dir, name, *link) else {
                    continue;
                };
                // Still being sent.
                if name.starts_with(PART_PREFIX) {
                    continue;
                }
                if visible >= start {
                    if entries.len() == max {
                        next = Some(visible as u64);
                        break;
                    }
                    // An entry that vanished since the listing is skipped.
                    if let Ok(meta) = std::fs::metadata(&local) {
                        entries.push(DirEntry {
                            name,
                            attr: attr_of(&meta),
                        });
                    }
                }
                visible += 1;
            }
            Ok(DirPage {
                dir: if path.is_empty() {
                    root_attr(&share.root, &dir_meta)
                } else {
                    attr_of(&dir_meta)
                },
                entries,
                next,
            })
        })
        .await??;
        reply(&page)
    }

    async fn open(&self, node: NodePath) -> Answer {
        if lock(&self.handles).len() >= MAX_HANDLES {
            return Err(Refusal::new(
                ErrorCode::LIMIT,
                format!("more than {MAX_HANDLES} open files"),
            ));
        }
        let (share, path) = self.resolve(&node)?;
        let origin = (share.name.clone(), share.root.path().to_owned());
        let _tree = self.server.inner.tree.read().await;
        let (local, attr): (PathBuf, _) = blocking(move || {
            let local = share.root.resolve(&path).map_err(path_refusal)?;
            let meta = std::fs::metadata(&local).map_err(|e| io_refusal(&e))?;
            if meta.is_dir() {
                return Err(Refusal::new(ErrorCode::IS_A_DIRECTORY, "is a directory"));
            }
            if !meta.is_file() {
                return Err(Refusal::new(ErrorCode::BAD_REQUEST, "not a regular file"));
            }
            Ok((local, attr_of(&meta)))
        })
        .await??;
        let local_path = local.clone();
        let file = self
            .server
            .inner
            .io
            .open(local)
            .await
            .map_err(|e| io_refusal(&e))?;
        let handle = self.next_handle.fetch_add(1, Ordering::Relaxed);
        {
            let mut handles = lock(&self.handles);
            if handles.len() >= MAX_HANDLES {
                return Err(Refusal::new(ErrorCode::LIMIT, "too many open files"));
            }
            handles.insert(
                handle,
                Handle {
                    file,
                    share: origin.0,
                    root: origin.1,
                    local: local_path,
                },
            );
        }
        reply(&Opened { handle, attr })
    }

    async fn watch(&self, req: Watch) -> Result<(), Refusal> {
        let share = self.share(&req.share)?;
        if !req.on {
            if let Some(task) = lock(&self.watches).remove(&share.name) {
                task.abort();
            }
            return Ok(());
        }
        if lock(&self.watches).contains_key(&share.name) {
            return Ok(());
        }
        let hub = self.server.inner.watch.clone();
        let watched = share.clone();
        let mut rx = blocking(move || hub.subscribe(&watched))
            .await?
            .map_err(|e| Refusal::new(ErrorCode::IO, format!("cannot watch: {e}")))?;
        let events = self.events.clone();
        let name = share.name.clone();
        let task = tokio::spawn(async move {
            use tokio::sync::broadcast::error::RecvError;
            loop {
                let msg = match rx.recv().await {
                    Ok(m) => (*m).clone(),
                    Err(RecvError::Lagged(_)) => hopdir_proto::fs::Changed {
                        share: name.clone(),
                        paths: Vec::new(),
                        overflow: true,
                    },
                    Err(RecvError::Closed) => break,
                };
                let Ok(frame) = Frame::new(MessageKind::CHANGED, 0, &msg) else {
                    continue;
                };
                if events.send(frame).is_err() {
                    break;
                }
            }
        });
        if let Some(old) = lock(&self.watches).insert(share.name, task.abort_handle()) {
            // Two WATCH requests raced; keep one forwarder.
            old.abort();
        }
        Ok(())
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

async fn blocking<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> Result<R, Refusal> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| Refusal::new(ErrorCode::INTERNAL, "worker failed"))
}

fn decode<T: Body>(frame: &Frame) -> Result<T, Refusal> {
    frame.decode_body::<T>().map_err(|e| {
        Refusal::new(
            ErrorCode::BAD_REQUEST,
            format!("malformed {}: {e}", frame.kind.name()),
        )
    })
}

fn reply<T: Body>(body: &T) -> Answer {
    reply_as(T::KIND, body)
}

fn reply_as<T: serde::Serialize>(kind: MessageKind, body: &T) -> Answer {
    Frame::new(kind.response(), 0, body)
        .map_err(|e| Refusal::new(ErrorCode::INTERNAL, format!("cannot encode answer: {e}")))
}

fn error_frame(r: &Refusal) -> Frame {
    let body = ErrorBody {
        code: r.code,
        message: r.message.clone(),
    };
    Frame::new(MessageKind::ERROR, 0, &body).unwrap_or_else(|_| Frame {
        kind: MessageKind::ERROR,
        request_id: 0,
        body: Bytes::new(),
    })
}

fn read_only() -> Refusal {
    Refusal::new(
        ErrorCode::READ_ONLY,
        "this computer lets this device only read its files",
    )
}

fn bad_handle() -> Refusal {
    Refusal::new(ErrorCode::BAD_HANDLE, "unknown or closed handle")
}

fn media_refusal(e: MediaError) -> Refusal {
    match e {
        MediaError::NoTools => Refusal::new(
            ErrorCode::NO_MEDIA_TOOLS,
            "this computer has no ffmpeg to adapt videos",
        ),
        MediaError::Probe(ProbeError::Path(p)) => path_refusal(p),
        MediaError::Probe(ProbeError::NotAFile) => {
            Refusal::new(ErrorCode::IS_A_DIRECTORY, "not a file")
        }
        MediaError::Probe(e @ ProbeError::Unreadable(_)) => {
            Refusal::new(ErrorCode::NOT_MEDIA, e.to_string())
        }
        MediaError::Bad(m) => Refusal::new(ErrorCode::BAD_REQUEST, m),
        MediaError::NotFound => Refusal::new(ErrorCode::NOT_FOUND, "no such media session"),
        MediaError::Session(e @ SessionError::NoEncoder) => {
            Refusal::new(ErrorCode::CANNOT_CONVERT, e.to_string())
        }
        MediaError::Session(SessionError::Io(e)) => io_refusal(&e),
        MediaError::Session(e) => Refusal::new(ErrorCode::IO, e.to_string()),
    }
}

pub(crate) fn path_refusal(e: PathError) -> Refusal {
    match e {
        PathError::Name { .. } | PathError::TooDeep => {
            Refusal::new(ErrorCode::BAD_REQUEST, format!("invalid path: {e}"))
        }
        PathError::Root => Refusal::new(ErrorCode::PERMISSION_DENIED, e.to_string()),
        PathError::Outside => Refusal::new(ErrorCode::PERMISSION_DENIED, "path leaves the share"),
        PathError::Io(io) => io_refusal(&io),
    }
}

pub(crate) fn io_refusal(e: &io::Error) -> Refusal {
    Refusal::new(io_code(e), e.to_string())
}

fn io_code(e: &io::Error) -> ErrorCode {
    match e.kind() {
        io::ErrorKind::NotFound => ErrorCode::NOT_FOUND,
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => {
            ErrorCode::PERMISSION_DENIED
        }
        io::ErrorKind::AlreadyExists => ErrorCode::ALREADY_EXISTS,
        io::ErrorKind::DirectoryNotEmpty => ErrorCode::NOT_EMPTY,
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded | io::ErrorKind::FileTooLarge => {
            ErrorCode::NO_SPACE
        }
        io::ErrorKind::CrossesDevices => ErrorCode::CROSS_DEVICE,
        io::ErrorKind::NotADirectory => ErrorCode::NOT_A_DIRECTORY,
        io::ErrorKind::IsADirectory => ErrorCode::IS_A_DIRECTORY,
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidFilename => ErrorCode::BAD_REQUEST,
        _ => ErrorCode::IO,
    }
}
