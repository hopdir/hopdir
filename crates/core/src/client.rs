//! Typed requests to a remote device's shares (README §7).

use std::{sync::Arc, time::Duration};

use hopdir_cache::Cache;
use hopdir_net::{ConnError, PathKind, PeerConnection};
use hopdir_proto::{
    Body, Capabilities, ErrorCode, Frame, MessageKind,
    fs::{
        Attr, AttrReply, ChunkHashes, ChunkList, Close, DirEntry, DirPage, GetAttr, LeaseAcquire,
        LeaseRelease, Leased, ListShares, NodePath, Open, Opened, PACK_RAW, PACK_ZSTD, Read,
        ReadDirPlus, ReadPacked, Released, ShareInfo, SharesList,
    },
    media::{
        MediaClose, MediaClosed, MediaFetch, MediaInfo, MediaOpen, MediaOpened, MediaProbe,
        MediaProbed,
    },
    write::{
        Create, Done, Fsync, GetHomeRoute, GetPhoneRoute, HomeRoute, MkDir, PhoneRoute, Rename,
        SetAttr, Trash, Trashed, WRITE_MAX_LEN, Write,
    },
};

use crate::session::ClientSession;

/// Links slower than this round trip get compressed reads (when both sides
/// support them): a LAN does not need them.
const COMPRESS_ABOVE_RTT: Duration = Duration::from_millis(3);

/// Entries asked for per `READDIRPLUS` page.
pub const PAGE: u32 = hopdir_proto::fs::READDIR_MAX_ENTRIES;

/// How requests reach the owner.
#[derive(Clone, Debug)]
enum Link {
    /// Another device, over its connection.
    Peer(PeerConnection),
    /// This device's own shares, answered in process by the same request
    /// handling (and path checks) other devices get (ADR 0037).
    Local(Arc<hopdir_serve::ServeSession>),
}

/// File access on one remote device.
#[derive(Clone, Debug)]
pub struct RemoteFs {
    link: Link,
    session: Arc<ClientSession>,
    cache: Option<Arc<Cache>>,
}

impl RemoteFs {
    /// Uses an established connection, without a cache.
    pub fn new(conn: PeerConnection) -> Self {
        Self {
            session: ClientSession::of(&conn),
            link: Link::Peer(conn),
            cache: None,
        }
    }

    /// This device's own shares, served in process. No cache, no leases and
    /// no compression: the files are on this disk.
    pub fn local(session: Arc<hopdir_serve::ServeSession>) -> Self {
        Self {
            link: Link::Local(session),
            session: Arc::new(ClientSession::default()),
            cache: None,
        }
    }

    /// Reads through `cache` (see [`crate::RemoteFile`]). Local shares
    /// never use one.
    #[must_use]
    pub fn with_cache(mut self, cache: Option<Arc<Cache>>) -> Self {
        if matches!(self.link, Link::Peer(_)) {
            self.cache = cache;
        }
        self
    }

    /// The cache, if any.
    pub fn cache(&self) -> Option<&Arc<Cache>> {
        self.cache.as_ref()
    }

    /// The connection's leases.
    pub fn session(&self) -> &Arc<ClientSession> {
        &self.session
    }

    /// Features both sides support.
    pub fn capabilities(&self) -> Capabilities {
        match &self.link {
            Link::Peer(c) => c.session().capabilities,
            Link::Local(_) => Capabilities::NONE,
        }
    }

    /// Whether reads should ask for compression: supported, and the link is
    /// relayed or not a LAN.
    pub fn compress(&self) -> bool {
        let Link::Peer(conn) = &self.link else {
            return false;
        };
        self.capabilities().contains(Capabilities::ZSTD)
            && (conn.path_kind() == PathKind::Relay
                || conn.rtt().is_some_and(|r| r > COMPRESS_ABOVE_RTT))
    }

    /// The connection, unless these are this device's own shares.
    pub fn connection(&self) -> Option<&PeerConnection> {
        match &self.link {
            Link::Peer(c) => Some(c),
            Link::Local(_) => None,
        }
    }

    async fn call<T: Body, R: Body>(&self, req: &T) -> Result<R, ClientError> {
        let frame = Frame::request(0, req)?;
        let reply = match &self.link {
            Link::Peer(c) => c.request(frame).await?,
            Link::Local(s) => {
                let reply = s.handle(&frame).await;
                if reply.kind.request() == MessageKind::ERROR {
                    let e: hopdir_proto::ErrorBody = reply.decode_body()?;
                    return Err(ClientError::Remote {
                        code: e.code,
                        message: e.message,
                    });
                }
                reply
            }
        };
        Ok(reply.decode_body()?)
    }

    /// Answers a data request in process (local shares).
    async fn local_data(
        s: &hopdir_serve::ServeSession,
        req: &Frame,
    ) -> Result<Vec<u8>, ClientError> {
        let mut out = Vec::new();
        s.handle_data(req, &mut out)
            .await
            .map_err(|code| ClientError::Remote {
                code,
                message: format!("read refused ({})", code_name(code)),
            })?;
        Ok(out)
    }

    /// The shares the device serves.
    pub async fn list_shares(&self) -> Result<Vec<ShareInfo>, ClientError> {
        let list: SharesList = self.call(&ListShares {}).await?;
        Ok(list.shares)
    }

    /// Attributes of a node.
    pub async fn getattr(&self, node: &NodePath) -> Result<Attr, ClientError> {
        let reply: AttrReply = self.call(&GetAttr { node: node.clone() }).await?;
        Ok(reply.attr)
    }

    /// One page of a directory.
    pub async fn readdir_page(&self, dir: &NodePath, cookie: u64) -> Result<DirPage, ClientError> {
        self.call(&ReadDirPlus {
            dir: dir.clone(),
            cookie,
            max_entries: PAGE,
        })
        .await
    }

    /// A whole directory, page by page. Restarts once if the directory
    /// changes between pages, so the result is a consistent listing.
    pub async fn readdir(&self, dir: &NodePath) -> Result<Vec<DirEntry>, ClientError> {
        let mut attempt = 0;
        'again: loop {
            attempt += 1;
            let first = self.readdir_page(dir, 0).await?;
            let version = first.dir.version;
            let mut entries = first.entries;
            let mut next = first.next;
            while let Some(cookie) = next {
                let page = self.readdir_page(dir, cookie).await?;
                if page.dir.version != version && attempt < 3 {
                    continue 'again;
                }
                entries.extend(page.entries);
                next = page.next;
            }
            return Ok(entries);
        }
    }

    /// Opens a file.
    pub async fn open(&self, node: &NodePath) -> Result<Opened, ClientError> {
        self.call(&Open { node: node.clone() }).await
    }

    /// Reads `len` bytes at `offset` on a new data stream (fewer at end of
    /// file).
    pub async fn read(&self, handle: u64, offset: u64, len: u32) -> Result<Vec<u8>, ClientError> {
        let req = Frame::request(
            0,
            &Read {
                handle,
                offset,
                len,
            },
        )?;
        let conn = match &self.link {
            Link::Peer(c) => c,
            Link::Local(s) => return Self::local_data(s, &req).await,
        };
        let (_send, mut recv) = conn.open_data(&req).await?;
        match recv.read_to_end(len as usize).await {
            Ok(data) => Ok(data),
            Err(iroh::endpoint::ReadToEndError::Read(iroh::endpoint::ReadError::Reset(code))) => {
                let code = u16::try_from(code.into_inner()).map_or(ErrorCode::INTERNAL, ErrorCode);
                Err(ClientError::Remote {
                    code,
                    message: format!("read refused ({})", code_name(code)),
                })
            }
            Err(e) => Err(ClientError::Conn(ConnError::Stream(e.to_string()))),
        }
    }

    /// Whether the owner speaks the media requests (ADR 0070). This
    /// device's own shares always do.
    pub fn media(&self) -> bool {
        match &self.link {
            Link::Peer(c) => c.session().capabilities.contains(Capabilities::MEDIA),
            Link::Local(_) => true,
        }
    }

    fn media_unsupported() -> ClientError {
        ClientError::Remote {
            code: ErrorCode::UNSUPPORTED,
            message: "this computer runs an older Hopdir that cannot adapt videos".into(),
        }
    }

    /// What a video contains, and the subtitle files next to it.
    pub async fn media_probe(&self, node: &NodePath) -> Result<MediaInfo, ClientError> {
        if !self.media() {
            return Err(Self::media_unsupported());
        }
        let p: MediaProbed = self.call(&MediaProbe { node: node.clone() }).await?;
        Ok(p.info)
    }

    /// Opens a media session.
    pub async fn media_open(&self, req: &MediaOpen) -> Result<MediaOpened, ClientError> {
        if !self.media() {
            return Err(Self::media_unsupported());
        }
        self.call(req).await
    }

    /// A file of a media session (a playlist, segment or subtitle file),
    /// at most `max` bytes.
    pub async fn media_fetch(
        &self,
        session: &str,
        name: &str,
        max: usize,
    ) -> Result<Vec<u8>, ClientError> {
        if !self.media() {
            return Err(Self::media_unsupported());
        }
        let req = Frame::request(
            0,
            &MediaFetch {
                session: session.into(),
                name: name.into(),
            },
        )?;
        let conn = match &self.link {
            Link::Peer(c) => c,
            Link::Local(s) => return Self::local_data(s, &req).await,
        };
        let (_send, mut recv) = conn.open_data(&req).await?;
        match recv.read_to_end(max).await {
            Ok(data) => Ok(data),
            Err(iroh::endpoint::ReadToEndError::Read(iroh::endpoint::ReadError::Reset(code))) => {
                let code = u16::try_from(code.into_inner()).map_or(ErrorCode::INTERNAL, ErrorCode);
                Err(ClientError::Remote {
                    code,
                    message: format!("media refused ({})", code_name(code)),
                })
            }
            Err(e) => Err(ClientError::Conn(ConnError::Stream(e.to_string()))),
        }
    }

    /// Ends a media session.
    pub async fn media_close(&self, session: &str) -> Result<(), ClientError> {
        if !self.media() {
            return Err(Self::media_unsupported());
        }
        let _: MediaClosed = self
            .call(&MediaClose {
                session: session.into(),
            })
            .await?;
        Ok(())
    }

    /// Whether this device may change files on the owner, as far as it knows:
    /// the owner checks every request itself (ADR 0076). `false` also for
    /// computers with a Hopdir from before ADR 0075.
    pub fn writable(&self) -> bool {
        match &self.link {
            Link::Peer(c) => {
                c.session().capabilities.contains(Capabilities::WRITE) && self.session.may_write()
            }
            Link::Local(_) => true,
        }
    }

    /// Runs a request that changes files. What this device knew about
    /// `touched` is forgotten, also when it failed: it may have happened.
    async fn change<T: Body, R: Body>(
        &self,
        req: &T,
        touched: &[&NodePath],
    ) -> Result<R, ClientError> {
        self.check_write()?;
        let result = self.call(req).await;
        self.forget(touched);
        result
    }

    fn check_write(&self) -> Result<(), ClientError> {
        if let Link::Peer(c) = &self.link
            && !c.session().capabilities.contains(Capabilities::WRITE)
        {
            return Err(ClientError::Remote {
                code: ErrorCode::READ_ONLY,
                message: "the Hopdir on that computer is too old to change files on it".into(),
            });
        }
        Ok(())
    }

    /// Drops the leases on what changed, and gives them back.
    fn forget(&self, touched: &[&NodePath]) {
        let ids = self.session.forget(touched);
        if !ids.is_empty() {
            let this = self.clone();
            tokio::spawn(async move {
                let _ = this.release(ids).await;
            });
        }
    }

    /// Makes an empty file. An existing one is kept as it is, or refused
    /// when `exclusive`.
    pub async fn create(
        &self,
        node: &NodePath,
        exclusive: bool,
        mode: Option<u32>,
    ) -> Result<Attr, ClientError> {
        let req = Create {
            node: node.clone(),
            exclusive,
            mode,
        };
        let done: Done = self.change(&req, &[node]).await?;
        Ok(done.attr)
    }

    /// Writes `data` at `offset`, in pieces if it is long. When this
    /// returns, the owner's system has the bytes; [`Self::fsync`] waits for
    /// its disk.
    pub async fn write(
        &self,
        node: &NodePath,
        offset: u64,
        data: bytes::Bytes,
    ) -> Result<Attr, ClientError> {
        self.check_write()?;
        let mut at = 0;
        let result = loop {
            let end = data.len().min(at + WRITE_MAX_LEN as usize);
            let r = self
                .write_piece(node, offset + at as u64, data.slice(at..end))
                .await;
            at = end;
            if r.is_err() || at == data.len() {
                break r;
            }
        };
        self.forget(&[node]);
        result
    }

    async fn write_piece(
        &self,
        node: &NodePath,
        offset: u64,
        data: bytes::Bytes,
    ) -> Result<Attr, ClientError> {
        let req = Frame::request(
            0,
            &Write {
                node: node.clone(),
                offset,
                len: u32::try_from(data.len()).unwrap_or(u32::MAX),
            },
        )?;
        let refused = |code| ClientError::Remote {
            code,
            message: match code {
                ErrorCode::READ_ONLY => {
                    "this computer lets this device only read its files".to_owned()
                }
                ErrorCode::NO_SPACE => "the disk of that computer is full".to_owned(),
                _ => format!("write refused ({})", code_name(code)),
            },
        };
        let conn = match &self.link {
            Link::Peer(c) => c,
            Link::Local(s) => {
                let body = s.write(&req, data).await.map_err(refused)?;
                return Ok(Done::from_stream(&body)?.attr);
            }
        };
        let (mut send, mut recv) = conn.open_data(&req).await?;
        // A refusal stops our side early; the answer says why.
        if send.write_all(&data).await.is_ok() {
            let _ = send.finish();
        }
        match recv.read_to_end(1024).await {
            Ok(body) => Ok(Done::from_stream(&body)?.attr),
            Err(iroh::endpoint::ReadToEndError::Read(iroh::endpoint::ReadError::Reset(code))) => {
                Err(refused(
                    u16::try_from(code.into_inner()).map_or(ErrorCode::INTERNAL, ErrorCode),
                ))
            }
            Err(e) => Err(ClientError::Conn(ConnError::Stream(e.to_string()))),
        }
    }

    /// Returns once what was written to the file is on the owner's disk.
    pub async fn fsync(&self, node: &NodePath) -> Result<Attr, ClientError> {
        self.check_write()?;
        let done: Done = self.call(&Fsync { node: node.clone() }).await?;
        Ok(done.attr)
    }

    /// Makes a folder.
    pub async fn mkdir(&self, node: &NodePath) -> Result<Attr, ClientError> {
        let done: Done = self.change(&MkDir { node: node.clone() }, &[node]).await?;
        Ok(done.attr)
    }

    /// Changes size, time or permission bits.
    pub async fn setattr(&self, req: &SetAttr) -> Result<Attr, ClientError> {
        let done: Done = self.change(req, &[&req.node]).await?;
        Ok(done.attr)
    }

    /// Renames or moves within the device.
    pub async fn rename(
        &self,
        from: &NodePath,
        to: &NodePath,
        replace: bool,
    ) -> Result<Attr, ClientError> {
        let req = Rename {
            from: from.clone(),
            to: to.clone(),
            replace,
        };
        let done: Done = self.change(&req, &[from, to]).await?;
        Ok(done.attr)
    }

    /// Moves to the owner's Trash; with `empty_dir_only`, removes an empty
    /// folder or fails.
    pub async fn trash(&self, node: &NodePath, empty_dir_only: bool) -> Result<(), ClientError> {
        let req = Trash {
            node: node.clone(),
            empty_dir_only,
        };
        let _: Trashed = self.change(&req, &[node]).await?;
        Ok(())
    }

    /// How a phone reaches the owner on its home network (gateways only).
    pub async fn home_route(&self) -> Result<HomeRoute, ClientError> {
        if !self.capabilities().contains(Capabilities::HOME_ROUTE) {
            return Err(ClientError::Remote {
                code: ErrorCode::UNSUPPORTED,
                message: "this computer runs an older Hopdir".into(),
            });
        }
        self.call(&GetHomeRoute {}).await
    }

    /// Asks the owner to let this gateway's phone in with `key` (gateways
    /// only, ADR 0095).
    pub async fn phone_route(&self, key: iroh::PublicKey) -> Result<PhoneRoute, ClientError> {
        if !self.capabilities().contains(Capabilities::PHONE_ROUTE) {
            return Err(ClientError::Remote {
                code: ErrorCode::UNSUPPORTED,
                message: "this computer runs an older Hopdir".into(),
            });
        }
        self.call(&GetPhoneRoute {
            key: *key.as_bytes(),
        })
        .await
    }

    /// A lease on `node`: the one held, or a new one. `None` if the owner
    /// does not grant leases.
    pub async fn lease(&self, node: &NodePath) -> Result<Option<(u64, Attr)>, ClientError> {
        if !self.capabilities().contains(Capabilities::LEASES) {
            return Ok(None);
        }
        if let Some(l) = self.session.lease(node) {
            return Ok(Some(l));
        }
        let leased: Leased = self.call(&LeaseAcquire { node: node.clone() }).await?;
        if let Some(old) = self
            .session
            .insert(node.clone(), leased.lease, leased.attr.clone())
        {
            let _ = self.release(vec![old]).await;
        }
        Ok(Some((leased.lease, leased.attr)))
    }

    /// Gives leases back.
    pub async fn release(&self, leases: Vec<u64>) -> Result<(), ClientError> {
        let _: Released = self.call(&LeaseRelease { leases }).await?;
        Ok(())
    }

    /// Content-defined chunks of an open file.
    pub async fn chunk_hashes(&self, handle: u64) -> Result<ChunkList, ClientError> {
        self.call(&ChunkHashes { handle }).await
    }

    /// Like [`Self::read`], with compression where it helps (`READ_PACKED`).
    pub async fn read_packed(
        &self,
        handle: u64,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ClientError> {
        let req = Frame::request(
            0,
            &ReadPacked(Read {
                handle,
                offset,
                len,
            }),
        )?;
        let conn = match &self.link {
            Link::Peer(c) => c,
            Link::Local(s) => return Self::local_data(s, &req).await,
        };
        let (_send, mut recv) = conn.open_data(&req).await?;
        // Compressed blocks are smaller than the data; framing adds 5 bytes
        // per block.
        let max = len as usize + 5 * (len as usize / hopdir_proto::fs::PACK_BLOCK as usize + 2);
        let raw = match recv.read_to_end(max).await {
            Ok(d) => d,
            Err(iroh::endpoint::ReadToEndError::Read(iroh::endpoint::ReadError::Reset(code))) => {
                let code = u16::try_from(code.into_inner()).map_or(ErrorCode::INTERNAL, ErrorCode);
                return Err(ClientError::Remote {
                    code,
                    message: format!("read refused ({})", code_name(code)),
                });
            }
            Err(e) => return Err(ClientError::Conn(ConnError::Stream(e.to_string()))),
        };
        let bad = |m: &str| ClientError::Conn(ConnError::Stream(format!("bad packed read: {m}")));
        let mut out = Vec::with_capacity(len as usize);
        let mut rest = &raw[..];
        while !rest.is_empty() {
            if rest.len() < 5 {
                return Err(bad("short header"));
            }
            let n = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]) as usize;
            let body = rest.get(5..5 + n).ok_or_else(|| bad("short block"))?;
            match rest[0] {
                PACK_RAW => out.extend_from_slice(body),
                PACK_ZSTD => {
                    let room = (len as usize).saturating_sub(out.len());
                    let block =
                        zstd::bulk::decompress(body, room).map_err(|e| bad(&e.to_string()))?;
                    out.extend_from_slice(&block);
                }
                e => return Err(bad(&format!("encoding {e}"))),
            }
            if out.len() > len as usize {
                return Err(bad("too long"));
            }
            rest = &rest[5 + n..];
        }
        Ok(out)
    }

    /// Closes a handle.
    pub async fn close(&self, handle: u64) -> Result<(), ClientError> {
        let _: hopdir_proto::fs::Closed = self.call(&Close { handle }).await?;
        Ok(())
    }
}

/// A short name for an error code.
pub fn code_name(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::READ_ONLY => "read-only",
        ErrorCode::UNSUPPORTED => "unsupported",
        ErrorCode::BAD_REQUEST => "bad request",
        ErrorCode::NOT_FOUND => "not found",
        ErrorCode::PERMISSION_DENIED => "permission denied",
        ErrorCode::BAD_HANDLE => "bad handle",
        ErrorCode::IO => "I/O error",
        ErrorCode::NOT_A_DIRECTORY => "not a directory",
        ErrorCode::IS_A_DIRECTORY => "is a directory",
        ErrorCode::LIMIT => "limit reached",
        ErrorCode::NO_MEDIA_TOOLS => "no ffmpeg",
        ErrorCode::CANNOT_CONVERT => "cannot convert",
        ErrorCode::NOT_MEDIA => "not a video",
        ErrorCode::ALREADY_EXISTS => "already exists",
        ErrorCode::NOT_EMPTY => "folder not empty",
        ErrorCode::NO_SPACE => "disk full",
        ErrorCode::CROSS_DEVICE => "on another disk",
        ErrorCode::NO_TRASH => "no trash",
        _ => "error",
    }
}

/// A failed remote operation.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The owner answered with an error.
    #[error("{message}")]
    Remote {
        /// Machine-readable code.
        code: ErrorCode,
        /// From the owner.
        message: String,
    },
    /// The connection failed.
    #[error(transparent)]
    Conn(ConnError),
    /// The answer could not be decoded.
    #[error("bad answer: {0}")]
    Proto(#[from] hopdir_proto::ProtoError),
    /// The file changed on the owner while it was read.
    #[error("the file changed on the other device while it was read")]
    Changed,
    /// The local cache failed.
    #[error(transparent)]
    Cache(#[from] hopdir_cache::CacheError),
    /// The same failure, shared by everyone waiting for one read.
    #[error("{0}")]
    Shared(Arc<ClientError>),
}

impl ClientError {
    /// The remote error code, if the owner refused.
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::Remote { code, .. } => Some(*code),
            Self::Shared(e) => e.code(),
            _ => None,
        }
    }
}

impl From<ConnError> for ClientError {
    fn from(e: ConnError) -> Self {
        match e {
            ConnError::Remote { code, message } => Self::Remote { code, message },
            other => Self::Conn(other),
        }
    }
}

/// Whether a frame kind is a file-operation response (for callers decoding
/// replies themselves).
pub fn is_fs_response(kind: MessageKind) -> bool {
    kind.is_response() && (0x0100..=0x01FF).contains(&kind.request().0)
}
