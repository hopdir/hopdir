//! Reading one remote file through the local cache (README §8.1–§8.4,
//! ADR 0026).
//!
//! - Data is read in whole [`CHUNK`]s. A chunk already in the cache for
//!   this exact version is read locally; otherwise it is fetched (with
//!   compression where it helps) and stored.
//! - With a lease, opening a fully cached file needs no network at all, and
//!   a change on the owner recalls the lease within the watcher's delay.
//! - Sequential reads start read-ahead, which doubles up to
//!   [`MAX_READ_AHEAD`] chunks.
//! - A changed file whose old version is cached is re-read as a delta:
//!   content-defined chunks that did not change come from the old version.
//! - Chunks are cached as they arrive, then confirmed by [`RemoteFile::finish`]:
//!   if the file changed during the read, that version is dropped.

use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use bytes::Bytes;
use futures_util::{
    FutureExt as _,
    future::{BoxFuture, Shared},
};
use hopdir_cache::{CHUNK, Cache, FileRef};
use hopdir_proto::{
    Capabilities,
    fs::{Attr, CDC_AVG, CDC_MAX, CDC_MIN, NodeKind, NodePath},
};
use tokio::sync::OnceCell;

use crate::client::{ClientError, RemoteFs};

/// Most chunks read ahead of a sequential reader.
pub const MAX_READ_AHEAD: u64 = 16;

/// Files smaller than this are not worth a delta.
const DELTA_MIN_SIZE: u64 = 4 * CHUNK;

type ChunkResult = Result<Bytes, Arc<ClientError>>;

/// Where the bytes of a file came from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadStats {
    /// From the local cache.
    pub cache: u64,
    /// Over the network.
    pub network: u64,
    /// Rebuilt from the cached old version (delta).
    pub delta: u64,
}

#[derive(Debug, Default)]
struct Counters {
    cache: AtomicU64,
    network: AtomicU64,
    delta: AtomicU64,
}

#[derive(Debug, Default)]
struct ReadAhead {
    /// Next byte a sequential reader would ask for.
    next: u64,
    /// Chunks to keep ahead; 0 until reads look sequential.
    window: u64,
    /// Chunks already asked for by read-ahead.
    issued: u64,
}

/// An open remote file. Share it with `Arc`.
pub struct RemoteFile {
    fs: RemoteFs,
    node: NodePath,
    attr: Attr,
    /// Present when caching.
    file: Option<FileRef>,
    lease: Option<u64>,
    handle: OnceCell<u64>,
    /// Chunks being loaded or loaded recently, shared by every reader.
    chunks: Mutex<Chunks>,
    read_ahead: Mutex<ReadAhead>,
    delta: OnceCell<Option<Arc<Delta>>>,
    stats: Counters,
    /// Cache writes still running; `finish` waits for them.
    writes: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl std::fmt::Debug for RemoteFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteFile")
            .field("node", &self.node)
            .field("size", &self.attr.size)
            .field("cached", &self.file.is_some())
            .finish_non_exhaustive()
    }
}

/// Loaded chunks are kept until [`KEEP_CHUNKS`] newer ones exist, so small
/// sequential reads and read-ahead decrypt each chunk once.
#[derive(Default)]
struct Chunks {
    map: HashMap<u64, Shared<BoxFuture<'static, ChunkResult>>>,
    order: std::collections::VecDeque<u64>,
}

/// Chunks kept per open file: the largest read-ahead window twice, plus a
/// few.
const KEEP_CHUNKS: usize = 2 * MAX_READ_AHEAD as usize + 4;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl RemoteFile {
    /// Opens `node` on `fs`. With a lease held or granted, nothing else is
    /// sent until data is missing from the cache.
    pub async fn open(fs: &RemoteFs, node: &NodePath) -> Result<Arc<Self>, ClientError> {
        let (lease, attr, handle) = match fs.lease(node).await? {
            Some((id, attr)) => (Some(id), attr, None),
            None => {
                let o = fs.open(node).await?;
                (None, o.attr, Some(o.handle))
            }
        };
        if attr.kind == NodeKind::Dir {
            if let Some(h) = handle {
                let _ = fs.close(h).await;
            }
            return Err(ClientError::Remote {
                code: hopdir_proto::ErrorCode::IS_A_DIRECTORY,
                message: "is a directory".into(),
            });
        }
        let file = fs.cache().zip(fs.connection()).map(|(c, conn)| {
            c.file(
                conn.peer().as_bytes(),
                &node.share,
                &node.path,
                attr.file_id,
                attr.version,
                attr.size,
            )
        });
        let cell = OnceCell::new();
        if let Some(h) = handle {
            let _ = cell.set(h);
        }
        Ok(Arc::new(Self {
            fs: fs.clone(),
            node: node.clone(),
            attr,
            file,
            lease,
            handle: cell,
            chunks: Mutex::default(),
            read_ahead: Mutex::default(),
            delta: OnceCell::new(),
            stats: Counters::default(),
            writes: Mutex::default(),
        }))
    }

    /// Whether reads go through the cache.
    pub fn cached(&self) -> bool {
        self.file.is_some()
    }

    /// Attributes at open time.
    pub fn attr(&self) -> &Attr {
        &self.attr
    }

    /// Where the bytes read so far came from.
    pub fn stats(&self) -> ReadStats {
        ReadStats {
            cache: self.stats.cache.load(Ordering::Relaxed),
            network: self.stats.network.load(Ordering::Relaxed),
            delta: self.stats.delta.load(Ordering::Relaxed),
        }
    }

    /// Whether the lease is still held (no change seen on the owner).
    fn leased(&self) -> bool {
        self.lease.is_some_and(|id| self.fs.session().holds(id))
    }

    async fn handle(&self) -> Result<u64, ClientError> {
        self.handle
            .get_or_try_init(|| async {
                let o = self.fs.open(&self.node).await?;
                if o.attr.version != self.attr.version {
                    let _ = self.fs.close(o.handle).await;
                    return Err(ClientError::Changed);
                }
                Ok(o.handle)
            })
            .await
            .copied()
    }

    /// `len` bytes at `offset` (fewer at end of file). A read within one
    /// cached chunk shares the chunk's memory instead of copying it.
    pub async fn read(self: &Arc<Self>, offset: u64, len: u32) -> Result<Bytes, ClientError> {
        let end = (offset + u64::from(len)).min(self.attr.size);
        if offset >= end {
            return Ok(Bytes::new());
        }
        if self.file.is_none() {
            // No cache: straight through.
            let h = self.handle().await?;
            let data = self.fetch_range(h, offset, (end - offset) as u32).await?;
            self.stats
                .network
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            return Ok(Bytes::from(data));
        }
        self.read_ahead(offset, end);
        let (first, last) = (offset / CHUNK, (end - 1) / CHUNK);
        let parts: Vec<_> = (first..=last).map(|i| self.chunk_shared(i)).collect();
        let piece = |i: u64, data: &Bytes| {
            let base = i * CHUNK;
            let from = offset.saturating_sub(base) as usize;
            let to = ((end - base) as usize).min(data.len());
            data.slice(from..to.max(from))
        };
        if first == last {
            let data = parts[0].clone().await.map_err(ClientError::Shared)?;
            return Ok(piece(first, &data));
        }
        let mut out = Vec::with_capacity((end - offset) as usize);
        for (i, part) in (first..).zip(parts) {
            let data = part.await.map_err(ClientError::Shared)?;
            out.extend_from_slice(&piece(i, &data));
        }
        Ok(Bytes::from(out))
    }

    /// Chunk `idx` (whole). Needs a cache.
    pub async fn chunk(self: &Arc<Self>, idx: u64) -> Result<Bytes, ClientError> {
        self.chunk_shared(idx).await.map_err(ClientError::Shared)
    }

    /// One future per chunk, shared by everyone who wants it.
    fn chunk_shared(self: &Arc<Self>, idx: u64) -> Shared<BoxFuture<'static, ChunkResult>> {
        let mut chunks = lock(&self.chunks);
        if let Some(f) = chunks.map.get(&idx) {
            return f.clone();
        }
        let me = Arc::clone(self);
        let fut = async move {
            let r = me.load_chunk(idx).await.map_err(Arc::new);
            if r.is_err() {
                // Errors are not kept: the next read tries again.
                let mut c = lock(&me.chunks);
                c.map.remove(&idx);
                c.order.retain(|i| *i != idx);
            }
            r
        }
        .boxed()
        .shared();
        chunks.map.insert(idx, fut.clone());
        chunks.order.push_back(idx);
        while chunks.order.len() > KEEP_CHUNKS {
            // Oldest first; a future still loading stays usable by whoever
            // holds it.
            if let Some(old) = chunks.order.pop_front() {
                chunks.map.remove(&old);
            }
        }
        // Drive it even if the asker goes away (read-ahead, cancelled reads).
        tokio::spawn(fut.clone());
        fut
    }

    async fn load_chunk(self: &Arc<Self>, idx: u64) -> Result<Bytes, ClientError> {
        let (Some(cache), Some(file)) = (self.fs.cache().cloned(), self.file) else {
            return Err(ClientError::Changed);
        };
        let c = Arc::clone(&cache);
        if let Some(data) = blocking(move || c.get(&file, idx)).await?? {
            self.stats
                .cache
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            return Ok(data);
        }
        let len = file.chunk_len(idx);
        let data = match self.delta().await {
            Some(d) => d.assemble(self, idx).await?,
            None => {
                let h = self.handle().await?;
                let d = self.fetch_range(h, idx * CHUNK, len as u32).await?;
                self.stats
                    .network
                    .fetch_add(d.len() as u64, Ordering::Relaxed);
                d
            }
        };
        if data.len() as u64 != len {
            return Err(ClientError::Changed);
        }
        let data = Bytes::from(data);
        let stored = data.clone();
        // Stored in the background; a failure only costs a later re-read.
        let write = tokio::task::spawn_blocking(move || {
            if let Err(e) = cache.put(&file, idx, &stored) {
                tracing::warn!(error = %e, "cache write failed");
            }
        });
        let mut writes = lock(&self.writes);
        writes.retain(|w| !w.is_finished());
        writes.push(write);
        drop(writes);
        Ok(data)
    }

    async fn fetch_range(&self, h: u64, offset: u64, len: u32) -> Result<Vec<u8>, ClientError> {
        if self.fs.compress() {
            self.fs.read_packed(h, offset, len).await
        } else {
            self.fs.read(h, offset, len).await
        }
    }

    /// Notes a read of `[offset, end)` and keeps read-ahead going.
    fn read_ahead(self: &Arc<Self>, offset: u64, end: u64) {
        let chunks = self.attr.size.div_ceil(CHUNK);
        let (from, to) = {
            let mut ra = lock(&self.read_ahead);
            if offset == ra.next && offset > 0 {
                ra.window = (ra.window * 2).clamp(2, MAX_READ_AHEAD);
            } else if offset != ra.next {
                ra.window = 0;
                ra.issued = 0;
            }
            ra.next = end;
            let last = (end - 1) / CHUNK;
            let from = (last + 1).max(ra.issued);
            let to = (last + ra.window).min(chunks.saturating_sub(1));
            if ra.window == 0 || from > to {
                return;
            }
            ra.issued = to + 1;
            (from, to)
        };
        for i in from..=to {
            drop(self.chunk_shared(i));
        }
    }

    /// Confirms what was read: if the file changed during the read, the
    /// chunks cached for this version are dropped. Also closes the handle.
    /// Returns whether the file is unchanged.
    pub async fn finish(&self) -> Result<bool, ClientError> {
        let writes = std::mem::take(&mut *lock(&self.writes));
        for w in writes {
            let _ = w.await;
        }
        if let Some(h) = self.handle.get() {
            let _ = self.fs.close(*h).await;
        }
        let unchanged = if self.leased() {
            true
        } else {
            self.fs.getattr(&self.node).await?.version == self.attr.version
        };
        if !unchanged && let (Some(cache), Some(file)) = (self.fs.cache().cloned(), self.file) {
            blocking(move || cache.forget(&file)).await??;
        }
        Ok(unchanged)
    }

    /// The delta plan, built once: only for a changed file whose previous
    /// version is cached, when the owner can hash.
    async fn delta(self: &Arc<Self>) -> Option<Arc<Delta>> {
        self.delta
            .get_or_init(|| async {
                match self.plan_delta().await {
                    Ok(d) => d.map(Arc::new),
                    Err(e) => {
                        tracing::debug!(error = %e, "no delta");
                        None
                    }
                }
            })
            .await
            .clone()
    }

    async fn plan_delta(self: &Arc<Self>) -> Result<Option<Delta>, ClientError> {
        let (Some(cache), Some(file)) = (self.fs.cache().cloned(), self.file) else {
            return Ok(None);
        };
        if file.size < DELTA_MIN_SIZE
            || !self.fs.capabilities().contains(Capabilities::CHUNK_HASHES)
        {
            return Ok(None);
        }
        let c = Arc::clone(&cache);
        let Some(old) = blocking(move || c.other_versions(&file))
            .await??
            .into_iter()
            .next()
        else {
            return Ok(None);
        };
        let h = self.handle().await?;
        let list = self.fs.chunk_hashes(h).await?;
        if list.version != self.attr.version {
            return Err(ClientError::Changed);
        }
        let c = Arc::clone(&cache);
        let known = blocking(move || index_old(&c, &old)).await??;
        if known.is_empty() {
            return Ok(None);
        }
        let mut new = Vec::with_capacity(list.chunks.len());
        let mut off = 0u64;
        for (len, hash) in list.chunks {
            new.push((off, len, hash));
            off += u64::from(len);
        }
        if off != self.attr.size {
            return Err(ClientError::Changed);
        }
        let reusable: u64 = new
            .iter()
            .filter(|c| known.contains_key(&c.2))
            .map(|c| u64::from(c.1))
            .sum();
        tracing::debug!(reusable, size = self.attr.size, "delta planned");
        Ok(Some(Delta {
            cache,
            old,
            known,
            new,
            last_old: Mutex::default(),
        }))
    }
}

async fn blocking<R: Send + 'static>(
    f: impl FnOnce() -> R + Send + 'static,
) -> Result<R, ClientError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ClientError::Cache(hopdir_cache::CacheError::Io(io::Error::other(e))))
}

/// Re-reading a changed file from its cached old version where possible.
struct Delta {
    cache: Arc<Cache>,
    old: FileRef,
    /// Chunk hash → (offset, length) in the old version.
    known: HashMap<[u8; 32], (u64, u32)>,
    /// The new version's chunks: (offset, length, hash).
    new: Vec<(u64, u32, [u8; 32])>,
    /// Last old chunk decoded.
    last_old: Mutex<Option<(u64, Bytes)>>,
}

impl Delta {
    /// Builds chunk `idx` of the new version: unchanged pieces from the old
    /// version, the rest over the network.
    async fn assemble(&self, file: &Arc<RemoteFile>, idx: u64) -> Result<Vec<u8>, ClientError> {
        let start = idx * CHUNK;
        let end = (start + CHUNK).min(file.attr.size);
        let first = self.new.partition_point(|c| c.0 + u64::from(c.1) <= start);
        let mut out = vec![0u8; (end - start) as usize];
        let mut missing: Vec<(u64, u64)> = Vec::new();
        for &(off, len, hash) in &self.new[first..] {
            if off >= end {
                break;
            }
            let (s, e) = (off.max(start), (off + u64::from(len)).min(end));
            let local = match self.known.get(&hash) {
                Some(&(old_off, _)) => self.old_bytes(old_off + (s - off), e - s).await?,
                None => None,
            };
            match local {
                Some(bytes) => {
                    out[(s - start) as usize..(e - start) as usize].copy_from_slice(&bytes);
                    file.stats.delta.fetch_add(e - s, Ordering::Relaxed);
                }
                None => match missing.last_mut() {
                    Some(m) if m.1 == s => m.1 = e,
                    _ => missing.push((s, e)),
                },
            }
        }
        if !missing.is_empty() {
            let h = file.handle().await?;
            for (s, e) in missing {
                let d = file.fetch_range(h, s, (e - s) as u32).await?;
                if d.len() as u64 != e - s {
                    return Err(ClientError::Changed);
                }
                file.stats.network.fetch_add(e - s, Ordering::Relaxed);
                out[(s - start) as usize..(e - start) as usize].copy_from_slice(&d);
            }
        }
        Ok(out)
    }

    /// `len` bytes of the old version at `offset`, if still cached.
    async fn old_bytes(&self, offset: u64, len: u64) -> Result<Option<Vec<u8>>, ClientError> {
        let mut out = Vec::with_capacity(len as usize);
        let mut pos = offset;
        while pos < offset + len {
            let idx = pos / CHUNK;
            let cached = lock(&self.last_old)
                .as_ref()
                .filter(|(i, _)| *i == idx)
                .map(|(_, d)| d.clone());
            let chunk = match cached {
                Some(c) => c,
                None => {
                    let (cache, old) = (Arc::clone(&self.cache), self.old);
                    let Some(d) = blocking(move || cache.get(&old, idx)).await?? else {
                        return Ok(None);
                    };
                    *lock(&self.last_old) = Some((idx, d.clone()));
                    d
                }
            };
            let from = (pos - idx * CHUNK) as usize;
            let to = ((offset + len - idx * CHUNK) as usize).min(chunk.len());
            if from >= to {
                return Ok(None);
            }
            out.extend_from_slice(&chunk[from..to]);
            pos += (to - from) as u64;
        }
        Ok(Some(out))
    }
}

/// Content-defined chunks of the cached parts of `old`: hash → place.
fn index_old(
    cache: &Cache,
    old: &FileRef,
) -> Result<HashMap<[u8; 32], (u64, u32)>, hopdir_cache::CacheError> {
    let mut known = HashMap::new();
    let mut idx = 0;
    let n = old.chunks();
    while idx < n {
        // A run of consecutive cached chunks is one stream.
        if !cache.has(old, idx)? {
            idx += 1;
            continue;
        }
        let start = idx;
        let mut run = OldRun {
            cache,
            old,
            next: idx,
            buf: Bytes::new(),
            pos: 0,
        };
        let cdc = fastcdc::v2020::StreamCDC::new(
            &mut run,
            CDC_MIN as usize,
            CDC_AVG as usize,
            CDC_MAX as usize,
        );
        for c in cdc {
            let Ok(c) = c else { break };
            known.insert(
                *blake3::hash(&c.data).as_bytes(),
                (start * CHUNK + c.offset, c.length as u32),
            );
        }
        idx = run.next + 1;
    }
    Ok(known)
}

/// Reads consecutive cached chunks of an old version as one stream.
struct OldRun<'a> {
    cache: &'a Cache,
    old: &'a FileRef,
    next: u64,
    buf: Bytes,
    pos: usize,
}

impl io::Read for OldRun<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos == self.buf.len() {
            if self.next >= self.old.chunks() {
                return Ok(0);
            }
            match self
                .cache
                .get(self.old, self.next)
                .map_err(io::Error::other)?
            {
                Some(d) => {
                    self.buf = d;
                    self.pos = 0;
                    self.next += 1;
                }
                None => return Ok(0),
            }
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}
