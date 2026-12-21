//! The local block cache (README §8.1, ADR 0026).
//!
//! Remote file data is kept on disk in [`CHUNK`]-sized pieces, keyed by
//! device, path, file id and version, so a file that has not changed reads
//! at local disk speed and a changed one never returns old bytes.
//!
//! - Each chunk is one file under `chunks/`, encrypted with AES-256-GCM
//!   under a per-device key (see [`key`]); file names are keyed hashes, so
//!   they reveal no paths.
//! - The index is a `redb` database: chunks, their last use, and the
//!   versions cached per path (at most two, so a changed file can be
//!   re-read as a delta from the old one).
//! - The data never exceeds the size limit: room is made (least recently
//!   used first) before a chunk is written.
//!
//! All calls block on disk I/O; async callers use `spawn_blocking`.

pub mod key;
mod pool;
mod sys;

use std::{
    fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use bytes::Bytes;
use redb::{Database, Durability, ReadableDatabase as _, ReadableTable as _, TableDefinition};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};

pub use key::{CacheKey, KeySource};

/// Name of this crate.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Bytes per chunk. Reads are cached in whole, aligned chunks.
pub const CHUNK: u64 = 1024 * 1024;

/// Default size limit: 10 GiB.
pub const DEFAULT_LIMIT: u64 = 10 << 30;

/// Chunk id → (bytes on disk, last use).
const CHUNKS: TableDefinition<'_, [u8; 32], (u64, u64)> = TableDefinition::new("chunks");
/// (last use, chunk id), oldest first.
const LRU: TableDefinition<'_, (u64, [u8; 32]), ()> = TableDefinition::new("lru");
/// Path key → cached versions, oldest first: 48 bytes each (file key, size,
/// owner version).
const FILES: TableDefinition<'_, [u8; 32], &[u8]> = TableDefinition::new("files");

/// File header: magic and format version.
const MAGIC: &[u8; 4] = b"HDC1";
/// Header + nonce.
const HEAD: usize = 4 + 12;
/// Versions kept per path.
const VERSIONS: usize = 2;
/// A durable commit after this many cheap ones.
const SYNC_EVERY: u64 = 64;

/// A cache failure.
#[derive(Debug, thiserror::Error)]
pub enum CacheError {
    /// File system trouble.
    #[error("cache I/O: {0}")]
    Io(#[from] io::Error),
    /// The index database failed.
    #[error("cache index: {0}")]
    Index(String),
}

fn db<E: std::fmt::Display>(e: E) -> CacheError {
    CacheError::Index(e.to_string())
}

/// Result type of this crate.
pub type Result<T> = std::result::Result<T, CacheError>;

/// One version of one remote file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileRef {
    /// Same for every version of the path.
    pub path_key: [u8; 32],
    /// This version.
    pub file_key: [u8; 32],
    /// Size at this version.
    pub size: u64,
    /// The owner's version number.
    pub version: u64,
}

impl FileRef {
    /// Number of chunks.
    pub fn chunks(&self) -> u64 {
        self.size.div_ceil(CHUNK)
    }

    /// Length of chunk `idx`.
    pub fn chunk_len(&self, idx: u64) -> u64 {
        self.size.saturating_sub(idx * CHUNK).min(CHUNK)
    }
}

/// Space used.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Bytes of chunk files on disk.
    pub bytes: u64,
    /// Number of chunks.
    pub chunks: u64,
    /// The limit.
    pub limit: u64,
}

/// The cache. Cheap to share behind an `Arc`.
#[derive(Debug)]
pub struct Cache {
    dir: PathBuf,
    db: Database,
    aead: LessSafeKey,
    names: [u8; 32],
    rng: ring::rand::SystemRandom,
    /// Serializes writers, so the total stays exact.
    writer: Mutex<State>,
    tick: AtomicU64,
    /// Reads not yet recorded in the LRU order: (chunk, when). Recorded in
    /// batches so that readers never wait for a write transaction.
    touches: Mutex<Vec<([u8; 32], u64)>>,
    pool: Arc<pool::Pool>,
}

/// Reads recorded in one LRU transaction.
const TOUCH_BATCH: usize = 256;
/// Unrecorded reads kept at most while a writer is busy; past this, the
/// oldest are forgotten (the LRU order is only a hint for eviction).
const TOUCH_MAX: usize = 16 * 1024;

#[derive(Debug)]
struct State {
    bytes: u64,
    chunks: u64,
    limit: u64,
    unsynced: u64,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Cache {
    /// Opens (or creates) the cache in `dir`. Data written under another
    /// key is deleted. Chunk files the index does not know (after a crash)
    /// are deleted, and entries whose file is gone are dropped.
    pub fn open(dir: &Path, key: &CacheKey, limit: u64) -> Result<Self> {
        fs::create_dir_all(dir.join("chunks"))?;
        let aead = LessSafeKey::new(
            UnboundKey::new(
                &AES_256_GCM,
                &key.derive("hopdir cache 2026 chunk encryption"),
            )
            .map_err(|_| db("bad key"))?,
        );
        let names = key.derive("hopdir cache 2026 chunk names");
        let check = hex(&blake3::keyed_hash(&names, b"key check").as_bytes()[..8]);
        let check_file = dir.join("key-check");
        if fs::read_to_string(&check_file).ok().as_deref() != Some(check.as_str()) {
            // New cache, or the key changed (lost keychain): start empty.
            let _ = fs::remove_file(dir.join("index.redb"));
            let _ = fs::remove_dir_all(dir.join("chunks"));
            fs::create_dir_all(dir.join("chunks"))?;
            fs::write(&check_file, &check)?;
        }
        let db = Database::create(dir.join("index.redb")).map_err(db)?;
        let me = Self {
            dir: dir.to_owned(),
            db,
            aead,
            names,
            rng: ring::rand::SystemRandom::new(),
            writer: Mutex::new(State {
                bytes: 0,
                chunks: 0,
                limit,
                unsynced: 0,
            }),
            tick: AtomicU64::new(0),
            touches: Mutex::default(),
            pool: Arc::default(),
        };
        me.recover()?;
        Ok(me)
    }

    /// Deletes a cache folder (device revoked, or the user asked).
    pub fn wipe(dir: &Path) -> io::Result<()> {
        match fs::remove_dir_all(dir) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// The folder.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Rebuilds the totals and the tick, and makes index and files agree.
    fn recover(&self) -> Result<()> {
        let tx = self.db.begin_write().map_err(db)?;
        let (mut bytes, mut chunks, mut tick) = (0u64, 0u64, 0u64);
        let mut known = std::collections::HashSet::new();
        {
            let mut table = tx.open_table(CHUNKS).map_err(db)?;
            let mut lru = tx.open_table(LRU).map_err(db)?;
            tx.open_table(FILES).map_err(db)?;
            let mut gone = Vec::new();
            for row in table.iter().map_err(db)? {
                let (k, v) = row.map_err(db)?;
                let (id, (size, used)) = (k.value(), v.value());
                if self.path_of(&id).is_file() {
                    known.insert(hex(&id));
                    bytes += size;
                    chunks += 1;
                    tick = tick.max(used);
                } else {
                    gone.push((id, used));
                }
            }
            for (id, used) in gone {
                table.remove(&id).map_err(db)?;
                lru.remove(&(used, id)).map_err(db)?;
            }
        }
        tx.commit().map_err(db)?;
        // Files without an index entry.
        for sub in fs::read_dir(self.dir.join("chunks"))?.flatten() {
            let Ok(files) = fs::read_dir(sub.path()) else {
                continue;
            };
            for f in files.flatten() {
                let name = f.file_name().to_string_lossy().into_owned();
                if !known.contains(&name) {
                    let _ = fs::remove_file(f.path());
                }
            }
        }
        let mut st = lock(&self.writer);
        st.bytes = bytes;
        st.chunks = chunks;
        self.tick.store(tick + 1, Ordering::Relaxed);
        Ok(())
    }

    /// Identifies `version` of a remote file. `device` is the owner's id.
    pub fn file(
        &self,
        device: &[u8],
        share: &str,
        path: &[String],
        file_id: u64,
        version: u64,
        size: u64,
    ) -> FileRef {
        let mut h = blake3::Hasher::new_keyed(&self.names);
        h.update(b"path\0");
        for part in [device, share.as_bytes()] {
            h.update(&(part.len() as u64).to_le_bytes());
            h.update(part);
        }
        for p in path {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p.as_bytes());
        }
        let path_key = *h.finalize().as_bytes();
        let mut h = blake3::Hasher::new_keyed(&self.names);
        h.update(b"file\0");
        h.update(&path_key);
        h.update(&file_id.to_le_bytes());
        h.update(&version.to_le_bytes());
        h.update(&size.to_le_bytes());
        FileRef {
            path_key,
            file_key: *h.finalize().as_bytes(),
            size,
            version,
        }
    }

    fn chunk_id(&self, f: &FileRef, idx: u64) -> [u8; 32] {
        let mut h = blake3::Hasher::new_keyed(&self.names);
        h.update(b"chunk\0");
        h.update(&f.file_key);
        h.update(&idx.to_le_bytes());
        *h.finalize().as_bytes()
    }

    fn path_of(&self, id: &[u8; 32]) -> PathBuf {
        let name = hex(id);
        self.dir.join("chunks").join(&name[..2]).join(name)
    }

    /// Whether chunk `idx` of `f` is cached (no I/O beyond the index).
    pub fn has(&self, f: &FileRef, idx: u64) -> Result<bool> {
        let id = self.chunk_id(f, idx);
        let tx = self.db.begin_read().map_err(db)?;
        let table = tx.open_table(CHUNKS).map_err(db)?;
        Ok(table.get(&id).map_err(db)?.is_some())
    }

    /// Chunk `idx` of `f`, if cached and intact.
    /// The bytes share a reused buffer, so a chunk costs no allocation.
    pub fn get(&self, f: &FileRef, idx: u64) -> Result<Option<Bytes>> {
        let id = self.chunk_id(f, idx);
        {
            let tx = self.db.begin_read().map_err(db)?;
            let table = tx.open_table(CHUNKS).map_err(db)?;
            if table.get(&id).map_err(db)?.is_none() {
                return Ok(None);
            }
        }
        let mut raw = self.pool.take(f.chunk_len(idx) as usize + HEAD + 16);
        match sys::read_whole(&self.path_of(&id), &mut raw) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.remove_chunks(&[id])?;
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        }
        let Some(n) = self.open_sealed(&id, &mut raw) else {
            // Damaged or tampered with: never served.
            self.remove_chunks(&[id])?;
            return Ok(None);
        };
        if n as u64 != f.chunk_len(idx) {
            self.remove_chunks(&[id])?;
            return Ok(None);
        }
        let plain = self.pool.share(raw, HEAD..HEAD + n);
        self.touch(id)?;
        Ok(Some(plain))
    }

    /// Notes a read of `id` for the LRU order.
    fn touch(&self, id: [u8; 32]) -> Result<()> {
        let now = self.tick.fetch_add(1, Ordering::Relaxed);
        let full = {
            let mut t = lock(&self.touches);
            if t.len() >= TOUCH_MAX {
                t.drain(..TOUCH_BATCH);
            }
            t.push((id, now));
            t.len() >= TOUCH_BATCH
        };
        // Only if no writer is busy: a reader never waits here.
        if full && let Ok(mut st) = self.writer.try_lock() {
            self.record_touches(&mut st)?;
        }
        Ok(())
    }

    /// Writes the pending reads into the LRU order. Needs the writer lock.
    fn record_touches(&self, _st: &mut State) -> Result<()> {
        let touches = std::mem::take(&mut *lock(&self.touches));
        if touches.is_empty() {
            return Ok(());
        }
        let mut tx = self.db.begin_write().map_err(db)?;
        tx.set_durability(Durability::None).map_err(db)?;
        {
            let mut table = tx.open_table(CHUNKS).map_err(db)?;
            let mut lru = tx.open_table(LRU).map_err(db)?;
            for (id, now) in touches {
                let (size, used) = match table.get(&id).map_err(db)? {
                    Some(v) => v.value(),
                    None => continue, // evicted meanwhile
                };
                if used >= now {
                    continue;
                }
                table.insert(&id, &(size, now)).map_err(db)?;
                lru.remove(&(used, id)).map_err(db)?;
                lru.insert(&(now, id), &()).map_err(db)?;
            }
        }
        tx.commit().map_err(db)
    }

    fn seal(&self, id: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 12];
        ring::rand::SecureRandom::fill(&self.rng, &mut nonce).map_err(|_| db("no randomness"))?;
        let mut out = Vec::with_capacity(HEAD + plain.len() + 16);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(plain);
        let tag = self
            .aead
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(id),
                &mut out[HEAD..],
            )
            .map_err(|_| db("encryption failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }

    /// Decrypts `raw` in place; the plaintext is `raw[HEAD..HEAD + n]`.
    fn open_sealed(&self, id: &[u8; 32], raw: &mut [u8]) -> Option<usize> {
        if raw.len() < HEAD + 16 || &raw[..4] != MAGIC {
            return None;
        }
        let nonce = Nonce::try_assume_unique_for_key(&raw[4..HEAD]).ok()?;
        let n = self
            .aead
            .open_in_place(nonce, Aad::from(id), &mut raw[HEAD..])
            .ok()?
            .len();
        Some(n)
    }

    /// Stores chunk `idx` of `f`, making room first. A chunk larger than
    /// the whole limit is not stored. Storing a new version of a path
    /// drops versions beyond the last [`VERSIONS`].
    pub fn put(&self, f: &FileRef, idx: u64, data: &[u8]) -> Result<()> {
        if data.len() as u64 != f.chunk_len(idx) {
            return Err(CacheError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "chunk length does not match the file",
            )));
        }
        let id = self.chunk_id(f, idx);
        let sealed = self.seal(&id, data)?;
        let size = sealed.len() as u64;
        let mut st = lock(&self.writer);
        if size > st.limit {
            return Ok(());
        }
        // Versions of this path: register this one, drop the oldest.
        let old_versions = self.register_version(f)?;
        for old in old_versions {
            self.drop_version_locked(&mut st, &old)?;
        }
        let existing = {
            let tx = self.db.begin_read().map_err(db)?;
            let table = tx.open_table(CHUNKS).map_err(db)?;
            table.get(&id).map_err(db)?.map(|v| v.value())
        };
        if let Some((old_size, used)) = existing {
            // Replace: count it out first.
            self.remove_locked(&mut st, &[(id, old_size, used)])?;
        }
        self.make_room(&mut st, size)?;
        let path = self.path_of(&id);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("tmp");
        {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(&sealed)?;
        }
        fs::rename(&tmp, &path)?;
        let now = self.tick.fetch_add(1, Ordering::Relaxed);
        st.unsynced += 1;
        let mut tx = self.db.begin_write().map_err(db)?;
        if st.unsynced < SYNC_EVERY {
            tx.set_durability(Durability::None).map_err(db)?;
        } else {
            st.unsynced = 0;
        }
        {
            let mut table = tx.open_table(CHUNKS).map_err(db)?;
            table.insert(&id, &(size, now)).map_err(db)?;
            let mut lru = tx.open_table(LRU).map_err(db)?;
            lru.insert(&(now, id), &()).map_err(db)?;
        }
        tx.commit().map_err(db)?;
        st.bytes += size;
        st.chunks += 1;
        Ok(())
    }

    /// Records `f` among its path's versions; returns versions to drop.
    fn register_version(&self, f: &FileRef) -> Result<Vec<FileRef>> {
        let tx = self.db.begin_write().map_err(db)?;
        let dropped;
        {
            let mut files = tx.open_table(FILES).map_err(db)?;
            let mut list = files
                .get(&f.path_key)
                .map_err(db)?
                .map(|v| decode_versions(f.path_key, v.value()))
                .unwrap_or_default();
            if list.iter().any(|v| v.file_key == f.file_key) {
                return Ok(Vec::new());
            }
            list.push(*f);
            let excess = list.len().saturating_sub(VERSIONS);
            dropped = list.drain(..excess).collect::<Vec<_>>();
            files
                .insert(&f.path_key, encode_versions(&list).as_slice())
                .map_err(db)?;
        }
        tx.commit().map_err(db)?;
        Ok(dropped)
    }

    /// Cached versions of `f`'s path other than `f`, newest first.
    pub fn other_versions(&self, f: &FileRef) -> Result<Vec<FileRef>> {
        let tx = self.db.begin_read().map_err(db)?;
        let files = tx.open_table(FILES).map_err(db)?;
        let mut list = files
            .get(&f.path_key)
            .map_err(db)?
            .map(|v| decode_versions(f.path_key, v.value()))
            .unwrap_or_default();
        list.retain(|v| v.file_key != f.file_key);
        list.reverse();
        Ok(list)
    }

    /// Drops every cached version of `f`'s path.
    pub fn forget(&self, f: &FileRef) -> Result<()> {
        let mut st = lock(&self.writer);
        let list = {
            let tx = self.db.begin_read().map_err(db)?;
            let files = tx.open_table(FILES).map_err(db)?;
            files
                .get(&f.path_key)
                .map_err(db)?
                .map(|v| decode_versions(f.path_key, v.value()))
                .unwrap_or_default()
        };
        for v in &list {
            self.drop_version_locked(&mut st, v)?;
        }
        let tx = self.db.begin_write().map_err(db)?;
        tx.open_table(FILES)
            .map_err(db)?
            .remove(&f.path_key)
            .map_err(db)?;
        tx.commit().map_err(db)
    }

    fn drop_version_locked(&self, st: &mut State, f: &FileRef) -> Result<()> {
        let ids: Vec<[u8; 32]> = (0..f.chunks()).map(|i| self.chunk_id(f, i)).collect();
        let rows = {
            let tx = self.db.begin_read().map_err(db)?;
            let table = tx.open_table(CHUNKS).map_err(db)?;
            let mut rows = Vec::new();
            for id in ids {
                if let Some(v) = table.get(&id).map_err(db)? {
                    let (size, used) = v.value();
                    rows.push((id, size, used));
                }
            }
            rows
        };
        self.remove_locked(st, &rows)
    }

    fn remove_chunks(&self, ids: &[[u8; 32]]) -> Result<()> {
        let mut st = lock(&self.writer);
        let rows = {
            let tx = self.db.begin_read().map_err(db)?;
            let table = tx.open_table(CHUNKS).map_err(db)?;
            let mut rows = Vec::new();
            for id in ids {
                if let Some(v) = table.get(id).map_err(db)? {
                    let (size, used) = v.value();
                    rows.push((*id, size, used));
                }
            }
            rows
        };
        self.remove_locked(&mut st, &rows)
    }

    fn remove_locked(&self, st: &mut State, rows: &[([u8; 32], u64, u64)]) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut tx = self.db.begin_write().map_err(db)?;
        tx.set_durability(Durability::None).map_err(db)?;
        {
            let mut table = tx.open_table(CHUNKS).map_err(db)?;
            let mut lru = tx.open_table(LRU).map_err(db)?;
            for (id, _, used) in rows {
                table.remove(id).map_err(db)?;
                lru.remove(&(*used, *id)).map_err(db)?;
            }
        }
        tx.commit().map_err(db)?;
        for (id, size, _) in rows {
            let _ = fs::remove_file(self.path_of(id));
            st.bytes = st.bytes.saturating_sub(*size);
            st.chunks = st.chunks.saturating_sub(1);
        }
        Ok(())
    }

    /// Evicts least recently used chunks until `extra` more bytes fit.
    fn make_room(&self, st: &mut State, extra: u64) -> Result<()> {
        if st.bytes + extra > st.limit {
            // Recent reads count before choosing what to evict.
            self.record_touches(st)?;
        }
        while st.bytes + extra > st.limit {
            let need = st.bytes + extra - st.limit;
            let victims = {
                let tx = self.db.begin_read().map_err(db)?;
                let lru = tx.open_table(LRU).map_err(db)?;
                let table = tx.open_table(CHUNKS).map_err(db)?;
                let mut freed = 0;
                let mut v = Vec::new();
                for row in lru.iter().map_err(db)? {
                    let (k, _) = row.map_err(db)?;
                    let (used, id) = k.value();
                    let size = table.get(&id).map_err(db)?.map_or(0, |r| r.value().0);
                    v.push((id, size, used));
                    freed += size;
                    if freed >= need || v.len() >= 256 {
                        break;
                    }
                }
                v
            };
            if victims.is_empty() {
                // Totals out of step with the index: trust the index.
                st.bytes = 0;
                st.chunks = 0;
                return Ok(());
            }
            self.remove_locked(st, &victims)?;
        }
        Ok(())
    }

    /// Space used.
    pub fn usage(&self) -> Usage {
        let st = lock(&self.writer);
        Usage {
            bytes: st.bytes,
            chunks: st.chunks,
            limit: st.limit,
        }
    }

    /// Changes the limit, evicting at once if needed.
    pub fn set_limit(&self, limit: u64) -> Result<()> {
        let mut st = lock(&self.writer);
        st.limit = limit;
        self.make_room(&mut st, 0)
    }

    /// Makes everything written so far durable.
    pub fn flush(&self) -> Result<()> {
        let mut st = lock(&self.writer);
        self.record_touches(&mut st)?;
        let tx = self.db.begin_write().map_err(db)?;
        tx.commit().map_err(db)?;
        st.unsynced = 0;
        Ok(())
    }
}

impl Drop for Cache {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

fn encode_versions(list: &[FileRef]) -> Vec<u8> {
    let mut out = Vec::with_capacity(list.len() * 48);
    for v in list {
        out.extend_from_slice(&v.file_key);
        out.extend_from_slice(&v.size.to_le_bytes());
        out.extend_from_slice(&v.version.to_le_bytes());
    }
    out
}

fn decode_versions(path_key: [u8; 32], raw: &[u8]) -> Vec<FileRef> {
    raw.chunks_exact(48)
        .map(|c| FileRef {
            path_key,
            file_key: c[..32].try_into().unwrap_or_default(),
            size: u64::from_le_bytes(c[32..40].try_into().unwrap_or_default()),
            version: u64::from_le_bytes(c[40..48].try_into().unwrap_or_default()),
        })
        .collect()
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

#[cfg(test)]
mod tests;
