//! The OS-neutral file system behind every mount (README §9, ADR 0028).
//!
//! - The root lists the devices that are online now. An offline device's
//!   folder is simply absent, and everything under it answers "not found"
//!   without touching the network (ADR 0003).
//! - A device folder lists its shares; below that, folders and files are
//!   those of the owner.
//! - Inode numbers are handed out on lookup and kept until the OS forgets
//!   them. Numbers are never reused within a mount, so the generation is
//!   always 0.
//! - Reads go through the backend, i.e. through the local cache (ADR 0026).
//! - Changes (ADR 0075) go straight to the owner and drop what this mount
//!   remembered about the place; a file that was open for reading is opened
//!   again at its next read, so readers see what was written.
//! - The root and the device folders belong to Hopdir: nothing can be
//!   created, renamed or deleted there, nor can a share itself.

use std::{
    borrow::Cow,
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use hopdir_proto::{
    fs::{Attr, NodeKind, NodePath},
    write::SetAttr,
};

use crate::{
    backend::{Backend, VfsError, VfsResult},
    icon::Icon,
    names::{NameRules, fold, from_windows, nfc, shown_names},
};

/// Inode of the mount root.
pub const ROOT: u64 = 1;

/// How long the OS may trust names and attributes before asking again.
/// Short, so changes on the owner and devices going offline show quickly.
pub const TTL: Duration = Duration::from_secs(1);

/// Folder listings are reused this long by path lookups (mounts that
/// address files by path, and case-insensitive matching).
const LISTING_TTL: Duration = Duration::from_secs(1);

/// Listings kept at most; the oldest half goes when full.
const LISTINGS_MAX: usize = 1024;

/// What an inode stands for.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    /// The mount root.
    Root,
    /// A device folder.
    Device(String),
    /// A share root (empty path) or something inside a share.
    Node {
        /// Device name.
        device: String,
        /// Share and path on it.
        node: NodePath,
    },
}

impl Key {
    /// The device this belongs to.
    pub fn device(&self) -> Option<&str> {
        match self {
            Self::Root => None,
            Self::Device(d) | Self::Node { device: d, .. } => Some(d),
        }
    }

    /// The entry `name` inside this folder.
    pub fn child(&self, name: &str) -> Self {
        match self {
            Self::Root => Self::Device(name.to_owned()),
            Self::Device(d) => Self::Node {
                device: d.clone(),
                node: NodePath::root(name),
            },
            Self::Node { device, node } => Self::Node {
                device: device.clone(),
                node: node.child(name),
            },
        }
    }

    /// The folder this is in (the root for the root).
    pub fn parent(&self) -> Self {
        match self {
            Self::Root | Self::Device(_) => Self::Root,
            Self::Node { device, node } => {
                if node.path.is_empty() {
                    Self::Device(device.clone())
                } else {
                    let mut node = node.clone();
                    node.path.pop();
                    Self::Node {
                        device: device.clone(),
                        node,
                    }
                }
            }
        }
    }
}

impl Key {
    /// Whether this is `other` or something inside it.
    pub(crate) fn within(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Node { device, node },
                Self::Node {
                    device: d,
                    node: top,
                },
            ) => device == d && node.share == top.share && node.path.starts_with(&top.path),
            _ => self == other,
        }
    }

    /// The same place after `from` became `to`.
    pub(crate) fn moved(&self, from: &Self, to: &Self) -> Option<Self> {
        if !self.within(from) {
            return None;
        }
        let (Self::Node { node, .. }, Self::Node { node: f, .. }, Self::Node { device, node: t }) =
            (self, from, to)
        else {
            return None;
        };
        let mut path = t.path.clone();
        path.extend_from_slice(&node.path[f.path.len()..]);
        Some(Self::Node {
            device: device.clone(),
            node: NodePath {
                share: t.share.clone(),
                path,
            },
        })
    }
}

/// Permission bits as Unix mounts show them: readable by everyone,
/// executable as on the owner, writable by the user where the owner allows
/// it. The owner's other bits mean nothing here (its users are not ours).
pub fn mode_of(attr: &Attr, writable: bool) -> u32 {
    let base = match attr.kind {
        NodeKind::Dir => 0o555,
        NodeKind::File | NodeKind::Other => 0o444 | (attr.mode & 0o111),
    };
    if writable { base | 0o200 } else { base }
}

/// What to change about an entry; `None` stays as it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Change {
    /// New size of a file.
    pub size: Option<u64>,
    /// New modification time, nanoseconds since the Unix epoch.
    pub mtime_ns: Option<i64>,
    /// New permission bits.
    pub mode: Option<u32>,
}

/// One entry of a folder listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirItem {
    /// Its name.
    pub name: String,
    /// What it is.
    pub key: Key,
    /// Its attributes.
    pub attr: Attr,
}

/// A folder's entries, shared.
type Listing = Arc<Vec<DirItem>>;

/// An opened file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opened {
    /// Handle for reads and release.
    pub fh: u64,
    /// The file has not changed since it was last opened through this
    /// mount, so the OS may keep the pages it cached.
    pub keep_cache: bool,
    /// Size of the opened version.
    pub size: u64,
}

/// A file open for reading. `file` is closed and dropped when the file is
/// changed through this mount, and opened again at the next read.
struct OpenFile<F> {
    key: Key,
    file: Option<Arc<F>>,
    /// Counts the changes, so a read that opened the file before one does
    /// not put the old version back.
    changes: u64,
}

struct Inode {
    key: Key,
    lookups: u64,
    /// Version seen at the last open.
    opened: Option<u64>,
}

struct Table {
    by_key: HashMap<Key, u64>,
    nodes: HashMap<u64, Inode>,
    next: u64,
}

/// The file system of one mount.
pub struct Vfs<B: Backend> {
    backend: B,
    table: Mutex<Table>,
    files: Mutex<HashMap<u64, OpenFile<B::File>>>,
    dirs: Mutex<HashMap<u64, Arc<Vec<DirItem>>>>,
    /// Recent listings by folder.
    listings: Mutex<HashMap<Key, (Instant, Listing)>>,
    next_fh: AtomicU64,
    /// Changes made through this mount.
    changes: AtomicU64,
    /// Modification time shown for the root and device folders.
    mounted_ns: i64,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether `name` can be one path component.
fn valid_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\0'])
}

/// The name the owner gets for a new entry called `name` here: without the
/// Windows mapping, and from a Mac in the composed form the other systems
/// use (macOS likes to type `й` as two characters).
pub(crate) fn real_name(name: &str, rules: NameRules) -> Cow<'_, str> {
    if rules.windows {
        from_windows(name)
    } else if rules.unicode_insensitive {
        nfc(name)
    } else {
        Cow::Borrowed(name)
    }
}

impl<B: Backend> Vfs<B> {
    /// A file system over `backend`.
    pub fn new(backend: B) -> Arc<Self> {
        let mut nodes = HashMap::new();
        nodes.insert(
            ROOT,
            Inode {
                key: Key::Root,
                lookups: 1,
                opened: None,
            },
        );
        let mut by_key = HashMap::new();
        by_key.insert(Key::Root, ROOT);
        let mounted_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX));
        Arc::new(Self {
            backend,
            table: Mutex::new(Table {
                by_key,
                nodes,
                next: ROOT + 1,
            }),
            files: Mutex::default(),
            dirs: Mutex::default(),
            listings: Mutex::default(),
            next_fh: AtomicU64::new(1),
            changes: AtomicU64::new(0),
            mounted_ns,
        })
    }

    /// The data source.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Attributes of the root and the device folders.
    pub fn folder_attr(&self) -> Attr {
        Attr {
            kind: NodeKind::Dir,
            size: 0,
            mtime_ns: self.mounted_ns,
            mode: 0o555,
            file_id: 0,
            version: 0,
        }
    }

    /// What `ino` stands for.
    pub fn key(&self, ino: u64) -> VfsResult<Key> {
        lock(&self.table)
            .nodes
            .get(&ino)
            .map(|n| n.key.clone())
            .ok_or(VfsError::NotFound)
    }

    /// The inode of `key`, if the OS knows it.
    pub fn ino_of(&self, key: &Key) -> Option<u64> {
        lock(&self.table).by_key.get(key).copied()
    }

    /// Inodes currently known (the root included).
    pub fn inode_count(&self) -> usize {
        lock(&self.table).nodes.len()
    }

    /// The inode of `key`, with one more lookup reference (the OS will
    /// forget it later).
    pub fn remember(&self, key: Key) -> u64 {
        let mut t = lock(&self.table);
        if let Some(&ino) = t.by_key.get(&key) {
            if let Some(n) = t.nodes.get_mut(&ino) {
                n.lookups += 1;
            }
            return ino;
        }
        let ino = t.next;
        t.next += 1;
        t.by_key.insert(key.clone(), ino);
        t.nodes.insert(
            ino,
            Inode {
                key,
                lookups: 1,
                opened: None,
            },
        );
        ino
    }

    /// The OS dropped `n` references to `ino`.
    pub fn forget(&self, ino: u64, n: u64) {
        if ino == ROOT {
            return;
        }
        let mut t = lock(&self.table);
        let Some(node) = t.nodes.get_mut(&ino) else {
            return;
        };
        node.lookups = node.lookups.saturating_sub(n);
        if node.lookups == 0
            && let Some(node) = t.nodes.remove(&ino)
        {
            t.by_key.remove(&node.key);
        }
    }

    fn online(&self, device: &str) -> VfsResult<()> {
        if self.backend.online_devices().iter().any(|d| d == device) {
            Ok(())
        } else {
            Err(VfsError::NotFound)
        }
    }

    /// Attributes of `key`.
    pub async fn attr_of(&self, key: &Key) -> VfsResult<Attr> {
        match key {
            Key::Root => Ok(self.folder_attr()),
            Key::Device(d) => {
                self.online(d)?;
                Ok(self.folder_attr())
            }
            Key::Node { device, node } => {
                self.online(device)?;
                self.backend.getattr(device.clone(), node.clone()).await
            }
        }
    }

    /// Finds `name` in the folder `parent`; the result holds one lookup
    /// reference.
    pub async fn lookup(&self, parent: u64, name: &str) -> VfsResult<(u64, Attr)> {
        if !valid_name(name) {
            return Err(VfsError::NotFound);
        }
        let key = self.key(parent)?.child(name);
        let attr = self.attr_of(&key).await?;
        Ok((self.remember(key), attr))
    }

    /// Attributes of `ino`.
    pub async fn getattr(&self, ino: u64) -> VfsResult<Attr> {
        let key = self.key(ino)?;
        self.attr_of(&key).await
    }

    /// The entries of the folder `key`, with real names. The root is
    /// listed afresh every time; other folders are reused for
    /// [`LISTING_TTL`].
    pub async fn listing(&self, key: &Key) -> VfsResult<Arc<Vec<DirItem>>> {
        let fresh = |items: Vec<DirItem>| -> Vec<DirItem> {
            items.into_iter().filter(|i| valid_name(&i.name)).collect()
        };
        if *key == Key::Root {
            let mut names = self.backend.online_devices();
            names.sort();
            names.dedup();
            return Ok(Arc::new(fresh(
                names
                    .into_iter()
                    .map(|name| DirItem {
                        key: key.child(&name),
                        name,
                        attr: self.folder_attr(),
                    })
                    .collect(),
            )));
        }
        if let Some(d) = key.device() {
            self.online(d)?;
        }
        if let Some((at, items)) = lock(&self.listings).get(key)
            && at.elapsed() < LISTING_TTL
        {
            return Ok(Arc::clone(items));
        }
        let before = self.changes();
        let entries = match key {
            Key::Root => Vec::new(),
            Key::Device(d) => self.backend.shares(d.clone()).await?,
            Key::Node { device, node } => {
                self.backend.readdir(device.clone(), node.clone()).await?
            }
        };
        let items = Arc::new(fresh(
            entries
                .into_iter()
                .map(|e| DirItem {
                    key: key.child(&e.name),
                    name: e.name,
                    attr: e.attr,
                })
                .collect(),
        ));
        let mut cache = lock(&self.listings);
        if self.changes() != before {
            // Something changed while this was on its way: do not keep it.
            return Ok(items);
        }
        if cache.len() >= LISTINGS_MAX {
            let mut ages: Vec<Instant> = cache.values().map(|(at, _)| *at).collect();
            ages.sort();
            let cut = ages[ages.len() / 2];
            cache.retain(|_, (at, _)| *at > cut);
        }
        cache.insert(key.clone(), (Instant::now(), Arc::clone(&items)));
        Ok(items)
    }

    /// The entries of `key` with the names this mount shows (see
    /// [`crate::names`]), in the owner's order.
    pub async fn shown_listing(
        &self,
        key: &Key,
        rules: NameRules,
    ) -> VfsResult<Vec<(String, DirItem)>> {
        let items = self.listing(key).await?;
        let real: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
        Ok(shown_names(&real, rules)
            .into_iter()
            .zip(items.iter().cloned())
            .collect())
    }

    /// Finds `name` in the folder `parent` as a mount with `rules` shows
    /// it. Case is ignored where `rules` say so, and NFC forms are compared
    /// where they say so; an exact match always wins. The attributes may be
    /// up to [`LISTING_TTL`] old when the folder had to be listed.
    pub async fn find(&self, parent: &Key, name: &str, rules: NameRules) -> VfsResult<(Key, Attr)> {
        if !rules.windows && !rules.case_insensitive {
            if !valid_name(name) {
                return Err(VfsError::NotFound);
            }
            let key = parent.child(name);
            match self.attr_of(&key).await {
                Err(VfsError::NotFound) if rules.unicode_insensitive => {}
                r => return r.map(|a| (key, a)),
            }
            let want = nfc(name);
            let items = self.listing(parent).await?;
            let item = items
                .iter()
                .find(|i| nfc(&i.name) == want)
                .ok_or(VfsError::NotFound)?;
            return Ok((item.key.clone(), item.attr.clone()));
        }
        let shown = self.shown_listing(parent, rules).await?;
        let found = shown.iter().find(|(s, _)| s == name).or_else(|| {
            let f = if rules.unicode_insensitive {
                nfc(name)
            } else {
                Cow::Borrowed(name)
            };
            let f = if rules.case_insensitive {
                Cow::Owned(fold(&f))
            } else {
                f
            };
            shown.iter().find(|(s, _)| {
                let s = if rules.unicode_insensitive {
                    nfc(s)
                } else {
                    Cow::Borrowed(s.as_str())
                };
                if rules.case_insensitive {
                    fold(&s) == *f
                } else {
                    s == f
                }
            })
        });
        let Some((_, item)) = found else {
            return Err(VfsError::NotFound);
        };
        Ok((item.key.clone(), item.attr.clone()))
    }

    /// Finds the entry a mount shows at `path` (components below the root,
    /// as shown), with [`Self::find`] for each component.
    pub async fn resolve(&self, path: &[&str], rules: NameRules) -> VfsResult<(Key, Attr)> {
        let mut key = Key::Root;
        let mut attr = self.folder_attr();
        let mut listed = false;
        for comp in path {
            if attr.kind != NodeKind::Dir {
                return Err(VfsError::NotADirectory);
            }
            (key, attr) = self.find(&key, comp, rules).await?;
            listed = rules != NameRules::EXACT;
        }
        // The listing may be a second old; the entry itself is asked for
        // afresh (cheap under a lease).
        if listed && matches!(key, Key::Node { .. }) {
            attr = self.attr_of(&key).await?;
        }
        Ok((key, attr))
    }

    /// Lists the folder `ino` once; the listing is read with [`Self::dir`]
    /// until [`Self::releasedir`].
    pub async fn opendir(&self, ino: u64) -> VfsResult<u64> {
        let key = self.key(ino)?;
        let items = self.listing(&key).await?;
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        lock(&self.dirs).insert(fh, items);
        Ok(fh)
    }

    /// The listing taken by [`Self::opendir`].
    pub fn dir(&self, fh: u64) -> Option<Arc<Vec<DirItem>>> {
        lock(&self.dirs).get(&fh).cloned()
    }

    /// The listing is no longer needed.
    pub fn releasedir(&self, fh: u64) {
        lock(&self.dirs).remove(&fh);
    }

    /// Opens the file `ino` for reading.
    pub async fn open(&self, ino: u64) -> VfsResult<Opened> {
        let (fh, attr) = self.open_key(&self.key(ino)?).await?;
        let keep_cache = {
            let mut t = lock(&self.table);
            match t.nodes.get_mut(&ino) {
                Some(n) => n.opened.replace(attr.version) == Some(attr.version),
                None => false,
            }
        };
        Ok(Opened {
            fh,
            keep_cache,
            size: attr.size,
        })
    }

    /// Opens the file `key` for reading (mounts that address files by
    /// path); returns its handle and attributes.
    pub async fn open_key(&self, key: &Key) -> VfsResult<(u64, Attr)> {
        let Key::Node { device, node } = key else {
            return Err(VfsError::IsADirectory);
        };
        self.online(device)?;
        let (file, attr) = self.backend.open(device.clone(), node.clone()).await?;
        if attr.kind == NodeKind::Dir {
            self.backend.close(file).await;
            return Err(VfsError::IsADirectory);
        }
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        lock(&self.files).insert(
            fh,
            OpenFile {
                key: key.clone(),
                file: Some(file),
                changes: 0,
            },
        );
        Ok((fh, attr))
    }

    /// Reads `len` bytes at `offset` from an opened file.
    pub async fn read(&self, fh: u64, offset: u64, len: u32) -> VfsResult<Bytes> {
        let file = self.reading(fh).await?;
        self.backend.read(file, offset, len).await
    }

    /// The open file behind `fh`, opened again if it was changed.
    async fn reading(&self, fh: u64) -> VfsResult<Arc<B::File>> {
        let unknown = || VfsError::Io("unknown file handle".into());
        let (key, changes) = {
            let files = lock(&self.files);
            let f = files.get(&fh).ok_or_else(unknown)?;
            if let Some(file) = &f.file {
                return Ok(Arc::clone(file));
            }
            (f.key.clone(), f.changes)
        };
        let Key::Node { device, node } = key else {
            return Err(VfsError::IsADirectory);
        };
        let (file, _) = self.backend.open(device, node).await?;
        let extra = {
            let mut files = lock(&self.files);
            match files.get_mut(&fh) {
                Some(f) if f.changes == changes && f.file.is_none() => {
                    f.file = Some(Arc::clone(&file));
                    None
                }
                // Two reads raced: one copy is enough.
                Some(OpenFile {
                    file: Some(there), ..
                }) => Some(Arc::clone(there)),
                _ => return Ok(file),
            }
        };
        match extra {
            None => Ok(file),
            Some(there) => {
                self.backend.close(file).await;
                Ok(there)
            }
        }
    }

    /// Closes an opened file.
    pub async fn release(&self, fh: u64) {
        let file = lock(&self.files).remove(&fh).and_then(|f| f.file);
        if let Some(file) = file {
            self.backend.close(file).await;
        }
    }

    /// Counts the changes made through this mount. While it stays the same,
    /// what the mount said earlier still holds as far as it knows.
    pub fn changes(&self) -> u64 {
        self.changes.load(Ordering::Acquire)
    }

    /// The icon of the computer whose folder `key` is; `None`
    /// for anything else.
    pub fn icon(&self, key: &Key) -> Option<Icon> {
        match key {
            Key::Device(d) => Some(self.backend.icon(d)),
            Key::Root | Key::Node { .. } => None,
        }
    }

    /// Whether entries can be changed at `key`: something in a share of a
    /// device that allows it. For a folder: whether things can be made in it.
    pub fn writable(&self, key: &Key) -> bool {
        match key {
            Key::Node { device, .. } => self.backend.writable(device),
            Key::Root | Key::Device(_) => false,
        }
    }

    /// The place of a change, or why there can be none. `entry`: the change
    /// is to the name itself, which a share root does not have.
    fn place(&self, key: &Key, entry: bool) -> VfsResult<(String, NodePath)> {
        let Key::Node { device, node } = key else {
            return Err(VfsError::PermissionDenied);
        };
        if entry && node.path.is_empty() {
            return Err(VfsError::PermissionDenied);
        }
        self.online(device)?;
        if !self.backend.writable(device) {
            return Err(VfsError::ReadOnly);
        }
        Ok((device.clone(), node.clone()))
    }

    /// Where `name` in the folder `parent` is, or would be created: the
    /// entry the mount shows under that name, else a new one, with the name
    /// the owner should give it.
    pub async fn slot(
        &self,
        parent: &Key,
        name: &str,
        rules: NameRules,
    ) -> VfsResult<(Key, Option<Attr>)> {
        match self.find(parent, name, rules).await {
            Ok((key, attr)) => return Ok((key, Some(attr))),
            Err(VfsError::NotFound) => {}
            Err(e) => return Err(e),
        }
        let name = real_name(name, rules);
        if !valid_name(&name) {
            return Err(VfsError::PermissionDenied);
        }
        Ok((parent.child(&name), None))
    }

    /// Drops what is remembered about `key`, everything in it, and the
    /// listing it is in.
    async fn touched(&self, key: &Key) {
        self.changes.fetch_add(1, Ordering::AcqRel);
        let parent = key.parent();
        lock(&self.listings).retain(|k, _| *k != parent && !k.within(key));
        let mut old = Vec::new();
        for f in lock(&self.files).values_mut() {
            if f.key.within(key) {
                f.changes += 1;
                old.extend(f.file.take());
            }
        }
        for file in old {
            self.backend.close(file).await;
        }
    }

    /// `key` and everything in it is gone: its inodes answer "not found".
    pub(crate) fn vanish(&self, key: &Key) {
        let mut t = lock(&self.table);
        let gone: Vec<u64> = t
            .nodes
            .iter()
            .filter(|(_, n)| n.key.within(key))
            .map(|(ino, _)| *ino)
            .collect();
        for ino in gone {
            if let Some(n) = t.nodes.remove(&ino) {
                t.by_key.remove(&n.key);
            }
        }
    }

    /// Makes an empty file. One that is there is kept unless `exclusive`.
    pub async fn create(&self, key: &Key, exclusive: bool, mode: Option<u32>) -> VfsResult<Attr> {
        let (device, node) = self.place(key, true)?;
        let r = self.backend.create(device, node, exclusive, mode).await;
        self.touched(key).await;
        r
    }

    /// Writes all of `data` at `offset`.
    pub async fn write(&self, key: &Key, offset: u64, data: Bytes) -> VfsResult<Attr> {
        let (device, node) = self.place(key, false)?;
        let r = self.backend.write(device, node, offset, data).await;
        self.touched(key).await;
        r
    }

    /// Makes sure what was written to `key` is on the owner's disk.
    pub async fn fsync(&self, key: &Key) -> VfsResult<Attr> {
        let (device, node) = self.place(key, false)?;
        self.backend.fsync(device, node).await
    }

    /// Makes a folder.
    pub async fn mkdir(&self, key: &Key) -> VfsResult<Attr> {
        let (device, node) = self.place(key, true)?;
        let r = self.backend.mkdir(device, node).await;
        self.touched(key).await;
        r
    }

    /// Changes size, time or permission bits; with nothing to change, just
    /// the attributes.
    pub async fn change(&self, key: &Key, what: Change) -> VfsResult<Attr> {
        if what == Change::default() {
            return self.attr_of(key).await;
        }
        let (device, node) = self.place(key, false)?;
        let req = SetAttr {
            node,
            size: what.size,
            mtime_ns: what.mtime_ns,
            mode: what.mode,
        };
        let r = self.backend.setattr(device, req).await;
        self.touched(key).await;
        r
    }

    /// Renames or moves `from` to `to`; inodes and open files follow.
    pub async fn rename(&self, from: &Key, to: &Key, replace: bool) -> VfsResult<Attr> {
        let (device, a) = self.place(from, true)?;
        let (other, b) = self.place(to, true)?;
        if device != other {
            return Err(VfsError::CrossDevice);
        }
        let r = self.backend.rename(device, a, b, replace).await;
        self.touched(from).await;
        self.touched(to).await;
        if r.is_ok() && from != to {
            for f in lock(&self.files).values_mut() {
                if let Some(k) = f.key.moved(from, to) {
                    f.key = k;
                }
            }
            self.renumber(from, to);
        }
        r
    }

    /// The inodes of `from` and everything in it now stand for `to`.
    pub(crate) fn renumber(&self, from: &Key, to: &Key) {
        if from == to {
            return;
        }
        self.vanish(to);
        let mut t = lock(&self.table);
        let moved: Vec<(u64, Key)> = t
            .nodes
            .iter()
            .filter_map(|(ino, n)| n.key.moved(from, to).map(|k| (*ino, k)))
            .collect();
        for (ino, key) in moved {
            if let Some(n) = t.nodes.get_mut(&ino) {
                let old = std::mem::replace(&mut n.key, key.clone());
                t.by_key.remove(&old);
                t.by_key.insert(key, ino);
            }
        }
    }

    /// Moves `key` to the owner's Trash; with `empty_dir_only`, removes a
    /// folder that must be empty.
    pub async fn remove(&self, key: &Key, empty_dir_only: bool) -> VfsResult<()> {
        let (device, node) = self.place(key, true)?;
        let r = self.backend.trash(device, node, empty_dir_only).await;
        self.touched(key).await;
        if r.is_ok() {
            self.vanish(key);
        }
        r
    }

    /// Files open now.
    pub fn open_files(&self) -> usize {
        lock(&self.files).len()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]

    use std::collections::BTreeMap;

    use futures_util::{FutureExt as _, future::BoxFuture};
    use hopdir_proto::fs::DirEntry;

    use super::*;

    /// An in-memory backend: devices → share → path → content (`None` is a
    /// folder).
    /// (device, share, path) → content.
    type Files = BTreeMap<(String, String, String), Option<Vec<u8>>>;

    #[derive(Default)]
    pub(crate) struct Fake {
        pub online: Mutex<Vec<String>>,
        pub files: Mutex<Files>,
        /// Devices that only let others read.
        pub read_only: Mutex<Vec<String>>,
        /// What was deleted.
        pub trashed: Mutex<Vec<String>>,
    }

    pub(crate) struct FakeFile(Vec<u8>);

    fn attr(content: &Option<Vec<u8>>) -> Attr {
        Attr {
            kind: if content.is_some() {
                NodeKind::File
            } else {
                NodeKind::Dir
            },
            size: content.as_ref().map_or(0, |c| c.len() as u64),
            mtime_ns: 0,
            mode: 0o644,
            file_id: 0,
            version: content.as_ref().map_or(0, |c| c.len() as u64 + 1),
        }
    }

    impl Fake {
        pub(crate) fn add(&self, device: &str, share: &str, path: &str, content: Option<&[u8]>) {
            lock(&self.files).insert(
                (device.into(), share.into(), path.into()),
                content.map(<[u8]>::to_vec),
            );
        }
        fn get(&self, device: &str, node: &NodePath) -> VfsResult<Option<Vec<u8>>> {
            lock(&self.files)
                .get(&(device.into(), node.share.clone(), node.path.join("/")))
                .cloned()
                .ok_or(VfsError::NotFound)
        }
        fn at(device: &str, node: &NodePath) -> (String, String, String) {
            (device.into(), node.share.clone(), node.path.join("/"))
        }
        /// The content of a file.
        pub(crate) fn content(&self, device: &str, share: &str, path: &str) -> Option<Vec<u8>> {
            lock(&self.files)
                .get(&(device.into(), share.into(), path.into()))
                .cloned()
                .flatten()
        }
        /// Changes the file at `node`.
        fn edit(
            &self,
            device: &str,
            node: &NodePath,
            f: impl FnOnce(&mut Vec<u8>),
        ) -> VfsResult<Attr> {
            match lock(&self.files).get_mut(&Self::at(device, node)) {
                None => Err(VfsError::NotFound),
                Some(None) => Err(VfsError::IsADirectory),
                Some(c) => {
                    if let Some(bytes) = c {
                        f(bytes);
                    }
                    Ok(attr(c))
                }
            }
        }
        fn new_entry(
            &self,
            device: &str,
            node: &NodePath,
            exclusive: bool,
            content: Option<Vec<u8>>,
        ) -> VfsResult<Attr> {
            let mut up = node.clone();
            up.path.pop();
            self.get(device, &up)?;
            let mut files = lock(&self.files);
            let at = Self::at(device, node);
            if let Some(there) = files.get(&at) {
                return if exclusive {
                    Err(VfsError::AlreadyExists)
                } else {
                    Ok(attr(there))
                };
            }
            let a = attr(&content);
            files.insert(at, content);
            Ok(a)
        }
        /// The entries at and below `node`, and whether there are any below.
        fn subtree(&self, device: &str, node: &NodePath) -> Vec<(String, String, String)> {
            let (d, s, p) = Self::at(device, node);
            lock(&self.files)
                .keys()
                .filter(|(a, b, c)| {
                    *a == d && *b == s && (*c == p || c.starts_with(&format!("{p}/")))
                })
                .cloned()
                .collect()
        }
        fn move_tree(
            &self,
            device: &str,
            from: &NodePath,
            to: &NodePath,
            replace: bool,
        ) -> VfsResult<Attr> {
            let all = self.subtree(device, from);
            if all.is_empty() {
                return Err(VfsError::NotFound);
            }
            let there = self.subtree(device, to);
            if !there.is_empty() && !replace {
                return Err(VfsError::AlreadyExists);
            }
            if there.len() > 1 {
                return Err(VfsError::NotEmpty);
            }
            let (_, share, base) = Self::at(device, to);
            let cut = from.path.join("/").len();
            let mut files = lock(&self.files);
            for old in all {
                if let Some(c) = files.remove(&old) {
                    let new = format!("{base}{}", &old.2[cut..]);
                    files.insert((old.0, share.clone(), new), c);
                }
            }
            drop(files);
            self.get(device, to).map(|c| attr(&c))
        }
    }

    impl Backend for Arc<Fake> {
        type File = FakeFile;
        fn online_devices(&self) -> Vec<String> {
            lock(&self.online).clone()
        }
        fn shares(&self, device: String) -> BoxFuture<'static, VfsResult<Vec<DirEntry>>> {
            let out = lock(&self.files)
                .iter()
                .filter(|((d, _, p), _)| *d == device && p.is_empty())
                .map(|((_, s, _), c)| DirEntry {
                    name: s.clone(),
                    attr: attr(c),
                })
                .collect();
            async move { Ok(out) }.boxed()
        }
        fn getattr(&self, device: String, node: NodePath) -> BoxFuture<'static, VfsResult<Attr>> {
            let r = self.get(&device, &node).map(|c| attr(&c));
            async move { r }.boxed()
        }
        fn readdir(
            &self,
            device: String,
            node: NodePath,
        ) -> BoxFuture<'static, VfsResult<Vec<DirEntry>>> {
            let prefix = node.path.join("/");
            let out = lock(&self.files)
                .iter()
                .filter_map(|((d, s, p), c)| {
                    let rest = if prefix.is_empty() {
                        p.as_str()
                    } else {
                        p.strip_prefix(&prefix)?.strip_prefix('/')?
                    };
                    (*d == device && *s == node.share && !rest.is_empty() && !rest.contains('/'))
                        .then(|| DirEntry {
                            name: rest.to_owned(),
                            attr: attr(c),
                        })
                })
                .collect();
            async move { Ok(out) }.boxed()
        }
        fn open(
            &self,
            device: String,
            node: NodePath,
        ) -> BoxFuture<'static, VfsResult<(Arc<FakeFile>, Attr)>> {
            let r = self
                .get(&device, &node)
                .map(|c| (Arc::new(FakeFile(c.clone().unwrap_or_default())), attr(&c)));
            async move { r }.boxed()
        }
        fn read(
            &self,
            file: Arc<FakeFile>,
            offset: u64,
            len: u32,
        ) -> BoxFuture<'static, VfsResult<Bytes>> {
            let from = (offset as usize).min(file.0.len());
            let to = (from + len as usize).min(file.0.len());
            let out = Bytes::copy_from_slice(&file.0[from..to]);
            async move { Ok(out) }.boxed()
        }
        fn close(&self, _file: Arc<FakeFile>) -> BoxFuture<'static, ()> {
            async {}.boxed()
        }
        fn icon(&self, _device: &str) -> crate::Icon {
            crate::Icon::Penguin
        }
        fn writable(&self, device: &str) -> bool {
            !lock(&self.read_only).iter().any(|d| d == device)
        }
        fn create(
            &self,
            device: String,
            node: NodePath,
            exclusive: bool,
            _mode: Option<u32>,
        ) -> BoxFuture<'static, VfsResult<Attr>> {
            let r = self.new_entry(&device, &node, exclusive, Some(Vec::new()));
            async move { r }.boxed()
        }
        fn write(
            &self,
            device: String,
            node: NodePath,
            offset: u64,
            data: Bytes,
        ) -> BoxFuture<'static, VfsResult<Attr>> {
            let r = self.edit(&device, &node, |c| {
                let at = offset as usize;
                if c.len() < at + data.len() {
                    c.resize(at + data.len(), 0);
                }
                c[at..at + data.len()].copy_from_slice(&data);
            });
            async move { r }.boxed()
        }
        fn fsync(&self, device: String, node: NodePath) -> BoxFuture<'static, VfsResult<Attr>> {
            self.getattr(device, node)
        }
        fn mkdir(&self, device: String, node: NodePath) -> BoxFuture<'static, VfsResult<Attr>> {
            let r = self.new_entry(&device, &node, true, None);
            async move { r }.boxed()
        }
        fn setattr(&self, device: String, req: SetAttr) -> BoxFuture<'static, VfsResult<Attr>> {
            let r = match req.size {
                Some(size) => self.edit(&device, &req.node, |c| c.resize(size as usize, 0)),
                None => self.get(&device, &req.node).map(|c| attr(&c)),
            };
            async move { r }.boxed()
        }
        fn rename(
            &self,
            device: String,
            from: NodePath,
            to: NodePath,
            replace: bool,
        ) -> BoxFuture<'static, VfsResult<Attr>> {
            let r = self.move_tree(&device, &from, &to, replace);
            async move { r }.boxed()
        }
        fn trash(
            &self,
            device: String,
            node: NodePath,
            empty_dir_only: bool,
        ) -> BoxFuture<'static, VfsResult<()>> {
            let all = self.subtree(&device, &node);
            let r = if all.is_empty() {
                Err(VfsError::NotFound)
            } else if empty_dir_only && all.len() > 1 {
                Err(VfsError::NotEmpty)
            } else {
                let mut files = lock(&self.files);
                for k in &all {
                    files.remove(k);
                }
                lock(&self.trashed).push(node.path.join("/"));
                Ok(())
            };
            async move { r }.boxed()
        }
    }

    pub(crate) fn sample() -> Arc<Fake> {
        let fake = Arc::new(Fake::default());
        *lock(&fake.online) = vec!["laptop".into(), "nas".into()];
        fake.add("laptop", "Docs", "", None);
        fake.add("laptop", "Docs", "a.txt", Some(b"hello"));
        fake.add("laptop", "Docs", "sub", None);
        fake.add("laptop", "Docs", "sub/b.txt", Some(b"world!"));
        fake.add("nas", "Media", "", None);
        fake
    }

    fn names(items: &[DirItem]) -> Vec<&str> {
        items.iter().map(|i| i.name.as_str()).collect()
    }

    #[tokio::test]
    async fn browse_read_and_forget() {
        let fake = sample();
        let vfs = Vfs::new(Arc::clone(&fake));
        let fh = vfs.opendir(ROOT).await.unwrap();
        assert_eq!(names(&vfs.dir(fh).unwrap()), ["laptop", "nas"]);
        vfs.releasedir(fh);

        let (laptop, a) = vfs.lookup(ROOT, "laptop").await.unwrap();
        assert_eq!(a.kind, NodeKind::Dir);
        let fh = vfs.opendir(laptop).await.unwrap();
        assert_eq!(names(&vfs.dir(fh).unwrap()), ["Docs"]);
        let (docs, _) = vfs.lookup(laptop, "Docs").await.unwrap();
        let fh = vfs.opendir(docs).await.unwrap();
        assert_eq!(names(&vfs.dir(fh).unwrap()), ["a.txt", "sub"]);
        let (sub, _) = vfs.lookup(docs, "sub").await.unwrap();
        let (b, attr) = vfs.lookup(sub, "b.txt").await.unwrap();
        assert_eq!(attr.size, 6);
        assert_eq!(vfs.key(b).unwrap().parent(), vfs.key(sub).unwrap());

        // The same name gives the same inode; forgetting both references
        // drops it.
        assert_eq!(vfs.lookup(sub, "b.txt").await.unwrap().0, b);
        let opened = vfs.open(b).await.unwrap();
        assert!(!opened.keep_cache, "first open");
        assert_eq!(&vfs.read(opened.fh, 2, 100).await.unwrap()[..], b"rld!");
        vfs.release(opened.fh).await;
        let again = vfs.open(b).await.unwrap();
        assert!(again.keep_cache, "unchanged since the last open");
        vfs.release(again.fh).await;
        fake.add("laptop", "Docs", "sub/b.txt", Some(b"changed!"));
        let changed = vfs.open(b).await.unwrap();
        assert!(!changed.keep_cache, "changed on the owner");
        assert_eq!(changed.size, 8);
        vfs.release(changed.fh).await;
        assert_eq!(vfs.open_files(), 0);

        let before = vfs.inode_count();
        vfs.forget(b, 1);
        assert!(vfs.key(b).is_ok());
        vfs.forget(b, 1);
        assert_eq!(vfs.key(b), Err(VfsError::NotFound));
        assert_eq!(vfs.inode_count(), before - 1);
        vfs.forget(ROOT, 100);
        assert!(vfs.key(ROOT).is_ok(), "the root is never forgotten");

        // Bad names and folders.
        for bad in ["", ".", "..", "a/b"] {
            assert_eq!(vfs.lookup(docs, bad).await, Err(VfsError::NotFound));
        }
        assert_eq!(vfs.open(sub).await, Err(VfsError::IsADirectory));
        assert_eq!(vfs.open(laptop).await, Err(VfsError::IsADirectory));
        assert_eq!(vfs.lookup(docs, "missing").await, Err(VfsError::NotFound));
    }

    #[tokio::test]
    async fn offline_devices_vanish() {
        let fake = sample();
        let vfs = Vfs::new(Arc::clone(&fake));
        let (laptop, _) = vfs.lookup(ROOT, "laptop").await.unwrap();
        let (docs, _) = vfs.lookup(laptop, "Docs").await.unwrap();
        let (a, _) = vfs.lookup(docs, "a.txt").await.unwrap();

        lock(&fake.online).retain(|d| d != "laptop");
        let fh = vfs.opendir(ROOT).await.unwrap();
        assert_eq!(names(&vfs.dir(fh).unwrap()), ["nas"]);
        assert_eq!(vfs.lookup(ROOT, "laptop").await, Err(VfsError::NotFound));
        assert_eq!(vfs.getattr(laptop).await, Err(VfsError::NotFound));
        assert_eq!(vfs.getattr(a).await, Err(VfsError::NotFound));
        assert_eq!(vfs.opendir(docs).await, Err(VfsError::NotFound));
        assert_eq!(vfs.open(a).await, Err(VfsError::NotFound));

        lock(&fake.online).push("laptop".into());
        assert_eq!(vfs.getattr(a).await.unwrap().size, 5);
    }

    #[tokio::test]
    async fn paths_resolve_as_each_os_shows_them() {
        let fake = sample();
        fake.add("laptop", "Docs", "a:b.txt", Some(b"colon"));
        fake.add("laptop", "Docs", "Readme", Some(b"upper"));
        fake.add("laptop", "Docs", "readme", Some(b"lower"));
        let vfs = Vfs::new(Arc::clone(&fake));
        let win = NameRules::WINDOWS;

        let (key, attr) = vfs
            .resolve(&["laptop", "Docs", "sub", "b.txt"], win)
            .await
            .unwrap();
        assert_eq!(attr.size, 6);
        assert_eq!(
            key,
            Key::Node {
                device: "laptop".into(),
                node: NodePath {
                    share: "Docs".into(),
                    path: vec!["sub".into(), "b.txt".into()]
                }
            }
        );
        // Case is ignored on Windows, not on Linux.
        assert!(
            vfs.resolve(&["LAPTOP", "docs", "SUB", "B.TXT"], win)
                .await
                .is_ok()
        );
        assert_eq!(
            vfs.resolve(&["laptop", "docs"], NameRules::EXACT).await,
            Err(VfsError::NotFound)
        );
        // Mapped and disambiguated names lead to the right files.
        let shown: Vec<String> = vfs
            .shown_listing(&Key::Root.child("laptop").child("Docs"), win)
            .await
            .unwrap()
            .into_iter()
            .map(|(s, _)| s)
            .collect();
        assert_eq!(
            shown,
            ["Readme", "a.txt", "a\u{F03A}b.txt", "readme (2)", "sub"]
        );
        for (name, content) in [
            ("a\u{F03A}b.txt", &b"colon"[..]),
            ("Readme", b"upper"),
            ("readme (2)", b"lower"),
            ("README", b"upper"),
        ] {
            let (key, _) = vfs.resolve(&["laptop", "Docs", name], win).await.unwrap();
            let (fh, attr) = vfs.open_key(&key).await.unwrap();
            assert_eq!(attr.size, content.len() as u64);
            assert_eq!(&vfs.read(fh, 0, 100).await.unwrap()[..], content, "{name}");
            vfs.release(fh).await;
        }
        assert_eq!(
            vfs.resolve(&["laptop", "Docs", "a.txt", "x"], win).await,
            Err(VfsError::NotADirectory)
        );
        // macOS: exact names, but NFD finds NFC and the other way round.
        fake.add("laptop", "Docs", "caf\u{e9}.txt", Some(b"nfc"));
        fake.add("laptop", "Docs", "nai\u{308}ve.txt", Some(b"nfd"));
        // A new mount, so the folder is not served from the listing cache.
        let vfs = Vfs::new(Arc::clone(&fake));
        let docs = Key::Root.child("laptop").child("Docs");
        let mac = NameRules::MACOS;
        for (asked, real) in [
            ("cafe\u{301}.txt", "caf\u{e9}.txt"),
            ("caf\u{e9}.txt", "caf\u{e9}.txt"),
            ("na\u{ef}ve.txt", "nai\u{308}ve.txt"),
        ] {
            let (key, _) = vfs.find(&docs, asked, mac).await.unwrap();
            assert_eq!(key, docs.child(real), "{asked:?}");
        }
        assert_eq!(
            vfs.find(&docs, "README", mac).await,
            Err(VfsError::NotFound)
        );
        lock(&fake.online).clear();
        assert_eq!(
            vfs.resolve(&["laptop", "Docs"], win).await,
            Err(VfsError::NotFound),
            "offline devices are gone even with a listing cached"
        );
    }

    #[tokio::test]
    async fn changes_show_at_once_and_handles_follow() {
        let fake = sample();
        let vfs = Vfs::new(Arc::clone(&fake));
        let docs = Key::Root.child("laptop").child("Docs");
        let mac = NameRules::MACOS;
        let names_in = async |k: &Key| -> Vec<String> {
            let l = vfs.listing(k).await.unwrap();
            l.iter().map(|i| i.name.clone()).collect()
        };
        assert_eq!(names_in(&docs).await, ["a.txt", "sub"]);

        // A new file, with the name composed, is listed at once.
        let (new, there) = vfs.slot(&docs, "\u{438}\u{306}.txt", mac).await.unwrap();
        assert_eq!((&new, there), (&docs.child("\u{439}.txt"), None));
        vfs.create(&new, true, None).await.unwrap();
        assert_eq!(names_in(&docs).await, ["a.txt", "sub", "\u{439}.txt"]);
        assert_eq!(
            vfs.create(&new, true, None).await,
            Err(VfsError::AlreadyExists)
        );
        let ino = vfs.remember(new.clone());

        // A reader sees what is written after it opened.
        let (fh, _) = vfs.open_key(&new).await.unwrap();
        assert!(vfs.read(fh, 0, 10).await.unwrap().is_empty());
        vfs.write(&new, 0, Bytes::from_static(b"one two"))
            .await
            .unwrap();
        assert_eq!(&vfs.read(fh, 4, 10).await.unwrap()[..], b"two");

        // The handle and the inode follow a rename of the folder around.
        let sub = docs.child("sub");
        vfs.rename(&new, &sub.child("n.txt"), false).await.unwrap();
        vfs.rename(&sub, &docs.child("moved"), false).await.unwrap();
        let now = docs.child("moved").child("n.txt");
        assert_eq!(vfs.key(ino).unwrap(), now);
        assert_eq!(vfs.ino_of(&now), Some(ino));
        let cut = Change {
            size: Some(3),
            ..Change::default()
        };
        assert_eq!(vfs.change(&now, cut).await.unwrap().size, 3);
        assert_eq!(&vfs.read(fh, 0, 10).await.unwrap()[..], b"one");
        vfs.release(fh).await;
        assert_eq!(names_in(&docs).await, ["a.txt", "moved"]);

        // Replacing a file: the old one's inode is gone, the new one stays.
        let a = docs.child("a.txt");
        let old = vfs.remember(a.clone());
        assert_eq!(
            vfs.rename(&now, &a, false).await,
            Err(VfsError::AlreadyExists)
        );
        vfs.rename(&now, &a, true).await.unwrap();
        assert_eq!(vfs.key(old), Err(VfsError::NotFound));
        assert_eq!(vfs.key(ino).unwrap(), a);

        // Deleting.
        let moved = docs.child("moved");
        assert_eq!(vfs.remove(&moved, true).await, Err(VfsError::NotEmpty));
        vfs.remove(&a, false).await.unwrap();
        assert_eq!(vfs.key(ino), Err(VfsError::NotFound));
        assert_eq!(names_in(&docs).await, ["moved"]);
        assert_eq!(*lock(&fake.trashed), ["a.txt"]);
    }

    #[tokio::test]
    async fn some_places_cannot_be_changed() {
        let fake = sample();
        let vfs = Vfs::new(Arc::clone(&fake));
        let laptop = Key::Root.child("laptop");
        let docs = laptop.child("Docs");
        let no = Err(VfsError::PermissionDenied);
        assert_eq!(vfs.mkdir(&Key::Root.child("x")).await, no);
        assert_eq!(vfs.mkdir(&laptop.child("x")).await, no);
        assert_eq!(vfs.rename(&docs, &laptop.child("y"), false).await, no);
        assert_eq!(
            vfs.remove(&docs, false).await,
            Err(VfsError::PermissionDenied)
        );
        assert!(!vfs.writable(&Key::Root) && !vfs.writable(&laptop));
        assert!(vfs.writable(&docs));
        // To another computer: the OS copies.
        let there = Key::Root.child("nas").child("Media").child("a.txt");
        assert_eq!(
            vfs.rename(&docs.child("a.txt"), &there, false).await,
            Err(VfsError::CrossDevice)
        );

        // A computer that only lets this device read.
        lock(&fake.read_only).push("laptop".into());
        let ro = Err(VfsError::ReadOnly);
        let a = docs.child("a.txt");
        assert!(!vfs.writable(&docs));
        assert_eq!(vfs.create(&docs.child("n"), false, None).await, ro);
        assert_eq!(vfs.write(&a, 0, Bytes::from_static(b"x")).await, ro);
        assert_eq!(vfs.rename(&a, &docs.child("b"), true).await, ro);
        assert_eq!(vfs.remove(&a, false).await, Err(VfsError::ReadOnly));
        assert_eq!(
            fake.content("laptop", "Docs", "a.txt").unwrap(),
            b"hello",
            "untouched"
        );

        let file = Attr {
            kind: NodeKind::File,
            mode: 0o100_750,
            ..vfs.folder_attr()
        };
        assert_eq!(
            (mode_of(&file, false), mode_of(&file, true)),
            (0o554, 0o754)
        );
        let dir = vfs.folder_attr();
        assert_eq!((mode_of(&dir, false), mode_of(&dir, true)), (0o555, 0o755));
    }
}
