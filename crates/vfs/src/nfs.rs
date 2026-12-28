//! The macOS mount: an NFSv3 server inside the daemon, on 127.0.0.1 only,
//! mounted with the built-in `mount_nfs` (README §9, ADR 0031).
//!
//! The server is plain TCP and runs on every OS, so it is tested everywhere
//! with an NFS client library; only the `mount_nfs` step is macOS-only
//! ([`macos`]).
//!
//! - **Handles** are inode numbers of the shared [`Vfs`] table. NFS has no
//!   "forget", so the table keeps every entry the client has seen until the
//!   server stops.
//! - **Who may connect.** The export path and the handle generation are
//!   random per start, and calls must carry `AUTH_UNIX` with the user's own
//!   uid (or root's), so other users on the Mac cannot read through the
//!   mount.
//! - **Names** are served as they are on a case-sensitive volume; a lookup
//!   with another Unicode normalization of a name finds it
//!   ([`NameRules::MACOS`]).
//! - **Changes** (ADR 0075) go through [`Vfs`]; where the owner lets this
//!   device only read, they answer `NFS3ERR_ROFS`. Data is on the owner's
//!   disk after COMMIT, as NFS promises. Finder's `.DS_Store` files are
//!   refused: they are about this Mac's windows, not about the owner's
//!   folder. Its `._name` files mostly stay here too ([`Doubles`]).

use std::{
    borrow::Cow,
    collections::HashMap,
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use hopdir_proto::fs::{Attr, NodeKind};
use nfs3_server::{
    nfs3_types::{
        nfs3::{
            FSF3_CANSETTIME, FSF3_HOMOGENEOUS, FSINFO3resok, createverf3, fattr3, filename3,
            ftype3, nfspath3, nfsstat3, nfstime3, post_op_attr, sattr3, set_mtime, specdata3,
            stable_how,
        },
        rpc::auth_unix,
    },
    tcp::{Builder, NFSTcp as _},
    vfs::{
        DirEntryPlus, FileHandleU64, NextResult, NfsFileSystem, NfsReadFileSystem,
        ReadDirPlusIterator,
    },
};
use rand::RngExt as _;

use crate::{
    Backend, Change, DirItem, Key, NameRules, ROOT, Vfs, VfsError,
    doubles::{Doubles, Kept},
    icon, mode_of,
    tree::real_name,
};

/// Largest read the client may ask for; matches the cache's chunk size.
pub const READ_MAX: u32 = 1 << 20;

/// Largest write the client may send. Smaller than a read: several are on
/// their way at once, and each must arrive before the client's patience
/// ends, also over a slow upload line.
pub const WRITE_MAX: u32 = 256 << 10;

/// An opened file is closed on its device after this long without reads.
const IDLE_CLOSE: Duration = Duration::from_secs(30);

/// The `fsid` reported for every entry ("HOPD").
const FSID: u64 = 0x484F_5044;

/// The NFS status for a failed lookup or read.
pub fn status_of(e: &VfsError) -> nfsstat3 {
    match e {
        VfsError::NotFound => nfsstat3::NFS3ERR_NOENT,
        VfsError::NotADirectory => nfsstat3::NFS3ERR_NOTDIR,
        VfsError::IsADirectory => nfsstat3::NFS3ERR_ISDIR,
        VfsError::PermissionDenied => nfsstat3::NFS3ERR_ACCES,
        VfsError::ReadOnly => nfsstat3::NFS3ERR_ROFS,
        VfsError::AlreadyExists => nfsstat3::NFS3ERR_EXIST,
        VfsError::NotEmpty => nfsstat3::NFS3ERR_NOTEMPTY,
        VfsError::NoSpace => nfsstat3::NFS3ERR_NOSPC,
        VfsError::CrossDevice => nfsstat3::NFS3ERR_XDEV,
        VfsError::Io(_) => nfsstat3::NFS3ERR_IO,
    }
}

fn time(ns: i64) -> nfstime3 {
    let ns = ns.max(0);
    nfstime3 {
        seconds: u32::try_from(ns / 1_000_000_000).unwrap_or(u32::MAX),
        nseconds: u32::try_from(ns % 1_000_000_000).unwrap_or(0),
    }
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
}

/// NFS attributes of `attr`, owned by `uid`/`gid`.
pub fn fattr(ino: u64, attr: &Attr, uid: u32, gid: u32, writable: bool) -> fattr3 {
    let dir = attr.kind == NodeKind::Dir;
    let t = time(attr.mtime_ns);
    fattr3 {
        type_: if dir { ftype3::NF3DIR } else { ftype3::NF3REG },
        mode: mode_of(attr, writable),
        nlink: if dir { 2 } else { 1 },
        uid,
        gid,
        size: attr.size,
        used: attr.size,
        rdev: specdata3::default(),
        fsid: FSID,
        fileid: ino,
        atime: t,
        mtime: t,
        ctime: t,
    }
}

struct OpenFile {
    fh: u64,
    version: u64,
    size: u64,
    used: Instant,
}

/// The NFS file system over a [`Vfs`].
pub struct NfsFs<B: Backend> {
    vfs: Arc<Vfs<B>>,
    uid: u32,
    gid: u32,
    open: Mutex<HashMap<u64, OpenFile>>,
    /// Online devices at the last look, and when that set last changed:
    /// the root's modification time, so the client re-reads the root when
    /// a device comes or goes.
    presence: Mutex<(Vec<String>, i64)>,
    doubles: Doubles,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<B: Backend> NfsFs<B> {
    /// Serves `vfs`, showing everything as owned by `uid`/`gid`, who alone
    /// (with root) may use it.
    pub fn new(vfs: Arc<Vfs<B>>, uid: u32, gid: u32) -> Self {
        let mut online = vfs.backend().online_devices();
        online.sort();
        Self {
            vfs,
            uid,
            gid,
            open: Mutex::default(),
            presence: Mutex::new((online, now_ns())),
            doubles: Doubles::default(),
        }
    }

    /// The root's modification time: when the set of online devices last
    /// changed.
    fn root_mtime(&self) -> i64 {
        let mut online = self.vfs.backend().online_devices();
        online.sort();
        let mut p = lock(&self.presence);
        if p.0 != online {
            // Strictly later than before, so the client sees a change.
            p.1 = now_ns().max(p.1 + 1);
            p.0 = online;
        }
        p.1
    }

    fn attr(&self, ino: u64, attr: &Attr) -> fattr3 {
        let writable = self.vfs.key(ino).is_ok_and(|k| self.vfs.writable(&k));
        let mut a = fattr(ino, attr, self.uid, self.gid, writable);
        if ino == ROOT {
            let t = time(self.root_mtime());
            a.mtime = t;
            a.ctime = t;
        }
        a
    }

    /// The bytes of a hidden file: one of the root's, or of a computer's
    /// folder.
    fn hidden_file(&self, ino: u64) -> Option<Cow<'static, [u8]>> {
        let Some((folder, file)) = FolderFile::of(ino) else {
            return hidden_root_file(ino);
        };
        let icon = self.vfs.icon(&self.vfs.key(folder).ok()?)?;
        Some(match file {
            FolderFile::Info => Cow::Owned(root_finder_info()),
            FolderFile::Icon => Cow::Borrowed(&[]),
            FolderFile::IconFork => Cow::Borrowed(icon.finder_icon()),
        })
    }

    /// The number of the hidden file `name` of a computer's folder, if
    /// `name` in `dir` is one.
    async fn folder_file(&self, dir: u64, name: &str) -> Option<u64> {
        if dir == ROOT {
            let of = name.strip_prefix("._").filter(|n| !n.is_empty())?;
            let (key, _) = self.vfs.find(&Key::Root, of, NameRules::MACOS).await.ok()?;
            return Some(FolderFile::Info.ino(self.vfs.remember(key)));
        }
        let file = match name.strip_prefix("._") {
            None if name == icon::FINDER_ICON => FolderFile::Icon,
            Some(icon::FINDER_ICON) => FolderFile::IconFork,
            _ => return None,
        };
        matches!(self.vfs.key(dir), Ok(Key::Device(_))).then(|| file.ino(dir))
    }

    /// The attributes of a hidden file with `size` bytes.
    fn hidden_attr(&self, ino: u64, size: usize) -> fattr3 {
        let attr = Attr {
            kind: NodeKind::File,
            size: size as u64,
            mtime_ns: 0,
            mode: 0o444,
            file_id: ino,
            version: 0,
        };
        fattr(ino, &attr, self.uid, self.gid, false)
    }

    /// The `._` files behind the computers' icons that belong in the listing
    /// of `dir`. Once macOS has listed a folder it does not ask for a `._`
    /// name it did not see there, so these must be seen (ADR 0112).
    fn twins(&self, dir: &Key, ino: u64, items: &[DirItem]) -> Vec<(String, u64, fattr3)> {
        let of = |name: String, ino: u64| {
            let size = self.hidden_file(ino)?.len();
            Some((name, ino, self.hidden_attr(ino, size)))
        };
        match dir {
            Key::Root => items
                .iter()
                .filter_map(|i| {
                    let folder = self.vfs.remember(i.key.clone());
                    of(format!("._{}", i.name), FolderFile::Info.ino(folder))
                })
                .collect(),
            Key::Device(_) => of(
                format!("._{}", icon::FINDER_ICON),
                FolderFile::IconFork.ino(ino),
            )
            .into_iter()
            .collect(),
            Key::Node { .. } => Vec::new(),
        }
    }

    /// What `id` stands for.
    fn key(&self, id: &FileHandleU64) -> Result<Key, nfsstat3> {
        let ino = id.as_u64();
        if self.hidden_file(ino).is_some() {
            return Err(nfsstat3::NFS3ERR_ACCES);
        }
        self.vfs.key(ino).map_err(|_| nfsstat3::NFS3ERR_STALE)
    }

    /// Where `name` in the folder `dir` is or would be, and its attributes
    /// if it exists.
    async fn slot(
        &self,
        dir: &FileHandleU64,
        name: &filename3<'_>,
    ) -> Result<(Key, Option<Attr>), nfsstat3> {
        let name = std::str::from_utf8(name.0.as_ref()).map_err(|_| nfsstat3::NFS3ERR_INVAL)?;
        if name == ".DS_Store" {
            return Err(nfsstat3::NFS3ERR_ACCES);
        }
        let dir = self.key(dir)?;
        if let Some((key, attr)) = self.double(&dir, name) {
            return Ok((key, Some(attr)));
        }
        self.vfs
            .slot(&dir, name, NameRules::MACOS)
            .await
            .map_err(|e| status_of(&e))
    }

    /// The `._` twin `name` in `dir`, if it is kept here.
    fn double(&self, dir: &Key, name: &str) -> Option<(Key, Attr)> {
        if !Doubles::is_name(name) {
            return None;
        }
        let key = dir.child(&real_name(name, NameRules::MACOS));
        let attr = self.doubles.attr(&key)?;
        Some((key, attr))
    }

    /// Where `name` in `dir` is.
    async fn find(&self, dir: &FileHandleU64, name: &str) -> Result<(Key, Attr), nfsstat3> {
        let dir = self.key(dir)?;
        if let Some(found) = self.double(&dir, name) {
            return Ok(found);
        }
        self.vfs
            .find(&dir, name, NameRules::MACOS)
            .await
            .map_err(|e| status_of(&e))
    }

    /// Makes the file `key`: here for a `._` twin, else on its owner.
    async fn make(&self, key: &Key, exclusive: bool, mode: Option<u32>) -> Result<Attr, nfsstat3> {
        let twin = matches!(key, Key::Node { node, .. }
            if node.path.last().is_some_and(|n| Doubles::is_name(n)));
        if twin && self.vfs.writable(key) {
            return Ok(self.doubles.create(key.clone(), now_ns()));
        }
        self.vfs
            .create(key, exclusive, mode)
            .await
            .map_err(|e| status_of(&e))
    }

    /// Puts a twin that outgrew this computer's memory on the owner.
    async fn hand_over(&self, key: &Key, data: Vec<u8>) -> Result<(), nfsstat3> {
        self.vfs
            .create(key, false, None)
            .await
            .map_err(|e| status_of(&e))?;
        if !data.is_empty() {
            self.vfs
                .write(key, 0, data.into())
                .await
                .map_err(|e| status_of(&e))?;
        }
        Ok(())
    }

    /// The changes `a` asks for. Everything is shown as owned by this user,
    /// so only "to me" is a valid owner.
    fn changes(&self, a: &sattr3) -> Result<Change, nfsstat3> {
        use nfs3_server::nfs3_types::nfs3::Nfs3Option::Some as Set;
        if matches!(a.uid, Set(u) if u != self.uid) || matches!(a.gid, Set(g) if g != self.gid) {
            return Err(nfsstat3::NFS3ERR_PERM);
        }
        Ok(Change {
            size: match a.size {
                Set(s) => Some(s),
                _ => None,
            },
            mode: match a.mode {
                Set(m) => Some(m & 0o777),
                _ => None,
            },
            mtime_ns: match &a.mtime {
                set_mtime::DONT_CHANGE => None,
                set_mtime::SET_TO_SERVER_TIME => Some(now_ns()),
                set_mtime::SET_TO_CLIENT_TIME(t) => {
                    Some(i64::from(t.seconds) * 1_000_000_000 + i64::from(t.nseconds))
                }
            },
        })
    }

    /// Closes files the client stopped reading.
    pub async fn close_idle(&self, idle: Duration) {
        let stale: Vec<u64> = {
            let mut open = lock(&self.open);
            let gone: Vec<u64> = open
                .iter()
                .filter(|(_, f)| f.used.elapsed() >= idle)
                .map(|(ino, _)| *ino)
                .collect();
            gone.iter()
                .filter_map(|ino| open.remove(ino).map(|f| f.fh))
                .collect()
        };
        for fh in stale {
            self.vfs.release(fh).await;
        }
    }

    /// Files open on their devices now.
    pub fn open_files(&self) -> usize {
        lock(&self.open).len()
    }

    /// The handle to read `ino` with, opened again if the file changed.
    async fn opened(&self, ino: u64, key: &Key) -> Result<(u64, u64), nfsstat3> {
        let now = self.vfs.attr_of(key).await.map_err(|e| status_of(&e))?;
        if now.kind == NodeKind::Dir {
            return Err(nfsstat3::NFS3ERR_ISDIR);
        }
        let old = {
            let mut open = lock(&self.open);
            match open.get_mut(&ino) {
                Some(f) if f.version == now.version => {
                    f.used = Instant::now();
                    return Ok((f.fh, f.size));
                }
                _ => open.remove(&ino).map(|f| f.fh),
            }
        };
        if let Some(fh) = old {
            self.vfs.release(fh).await;
        }
        let (fh, attr) = self.vfs.open_key(key).await.map_err(|e| status_of(&e))?;
        let size = attr.size;
        let replaced = lock(&self.open).insert(
            ino,
            OpenFile {
                fh,
                version: attr.version,
                size,
                used: Instant::now(),
            },
        );
        if let Some(f) = replaced {
            // Two first reads raced; keep one handle.
            self.vfs.release(f.fh).await;
        }
        Ok((fh, size))
    }
}

/// The entries of one folder, turned into NFS entries as the client pages
/// through them.
struct Entries<B: Backend> {
    fs: Arc<Vfs<B>>,
    items: Arc<Vec<DirItem>>,
    /// Listed after `items`: see [`NfsFs::twins`].
    twins: Vec<(String, u64, fattr3)>,
    at: usize,
    uid: u32,
    gid: u32,
    writable: bool,
}

impl<B: Backend> ReadDirPlusIterator<FileHandleU64> for Entries<B> {
    async fn next(&mut self) -> NextResult<DirEntryPlus<FileHandleU64>> {
        let Some(item) = self.items.get(self.at) else {
            let Some((name, ino, attr)) = self.twins.get(self.at - self.items.len()) else {
                return NextResult::Eof;
            };
            self.at += 1;
            return NextResult::Ok(DirEntryPlus {
                fileid: *ino,
                name: filename3::from(name.as_bytes().to_vec()),
                cookie: self.at as u64,
                name_attributes: Some(attr.clone()),
                name_handle: Some(FileHandleU64::new(*ino)),
            });
        };
        self.at += 1;
        let ino = self.fs.remember(item.key.clone());
        NextResult::Ok(DirEntryPlus {
            fileid: ino,
            name: filename3::from(item.name.as_bytes().to_vec()),
            cookie: self.at as u64,
            name_attributes: Some(fattr(ino, &item.attr, self.uid, self.gid, self.writable)),
            name_handle: Some(FileHandleU64::new(ino)),
        })
    }
}

impl<B: Backend> NfsReadFileSystem for NfsFs<B> {
    type Handle = FileHandleU64;

    fn root_dir(&self) -> FileHandleU64 {
        FileHandleU64::new(ROOT)
    }

    fn authorize(&self, auth: Option<&auth_unix>) -> bool {
        auth.is_some_and(|a| a.uid == self.uid || a.uid == 0)
    }

    async fn lookup(
        &self,
        dirid: &FileHandleU64,
        filename: &filename3<'_>,
    ) -> Result<FileHandleU64, nfsstat3> {
        let name = std::str::from_utf8(filename.0.as_ref()).map_err(|_| nfsstat3::NFS3ERR_NOENT)?;
        if dirid.as_u64() == ROOT {
            match name {
                ICON_NAME => return Ok(FileHandleU64::new(ICON_INO)),
                ROOT_INFO_NAME => return Ok(FileHandleU64::new(ROOT_INFO_INO)),
                _ => {}
            }
        }
        if self.hidden_file(dirid.as_u64()).is_some() {
            return Err(nfsstat3::NFS3ERR_NOTDIR);
        }
        if let Some(ino) = self.folder_file(dirid.as_u64(), name).await {
            return Ok(FileHandleU64::new(ino));
        }
        let dir = self
            .vfs
            .key(dirid.as_u64())
            .map_err(|_| nfsstat3::NFS3ERR_STALE)?;
        let key = match name {
            "." => dir,
            ".." => dir.parent(),
            _ => self.find(dirid, name).await?.0,
        };
        Ok(FileHandleU64::new(self.vfs.remember(key)))
    }

    async fn getattr(&self, id: &FileHandleU64) -> Result<fattr3, nfsstat3> {
        let ino = id.as_u64();
        if let Some(bytes) = self.hidden_file(ino) {
            return Ok(self.hidden_attr(ino, bytes.len()));
        }
        if let Ok(key) = self.vfs.key(ino)
            && let Some(a) = self.doubles.attr(&key)
        {
            return Ok(self.attr(ino, &a));
        }
        match self.vfs.getattr(ino).await {
            Ok(a) => Ok(self.attr(ino, &a)),
            // The entry is gone (or its device is offline): the client must
            // drop what it knows.
            Err(VfsError::NotFound) => Err(nfsstat3::NFS3ERR_STALE),
            Err(e) => Err(status_of(&e)),
        }
    }

    async fn read(
        &self,
        id: &FileHandleU64,
        offset: u64,
        count: u32,
    ) -> Result<(Bytes, bool), nfsstat3> {
        let ino = id.as_u64();
        if let Some(bytes) = self.hidden_file(ino) {
            let start = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(bytes.len());
            let end = start.saturating_add(count as usize).min(bytes.len());
            return Ok((
                Bytes::copy_from_slice(&bytes[start..end]),
                end == bytes.len(),
            ));
        }
        let key = self.vfs.key(ino).map_err(|_| nfsstat3::NFS3ERR_STALE)?;
        if let Some((data, eof)) = self.doubles.read(&key, offset, count as usize) {
            return Ok((data.into(), eof));
        }
        let (fh, size) = self.opened(ino, &key).await?;
        if offset >= size {
            return Ok((Bytes::new(), true));
        }
        let data = self
            .vfs
            .read(fh, offset, count.min(READ_MAX))
            .await
            .map_err(|e| status_of(&e))?;
        let eof = offset + data.len() as u64 >= size;
        Ok((data, eof))
    }

    async fn readdirplus(
        &self,
        dirid: &FileHandleU64,
        cookie: u64,
    ) -> Result<impl ReadDirPlusIterator<FileHandleU64>, nfsstat3> {
        if self.hidden_file(dirid.as_u64()).is_some() {
            return Err(nfsstat3::NFS3ERR_NOTDIR);
        }
        let key = self
            .vfs
            .key(dirid.as_u64())
            .map_err(|_| nfsstat3::NFS3ERR_STALE)?;
        let items = self.vfs.listing(&key).await.map_err(|e| match e {
            VfsError::NotFound => nfsstat3::NFS3ERR_STALE,
            e => status_of(&e),
        })?;
        let at = usize::try_from(cookie).map_err(|_| nfsstat3::NFS3ERR_BAD_COOKIE)?;
        let twins = self.twins(&key, dirid.as_u64(), &items);
        if at > items.len() + twins.len() {
            return Err(nfsstat3::NFS3ERR_BAD_COOKIE);
        }
        Ok(Entries {
            writable: self.vfs.writable(&key),
            fs: Arc::clone(&self.vfs),
            items,
            twins,
            at,
            uid: self.uid,
            gid: self.gid,
        })
    }

    async fn readlink(&self, _id: &FileHandleU64) -> Result<nfspath3<'_>, nfsstat3> {
        // Hopdir shows no symbolic links (the owner resolves them).
        Err(nfsstat3::NFS3ERR_INVAL)
    }

    async fn fsinfo(&self, root_fileid: &FileHandleU64) -> Result<FSINFO3resok, nfsstat3> {
        Ok(FSINFO3resok {
            obj_attributes: self
                .getattr(root_fileid)
                .await
                .map_or(post_op_attr::None, post_op_attr::Some),
            rtmax: READ_MAX,
            rtpref: READ_MAX,
            rtmult: 4096,
            wtmax: WRITE_MAX,
            wtpref: WRITE_MAX,
            wtmult: 4096,
            dtpref: 64 << 10,
            maxfilesize: u64::MAX,
            time_delta: nfstime3 {
                seconds: 0,
                nseconds: 1,
            },
            properties: FSF3_HOMOGENEOUS | FSF3_CANSETTIME,
        })
    }
}

impl<B: Backend> NfsFileSystem for NfsFs<B> {
    async fn setattr(&self, id: &FileHandleU64, setattr: sattr3) -> Result<fattr3, nfsstat3> {
        let what = self.changes(&setattr)?;
        let key = self.key(id)?;
        match self.doubles.set(&key, what.size, what.mtime_ns) {
            Kept::Yes(a) => return Ok(self.attr(id.as_u64(), &a)),
            Kept::Outgrown(data) => self.hand_over(&key, data).await?,
            Kept::No => {}
        }
        let a = self
            .vfs
            .change(&key, what)
            .await
            .map_err(|e| status_of(&e))?;
        Ok(self.attr(id.as_u64(), &a))
    }

    async fn write(
        &self,
        id: &FileHandleU64,
        offset: u64,
        data: Bytes,
        stable: stable_how,
    ) -> Result<(fattr3, stable_how), nfsstat3> {
        let key = self.key(id)?;
        match self.doubles.write(&key, offset, &data, now_ns()) {
            Kept::Yes(a) => return Ok((self.attr(id.as_u64(), &a), stable_how::FILE_SYNC)),
            Kept::Outgrown(held) => self.hand_over(&key, held).await?,
            Kept::No => {}
        }
        let mut a = self
            .vfs
            .write(&key, offset, data)
            .await
            .map_err(|e| status_of(&e))?;
        let done = if matches!(stable, stable_how::UNSTABLE) {
            stable_how::UNSTABLE
        } else {
            a = self.vfs.fsync(&key).await.map_err(|e| status_of(&e))?;
            stable_how::FILE_SYNC
        };
        Ok((self.attr(id.as_u64(), &a), done))
    }

    async fn create(
        &self,
        dirid: &FileHandleU64,
        filename: &filename3<'_>,
        attr: sattr3,
    ) -> Result<(FileHandleU64, fattr3), nfsstat3> {
        let mut what = self.changes(&attr)?;
        let (key, there) = self.slot(dirid, filename).await?;
        let mut a = match there {
            Some(a) if a.kind == NodeKind::Dir => return Err(nfsstat3::NFS3ERR_EXIST),
            Some(a) => a,
            None => {
                let mode = what.mode.take();
                self.make(&key, false, mode).await?
            }
        };
        if what.size == Some(a.size) {
            what.size = None;
        }
        if what != Change::default()
            && let Kept::Yes(now) = self.doubles.set(&key, what.size, what.mtime_ns)
        {
            a = now;
        } else if what != Change::default() {
            a = self
                .vfs
                .change(&key, what)
                .await
                .map_err(|e| status_of(&e))?;
        }
        let ino = self.vfs.remember(key);
        Ok((FileHandleU64::new(ino), self.attr(ino, &a)))
    }

    async fn create_exclusive(
        &self,
        dirid: &FileHandleU64,
        filename: &filename3<'_>,
        _createverf: createverf3,
    ) -> Result<FileHandleU64, nfsstat3> {
        // The verifier would let a repeated call succeed; the server answers
        // repeated calls from memory already.
        let (key, there) = self.slot(dirid, filename).await?;
        if there.is_some() {
            return Err(nfsstat3::NFS3ERR_EXIST);
        }
        self.make(&key, true, None).await?;
        Ok(FileHandleU64::new(self.vfs.remember(key)))
    }

    async fn mkdir(
        &self,
        dirid: &FileHandleU64,
        dirname: &filename3<'_>,
        _attr: sattr3,
    ) -> Result<(FileHandleU64, fattr3), nfsstat3> {
        let (key, there) = self.slot(dirid, dirname).await?;
        if there.is_some() {
            return Err(nfsstat3::NFS3ERR_EXIST);
        }
        let a = self.vfs.mkdir(&key).await.map_err(|e| status_of(&e))?;
        let ino = self.vfs.remember(key);
        Ok((FileHandleU64::new(ino), self.attr(ino, &a)))
    }

    async fn remove(
        &self,
        dirid: &FileHandleU64,
        filename: &filename3<'_>,
    ) -> Result<(), nfsstat3> {
        let name = std::str::from_utf8(filename.0.as_ref()).map_err(|_| nfsstat3::NFS3ERR_NOENT)?;
        // REMOVE and RMDIR both arrive here: a folder goes only if empty.
        let (key, attr) = self.find(dirid, name).await?;
        if self.doubles.take(&key).is_some() {
            self.vfs.vanish(&key);
            return Ok(());
        }
        self.vfs
            .remove(&key, attr.kind == NodeKind::Dir)
            .await
            .map_err(|e| status_of(&e))?;
        self.doubles.forget(&key);
        Ok(())
    }

    async fn rename<'a>(
        &self,
        from_dirid: &FileHandleU64,
        from_filename: &filename3<'a>,
        to_dirid: &FileHandleU64,
        to_filename: &filename3<'a>,
    ) -> Result<(), nfsstat3> {
        let name =
            std::str::from_utf8(from_filename.0.as_ref()).map_err(|_| nfsstat3::NFS3ERR_NOENT)?;
        let (from, _) = self.find(from_dirid, name).await?;
        let (to, there) = self.slot(to_dirid, to_filename).await?;
        if self.doubles.attr(&from).is_some() {
            let twin = std::str::from_utf8(to_filename.0.as_ref()).is_ok_and(Doubles::is_name);
            if twin && (there.is_none() || self.doubles.attr(&to).is_some()) {
                self.doubles.renamed(&from, &to);
                self.vfs.renumber(&from, &to);
                return Ok(());
            }
            // It becomes an ordinary file, or replaces one on the owner.
            if let Some(data) = self.doubles.take(&from) {
                self.hand_over(&from, data).await?;
            }
        }
        self.vfs
            .rename(&from, &to, true)
            .await
            .map(drop)
            .map_err(|e| match e {
                // What NFS wants for a folder over a file and the like.
                VfsError::NotEmpty => nfsstat3::NFS3ERR_EXIST,
                e => status_of(&e),
            })?;
        self.doubles.renamed(&from, &to);
        Ok(())
    }

    async fn symlink<'a>(
        &self,
        _dirid: &FileHandleU64,
        _linkname: &filename3<'a>,
        _symlink: &nfspath3<'a>,
        _attr: &sattr3,
    ) -> Result<(FileHandleU64, fattr3), nfsstat3> {
        // A link made here would mean something else on the owner. (macOS
        // shows "not supported" as an input/output error.)
        Err(nfsstat3::NFS3ERR_PERM)
    }

    async fn commit(&self, id: &FileHandleU64, _offset: u64, _count: u32) -> Result<(), nfsstat3> {
        let key = self.key(id)?;
        if self.doubles.attr(&key).is_some() {
            return Ok(());
        }
        self.vfs
            .fsync(&key)
            .await
            .map(drop)
            .map_err(|e| status_of(&e))
    }
}

/// A running server. Dropping it stops it.
pub struct NfsServer {
    port: u16,
    export: String,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for NfsServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NfsServer")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

/// The volume name Finder shows: the export path's last component.
pub const VOLUME_NAME: &str = "Hopdir";

/// Starts serving `vfs` on a free port of 127.0.0.1, under a
/// random export path. Must run inside a Tokio runtime.
pub async fn serve<B: Backend>(vfs: Arc<Vfs<B>>, uid: u32, gid: u32) -> io::Result<NfsServer> {
    // Drawn before any await: the thread's generator must not cross one.
    let (secret, generation) = {
        let mut rng = rand::rng();
        (rng.random::<u128>(), rng.random::<u64>())
    };
    // Finder names the volume after the last component, so it shows
    // "Hopdir"; the random part before it keeps other users out.
    let export = format!("/hopdir-{secret:032x}/{VOLUME_NAME}");
    let fs = Arc::new(NfsFs::new(vfs, uid, gid));
    let listener = Builder::new()
        .filesystem(Shared(Arc::clone(&fs)))
        .export_name(&export)
        .generation_number(generation)
        .max_rpc_record_size(
            // A write and its header.
            std::num::NonZeroUsize::new(1 << 20).unwrap_or(std::num::NonZeroUsize::MIN),
        )
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await?;
    let port = listener.get_listen_port();
    let serving = tokio::spawn(async move {
        if let Err(e) = listener.handle_forever().await {
            tracing::warn!(error = %e, "NFS server stopped");
        }
    });
    let sweeper = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            fs.close_idle(IDLE_CLOSE).await;
        }
    });
    Ok(NfsServer {
        port,
        export,
        tasks: vec![serving, sweeper],
    })
}

impl NfsServer {
    /// The TCP port on 127.0.0.1 (NFS and MOUNT share it).
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The path to mount (`127.0.0.1:<export>`).
    pub fn export(&self) -> &str {
        &self.export
    }

    /// Stops serving.
    pub fn stop(self) {}
}

impl Drop for NfsServer {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// Lets the server own an `Arc`, so the sweeper can share the file system.
struct Shared<B: Backend>(Arc<NfsFs<B>>);

impl<B: Backend> NfsReadFileSystem for Shared<B> {
    type Handle = FileHandleU64;

    fn root_dir(&self) -> FileHandleU64 {
        self.0.root_dir()
    }

    fn authorize(&self, auth: Option<&auth_unix>) -> bool {
        self.0.authorize(auth)
    }

    async fn lookup(
        &self,
        dirid: &FileHandleU64,
        filename: &filename3<'_>,
    ) -> Result<FileHandleU64, nfsstat3> {
        self.0.lookup(dirid, filename).await
    }

    async fn getattr(&self, id: &FileHandleU64) -> Result<fattr3, nfsstat3> {
        self.0.getattr(id).await
    }

    async fn read(
        &self,
        id: &FileHandleU64,
        offset: u64,
        count: u32,
    ) -> Result<(Bytes, bool), nfsstat3> {
        self.0.read(id, offset, count).await
    }

    async fn readdirplus(
        &self,
        dirid: &FileHandleU64,
        cookie: u64,
    ) -> Result<impl ReadDirPlusIterator<FileHandleU64>, nfsstat3> {
        self.0.readdirplus(dirid, cookie).await
    }

    async fn readlink(&self, id: &FileHandleU64) -> Result<nfspath3<'_>, nfsstat3> {
        self.0.readlink(id).await
    }

    async fn fsinfo(&self, root_fileid: &FileHandleU64) -> Result<FSINFO3resok, nfsstat3> {
        self.0.fsinfo(root_fileid).await
    }
}

impl<B: Backend> NfsFileSystem for Shared<B> {
    async fn setattr(&self, id: &FileHandleU64, setattr: sattr3) -> Result<fattr3, nfsstat3> {
        self.0.setattr(id, setattr).await
    }

    async fn write(
        &self,
        id: &FileHandleU64,
        offset: u64,
        data: Bytes,
        stable: stable_how,
    ) -> Result<(fattr3, stable_how), nfsstat3> {
        self.0.write(id, offset, data, stable).await
    }

    async fn create(
        &self,
        dirid: &FileHandleU64,
        filename: &filename3<'_>,
        attr: sattr3,
    ) -> Result<(FileHandleU64, fattr3), nfsstat3> {
        self.0.create(dirid, filename, attr).await
    }

    async fn create_exclusive(
        &self,
        dirid: &FileHandleU64,
        filename: &filename3<'_>,
        createverf: createverf3,
    ) -> Result<FileHandleU64, nfsstat3> {
        self.0.create_exclusive(dirid, filename, createverf).await
    }

    async fn mkdir(
        &self,
        dirid: &FileHandleU64,
        dirname: &filename3<'_>,
        attr: sattr3,
    ) -> Result<(FileHandleU64, fattr3), nfsstat3> {
        self.0.mkdir(dirid, dirname, attr).await
    }

    async fn remove(
        &self,
        dirid: &FileHandleU64,
        filename: &filename3<'_>,
    ) -> Result<(), nfsstat3> {
        self.0.remove(dirid, filename).await
    }

    async fn rename<'a>(
        &self,
        from_dirid: &FileHandleU64,
        from_filename: &filename3<'a>,
        to_dirid: &FileHandleU64,
        to_filename: &filename3<'a>,
    ) -> Result<(), nfsstat3> {
        self.0
            .rename(from_dirid, from_filename, to_dirid, to_filename)
            .await
    }

    async fn symlink<'a>(
        &self,
        dirid: &FileHandleU64,
        linkname: &filename3<'a>,
        symlink: &nfspath3<'a>,
        attr: &sattr3,
    ) -> Result<(FileHandleU64, fattr3), nfsstat3> {
        self.0.symlink(dirid, linkname, symlink, attr).await
    }

    async fn commit(&self, id: &FileHandleU64, offset: u64, count: u32) -> Result<(), nfsstat3> {
        self.0.commit(id, offset, count).await
    }
}

/// The volume's icon, shown by Finder on the desktop and in windows.
pub const VOLUME_ICON: &[u8] = include_bytes!("../assets/volume.icns");

/// Two files only Finder asks for by name, at the root, never listed: the
/// volume icon, and the root folder's Finder info (`._.`, the AppleDouble
/// file macOS reads the extended attributes of a volume root from on NFS)
/// with its "has a custom icon" flag set. Numbers no other entry gets.
const ICON_INO: u64 = u64::MAX - 1;
const ROOT_INFO_INO: u64 = u64::MAX - 2;
const ICON_NAME: &str = ".VolumeIcon.icns";
const ROOT_INFO_NAME: &str = "._.";

/// The root folder's AppleDouble file (4096 bytes, as macOS writes it).
fn root_finder_info() -> Vec<u8> {
    icon::apple_double(icon::HAS_CUSTOM_ICON, &icon::empty_fork())
}

/// The bytes of one of the two hidden root files.
fn hidden_root_file(ino: u64) -> Option<Cow<'static, [u8]>> {
    match ino {
        ICON_INO => Some(Cow::Borrowed(VOLUME_ICON)),
        ROOT_INFO_INO => Some(Cow::Owned(root_finder_info())),
        _ => None,
    }
}

/// The files that give a computer's folder its icon in Finder (ADR 0112).
/// The two `._` ones are listed too: see [`NfsFs::twins`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FolderFile {
    /// `._name` next to the folder: its Finder info, with the "has a custom
    /// icon" flag.
    Info = 0,
    /// `Icon\r` in it: empty.
    Icon = 1,
    /// `._Icon\r` in it: the resource fork with the icon.
    IconFork = 2,
}

/// Marks the numbers of [`FolderFile`]s; the folder's own is in the bits
/// between.
const FOLDER_FILE: u64 = 1 << 62;

impl FolderFile {
    fn ino(self, folder: u64) -> u64 {
        FOLDER_FILE | (folder << 2) | self as u64
    }

    /// The folder and the file `ino` stands for.
    fn of(ino: u64) -> Option<(u64, Self)> {
        if ino >> 62 != 1 {
            return None;
        }
        let file = match ino & 3 {
            0 => Self::Info,
            1 => Self::Icon,
            2 => Self::IconFork,
            _ => return None,
        };
        Some(((ino & !FOLDER_FILE) >> 2, file))
    }
}

/// The `mount_nfs` options: file locks kept on this Mac (editors and Office
/// want them, and the server has none), 1 MiB reads, a 1 s attribute cache
/// like the other mounts, and `soft`, so a daemon that died makes calls fail
/// instead of hanging Finder. `timeo` (30 s) leaves room for what is being
/// written to pass a slow upload line. It stays browsable, so
/// Finder shows the `Hopdir` volume on the desktop (ADR 0043).
pub fn mount_options(port: u16) -> String {
    format!(
        "locallocks,vers=3,tcp,port={port},mountport={port},rsize={READ_MAX},wsize={WRITE_MAX},readahead=16,actimeo=1,soft,timeo=300,retrans=2"
    )
}

/// Running `mount_nfs` and `umount` (macOS only).
#[cfg(target_os = "macos")]
pub mod macos {
    use std::{path::Path, process::Command};

    fn run(cmd: &str, args: &[&std::ffi::OsStr]) -> Result<(), String> {
        let out = Command::new(cmd)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("{cmd}: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "{cmd} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }

    /// Mounts `127.0.0.1:<export>` on `path` with [`super::mount_options`].
    pub fn mount(port: u16, export: &str, path: &Path) -> Result<(), String> {
        let opts = super::mount_options(port);
        let source = format!("127.0.0.1:{export}");
        run(
            "/sbin/mount_nfs",
            &[
                "-o".as_ref(),
                opts.as_ref(),
                source.as_ref(),
                path.as_os_str(),
            ],
        )
    }

    /// Unmounts `path`; forced if it is busy.
    pub fn unmount(path: &Path) -> Result<(), String> {
        run("/sbin/umount", &[path.as_os_str()])
            .or_else(|_| run("/sbin/umount", &["-f".as_ref(), path.as_os_str()]))
    }

    /// Removes a Hopdir mount left on `path` by a daemon that died. Best
    /// effort.
    pub fn clear_stale(path: &Path) {
        let Ok(out) = Command::new("/sbin/mount").output() else {
            return;
        };
        let listed = String::from_utf8_lossy(&out.stdout);
        let target = format!(" on {} (nfs", path.display());
        let ours = listed
            .lines()
            .any(|l| l.starts_with("127.0.0.1:/hopdir-") && l.contains(&target));
        if ours && run("/sbin/umount", &["-f".as_ref(), path.as_os_str()]).is_ok() {
            tracing::info!(path = %path.display(), "cleared a stale mount");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_are_owned_by_the_user() {
        let file = Attr {
            kind: NodeKind::File,
            size: 10,
            mtime_ns: 1_500_000_000_250_000_000,
            mode: 0o755,
            file_id: 9,
            version: 1,
        };
        assert_eq!(fattr(7, &file, 501, 20, true).mode, 0o755);
        let a = fattr(7, &file, 501, 20, false);
        assert_eq!(a.mode, 0o555);
        assert_eq!((a.uid, a.gid, a.fileid, a.size), (501, 20, 7, 10));
        assert_eq!(
            (a.mtime.seconds, a.mtime.nseconds),
            (1_500_000_000, 250_000_000)
        );
        let dir = fattr(
            3,
            &Attr {
                kind: NodeKind::Dir,
                mode: 0o777,
                ..file
            },
            501,
            20,
            false,
        );
        assert_eq!((dir.mode, dir.nlink), (0o555, 2));
        assert!(matches!(dir.type_, ftype3::NF3DIR));
        assert_eq!(time(-5).seconds, 0);
        assert!(matches!(
            status_of(&VfsError::ReadOnly),
            nfsstat3::NFS3ERR_ROFS
        ));
        // The root's AppleDouble file: the layout macOS writes itself.
        let info = root_finder_info();
        assert_eq!(info.len(), 4096);
        assert_eq!(&info[..4], &[0, 5, 0x16, 7]);
        assert_eq!(info[0x32 + 8], 0x04, "kHasCustomIcon");
        assert_eq!(
            &info[0xef2..0xf1d],
            b"This resource fork intentionally left blank"
        );
        assert_eq!(&info[0x54..0x58], b"ATTR");
        assert_eq!(
            &info[0xfe2..0xff0],
            &info[0xee2..0xef0],
            "resource map header"
        );
        assert!(VOLUME_ICON.starts_with(b"icns"));
        let opts = mount_options(4000);
        for o in [
            "locallocks",
            "vers=3",
            "port=4000",
            "mountport=4000",
            "soft",
        ] {
            assert!(opts.split(',').any(|x| x == o), "{o} in {opts}");
        }
        assert!(!opts.contains("rdonly"));
    }

    mod over_the_wire {
        #![allow(clippy::unwrap_used)]

        use nfs3_client::{
            Nfs3Connection, Nfs3ConnectionBuilder,
            nfs3_types::{
                nfs3::{
                    self, COMMIT3args, CREATE3args, GETATTR3args, LOOKUP3args, Nfs3Result,
                    READ3args, READDIRPLUS3args, REMOVE3args, RENAME3args, RMDIR3args,
                    SETATTR3args, WRITE3args, createhow3, diropargs3, nfs_fh3, sattr3,
                },
                rpc::{auth_unix, opaque_auth},
                xdr_codec::Opaque,
            },
            tokio::{TokioConnector, TokioIo},
        };
        use tokio::net::TcpStream;

        use super::super::*;
        use crate::tree::tests::sample;

        const UID: u32 = 501;

        async fn connect(
            server: &NfsServer,
            uid: u32,
            export: &str,
        ) -> Result<Nfs3Connection<TokioIo<TcpStream>>, nfs3_client::ConnectError> {
            let auth = auth_unix::new(1, b"test", uid, 20, vec![]).unwrap();
            Nfs3ConnectionBuilder::new(TokioConnector, "127.0.0.1", export)
                .mount_port(server.port())
                .nfs3_port(server.port())
                .connect_from_privileged_port(false)
                .credential(opaque_auth::auth_unix(&auth).unwrap())
                .mount()
                .await
        }

        fn name(s: &str) -> nfs3::filename3<'static> {
            nfs3::filename3(Opaque::owned(s.as_bytes().to_vec()))
        }

        async fn lookup(
            c: &mut Nfs3Connection<TokioIo<TcpStream>>,
            dir: &nfs_fh3,
            n: &str,
        ) -> Result<nfs_fh3, nfs3::nfsstat3> {
            match c
                .lookup(&LOOKUP3args {
                    what: diropargs3 {
                        dir: dir.clone(),
                        name: name(n),
                    },
                })
                .await
                .unwrap()
            {
                Nfs3Result::Ok(ok) => Ok(ok.object),
                Nfs3Result::Err((e, _)) => Err(e),
            }
        }

        async fn list(c: &mut Nfs3Connection<TokioIo<TcpStream>>, dir: &nfs_fh3) -> Vec<String> {
            let mut out = Vec::new();
            let mut cookie = 0;
            let mut cookieverf = nfs3::cookieverf3::default();
            loop {
                let page = c
                    .readdirplus(&READDIRPLUS3args {
                        dir: dir.clone(),
                        cookie,
                        cookieverf,
                        dircount: 512,
                        maxcount: 4096,
                    })
                    .await
                    .unwrap()
                    .unwrap();
                for e in &page.reply.entries.0 {
                    out.push(String::from_utf8(e.name.0.to_vec()).unwrap());
                    cookie = e.cookie;
                }
                cookieverf = page.cookieverf;
                if page.reply.eof {
                    return out;
                }
            }
        }

        async fn read_all(c: &mut Nfs3Connection<TokioIo<TcpStream>>, fh: &nfs_fh3) -> Vec<u8> {
            let mut out = Vec::new();
            loop {
                let r = c
                    .read(&READ3args {
                        file: fh.clone(),
                        offset: out.len() as u64,
                        count: 3,
                    })
                    .await
                    .unwrap()
                    .unwrap();
                out.extend_from_slice(&r.data);
                if r.eof {
                    return out;
                }
            }
        }

        #[tokio::test]
        async fn browse_read_and_change_over_nfs() {
            let fake = sample();
            fake.add("laptop", "Docs", "caf\u{e9}.txt", Some(b"nfc name"));
            for i in 0..300 {
                fake.add("laptop", "Docs", &format!("many/f{i:03}"), Some(b"x"));
            }
            fake.add("laptop", "Docs", "many", None);
            let vfs = Vfs::new(Arc::clone(&fake));
            let server = serve(Arc::clone(&vfs), UID, 20).await.unwrap();
            assert!(server.export().starts_with("/hopdir-"));
            assert!(server.export().ends_with("/Hopdir"));

            // Only the right export, and only the user (or root). The
            // random part alone, or the name alone, is not enough.
            assert!(connect(&server, UID, "/").await.is_err());
            let secret_only = server.export().trim_end_matches("/Hopdir");
            assert!(connect(&server, UID, secret_only).await.is_err());
            assert!(connect(&server, UID, "/Hopdir").await.is_err());
            assert!(
                connect(&server, 502, server.export()).await.is_err(),
                "another user could mount"
            );
            let mut c = connect(&server, UID, server.export()).await.unwrap();
            let root = c.root_nfs_fh3();

            // Browsing.
            assert_eq!(
                list(&mut c, &root).await,
                ["laptop", "nas", "._laptop", "._nas"]
            );
            let laptop = lookup(&mut c, &root, "laptop").await.unwrap();
            let docs = lookup(&mut c, &laptop, "Docs").await.unwrap();

            // The files that give a computer's folder its icon: found by
            // name, the `._` ones also listed (macOS does not ask for a `._`
            // name missing from a listing it has), and nowhere else.
            let info = lookup(&mut c, &root, "._laptop").await.unwrap();
            assert_eq!(read_all(&mut c, &info).await, root_finder_info());
            let icon = lookup(&mut c, &laptop, "Icon\r").await.unwrap();
            assert_eq!(read_all(&mut c, &icon).await, b"");
            let fork = lookup(&mut c, &laptop, "._Icon\r").await.unwrap();
            let size = c
                .getattr(&GETATTR3args { object: fork })
                .await
                .unwrap()
                .unwrap()
                .obj_attributes
                .size;
            assert_eq!(size, crate::Icon::Penguin.finder_icon().len() as u64);
            assert_eq!(list(&mut c, &laptop).await, ["Docs", "._Icon\r"]);
            for (dir, n) in [(&root, "._gone"), (&docs, "Icon\r"), (&docs, "._Icon\r")] {
                assert_eq!(
                    lookup(&mut c, dir, n).await,
                    Err(nfs3::nfsstat3::NFS3ERR_NOENT)
                );
            }
            let mut top = list(&mut c, &docs).await;
            top.sort();
            assert_eq!(top, ["a.txt", "caf\u{e9}.txt", "many", "sub"]);
            let many = lookup(&mut c, &docs, "many").await.unwrap();
            assert_eq!(list(&mut c, &many).await.len(), 300, "paged listing");
            assert_eq!(lookup(&mut c, &docs, "..").await.unwrap(), laptop);
            assert_eq!(
                lookup(&mut c, &docs, "missing").await,
                Err(nfs3::nfsstat3::NFS3ERR_NOENT)
            );

            // Reads, in small pieces; NFD finds the NFC name.
            let sub = lookup(&mut c, &docs, "sub").await.unwrap();
            let b = lookup(&mut c, &sub, "b.txt").await.unwrap();
            assert_eq!(read_all(&mut c, &b).await, b"world!");
            let nfd = lookup(&mut c, &docs, "cafe\u{301}.txt").await.unwrap();
            assert_eq!(read_all(&mut c, &nfd).await, b"nfc name");
            let attr = c
                .getattr(&GETATTR3args { object: b.clone() })
                .await
                .unwrap()
                .unwrap()
                .obj_attributes;
            assert_eq!((attr.uid, attr.size, attr.mode), (UID, 6, 0o644));

            // A file: created, written out of order, cut, renamed, deleted.
            let at = |dir: &nfs_fh3, n: &str| diropargs3 {
                dir: dir.clone(),
                name: name(n),
            };
            let new = c
                .create(&CREATE3args {
                    where_: at(&docs, "new.txt"),
                    how: createhow3::EXCLUSIVE(nfs3::createverf3::default()),
                })
                .await
                .unwrap()
                .unwrap()
                .obj
                .unwrap();
            for (offset, data) in [(4, &b"two!"[..]), (0, b"one ")] {
                c.write(&WRITE3args {
                    file: new.clone(),
                    offset,
                    count: 4,
                    stable: nfs3::stable_how::UNSTABLE,
                    data: Opaque::borrowed(data),
                })
                .await
                .unwrap()
                .unwrap();
            }
            c.commit(&COMMIT3args {
                file: new.clone(),
                offset: 0,
                count: 0,
            })
            .await
            .unwrap()
            .unwrap();
            assert_eq!(read_all(&mut c, &new).await, b"one two!");
            c.setattr(&SETATTR3args {
                object: new.clone(),
                new_attributes: sattr3 {
                    size: nfs3::Nfs3Option::Some(3),
                    ..sattr3::default()
                },
                guard: nfs3::sattrguard3::None,
            })
            .await
            .unwrap()
            .unwrap();
            assert_eq!(read_all(&mut c, &new).await, b"one");
            c.rename(&RENAME3args {
                from: at(&docs, "new.txt"),
                to: at(&sub, "b.txt"),
            })
            .await
            .unwrap()
            .unwrap();
            assert_eq!(read_all(&mut c, &new).await, b"one", "the handle follows");
            assert_eq!(fake.content("laptop", "Docs", "sub/b.txt").unwrap(), b"one");
            // A folder goes only when it is empty, whatever the call.
            let full = c
                .rmdir(&RMDIR3args {
                    object: at(&docs, "sub"),
                })
                .await
                .unwrap();
            assert!(matches!(
                full,
                Nfs3Result::Err((nfs3::nfsstat3::NFS3ERR_NOTEMPTY, _))
            ));
            c.remove(&REMOVE3args {
                object: at(&sub, "b.txt"),
            })
            .await
            .unwrap()
            .unwrap();
            c.rmdir(&RMDIR3args {
                object: at(&docs, "sub"),
            })
            .await
            .unwrap()
            .unwrap();
            assert_eq!(
                lookup(&mut c, &docs, "sub").await,
                Err(nfs3::nfsstat3::NFS3ERR_NOENT)
            );

            // What macOS notes next to a file stays on this computer, until it
            // is more than notes.
            let twin = c
                .create(&CREATE3args {
                    where_: at(&docs, "._n.txt"),
                    how: createhow3::UNCHECKED(sattr3::default()),
                })
                .await
                .unwrap()
                .unwrap()
                .obj
                .unwrap();
            let put = async |c: &mut Nfs3Connection<TokioIo<TcpStream>>,
                             offset: u64,
                             data: &'static [u8]| {
                c.write(&WRITE3args {
                    file: twin.clone(),
                    offset,
                    count: u32::try_from(data.len()).unwrap(),
                    stable: nfs3::stable_how::UNSTABLE,
                    data: Opaque::borrowed(data),
                })
                .await
                .unwrap()
                .unwrap();
            };
            put(&mut c, 0, b"notes").await;
            c.rename(&RENAME3args {
                from: at(&docs, "._n.txt"),
                to: at(&docs, "._m.txt"),
            })
            .await
            .unwrap()
            .unwrap();
            let found = lookup(&mut c, &docs, "._m.txt").await.unwrap();
            assert_eq!(read_all(&mut c, &found).await, b"notes");
            assert!(fake.content("laptop", "Docs", "._m.txt").is_none());
            assert!(
                !list(&mut c, &docs)
                    .await
                    .iter()
                    .any(|n| n.starts_with("._"))
            );
            put(&mut c, 4096, b"fork").await;
            let sent = fake.content("laptop", "Docs", "._m.txt").unwrap();
            assert_eq!(
                (sent.len(), &sent[..5], &sent[4096..]),
                (4100, &b"notes"[..], &b"fork"[..])
            );
            c.remove(&REMOVE3args {
                object: at(&docs, "._m.txt"),
            })
            .await
            .unwrap()
            .unwrap();
            assert!(fake.content("laptop", "Docs", "._m.txt").is_none());

            // Finder's window files, and a device that only lets us read.
            let mut create = async |n: &str| {
                let r = c
                    .create(&CREATE3args {
                        where_: at(&docs, n),
                        how: createhow3::UNCHECKED(sattr3::default()),
                    })
                    .await
                    .unwrap();
                match r {
                    Nfs3Result::Ok(_) => Ok(()),
                    Nfs3Result::Err((e, _)) => Err(e),
                }
            };
            assert_eq!(
                create(".DS_Store").await,
                Err(nfs3::nfsstat3::NFS3ERR_ACCES)
            );
            fake.read_only.lock().unwrap().push("laptop".into());
            assert_eq!(create("x").await, Err(nfs3::nfsstat3::NFS3ERR_ROFS));
            let attr = c
                .getattr(&GETATTR3args {
                    object: many.clone(),
                })
                .await
                .unwrap()
                .unwrap()
                .obj_attributes;
            assert_eq!(attr.mode, 0o555);

            // A device that goes offline: gone from the root, its handles
            // stale, and the root's time moves so clients re-read it.
            let before = c
                .getattr(&GETATTR3args {
                    object: root.clone(),
                })
                .await
                .unwrap()
                .unwrap()
                .obj_attributes
                .mtime;
            *fake.online.lock().unwrap() = vec!["nas".into()];
            assert_eq!(list(&mut c, &root).await, ["nas", "._nas"]);
            let after = c
                .getattr(&GETATTR3args {
                    object: root.clone(),
                })
                .await
                .unwrap()
                .unwrap()
                .obj_attributes
                .mtime;
            assert!(
                (after.seconds, after.nseconds) > (before.seconds, before.nseconds),
                "root mtime must move"
            );
            let stale = c
                .getattr(&GETATTR3args { object: b.clone() })
                .await
                .unwrap();
            assert!(matches!(
                stale,
                Nfs3Result::Err((nfs3::nfsstat3::NFS3ERR_STALE, _))
            ));
            assert_eq!(
                lookup(&mut c, &root, "laptop").await,
                Err(nfs3::nfsstat3::NFS3ERR_NOENT)
            );
            let gone = c
                .read(&READ3args {
                    file: b,
                    offset: 0,
                    count: 10,
                })
                .await
                .unwrap();
            assert!(matches!(gone, Nfs3Result::Err(_)));

            drop(c);
            server.stop();
        }

        #[tokio::test]
        async fn idle_files_are_closed_on_their_devices() {
            let vfs = Vfs::new(sample());
            let fs = NfsFs::new(Arc::clone(&vfs), UID, 20);
            let docs = Key::Root.child("laptop").child("Docs");
            let a = FileHandleU64::new(vfs.remember(docs.child("a.txt")));
            let (data, eof) = fs.read(&a, 0, 100).await.unwrap();
            assert_eq!((&data[..], eof), (&b"hello"[..], true));
            assert_eq!(
                fs.read(&a, 2, 2).await.unwrap(),
                (Bytes::from_static(b"ll"), false)
            );
            assert_eq!(
                (fs.open_files(), vfs.open_files()),
                (1, 1),
                "one handle reused"
            );
            fs.close_idle(Duration::from_secs(60)).await;
            assert_eq!(fs.open_files(), 1);
            fs.close_idle(Duration::ZERO).await;
            assert_eq!((fs.open_files(), vfs.open_files()), (0, 0));
            // A folder cannot be read.
            let d = FileHandleU64::new(vfs.remember(docs));
            assert_eq!(fs.read(&d, 0, 1).await, Err(nfsstat3::NFS3ERR_ISDIR));
        }
    }
}
