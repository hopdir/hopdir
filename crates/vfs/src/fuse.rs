//! The Linux adapter: [`Vfs`] as a FUSE file system through `fuser`
//! (README §9, ADR 0028).
//!
//! - Requests that need the network run as tasks on the daemon's runtime;
//!   the FUSE threads never wait for them, so reads proceed in parallel.
//! - Changes (ADR 0075) go to the owner as they happen, without a write-back
//!   cache, so a program learns at once when one fails. Where the owner lets
//!   this device only read, they answer `EROFS`.
//! - Largest reads the kernel allows (`max_pages`), its full read-ahead,
//!   readdirplus, and `FOPEN_KEEP_CACHE` when a file has not changed since
//!   it was last opened, so the page cache serves repeated reads.
//! - Devices that go offline are removed from the kernel's name cache at
//!   once by a presence watcher.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use fuser::{
    AccessFlags, BackgroundSession, Config, CopyFileRangeFlags, Errno, FileAttr, FileHandle,
    FileType, Filesystem, FopenFlags, Generation, INodeNo, InitFlags, KernelConfig, MountOption,
    OpenAccMode, OpenFlags, Owner, RenameFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory,
    ReplyDirectoryPlus, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request,
    TimeOrNow,
};
use hopdir_proto::fs::{Attr, NodeKind};
use tokio::runtime::Handle;

use crate::{
    CLAIMED_SPACE, Icon,
    backend::{Backend, VfsError, VfsResult},
    icon::LinuxFile,
    tree::{Change, DirItem, Key, ROOT, TTL, Vfs, mode_of},
};

/// Block size reported to programs (`st_blksize`): one cache chunk, so
/// tools that size their buffers from it read in large pieces.
const BLKSIZE: u32 = 1 << 20;

/// How often the presence watcher looks at the online devices.
const PRESENCE_EVERY: Duration = Duration::from_millis(200);

fn errno(e: &VfsError) -> Errno {
    match e {
        VfsError::NotFound => Errno::ENOENT,
        VfsError::NotADirectory => Errno::ENOTDIR,
        VfsError::IsADirectory => Errno::EISDIR,
        VfsError::PermissionDenied => Errno::EACCES,
        VfsError::ReadOnly => Errno::EROFS,
        VfsError::AlreadyExists => Errno::EEXIST,
        VfsError::NotEmpty => Errno::ENOTEMPTY,
        VfsError::NoSpace => Errno::ENOSPC,
        VfsError::CrossDevice => Errno::EXDEV,
        VfsError::Io(msg) => {
            tracing::debug!(error = %msg, "mount I/O error");
            Errno::EIO
        }
    }
}

fn time(ns: i64) -> SystemTime {
    let d = Duration::from_nanos(ns.unsigned_abs());
    if ns >= 0 {
        UNIX_EPOCH + d
    } else {
        UNIX_EPOCH - d
    }
}

fn kind(a: &Attr) -> FileType {
    match a.kind {
        NodeKind::Dir => FileType::Directory,
        NodeKind::File | NodeKind::Other => FileType::RegularFile,
    }
}

/// A time as nanoseconds since the Unix epoch.
fn unix_ns(t: SystemTime) -> i64 {
    crate::win::unix_ns(t)
}

/// Marks the numbers (and handles) of the hidden files in a computer's
/// folder (ADR 0112); the folder's own number is in the bits between.
const FOLDER_FILE: u64 = 1 << 62;

fn folder_file_ino(folder: u64, file: LinuxFile) -> u64 {
    FOLDER_FILE | (folder << 1) | file as u64
}

/// The folder and the file `ino` stands for, if it is one of those.
fn folder_file_of(ino: u64) -> Option<(u64, LinuxFile)> {
    let file = if ino & 1 == LinuxFile::Directory as u64 {
        LinuxFile::Directory
    } else {
        LinuxFile::Icon
    };
    (ino >> 62 == 1).then_some(((ino & !FOLDER_FILE) >> 1, file))
}

struct Adapter<B: Backend> {
    vfs: Arc<Vfs<B>>,
    rt: Handle,
    uid: u32,
    gid: u32,
}

impl<B: Backend> Adapter<B> {
    fn attr(&self, ino: u64, a: &Attr) -> FileAttr {
        let writable = self.vfs.key(ino).is_ok_and(|k| self.vfs.writable(&k));
        let t = time(a.mtime_ns);
        FileAttr {
            ino: INodeNo(ino),
            size: a.size,
            blocks: a.size.div_ceil(512),
            atime: t,
            mtime: t,
            ctime: t,
            crtime: t,
            kind: kind(a),
            perm: mode_of(a, writable) as u16,
            nlink: if a.kind == NodeKind::Dir { 2 } else { 1 },
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: BLKSIZE,
            flags: 0,
        }
    }

    /// The number of the hidden file `name` in the folder of a computer.
    fn folder_file(&self, parent: u64, name: &str) -> Option<u64> {
        let icon = self.vfs.icon(&self.vfs.key(parent).ok()?)?;
        Some(folder_file_ino(parent, icon.linux_file(name)?))
    }

    /// The content of the hidden file `ino`.
    fn folder_file_content(&self, ino: u64) -> Option<&'static [u8]> {
        let (folder, file) = folder_file_of(ino)?;
        let icon = self.vfs.icon(&self.vfs.key(folder).ok()?)?;
        Some(icon.linux_content(file))
    }

    /// The attributes of the hidden file `ino`.
    fn folder_file_attr(&self, ino: u64) -> Option<FileAttr> {
        let a = Attr {
            kind: NodeKind::File,
            size: self.folder_file_content(ino)?.len() as u64,
            mode: 0o444,
            ..self.vfs.folder_attr()
        };
        Some(self.attr(ino, &a))
    }

    fn spawn(&self, f: impl Future<Output = ()> + Send + 'static) {
        drop(self.rt.spawn(f));
    }

    /// A cheap clone for tasks.
    fn handle(&self) -> Self {
        Self {
            vfs: Arc::clone(&self.vfs),
            rt: self.rt.clone(),
            uid: self.uid,
            gid: self.gid,
        }
    }

    /// The place of `name` in the folder `parent`.
    fn child(&self, parent: INodeNo, name: &OsStr) -> VfsResult<Key> {
        // Names that are not Unicode cannot be sent.
        let name = name.to_str().ok_or(VfsError::PermissionDenied)?;
        Ok(self.vfs.key(parent.0)?.child(name))
    }

    /// Runs a change that answers only with success or an error.
    fn run(&self, reply: ReplyEmpty, f: impl Future<Output = VfsResult<()>> + Send + 'static) {
        self.spawn(async move {
            match f.await {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(errno(&e)),
            }
        });
    }

    /// Moves `name` to the owner's Trash, or removes the empty folder.
    fn remove(&self, parent: INodeNo, name: &OsStr, dir: bool, reply: ReplyEmpty) {
        let vfs = Arc::clone(&self.vfs);
        let key = self.child(parent, name);
        self.run(reply, async move { vfs.remove(&key?, dir).await });
    }

    /// Makes `name` with `f` and answers with the new entry.
    fn make<F>(
        &self,
        parent: INodeNo,
        name: &OsStr,
        reply: ReplyEntry,
        f: impl FnOnce(Arc<Vfs<B>>, Key) -> F,
    ) where
        F: Future<Output = VfsResult<Attr>> + Send + 'static,
    {
        let key = match self.child(parent, name) {
            Ok(k) => k,
            Err(e) => return reply.error(errno(&e)),
        };
        let me = self.handle();
        let made = f(Arc::clone(&self.vfs), key.clone());
        self.spawn(async move {
            match made.await {
                Ok(a) => {
                    let ino = me.vfs.remember(key);
                    reply.entry(&TTL, &me.attr(ino, &a), Generation(0));
                }
                Err(e) => reply.error(errno(&e)),
            }
        });
    }

    /// The listing entry at `index` (0 is ".", 1 is "..").
    fn dot_entries(&self, ino: u64) -> [(u64, &'static str); 2] {
        let parent = self
            .vfs
            .key(ino)
            .ok()
            .and_then(|k| self.vfs.ino_of(&k.parent()))
            .unwrap_or(ROOT);
        [(ino, "."), (parent, "..")]
    }
}

/// Inode number shown in a plain `readdir` for an entry the kernel has not
/// looked up yet (the kernel does not keep these).
fn listing_ino(vfs_ino: Option<u64>, index: usize) -> u64 {
    vfs_ino.unwrap_or((1 << 63) | index as u64)
}

impl<B: Backend> Filesystem for Adapter<B> {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> io::Result<()> {
        for flag in [
            InitFlags::FUSE_DO_READDIRPLUS,
            InitFlags::FUSE_PARALLEL_DIROPS,
        ] {
            if config.add_capabilities(flag).is_err() {
                tracing::debug!(?flag, "the kernel does not offer this FUSE capability");
            }
        }
        if let Err(max) = config.set_max_readahead(u32::MAX) {
            let _ = config.set_max_readahead(max);
        }
        if let Err(max) = config.set_max_background(256) {
            let _ = config.set_max_background(max);
        }
        Ok(())
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(name) = name.to_str().map(str::to_owned) else {
            reply.error(Errno::ENOENT);
            return;
        };
        if let Some(a) = self
            .folder_file(parent.0, &name)
            .and_then(|ino| self.folder_file_attr(ino))
        {
            reply.entry(&TTL, &a, Generation(0));
            return;
        }
        let me = self.handle();
        self.spawn(async move {
            match me.vfs.lookup(parent.0, &name).await {
                Ok((ino, a)) => reply.entry(&TTL, &me.attr(ino, &a), Generation(0)),
                Err(e) => reply.error(errno(&e)),
            }
        });
    }

    fn forget(&self, _req: &Request, ino: INodeNo, nlookup: u64) {
        self.vfs.forget(ino.0, nlookup);
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        if let Some(a) = self.folder_file_attr(ino.0) {
            reply.attr(&TTL, &a);
            return;
        }
        let me = self.handle();
        self.spawn(async move {
            match me.vfs.getattr(ino.0).await {
                Ok(a) => reply.attr(&TTL, &me.attr(ino.0, &a)),
                Err(e) => reply.error(errno(&e)),
            }
        });
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let writes = flags.acc_mode() != OpenAccMode::O_RDONLY || flags.0 & libc::O_TRUNC != 0;
        if writes && !self.vfs.key(ino.0).is_ok_and(|k| self.vfs.writable(&k)) {
            reply.error(Errno::EROFS);
            return;
        }
        if self.folder_file_content(ino.0).is_some() {
            reply.opened(FileHandle(ino.0), FopenFlags::empty());
            return;
        }
        let vfs = Arc::clone(&self.vfs);
        self.spawn(async move {
            match vfs.open(ino.0).await {
                Ok(o) => {
                    let flags = if o.keep_cache {
                        FopenFlags::FOPEN_KEEP_CACHE
                    } else {
                        FopenFlags::empty()
                    };
                    reply.opened(FileHandle(o.fh), flags);
                }
                Err(e) => reply.error(errno(&e)),
            }
        });
    }

    fn read(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyData,
    ) {
        if folder_file_of(fh.0).is_some() {
            let all = self.folder_file_content(fh.0).unwrap_or_default();
            let start = usize::try_from(offset).unwrap_or(usize::MAX).min(all.len());
            let end = start.saturating_add(size as usize).min(all.len());
            reply.data(&all[start..end]);
            return;
        }
        let vfs = Arc::clone(&self.vfs);
        self.spawn(async move {
            match vfs.read(fh.0, offset, size).await {
                Ok(data) => reply.data(&data),
                Err(e) => reply.error(errno(&e)),
            }
        });
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let vfs = Arc::clone(&self.vfs);
        self.spawn(async move { vfs.release(fh.0).await });
        reply.ok();
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: fuser::LockOwner,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        let vfs = Arc::clone(&self.vfs);
        self.spawn(async move {
            match vfs.opendir(ino.0).await {
                Ok(fh) => reply.opened(FileHandle(fh), FopenFlags::empty()),
                Err(e) => reply.error(errno(&e)),
            }
        });
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let Some(items) = self.vfs.dir(fh.0) else {
            reply.error(Errno::EBADF);
            return;
        };
        let dots = self.dot_entries(ino.0);
        let total = items.len() + 2;
        for i in usize::try_from(offset).unwrap_or(usize::MAX)..total {
            let full = if i < 2 {
                let (ino, name) = dots[i];
                reply.add(INodeNo(ino), i as u64 + 1, FileType::Directory, name)
            } else {
                let item: &DirItem = &items[i - 2];
                let ino = listing_ino(self.vfs.ino_of(&item.key), i);
                reply.add(INodeNo(ino), i as u64 + 1, kind(&item.attr), &item.name)
            };
            if full {
                break;
            }
        }
        reply.ok();
    }

    fn readdirplus(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectoryPlus,
    ) {
        let Some(items) = self.vfs.dir(fh.0) else {
            reply.error(Errno::EBADF);
            return;
        };
        // "." and ".." are left out: the kernel adds them itself, and every
        // entry given here takes a lookup reference.
        for (i, item) in items
            .iter()
            .enumerate()
            .skip(usize::try_from(offset).unwrap_or(usize::MAX))
        {
            let ino = self.vfs.remember(item.key.clone());
            let attr = self.attr(ino, &item.attr);
            if reply.add(
                INodeNo(ino),
                i as u64 + 1,
                &item.name,
                &TTL,
                &attr,
                Generation(0),
            ) {
                self.vfs.forget(ino, 1);
                break;
            }
        }
        reply.ok();
    }

    fn releasedir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        reply: ReplyEmpty,
    ) {
        self.vfs.releasedir(fh.0);
        reply.ok();
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        let blocks = CLAIMED_SPACE / u64::from(BLKSIZE);
        reply.statfs(blocks, blocks, blocks, 0, 0, BLKSIZE, 255, BLKSIZE);
    }

    fn access(&self, _req: &Request, ino: INodeNo, mask: AccessFlags, reply: ReplyEmpty) {
        if mask.contains(AccessFlags::W_OK)
            && !self.vfs.key(ino.0).is_ok_and(|k| self.vfs.writable(&k))
        {
            reply.error(Errno::EROFS);
        } else {
            reply.ok();
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<fuser::BsdFileFlags>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        // Everything shows as owned by this user, so only "to me" is valid.
        if uid.is_some_and(|u| u != self.uid) || gid.is_some_and(|g| g != self.gid) {
            reply.error(Errno::EPERM);
            return;
        }
        let what = Change {
            size,
            mode: mode.map(|m| m & 0o777),
            mtime_ns: mtime.map(|t| {
                unix_ns(match t {
                    TimeOrNow::SpecificTime(t) => t,
                    TimeOrNow::Now => SystemTime::now(),
                })
            }),
        };
        let me = self.handle();
        self.spawn(async move {
            let r = match me.vfs.key(ino.0) {
                Ok(key) => me.vfs.change(&key, what).await,
                Err(e) => Err(e),
            };
            match r {
                Ok(a) => reply.attr(&TTL, &me.attr(ino.0, &a)),
                Err(e) => reply.error(errno(&e)),
            }
        });
    }

    fn mknod(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        _rdev: u32,
        _owner: Owner,
        reply: ReplyEntry,
    ) {
        // Only regular files: pipes and devices mean nothing on the owner.
        if mode & libc::S_IFMT != libc::S_IFREG {
            reply.error(Errno::EPERM);
            return;
        }
        let mode = mode & !umask & 0o777;
        self.make(parent, name, reply, move |vfs, key| async move {
            vfs.create(&key, true, Some(mode)).await
        });
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        _owner: Owner,
        reply: ReplyEntry,
    ) {
        self.make(parent, name, reply, |vfs, key| async move {
            vfs.mkdir(&key).await
        });
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        self.remove(parent, name, false, reply);
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        self.remove(parent, name, true, reply);
    }

    fn symlink(
        &self,
        _req: &Request,
        _parent: INodeNo,
        _link_name: &OsStr,
        _target: &Path,
        _owner: Owner,
        reply: ReplyEntry,
    ) {
        // A link made here would mean something else on the owner.
        reply.error(Errno::EPERM);
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        _owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        if flags.intersects(!RenameFlags::RENAME_NOREPLACE) {
            reply.error(Errno::EINVAL);
            return;
        }
        let replace = !flags.contains(RenameFlags::RENAME_NOREPLACE);
        let (from, to) = (self.child(parent, name), self.child(newparent, newname));
        let vfs = Arc::clone(&self.vfs);
        self.run(reply, async move {
            vfs.rename(&from?, &to?, replace).await.map(drop)
        });
    }

    fn link(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _newparent: INodeNo,
        _newname: &OsStr,
        reply: ReplyEntry,
    ) {
        reply.error(Errno::EPERM);
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: fuser::WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyWrite,
    ) {
        let len = data.len() as u32;
        let data = Bytes::copy_from_slice(data);
        let key = self.vfs.key(ino.0);
        let vfs = Arc::clone(&self.vfs);
        self.spawn(async move {
            let r = match key {
                Ok(key) => vfs.write(&key, offset, data).await,
                Err(e) => Err(e),
            };
            match r {
                Ok(_) => reply.written(len),
                Err(e) => reply.error(errno(&e)),
            }
        });
    }

    fn fsync(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        let key = self.vfs.key(ino.0);
        let vfs = Arc::clone(&self.vfs);
        self.run(reply, async move {
            let key = key?;
            if !vfs.writable(&key) {
                return Ok(()); // Nothing of ours is there.
            }
            vfs.fsync(&key).await.map(drop)
        });
    }

    fn fsyncdir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        _kill_suid_gid: bool,
        _owner: Owner,
        reply: ReplyCreate,
    ) {
        let key = self.child(parent, name);
        let me = self.handle();
        self.spawn(async move {
            let r = async {
                let key = key?;
                let exclusive = flags & libc::O_EXCL != 0;
                let mode = mode & !umask & 0o777;
                let mut a = me.vfs.create(&key, exclusive, Some(mode)).await?;
                if flags & libc::O_TRUNC != 0 && a.size > 0 {
                    let empty = Change {
                        size: Some(0),
                        ..Change::default()
                    };
                    a = me.vfs.change(&key, empty).await?;
                }
                let (fh, _) = me.vfs.open_key(&key).await?;
                Ok::<_, VfsError>((me.vfs.remember(key), a, fh))
            };
            match r.await {
                Ok((ino, a, fh)) => reply.created(
                    &TTL,
                    &me.attr(ino, &a),
                    Generation(0),
                    FileHandle(fh),
                    FopenFlags::empty(),
                ),
                Err(e) => reply.error(errno(&e)),
            }
        });
    }

    fn setxattr(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _name: &OsStr,
        _value: &[u8],
        _flags: i32,
        _position: u32,
        reply: ReplyEmpty,
    ) {
        reply.error(Errno::EOPNOTSUPP);
    }

    fn removexattr(&self, _req: &Request, _ino: INodeNo, _name: &OsStr, reply: ReplyEmpty) {
        reply.error(Errno::EOPNOTSUPP);
    }

    fn fallocate(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _offset: u64,
        _length: u64,
        _mode: i32,
        reply: ReplyEmpty,
    ) {
        // Programs then write zeros or do without.
        reply.error(Errno::EOPNOTSUPP);
    }

    fn copy_file_range(
        &self,
        _req: &Request,
        _ino_in: INodeNo,
        _fh_in: FileHandle,
        _offset_in: u64,
        _ino_out: INodeNo,
        _fh_out: FileHandle,
        _offset_out: u64,
        _len: u64,
        _flags: CopyFileRangeFlags,
        reply: ReplyWrite,
    ) {
        // The kernel then copies by reading and writing.
        reply.error(Errno::ENOSYS);
    }
}

/// A mounted file system. Dropping it unmounts.
pub struct FuseMount {
    session: Option<BackgroundSession>,
    path: PathBuf,
    presence: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for FuseMount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FuseMount")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// Mounts `vfs` on the empty folder `path`. Requests run on
/// `rt`. Files show as owned by the owner of `path`.
pub fn mount<B: Backend>(vfs: Arc<Vfs<B>>, path: &Path, rt: Handle) -> io::Result<FuseMount> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::metadata(path)?;
    let adapter = Adapter {
        vfs: Arc::clone(&vfs),
        rt: rt.clone(),
        uid: meta.uid(),
        gid: meta.gid(),
    };
    let mut config = Config::default();
    config.mount_options = vec![
        MountOption::FSName("hopdir".into()),
        MountOption::Subtype("hopdir".into()),
        MountOption::NoDev,
        MountOption::NoSuid,
        MountOption::NoAtime,
    ];
    config.n_threads = Some(2);
    let session = fuser::spawn_mount(adapter, path, &config)?;
    let notifier = session.notifier();
    let base = path.to_owned();
    let presence = rt.spawn(async move {
        let mut known: BTreeSet<String> = vfs.backend().online_devices().into_iter().collect();
        let mut icons: BTreeMap<String, Icon> = BTreeMap::new();
        let mut tick = tokio::time::interval(PRESENCE_EVERY);
        loop {
            tick.tick().await;
            let now: BTreeSet<String> = vfs.backend().online_devices().into_iter().collect();
            // A device that left must vanish now, not when its name expires;
            // one that came back must not stay hidden by a cached "missing".
            for name in known.symmetric_difference(&now) {
                let n = notifier.clone();
                let name = name.clone();
                // Notifications write to /dev/fuse; keep them off the
                // runtime's threads.
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = n.inval_entry(INodeNo(ROOT), OsStr::new(&name));
                })
                .await;
            }
            for name in &now {
                let icon = vfs.backend().icon(name);
                if icons.insert(name.clone(), icon) != Some(icon) {
                    let folder = base.join(name);
                    // Not waited for: it asks this mount, and the desktop's
                    // own service, which may be slow or missing.
                    drop(tokio::task::spawn_blocking(move || {
                        set_gnome_icon(&folder, icon);
                    }));
                }
            }
            known = now;
        }
    });
    Ok(FuseMount {
        session: Some(session),
        path: path.to_owned(),
        presence,
    })
}

/// Gives the folder of a computer its icon in GNOME's Files and the file
/// managers like it (Nemo, Caja, Thunar). They read no file in the folder
/// for it: the icon is a note of the user's own, set with `gio`. Without
/// `gio`, or without a desktop, nothing happens.
fn set_gnome_icon(folder: &Path, icon: Icon) {
    let file = folder.join(icon.linux_name(LinuxFile::Icon));
    let done = std::process::Command::new("gio")
        .args(["set", "-t", "string"])
        .arg(folder)
        .arg("metadata::custom-icon")
        .arg(file_uri(&file))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    tracing::debug!(folder = %folder.display(), ?done, "icon for the file manager");
}

/// `path` as a `file://` address.
fn file_uri(path: &Path) -> String {
    use std::{fmt::Write as _, os::unix::ffi::OsStrExt as _};
    let mut s = String::from("file://");
    for &b in path.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || b"/-._~".contains(&b) {
            s.push(char::from(b));
        } else {
            let _ = write!(s, "%{b:02X}");
        }
    }
    s
}

impl FuseMount {
    /// Where it is mounted.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Unmounts and waits for the FUSE threads to end. Blocks.
    pub fn unmount(mut self) -> io::Result<()> {
        self.presence.abort();
        match self.session.take() {
            Some(s) => s.umount_and_join(),
            None => Ok(()),
        }
    }
}

impl Drop for FuseMount {
    fn drop(&mut self) {
        self.presence.abort();
    }
}

/// Detaches a mount left behind by a process that died (the folder then
/// answers "transport endpoint is not connected"). Best effort.
pub fn clear_stale(path: &Path) {
    let stale =
        matches!(std::fs::metadata(path), Err(e) if e.raw_os_error() == Some(libc::ENOTCONN));
    if !stale {
        return;
    }
    for (cmd, args) in [
        ("fusermount3", &["-u", "-z"][..]),
        ("fusermount", &["-u", "-z"][..]),
        ("umount", &["-l"][..]),
    ] {
        let ok = std::process::Command::new(cmd)
            .args(args)
            .arg(path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            tracing::info!(path = %path.display(), "cleared a stale mount");
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_and_errors_map() {
        assert!(time(-1_500_000_000) < UNIX_EPOCH);
        assert_eq!(unix_ns(time(-1_500_000_000)), -1_500_000_000);
        assert_eq!(errno(&VfsError::ReadOnly), Errno::EROFS);
        assert_eq!(errno(&VfsError::CrossDevice), Errno::EXDEV);
        assert_eq!(errno(&VfsError::NotFound), Errno::ENOENT);
        assert_eq!(listing_ino(None, 3) >> 63, 1);
    }
}
