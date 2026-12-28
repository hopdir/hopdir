//! The Windows mount: a drive (or folder) served through Dokany
//! (README §9, ADR 0030).
//!
//! Dokany addresses files by path, so every open resolves the path through
//! [`Vfs::resolve`] with [`NameRules::WINDOWS`]: names Windows cannot hold
//! are shown mapped, names that differ only in case get a number, and
//! lookups ignore case. The decisions themselves live in [`crate::win`],
//! which is tested on every OS; this module only glues them to the driver.
//!
//! Changes (ADR 0075) go through [`Vfs`] as they happen. Windows deletes in
//! two steps: it asks whether an entry can go (`delete_file`), and the entry
//! goes when its last handle closes (`cleanup`), where no error can be
//! reported any more.
//!
//! Hopdir links `dokan2.dll` dynamically and loads it lazily (`/DELAYLOAD`,
//! see `.cargo/config.toml`), so Hopdir runs without Dokany installed;
//! [`installed`] must be checked before anything here touches the DLL.

use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, Once, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use bytes::Bytes;
use dokan::{
    CreateFileInfo, DiskSpaceInfo, FileInfo, FileSystemHandle, FileSystemHandler,
    FileSystemMounter, FileTimeOperation, FillDataError, FindData, IO_SECURITY_CONTEXT, MountFlags,
    MountOptions, OperationInfo, OperationResult, VolumeInfo,
};
use hopdir_proto::fs::{Attr, NodeKind};
use tokio::runtime::Handle;
use widestring::{U16CStr, U16CString};

use crate::{
    Backend, CLAIMED_SPACE, Change, Key, NameRules, Vfs, VfsError,
    win::{self, Create, CreateRequest, status},
};

/// How often device presence is checked to refresh Explorer's view of the
/// top-level folders.
const PRESENCE_EVERY: Duration = Duration::from_millis(500);

/// How long Dokany waits for one request before it gives up on the mount.
/// Reads from a device that has just gone silent wait for the connection's
/// idle timeout (6 s, ADR 0029), so this leaves room for that.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

static INIT: Once = Once::new();

/// Whether the Dokany library can be loaded: `dokan2.dll` next to the
/// program or in System32 (where the Dokany installer puts it).
pub fn installed() -> bool {
    let beside = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("dokan2.dll")));
    let system = std::env::var_os("SystemRoot")
        .map(|r| PathBuf::from(r).join("System32").join("dokan2.dll"));
    [beside, system].into_iter().flatten().any(|p| p.is_file())
}

/// One open file or folder.
struct Entry {
    /// Where it is; a rename through this handle moves it.
    key: Mutex<Key>,
    /// Its attributes, and the mount's count of changes when they were
    /// asked for.
    attr: Mutex<(Attr, u64)>,
    is_dir: bool,
    /// Something was written through this handle.
    wrote: AtomicBool,
    /// The name as shown (for the hidden attribute).
    name: String,
    /// The file is opened on its device at the first read only: Explorer
    /// opens files just to show their details.
    fh: Mutex<Option<u64>>,
    /// Its content, for a file the mount makes up itself
    /// ([`win::made_up`]).
    made_up: Option<&'static [u8]>,
}

struct Handler<B: Backend> {
    vfs: Arc<Vfs<B>>,
    rt: Handle,
}

fn err(e: &VfsError) -> i32 {
    win::status_of(e)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Entry {
    fn key(&self) -> Key {
        lock(&self.key).clone()
    }
}

impl<B: Backend> Handler<B> {
    fn opened(&self, e: &Entry) -> Result<u64, i32> {
        let mut slot = lock(&e.fh);
        if let Some(fh) = *slot {
            return Ok(fh);
        }
        let (fh, _) = self
            .rt
            .block_on(self.vfs.open_key(&e.key()))
            .map_err(|e| err(&e))?;
        *slot = Some(fh);
        Ok(fh)
    }

    /// The attributes now: those from the open, unless something was
    /// changed through this mount since.
    fn attr(&self, e: &Entry) -> Result<Attr, i32> {
        let changes = self.vfs.changes();
        {
            let a = lock(&e.attr);
            if a.1 == changes || e.made_up.is_some() {
                return Ok(a.0.clone());
            }
        }
        let attr = self
            .rt
            .block_on(self.vfs.attr_of(&e.key()))
            .map_err(|e| err(&e))?;
        *lock(&e.attr) = (attr.clone(), changes);
        Ok(attr)
    }

    /// Runs a change of `e` and keeps the attributes it answers with.
    fn change(&self, e: &Entry, what: Change) -> Result<(), i32> {
        let attr = self
            .rt
            .block_on(self.vfs.change(&e.key(), what))
            .map_err(|e| err(&e))?;
        *lock(&e.attr) = (attr, self.vfs.changes());
        Ok(())
    }

    /// Whether `e` can be deleted, as far as can be known before.
    fn may_delete(&self, e: &Entry) -> Result<(), i32> {
        if e.made_up.is_some() {
            return Err(status::ACCESS_DENIED);
        }
        let key = e.key();
        if self.vfs.writable(&key) {
            Ok(())
        } else if matches!(key, Key::Node { .. }) {
            Err(status::MEDIA_WRITE_PROTECTED)
        } else {
            Err(status::ACCESS_DENIED)
        }
    }

    /// Where the name `path` leads or would: its place, and the attributes
    /// of what is there and of the folder it is in.
    fn slot(&self, path: &U16CStr) -> Result<(Key, Option<Attr>, String, Attr), i32> {
        let path = path.to_string().map_err(|_| status::OBJECT_NAME_INVALID)?;
        let parts = win::split_path(&path)?;
        let Some((name, dir)) = parts.split_last() else {
            let root = self.vfs.folder_attr();
            return Ok((Key::Root, Some(root.clone()), String::new(), root));
        };
        let (parent, pa) = self
            .rt
            .block_on(self.vfs.resolve(dir, NameRules::WINDOWS))
            .map_err(|e| match e {
                VfsError::NotFound => status::OBJECT_PATH_NOT_FOUND,
                e => err(&e),
            })?;
        if pa.kind != NodeKind::Dir {
            return Err(status::OBJECT_PATH_NOT_FOUND);
        }
        let (key, there) = self
            .rt
            .block_on(self.vfs.slot(&parent, name, NameRules::WINDOWS))
            .map_err(|e| err(&e))?;
        Ok((key, there, (*name).to_owned(), pa))
    }

    fn info(&self, e: &Entry) -> Result<FileInfo, i32> {
        let attr = self.attr(e)?;
        let key = e.key();
        let t = win::system_time(attr.mtime_ns);
        Ok(FileInfo {
            attributes: win::file_attributes(&e.name, &attr, self.vfs.writable(&key)),
            creation_time: t,
            last_access_time: t,
            last_write_time: t,
            file_size: if e.is_dir { 0 } else { attr.size },
            number_of_links: 1,
            file_index: win::file_index(&key),
        })
    }
}

impl<'c, 'h: 'c, B: Backend> FileSystemHandler<'c, 'h> for Handler<B> {
    type Context = Entry;

    fn create_file(
        &'h self,
        file_name: &U16CStr,
        _security_context: &IO_SECURITY_CONTEXT,
        desired_access: u32,
        _file_attributes: u32,
        _share_access: u32,
        create_disposition: u32,
        create_options: u32,
        _info: &mut OperationInfo<'c, 'h, Self>,
    ) -> OperationResult<CreateFileInfo<Entry>> {
        let (key, there, name, parent) = self.slot(file_name)?;
        let icon = self.vfs.icon(&key.parent());
        let req = CreateRequest {
            access: desired_access,
            disposition: create_disposition,
            options: create_options,
        };
        if there.is_none()
            && win::only_reads(req)
            && let Some(content) = win::made_up(&parent, icon, &name)
        {
            let attr = Attr {
                kind: NodeKind::File,
                size: content.len() as u64,
                mode: 0o444,
                file_id: 0,
                ..parent
            };
            return Ok(CreateFileInfo {
                context: Entry {
                    key: Mutex::new(key),
                    attr: Mutex::new((attr, self.vfs.changes())),
                    is_dir: false,
                    wrote: AtomicBool::new(false),
                    name,
                    fh: Mutex::new(None),
                    made_up: Some(content),
                },
                is_dir: false,
                new_file_created: false,
            });
        }
        let is_dir = there.as_ref().map(|a| a.kind == NodeKind::Dir);
        let what = win::check_create(req, is_dir, self.vfs.writable(&key))?;
        let exclusive = create_disposition == win::disposition::CREATE;
        let done = self.rt.block_on(async {
            match what {
                // The listing may be a second old; the entry itself is asked
                // for afresh (cheap under a lease).
                Create::Open => self.vfs.attr_of(&key).await,
                Create::Truncate => {
                    let empty = Change {
                        size: Some(0),
                        ..Change::default()
                    };
                    self.vfs.change(&key, empty).await
                }
                Create::NewFile => self.vfs.create(&key, exclusive, None).await,
                Create::NewFolder => self.vfs.mkdir(&key).await,
            }
        });
        let attr = done.map_err(|e| err(&e))?;
        let is_dir = attr.kind == NodeKind::Dir;
        Ok(CreateFileInfo {
            context: Entry {
                key: Mutex::new(key),
                attr: Mutex::new((attr, self.vfs.changes())),
                is_dir,
                wrote: AtomicBool::new(false),
                name,
                fh: Mutex::new(None),
                made_up: None,
            },
            is_dir,
            new_file_created: matches!(what, Create::NewFile | Create::NewFolder),
        })
    }

    fn cleanup(
        &'h self,
        _file_name: &U16CStr,
        info: &OperationInfo<'c, 'h, Self>,
        context: &'c Entry,
    ) {
        if !info.delete_on_close() {
            return;
        }
        if let Err(e) = self
            .rt
            .block_on(self.vfs.remove(&context.key(), context.is_dir))
        {
            tracing::warn!(error = %e, "could not delete through the drive");
        }
    }

    fn close_file(
        &'h self,
        _file_name: &U16CStr,
        _info: &OperationInfo<'c, 'h, Self>,
        context: &'c Entry,
    ) {
        let fh = lock(&context.fh).take();
        if let Some(fh) = fh {
            self.rt.block_on(self.vfs.release(fh));
        }
    }

    fn read_file(
        &'h self,
        _file_name: &U16CStr,
        offset: i64,
        buffer: &mut [u8],
        _info: &OperationInfo<'c, 'h, Self>,
        context: &'c Entry,
    ) -> OperationResult<u32> {
        let offset = u64::try_from(offset).map_err(|_| status::UNEXPECTED_IO_ERROR)?;
        if context.is_dir {
            return Err(status::FILE_IS_A_DIRECTORY);
        }
        if let Some(content) = context.made_up {
            let rest = usize::try_from(offset)
                .ok()
                .and_then(|at| content.get(at..))
                .unwrap_or_default();
            let n = rest.len().min(buffer.len());
            buffer[..n].copy_from_slice(&rest[..n]);
            return u32::try_from(n).map_err(|_| status::UNEXPECTED_IO_ERROR);
        }
        let fh = self.opened(context)?;
        let mut done = 0;
        while done < buffer.len() {
            let want = u32::try_from(buffer.len() - done).unwrap_or(u32::MAX);
            let data = self
                .rt
                .block_on(self.vfs.read(fh, offset + done as u64, want))
                .map_err(|e| err(&e))?;
            if data.is_empty() {
                break;
            }
            let n = data.len().min(buffer.len() - done);
            buffer[done..done + n].copy_from_slice(&data[..n]);
            done += n;
        }
        u32::try_from(done).map_err(|_| status::UNEXPECTED_IO_ERROR)
    }

    fn write_file(
        &'h self,
        _file_name: &U16CStr,
        offset: i64,
        buffer: &[u8],
        info: &OperationInfo<'c, 'h, Self>,
        context: &'c Entry,
    ) -> OperationResult<u32> {
        if context.is_dir {
            return Err(status::FILE_IS_A_DIRECTORY);
        }
        let size = self.attr(context)?.size;
        let offset = if info.write_to_eof() {
            size
        } else {
            u64::try_from(offset).map_err(|_| status::UNEXPECTED_IO_ERROR)?
        };
        let len = win::write_len(offset, buffer.len(), size, info.paging_io());
        if len > 0 {
            let data = Bytes::copy_from_slice(&buffer[..len]);
            let attr = self
                .rt
                .block_on(self.vfs.write(&context.key(), offset, data))
                .map_err(|e| err(&e))?;
            context.wrote.store(true, Ordering::Relaxed);
            *lock(&context.attr) = (attr, self.vfs.changes());
        }
        // What lies past the end is not an error: it is simply not there.
        u32::try_from(buffer.len()).map_err(|_| status::UNEXPECTED_IO_ERROR)
    }

    fn flush_file_buffers(
        &'h self,
        _file_name: &U16CStr,
        _info: &OperationInfo<'c, 'h, Self>,
        context: &'c Entry,
    ) -> OperationResult<()> {
        if context.wrote.load(Ordering::Relaxed) {
            self.rt
                .block_on(self.vfs.fsync(&context.key()))
                .map_err(|e| err(&e))?;
        }
        Ok(())
    }

    fn get_file_information(
        &'h self,
        _file_name: &U16CStr,
        _info: &OperationInfo<'c, 'h, Self>,
        context: &'c Entry,
    ) -> OperationResult<FileInfo> {
        self.info(context)
    }

    fn find_files(
        &'h self,
        _file_name: &U16CStr,
        mut fill_find_data: impl FnMut(&FindData) -> Result<(), FillDataError>,
        _info: &OperationInfo<'c, 'h, Self>,
        context: &'c Entry,
    ) -> OperationResult<()> {
        let key = context.key();
        let items = self
            .rt
            .block_on(self.vfs.shown_listing(&key, NameRules::WINDOWS))
            .map_err(|e| err(&e))?;
        let writable = self.vfs.writable(&key);
        for (shown, item) in items {
            let Ok(file_name) = U16CString::from_str(&shown) else {
                continue;
            };
            let t = win::system_time(item.attr.mtime_ns);
            let data = FindData {
                attributes: win::file_attributes(&shown, &item.attr, writable),
                creation_time: t,
                last_access_time: t,
                last_write_time: t,
                file_size: if item.attr.kind == NodeKind::Dir {
                    0
                } else {
                    item.attr.size
                },
                file_name,
            };
            match fill_find_data(&data) {
                // Longer than Windows' 260 characters: not shown.
                Ok(()) | Err(FillDataError::NameTooLong) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    fn set_file_attributes(
        &'h self,
        _file_name: &U16CStr,
        _file_attributes: u32,
        _info: &OperationInfo<'c, 'h, Self>,
        context: &'c Entry,
    ) -> OperationResult<()> {
        // Hidden, archive and the like have no meaning between systems.
        // Every copy sets them, so they are accepted and not kept.
        self.may_delete(context)
    }

    fn set_file_time(
        &'h self,
        _file_name: &U16CStr,
        _creation_time: FileTimeOperation,
        _last_access_time: FileTimeOperation,
        last_write_time: FileTimeOperation,
        _info: &OperationInfo<'c, 'h, Self>,
        context: &'c Entry,
    ) -> OperationResult<()> {
        match last_write_time {
            FileTimeOperation::SetTime(t) => self.change(
                context,
                Change {
                    mtime_ns: Some(win::unix_ns(t)),
                    ..Change::default()
                },
            ),
            _ => Ok(()),
        }
    }

    fn delete_file(
        &'h self,
        _file_name: &U16CStr,
        _info: &OperationInfo<'c, 'h, Self>,
        context: &'c Entry,
    ) -> OperationResult<()> {
        self.may_delete(context)
    }

    fn delete_directory(
        &'h self,
        _file_name: &U16CStr,
        info: &OperationInfo<'c, 'h, Self>,
        context: &'c Entry,
    ) -> OperationResult<()> {
        if !info.delete_on_close() {
            return Ok(());
        }
        self.may_delete(context)?;
        let inside = self
            .rt
            .block_on(self.vfs.listing(&context.key()))
            .map_err(|e| err(&e))?;
        if inside.is_empty() {
            Ok(())
        } else {
            Err(status::DIRECTORY_NOT_EMPTY)
        }
    }

    fn move_file(
        &'h self,
        _file_name: &U16CStr,
        new_file_name: &U16CStr,
        replace_if_existing: bool,
        _info: &OperationInfo<'c, 'h, Self>,
        context: &'c Entry,
    ) -> OperationResult<()> {
        let from = context.key();
        let (mut to, there, name, _) = self.slot(new_file_name)?;
        if to == from {
            // `a.txt` → `A.txt`: the old name matched itself.
            to = from.parent().child(&crate::names::from_windows(&name));
        } else if there.is_some() && !replace_if_existing {
            return Err(status::OBJECT_NAME_COLLISION);
        }
        self.rt
            .block_on(self.vfs.rename(&from, &to, replace_if_existing))
            .map_err(|e| err(&e))?;
        *lock(&context.key) = to;
        Ok(())
    }

    fn set_end_of_file(
        &'h self,
        _file_name: &U16CStr,
        offset: i64,
        _info: &OperationInfo<'c, 'h, Self>,
        context: &'c Entry,
    ) -> OperationResult<()> {
        let size = u64::try_from(offset).map_err(|_| status::UNEXPECTED_IO_ERROR)?;
        if self.attr(context)?.size == size {
            return Ok(());
        }
        context.wrote.store(true, Ordering::Relaxed);
        self.change(
            context,
            Change {
                size: Some(size),
                ..Change::default()
            },
        )
    }

    fn set_allocation_size(
        &'h self,
        file_name: &U16CStr,
        alloc_size: i64,
        info: &OperationInfo<'c, 'h, Self>,
        context: &'c Entry,
    ) -> OperationResult<()> {
        // Reserving space changes nothing; less than the file holds cuts it.
        let size = u64::try_from(alloc_size).map_err(|_| status::UNEXPECTED_IO_ERROR)?;
        if size < self.attr(context)?.size {
            self.set_end_of_file(file_name, alloc_size, info, context)
        } else {
            Ok(())
        }
    }

    fn get_disk_free_space(
        &'h self,
        _info: &OperationInfo<'c, 'h, Self>,
    ) -> OperationResult<DiskSpaceInfo> {
        Ok(DiskSpaceInfo {
            byte_count: CLAIMED_SPACE,
            free_byte_count: CLAIMED_SPACE,
            available_byte_count: CLAIMED_SPACE,
        })
    }

    fn get_volume_information(
        &'h self,
        _info: &OperationInfo<'c, 'h, Self>,
    ) -> OperationResult<VolumeInfo> {
        let wide = |s: &str| U16CString::from_str(s).map_err(|_| status::UNEXPECTED_IO_ERROR);
        Ok(VolumeInfo {
            name: wide("Hopdir")?,
            serial_number: 0x484F_5044, // "HOPD"
            max_component_length: 255,
            fs_flags: win::VOLUME_FLAGS,
            // Some programs only trust volumes that call themselves NTFS.
            fs_name: wide("NTFS")?,
        })
    }

    fn mounted(
        &'h self,
        _mount_point: &U16CStr,
        _info: &OperationInfo<'c, 'h, Self>,
    ) -> OperationResult<()> {
        Ok(())
    }

    fn unmounted(&'h self, _info: &OperationInfo<'c, 'h, Self>) -> OperationResult<()> {
        Ok(())
    }
}

/// A mounted drive or folder. Dropping it does not unmount; call
/// [`DokanMount::unmount`].
pub struct DokanMount {
    point: U16CString,
    path: PathBuf,
    thread: Option<thread::JoinHandle<()>>,
    presence: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for DokanMount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DokanMount")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// Mounts `vfs` at `point`: a drive (`H:\`) or an empty folder on
/// an NTFS volume. Requests run on `rt`. Blocks until the drive is up.
pub fn mount<B: Backend>(vfs: Arc<Vfs<B>>, point: &Path, rt: Handle) -> io::Result<DokanMount> {
    if !installed() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Dokany is not installed (dokan2.dll not found); install it from the Hopdir installer or https://github.com/dokan-dev/dokany/releases",
        ));
    }
    INIT.call_once(dokan::init);
    let wide = U16CString::from_os_str(point.as_os_str())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let (tx, rx) = mpsc::channel::<Result<FileSystemHandle, String>>();
    let handler = Handler {
        vfs: Arc::clone(&vfs),
        rt: rt.clone(),
    };
    let w = wide.clone();
    let thread = thread::Builder::new()
        .name("hopdir-dokan".into())
        .spawn(move || {
            let options = MountOptions {
                // Only this user's logon session sees the drive.
                flags: MountFlags::CURRENT_SESSION,
                timeout: REQUEST_TIMEOUT,
                ..Default::default()
            };
            let mut mounter = FileSystemMounter::new(&handler, &w, &options);
            match mounter.mount() {
                Ok(fs) => {
                    let _ = tx.send(Ok(fs.instance()));
                    // Blocks until the drive is unmounted.
                    drop(fs);
                }
                Err(e) => {
                    let _ = tx.send(Err(e.to_string()));
                }
            }
        })?;
    let instance = match rx.recv() {
        Ok(Ok(i)) => i,
        Ok(Err(e)) => {
            let _ = thread.join();
            return Err(io::Error::other(format!("Dokany: {e}")));
        }
        Err(_) => {
            let _ = thread.join();
            return Err(io::Error::other("Dokany mount thread ended"));
        }
    };
    let base = point.to_owned();
    let presence = rt.spawn(async move {
        let shown = || -> std::collections::BTreeMap<String, crate::Icon> {
            let b = vfs.backend();
            let icon = |d: String| {
                let i = b.icon(&d);
                (d, i)
            };
            b.online_devices().into_iter().map(icon).collect()
        };
        let mut known = shown();
        let mut tick = tokio::time::interval(PRESENCE_EVERY);
        loop {
            tick.tick().await;
            let now = shown();
            let gone = known.keys().filter(|d| !now.contains_key(*d));
            let new = now.iter().filter(|(d, i)| known.get(*d) != Some(i));
            for name in gone.chain(new.map(|(d, _)| d)) {
                let folder = crate::names::to_windows(name);
                let Ok(path) = U16CString::from_os_str(base.join(folder.as_ref()).as_os_str())
                else {
                    continue;
                };
                let (was, is) = (known.contains_key(name), now.contains_key(name));
                // Tells Explorer windows to refresh the top level.
                let _ = tokio::task::spawn_blocking(move || {
                    match (was, is) {
                        // Another icon (ADR 0112).
                        (true, true) => dokan::notify_update(instance, &path),
                        (_, true) => dokan::notify_create(instance, &path, true),
                        (_, false) => dokan::notify_delete(instance, &path, true),
                    }
                })
                .await;
            }
            known = now;
        }
    });
    Ok(DokanMount {
        point: wide,
        path: point.to_owned(),
        thread: Some(thread),
        presence,
    })
}

impl DokanMount {
    /// Where it is mounted.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Unmounts and waits for the driver to let go. Blocks.
    pub fn unmount(mut self) -> io::Result<()> {
        self.presence.abort();
        if !dokan::unmount(&self.point) {
            return Err(io::Error::other(format!(
                "Dokany could not unmount {}",
                self.path.display()
            )));
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        Ok(())
    }
}

impl Drop for DokanMount {
    fn drop(&mut self) {
        self.presence.abort();
    }
}
