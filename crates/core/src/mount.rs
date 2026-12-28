//! The combined file system of every online device, mounted as a folder
//! (README §9, ADR 0028). The daemon owns the mount, so it outlives the GUI.
//!
//! [`Backend`] connects the OS-neutral [`hopdir_vfs::Vfs`] to this device:
//! presence from the kept-open links, metadata and changes over the protocol,
//! file data through the cache ([`RemoteFile`]).

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use bytes::Bytes;
use futures_util::{FutureExt as _, future::BoxFuture};
use hopdir_proto::{
    ErrorCode,
    fs::{Attr, DirEntry, NodePath},
    write::SetAttr,
};
use hopdir_vfs::{VfsError, VfsResult};

use crate::{ClientError, Instance, RemoteFile, RemoteFs};

/// Serves a mount from a running device.
#[derive(Clone, Debug)]
pub struct Backend {
    inst: Instance,
}

impl Backend {
    /// A backend over `inst`.
    pub fn new(inst: Instance) -> Self {
        Self { inst }
    }

    /// Runs one change on `device`.
    fn on<T: Send + 'static, F>(
        &self,
        device: String,
        change: impl FnOnce(RemoteFs) -> F + Send + 'static,
    ) -> BoxFuture<'static, VfsResult<T>>
    where
        F: Future<Output = Result<T, ClientError>> + Send,
    {
        let inst = self.inst.clone();
        async move {
            let fs = remote(&inst, &device).await?;
            change(fs).await.map_err(|e| vfs_error(&e))
        }
        .boxed()
    }
}

fn vfs_error(e: &ClientError) -> VfsError {
    match e.code() {
        // A name the owner refuses (outside the share, or not valid on its
        // OS) cannot exist there.
        Some(ErrorCode::NOT_FOUND | ErrorCode::BAD_REQUEST) => VfsError::NotFound,
        Some(ErrorCode::NOT_A_DIRECTORY) => VfsError::NotADirectory,
        Some(ErrorCode::IS_A_DIRECTORY) => VfsError::IsADirectory,
        Some(ErrorCode::PERMISSION_DENIED) => VfsError::PermissionDenied,
        Some(ErrorCode::READ_ONLY) => VfsError::ReadOnly,
        Some(ErrorCode::ALREADY_EXISTS) => VfsError::AlreadyExists,
        Some(ErrorCode::NOT_EMPTY) => VfsError::NotEmpty,
        Some(ErrorCode::NO_SPACE) => VfsError::NoSpace,
        Some(ErrorCode::CROSS_DEVICE) => VfsError::CrossDevice,
        // Nothing was deleted; "not permitted" is the closest every OS has.
        Some(ErrorCode::NO_TRASH) => VfsError::PermissionDenied,
        _ => VfsError::Io(e.to_string()),
    }
}

async fn remote(inst: &Instance, device: &str) -> VfsResult<RemoteFs> {
    // Unknown or unreachable devices are simply not there (ADR 0003).
    inst.remote(device).await.map_err(|_| VfsError::NotFound)
}

impl hopdir_vfs::Backend for Backend {
    type File = RemoteFile;

    fn online_devices(&self) -> Vec<String> {
        // This device first, when it shares folders (ADR 0047): reads go
        // in process through the same request handling and path checks.
        let mut names: Vec<String> = self
            .inst
            .self_name()
            .filter(|_| self.inst.server().is_some())
            .into_iter()
            .collect();
        for d in self.inst.device_states() {
            if d.online && !names.contains(&d.name) {
                names.push(d.name);
            }
        }
        names
    }

    fn shares(&self, device: String) -> BoxFuture<'static, VfsResult<Vec<DirEntry>>> {
        let inst = self.inst.clone();
        async move {
            let fs = remote(&inst, &device).await?;
            Ok(fs
                .list_shares()
                .await
                .map_err(|e| vfs_error(&e))?
                .into_iter()
                .map(|s| DirEntry {
                    name: s.name,
                    attr: s.attr,
                })
                .collect())
        }
        .boxed()
    }

    fn getattr(&self, device: String, node: NodePath) -> BoxFuture<'static, VfsResult<Attr>> {
        let inst = self.inst.clone();
        async move {
            let fs = remote(&inst, &device).await?;
            // A held lease covers the attributes: no round trip.
            if let Some((_, attr)) = fs.session().lease(&node) {
                return Ok(attr);
            }
            fs.getattr(&node).await.map_err(|e| vfs_error(&e))
        }
        .boxed()
    }

    fn readdir(
        &self,
        device: String,
        node: NodePath,
    ) -> BoxFuture<'static, VfsResult<Vec<DirEntry>>> {
        let inst = self.inst.clone();
        async move {
            let fs = remote(&inst, &device).await?;
            fs.readdir(&node).await.map_err(|e| vfs_error(&e))
        }
        .boxed()
    }

    fn open(
        &self,
        device: String,
        node: NodePath,
    ) -> BoxFuture<'static, VfsResult<(Arc<RemoteFile>, Attr)>> {
        let inst = self.inst.clone();
        async move {
            let fs = remote(&inst, &device).await?;
            let file = RemoteFile::open(&fs, &node)
                .await
                .map_err(|e| vfs_error(&e))?;
            let attr = file.attr().clone();
            Ok((file, attr))
        }
        .boxed()
    }

    fn read(
        &self,
        file: Arc<RemoteFile>,
        offset: u64,
        len: u32,
    ) -> BoxFuture<'static, VfsResult<Bytes>> {
        async move { file.read(offset, len).await.map_err(|e| vfs_error(&e)) }.boxed()
    }

    fn close(&self, file: Arc<RemoteFile>) -> BoxFuture<'static, ()> {
        async move {
            if let Err(e) = file.finish().await {
                tracing::debug!(error = %e, "closing a mounted file");
            }
        }
        .boxed()
    }

    fn icon(&self, device: &str) -> hopdir_vfs::Icon {
        let look = self.inst.look_of(device);
        hopdir_vfs::Icon::of(look.icon.as_deref(), look.os.as_deref())
    }

    fn writable(&self, device: &str) -> bool {
        self.inst.writable(device)
    }

    fn create(
        &self,
        device: String,
        node: NodePath,
        exclusive: bool,
        mode: Option<u32>,
    ) -> BoxFuture<'static, VfsResult<Attr>> {
        self.on(device, move |fs| async move {
            fs.create(&node, exclusive, mode).await
        })
    }

    fn write(
        &self,
        device: String,
        node: NodePath,
        offset: u64,
        data: Bytes,
    ) -> BoxFuture<'static, VfsResult<Attr>> {
        self.on(device, move |fs| async move {
            fs.write(&node, offset, data).await
        })
    }

    fn fsync(&self, device: String, node: NodePath) -> BoxFuture<'static, VfsResult<Attr>> {
        self.on(device, move |fs| async move { fs.fsync(&node).await })
    }

    fn mkdir(&self, device: String, node: NodePath) -> BoxFuture<'static, VfsResult<Attr>> {
        self.on(device, move |fs| async move { fs.mkdir(&node).await })
    }

    fn setattr(&self, device: String, req: SetAttr) -> BoxFuture<'static, VfsResult<Attr>> {
        self.on(device, move |fs| async move { fs.setattr(&req).await })
    }

    fn rename(
        &self,
        device: String,
        from: NodePath,
        to: NodePath,
        replace: bool,
    ) -> BoxFuture<'static, VfsResult<Attr>> {
        self.on(device, move |fs| async move {
            fs.rename(&from, &to, replace).await
        })
    }

    fn trash(
        &self,
        device: String,
        node: NodePath,
        empty_dir_only: bool,
    ) -> BoxFuture<'static, VfsResult<()>> {
        self.on(device, move |fs| async move {
            fs.trash(&node, empty_dir_only).await
        })
    }
}

/// Where `hopdir mount` mounts when no folder is given: `~/Hopdir`, or on
/// Windows the first free drive letter from `H:` (for Hopdir) to `Z:`.
pub fn default_mount_point() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        ('H'..='Z')
            .map(|c| PathBuf::from(format!("{c}:\\")))
            .find(|p| !p.exists())
    }
    #[cfg(not(windows))]
    {
        std::env::home_dir().map(|h| h.join("Hopdir"))
    }
}

/// A drive letter written `H:`, `H:\` or `H:/`, as `H:\`.
pub fn drive_letter(s: &str) -> Option<PathBuf> {
    let mut chars = s.chars();
    let c = chars.next().filter(char::is_ascii_alphabetic)?;
    matches!(chars.as_str(), ":" | ":\\" | ":/")
        .then(|| PathBuf::from(format!("{}:\\", c.to_ascii_uppercase())))
}

/// A mounted file system. Dropping it unmounts.
#[derive(Debug)]
pub struct Mounted {
    path: PathBuf,
    #[cfg(target_os = "linux")]
    fuse: hopdir_vfs::fuse::FuseMount,
    #[cfg(windows)]
    dokan: hopdir_vfs::dokan::DokanMount,
    #[cfg(target_os = "macos")]
    nfs: hopdir_vfs::nfs::NfsServer,
}

impl Mounted {
    /// Where it is mounted.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Unmounts. Folders and files still open in it keep working until they
    /// are closed; the mount is already gone for everything else.
    #[cfg(target_os = "linux")]
    pub async fn unmount(self) -> Result<(), String> {
        let fuse = self.fuse;
        match tokio::task::spawn_blocking(move || fuse.unmount()).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ResourceBusy => {
                tracing::info!(
                    "unmounted; files still open in the mount keep it alive until closed"
                );
                Ok(())
            }
            Ok(Err(e)) => Err(format!("cannot unmount {}: {e}", self.path.display())),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Unmounts. Waits until Windows lets go of the drive.
    #[cfg(windows)]
    pub async fn unmount(self) -> Result<(), String> {
        let dokan = self.dokan;
        tokio::task::spawn_blocking(move || dokan.unmount())
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
    }

    /// Unmounts (forced if busy), then stops the NFS server.
    #[cfg(target_os = "macos")]
    pub async fn unmount(self) -> Result<(), String> {
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || hopdir_vfs::nfs::macos::unmount(&path))
            .await
            .map_err(|e| e.to_string())??;
        self.nfs.stop();
        Ok(())
    }

    /// Unmounts.
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    pub async fn unmount(self) -> Result<(), String> {
        Ok(())
    }
}

/// Mounts the combined file system of `inst` on `path` (created if
/// missing; must be an empty folder).
pub async fn mount(inst: &Instance, path: &Path) -> Result<Mounted, String> {
    #[cfg(windows)]
    if let Some(drive) = path.to_str().and_then(drive_letter) {
        return platform_mount(inst, &drive).await;
    }
    if !path.is_absolute() {
        return Err(format!("{}: give an absolute path", path.display()));
    }
    platform_mount(inst, path).await
}

#[cfg(target_os = "linux")]
async fn platform_mount(inst: &Instance, path: &Path) -> Result<Mounted, String> {
    let shown = path.display().to_string();
    let path = path.to_owned();
    let vfs = hopdir_vfs::Vfs::new(Backend::new(inst.clone()));
    let rt = tokio::runtime::Handle::current();
    let fuse = tokio::task::spawn_blocking(move || {
        hopdir_vfs::fuse::clear_stale(&path);
        std::fs::create_dir_all(&path).map_err(|e| format!("{shown}: {e}"))?;
        if std::fs::read_dir(&path)
            .map_err(|e| format!("{shown}: {e}"))?
            .next()
            .is_some()
        {
            return Err(format!("{shown} is not empty; mount on an empty folder"));
        }
        hopdir_vfs::fuse::mount(vfs, &path, rt).map_err(|e| {
            let hint = if e.kind() == std::io::ErrorKind::NotFound {
                " (install the fuse3 package, which provides fusermount3)"
            } else {
                ""
            };
            format!("cannot mount on {shown}: {e}{hint}")
        })
    })
    .await
    .map_err(|e| e.to_string())??;
    Ok(Mounted {
        path: fuse.path().to_owned(),
        fuse,
    })
}

/// Windows: a drive letter (`H:\`) or an empty folder, through Dokany.
#[cfg(windows)]
async fn platform_mount(inst: &Instance, path: &Path) -> Result<Mounted, String> {
    let shown = path.display().to_string();
    let path = path.to_owned();
    let vfs = hopdir_vfs::Vfs::new(Backend::new(inst.clone()));
    let rt = tokio::runtime::Handle::current();
    let dokan = tokio::task::spawn_blocking(move || {
        let is_drive = path.to_str().and_then(drive_letter).is_some();
        if is_drive {
            if path.exists() {
                return Err(format!(
                    "drive {shown} is already in use; pick another letter"
                ));
            }
        } else {
            std::fs::create_dir_all(&path).map_err(|e| format!("{shown}: {e}"))?;
            if std::fs::read_dir(&path)
                .map_err(|e| format!("{shown}: {e}"))?
                .next()
                .is_some()
            {
                return Err(format!("{shown} is not empty; mount on an empty folder"));
            }
        }
        hopdir_vfs::dokan::mount(vfs, &path, rt)
            .map_err(|e| format!("cannot mount on {shown}: {e}"))
    })
    .await
    .map_err(|e| e.to_string())??;
    Ok(Mounted {
        path: dokan.path().to_owned(),
        dokan,
    })
}

/// The combined file system of `inst` as an NFSv3 server on
/// 127.0.0.1 (the macOS mount, ADR 0031), for the user `uid`/`gid`.
pub async fn serve_nfs(
    inst: &Instance,
    uid: u32,
    gid: u32,
) -> std::io::Result<hopdir_vfs::nfs::NfsServer> {
    let vfs = hopdir_vfs::Vfs::new(Backend::new(inst.clone()));
    hopdir_vfs::nfs::serve(vfs, uid, gid).await
}

/// macOS: the NFS server, mounted on an empty folder with `mount_nfs`.
#[cfg(target_os = "macos")]
async fn platform_mount(inst: &Instance, path: &Path) -> Result<Mounted, String> {
    use std::os::unix::fs::MetadataExt as _;
    let shown = path.display().to_string();
    let p = path.to_owned();
    let meta = tokio::task::spawn_blocking(move || {
        hopdir_vfs::nfs::macos::clear_stale(&p);
        std::fs::create_dir_all(&p).map_err(|e| format!("{shown}: {e}"))?;
        if std::fs::read_dir(&p)
            .map_err(|e| format!("{shown}: {e}"))?
            .next()
            .is_some()
        {
            return Err(format!("{shown} is not empty; mount on an empty folder"));
        }
        std::fs::metadata(&p).map_err(|e| format!("{shown}: {e}"))
    })
    .await
    .map_err(|e| e.to_string())??;
    let nfs = serve_nfs(inst, meta.uid(), meta.gid())
        .await
        .map_err(|e| format!("cannot start the NFS server: {e}"))?;
    let (port, export, p) = (nfs.port(), nfs.export().to_owned(), path.to_owned());
    tokio::task::spawn_blocking(move || hopdir_vfs::nfs::macos::mount(port, &export, &p))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("cannot mount on {}: {e}", path.display()))?;
    Ok(Mounted {
        path: path.to_owned(),
        nfs,
    })
}

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
async fn platform_mount(_inst: &Instance, _path: &Path) -> Result<Mounted, String> {
    Err("mounting is not available on this OS".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_letters_are_recognised() {
        for s in ["H:", "h:\\", "H:/"] {
            assert_eq!(drive_letter(s), Some(PathBuf::from("H:\\")), "{s}");
        }
        for s in ["", "h", "1:", "HH", "H:\\x", "C:\\Users", "/mnt/h"] {
            assert_eq!(drive_letter(s), None, "{s}");
        }
    }
}
