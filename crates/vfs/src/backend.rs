//! What a mount needs from the rest of Hopdir: the online devices, their
//! shares, metadata, file reads, and changes. `hopdir-core` implements it over a
//! running device, so this crate stays independent of the network and the
//! cache (README §4).

use std::sync::Arc;

use bytes::Bytes;
use futures_util::future::BoxFuture;
use hopdir_proto::{
    fs::{Attr, DirEntry, NodePath},
    write::SetAttr,
};

use crate::Icon;

/// Why an operation failed, independent of the OS. Each adapter maps it to
/// its platform's error (`errno`, `NTSTATUS`, `nfsstat3`).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VfsError {
    /// No such device, share or file, or the device is offline.
    #[error("not found")]
    NotFound,
    /// A path component is not a folder.
    #[error("not a directory")]
    NotADirectory,
    /// A folder where a file was expected.
    #[error("is a directory")]
    IsADirectory,
    /// The owner refused access.
    #[error("permission denied")]
    PermissionDenied,
    /// A write to a computer that lets this device only read (ADR 0076).
    #[error("read-only file system")]
    ReadOnly,
    /// The name is taken.
    #[error("already exists")]
    AlreadyExists,
    /// A folder that should be empty is not.
    #[error("directory not empty")]
    NotEmpty,
    /// The owner's disk is full.
    #[error("no space left")]
    NoSpace,
    /// A rename to another computer or disk: the OS copies instead.
    #[error("on another device")]
    CrossDevice,
    /// Anything else (connection lost, file changed during the read…).
    #[error("I/O error: {0}")]
    Io(String),
}

/// Result of a backend call.
pub type VfsResult<T> = Result<T, VfsError>;

/// The data source of a mount. Arguments are owned, so the futures can run
/// on any task.
pub trait Backend: Send + Sync + 'static {
    /// An open file.
    type File: Send + Sync + 'static;

    /// Names of the devices that are online now. Must be cheap: it is called
    /// on every root listing and by the presence watcher.
    fn online_devices(&self) -> Vec<String>;

    /// The shares of `device`, as entries named after the share.
    fn shares(&self, device: String) -> BoxFuture<'static, VfsResult<Vec<DirEntry>>>;

    /// Metadata of `node` on `device`.
    fn getattr(&self, device: String, node: NodePath) -> BoxFuture<'static, VfsResult<Attr>>;

    /// Entries of the folder `node` on `device`.
    fn readdir(
        &self,
        device: String,
        node: NodePath,
    ) -> BoxFuture<'static, VfsResult<Vec<DirEntry>>>;

    /// Opens the file `node` for reading; returns it with its attributes.
    fn open(
        &self,
        device: String,
        node: NodePath,
    ) -> BoxFuture<'static, VfsResult<(Arc<Self::File>, Attr)>>;

    /// `len` bytes at `offset` (fewer at end of file).
    fn read(
        &self,
        file: Arc<Self::File>,
        offset: u64,
        len: u32,
    ) -> BoxFuture<'static, VfsResult<Bytes>>;

    /// The file is closed: no more reads will come.
    fn close(&self, file: Arc<Self::File>) -> BoxFuture<'static, ()>;

    /// The icon of `device`, for its folder. Must be
    /// cheap: no network traffic.
    fn icon(&self, device: &str) -> Icon;

    /// Whether `device` lets this one change files. Must be cheap: it
    /// decides the permission bits of every entry shown.
    fn writable(&self, device: &str) -> bool;

    /// An empty file; one that is there is kept unless `exclusive`.
    fn create(
        &self,
        device: String,
        node: NodePath,
        exclusive: bool,
        mode: Option<u32>,
    ) -> BoxFuture<'static, VfsResult<Attr>>;

    /// Writes all of `data` at `offset`.
    fn write(
        &self,
        device: String,
        node: NodePath,
        offset: u64,
        data: Bytes,
    ) -> BoxFuture<'static, VfsResult<Attr>>;

    /// What was written is on the owner's disk when this returns.
    fn fsync(&self, device: String, node: NodePath) -> BoxFuture<'static, VfsResult<Attr>>;

    /// A new folder.
    fn mkdir(&self, device: String, node: NodePath) -> BoxFuture<'static, VfsResult<Attr>>;

    /// Changes size, time or permission bits.
    fn setattr(&self, device: String, req: SetAttr) -> BoxFuture<'static, VfsResult<Attr>>;

    /// Renames or moves within `device`.
    fn rename(
        &self,
        device: String,
        from: NodePath,
        to: NodePath,
        replace: bool,
    ) -> BoxFuture<'static, VfsResult<Attr>>;

    /// Moves to the owner's Trash; with `empty_dir_only`, removes a folder
    /// that must be empty.
    fn trash(
        &self,
        device: String,
        node: NodePath,
        empty_dir_only: bool,
    ) -> BoxFuture<'static, VfsResult<()>>;
}
