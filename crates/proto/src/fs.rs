//! Bodies of the reading file operations (README §7.1, ADR 0020). Those that
//! change files are in [`crate::write`].
//!
//! Nodes are addressed by **path**: a share name plus a list of name
//! components. The protocol has no server-side node table. Every request is
//! resolved and checked again on the owner, and a path stays valid across
//! restarts. A client that wants inode numbers (FUSE, NFS) keeps its own
//! mapping. Open files are the only server-side state: [`Open`] returns a
//! handle that [`Read`] and [`Close`] use, scoped to the connection.
//!
//! Names are UTF-8 strings. Each component is one name: never empty, never
//! `.` or `..`, and never containing `/` or NUL. The owner applies further
//! rules for its own OS (ADR 0020).

use serde::{Deserialize, Serialize};

use crate::{Body, MessageKind};

/// A node inside a share.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NodePath {
    /// Share name, as listed by [`ListShares`].
    pub share: String,
    /// Name components below the share root. Empty for the root itself.
    pub path: Vec<String>,
}

impl NodePath {
    /// The root of a share.
    pub fn root(share: impl Into<String>) -> Self {
        Self {
            share: share.into(),
            path: Vec::new(),
        }
    }

    /// A child of this node.
    pub fn child(&self, name: impl Into<String>) -> Self {
        let mut path = self.path.clone();
        path.push(name.into());
        Self {
            share: self.share.clone(),
            path,
        }
    }
}

/// What a node is. Symbolic links that stay inside the share are followed
/// and reported as what they point to; others are not served.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeKind {
    /// A regular file.
    File,
    /// A directory.
    Dir,
    /// Anything else (device, socket, pipe). Listed, never opened.
    Other,
}

/// Set in [`Attr::mode`] of a share's root when the share is a whole drive
/// (`E:\`, `/`), so that others can show it as one (ADR 0079). Far above the
/// permission bits: devices that do not know it ignore it.
pub const MODE_DRIVE: u32 = 1 << 31;

/// Attributes of a node, with its version.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Attr {
    /// File, directory or other.
    pub kind: NodeKind,
    /// Size in bytes (0 for directories on some systems).
    pub size: u64,
    /// Last modification, nanoseconds since the Unix epoch (may be negative).
    pub mtime_ns: i64,
    /// POSIX permission bits on Unix owners. Synthesized on Windows owners
    /// (`0o444` or `0o555` for directories). What a device may change is in
    /// the owner's `ACCESS` event, not here (ADR 0076). Also holds
    /// [`MODE_DRIVE`].
    pub mode: u32,
    /// The owner's file identity (inode number on Unix), 0 if unknown.
    /// Stable while the file exists; may be reused after deletion.
    pub file_id: u64,
    /// Changes whenever the content or metadata of the node may have
    /// changed (README §7.1). Derived from size, mtime, change time and file
    /// identity. Equal versions mean a cache entry is still valid.
    pub version: u64,
}

impl Attr {
    /// Whether this is the root of a share that is a whole drive.
    pub fn is_drive(&self) -> bool {
        self.kind == NodeKind::Dir && self.mode & MODE_DRIVE != 0
    }
}

/// One directory entry.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DirEntry {
    /// Entry name (one component).
    pub name: String,
    /// Its attributes.
    pub attr: Attr,
}

/// A share this device serves.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ShareInfo {
    /// Share name.
    pub name: String,
    /// Attributes of the share root.
    pub attr: Attr,
}

/// `LIST_SHARES`: the shares this device serves.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListShares {}

impl Body for ListShares {
    const KIND: MessageKind = MessageKind::LIST_SHARES;
}

/// Answer to [`ListShares`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharesList {
    /// Shares, sorted by name.
    pub shares: Vec<ShareInfo>,
}

impl Body for SharesList {
    const KIND: MessageKind = MessageKind::LIST_SHARES;
}

/// `LOOKUP`: attributes of `name` inside `dir`. Answered with [`Attr`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lookup {
    /// The directory.
    pub dir: NodePath,
    /// One name component.
    pub name: String,
}

impl Body for Lookup {
    const KIND: MessageKind = MessageKind::LOOKUP;
}

/// `GETATTR`: attributes of a node. Answered with [`Attr`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetAttr {
    /// The node.
    pub node: NodePath,
}

impl Body for GetAttr {
    const KIND: MessageKind = MessageKind::GETATTR;
}

/// The answer to [`Lookup`] and [`GetAttr`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttrReply {
    /// The node's attributes.
    pub attr: Attr,
}

impl Body for AttrReply {
    const KIND: MessageKind = MessageKind::GETATTR;
}

/// `READDIRPLUS`: one page of a directory's entries with attributes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadDirPlus {
    /// The directory.
    pub dir: NodePath,
    /// 0 for the first page, then the previous answer's `next`.
    pub cookie: u64,
    /// Most entries wanted. The owner may return fewer (it caps at
    /// [`READDIR_MAX_ENTRIES`]).
    pub max_entries: u32,
}

impl Body for ReadDirPlus {
    const KIND: MessageKind = MessageKind::READDIRPLUS;
}

/// The most entries one [`ReadDirPlus`] page returns.
pub const READDIR_MAX_ENTRIES: u32 = 4096;

/// Answer to [`ReadDirPlus`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirPage {
    /// Attributes of the directory itself. If its version changes between
    /// pages, the listing changed while it was being read.
    pub dir: Attr,
    /// Entries, sorted by name (byte order).
    pub entries: Vec<DirEntry>,
    /// Cookie for the next page; `None` when this was the last.
    pub next: Option<u64>,
}

impl Body for DirPage {
    const KIND: MessageKind = MessageKind::READDIRPLUS;
}

/// `OPEN`: open a file for reading.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Open {
    /// The file.
    pub node: NodePath,
}

impl Body for Open {
    const KIND: MessageKind = MessageKind::OPEN;
}

/// Answer to [`Open`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Opened {
    /// Handle for [`Read`] and [`Close`], valid on this connection only.
    pub handle: u64,
    /// Attributes at open time.
    pub attr: Attr,
}

impl Body for Opened {
    const KIND: MessageKind = MessageKind::OPEN;
}

/// `READ`: sent as the request frame of a **data stream**. The owner answers
/// with the raw bytes (fewer at end of file) and finishes the stream. On
/// failure it resets the stream with an [`crate::ErrorCode`] value as the
/// QUIC error code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Read {
    /// From [`Opened`].
    pub handle: u64,
    /// Byte offset.
    pub offset: u64,
    /// Bytes wanted, at most [`READ_MAX_LEN`].
    pub len: u32,
}

impl Body for Read {
    const KIND: MessageKind = MessageKind::READ;
}

/// The largest [`Read`] length. Clients pipeline several reads for more.
pub const READ_MAX_LEN: u32 = 64 * 1024 * 1024;

/// `CLOSE`: release a handle. Answered with an empty [`Closed`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Close {
    /// From [`Opened`].
    pub handle: u64,
}

impl Body for Close {
    const KIND: MessageKind = MessageKind::CLOSE;
}

/// Answer to [`Close`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Closed {}

impl Body for Closed {
    const KIND: MessageKind = MessageKind::CLOSE;
}

/// `WATCH`: start or stop change notifications for a share. Answered with
/// an empty [`Watching`]. While on, the owner sends [`Changed`] events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Watch {
    /// Share name.
    pub share: String,
    /// `true` to start, `false` to stop.
    pub on: bool,
}

impl Body for Watch {
    const KIND: MessageKind = MessageKind::WATCH;
}

/// Answer to [`Watch`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Watching {}

impl Body for Watching {
    const KIND: MessageKind = MessageKind::WATCH;
}

/// `CHANGED` event (request id 0): nodes in a watched share changed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Changed {
    /// Share name.
    pub share: String,
    /// Changed nodes, relative to the share root. A directory's entry list
    /// changed when one of its children is listed.
    pub paths: Vec<Vec<String>>,
    /// Too many changes, or some could not be mapped: treat everything in
    /// the share as possibly changed.
    pub overflow: bool,
}

impl Body for Changed {
    const KIND: MessageKind = MessageKind::CHANGED;
}

/// `LEASE_ACQUIRE`: ask to cache a node's attributes and data until the
/// owner recalls the lease (README §8.2). Needs capability `LEASES`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseAcquire {
    /// The node (a file, or a directory for its listing).
    pub node: NodePath,
}

impl Body for LeaseAcquire {
    const KIND: MessageKind = MessageKind::LEASE_ACQUIRE;
}

/// Answer to [`LeaseAcquire`]: the lease and the attributes it covers. The
/// cached copy stays valid until [`LeaseRecall`] names the lease or the
/// connection closes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Leased {
    /// Lease id, unique on this connection.
    pub lease: u64,
    /// Attributes at grant time.
    pub attr: Attr,
}

impl Body for Leased {
    const KIND: MessageKind = MessageKind::LEASE_ACQUIRE;
}

/// Most leases one connection may hold. More get `LIMIT`.
pub const MAX_LEASES: usize = 65_536;

/// `LEASE_RELEASE`: give leases back. Answered with an empty [`Released`].
/// Unknown ids are ignored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRelease {
    /// Lease ids.
    pub leases: Vec<u64>,
}

impl Body for LeaseRelease {
    const KIND: MessageKind = MessageKind::LEASE_RELEASE;
}

/// Answer to [`LeaseRelease`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Released {}

impl Body for Released {
    const KIND: MessageKind = MessageKind::LEASE_RELEASE;
}

/// `LEASE_RECALL` event (request id 0): the named nodes may have changed;
/// drop or revalidate what was cached under these leases. The leases are
/// gone; no answer is expected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRecall {
    /// Lease ids.
    pub leases: Vec<u64>,
}

impl Body for LeaseRecall {
    const KIND: MessageKind = MessageKind::LEASE_RECALL;
}

/// Event: the name the owner gives itself (ADR 0041). Sent on every
/// accepted connection after the handshake, and again when it changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceName {
    /// The name, as the user set it; receivers clean it before use.
    pub name: String,
}

impl Body for DeviceName {
    const KIND: MessageKind = MessageKind::DEVICE_NAME;
}

/// `CHUNK_HASHES`: content-defined chunks of an open file, for delta
/// transfer (README §8.4). Needs capability `CHUNK_HASHES`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkHashes {
    /// From [`Opened`].
    pub handle: u64,
}

impl Body for ChunkHashes {
    const KIND: MessageKind = MessageKind::CHUNK_HASHES;
}

/// Answer to [`ChunkHashes`]: FastCDC (2020) chunks with
/// [`CDC_MIN`]/[`CDC_AVG`]/[`CDC_MAX`] sizes, in file order, each with its
/// BLAKE3 hash. The lengths add up to the file size at `version`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkList {
    /// The file's version when hashed. If it differs from the version the
    /// client opened, the file changed in between.
    pub version: u64,
    /// `(length, BLAKE3 hash)` per chunk.
    pub chunks: Vec<(u32, [u8; 32])>,
}

impl Body for ChunkList {
    const KIND: MessageKind = MessageKind::CHUNK_HASHES;
}

/// Smallest content-defined chunk.
pub const CDC_MIN: u32 = 16 * 1024;
/// Average content-defined chunk.
pub const CDC_AVG: u32 = 64 * 1024;
/// Largest content-defined chunk.
pub const CDC_MAX: u32 = 256 * 1024;
/// Largest file the owner hashes for [`ChunkHashes`] (8 GiB, about 128k
/// chunks, which keeps the answer under the frame limit); larger
/// files get `LIMIT`.
pub const CHUNK_HASHES_MAX_FILE: u64 = 8 << 30;

/// `READ_PACKED`: like [`Read`] (same body, on a data stream), but the
/// answer is a sequence of blocks, each `[encoding: u8][length: u32 BE]`
/// followed by `length` bytes. Encoding [`PACK_RAW`] is the data as is;
/// [`PACK_ZSTD`] is one zstd frame of at most [`PACK_BLOCK`] bytes of
/// data. The owner compresses only data that compresses. Needs capability
/// `ZSTD`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadPacked(pub Read);

impl Body for ReadPacked {
    const KIND: MessageKind = MessageKind::READ_PACKED;
}

/// Block encoding: raw bytes.
pub const PACK_RAW: u8 = 0;
/// Block encoding: a zstd frame.
pub const PACK_ZSTD: u8 = 1;
/// Most data bytes in one block, before compression.
pub const PACK_BLOCK: u32 = 1024 * 1024;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::Frame;

    #[test]
    fn bodies_round_trip() {
        let node = NodePath::root("Photos").child("2024").child("a.jpg");
        let f = Frame::request(7, &Open { node: node.clone() }).unwrap();
        assert_eq!(f.decode::<Open>().unwrap().node, node);

        let attr = Attr {
            kind: NodeKind::File,
            size: 42,
            mtime_ns: -5,
            mode: 0o644,
            file_id: 9,
            version: 1,
        };
        let page = DirPage {
            dir: attr.clone(),
            entries: vec![DirEntry {
                name: "a".into(),
                attr,
            }],
            next: Some(1),
        };
        let f = Frame::response(7, &page).unwrap();
        assert!(f.kind.is_response());
        assert_eq!(f.decode::<DirPage>().unwrap(), page);
    }
}
