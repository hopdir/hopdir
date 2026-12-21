//! Node attributes and versions (README §7.1).

use std::{fs::Metadata, time::SystemTime};

use hopdir_proto::fs::{Attr, MODE_DRIVE, NodeKind};

use crate::path::ShareRoot;

/// Builds the wire attributes for `meta` (already following links).
pub fn attr_of(meta: &Metadata) -> Attr {
    let kind = if meta.is_file() {
        NodeKind::File
    } else if meta.is_dir() {
        NodeKind::Dir
    } else {
        NodeKind::Other
    };
    let size = meta.len();
    let mtime_ns = meta.modified().map_or(0, system_time_ns);
    let os = os_fields(meta, kind);
    let version = version_of(kind, size, mtime_ns, os.change_ns, os.file_id, os.mode);
    Attr {
        kind,
        size,
        mtime_ns,
        mode: os.mode,
        file_id: os.file_id,
        version,
    }
}

/// [`attr_of`] for a share's own root: says whether it is a whole drive.
pub fn root_attr(root: &ShareRoot, meta: &Metadata) -> Attr {
    let mut attr = attr_of(meta);
    if root.is_drive() {
        attr.mode |= MODE_DRIVE;
    }
    attr
}

/// Nanoseconds since the Unix epoch, negative before it, saturating.
fn system_time_ns(t: SystemTime) -> i64 {
    match t.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_nanos()).unwrap_or(i64::MAX),
        Err(e) => i64::try_from(e.duration().as_nanos()).map_or(i64::MIN, |n| -n),
    }
}

struct OsFields {
    mode: u32,
    file_id: u64,
    /// Status-change time (Unix `ctime`) or, on Windows, creation time.
    change_ns: i64,
}

#[cfg(unix)]
fn os_fields(meta: &Metadata, _kind: NodeKind) -> OsFields {
    use std::os::unix::fs::MetadataExt;
    OsFields {
        mode: meta.mode() & 0o7777,
        file_id: meta.ino(),
        change_ns: meta
            .ctime()
            .saturating_mul(1_000_000_000)
            .saturating_add(meta.ctime_nsec()),
    }
}

#[cfg(windows)]
fn os_fields(meta: &Metadata, kind: NodeKind) -> OsFields {
    use std::os::windows::fs::MetadataExt;
    // The NTFS file index needs an open handle (unstable in std); 0 means
    // unknown. Creation time plus last write time and size still change on
    // every replacement and modification.
    OsFields {
        mode: if kind == NodeKind::Dir { 0o555 } else { 0o444 },
        file_id: 0,
        change_ns: i64::try_from(meta.creation_time()).unwrap_or(i64::MAX),
    }
}

#[cfg(not(any(unix, windows)))]
fn os_fields(_meta: &Metadata, kind: NodeKind) -> OsFields {
    OsFields {
        mode: if kind == NodeKind::Dir { 0o555 } else { 0o444 },
        file_id: 0,
        change_ns: 0,
    }
}

/// A stable 64-bit version token (FNV-1a over the fields that change when a
/// file changes). Stable across restarts and builds, so caches stay valid.
fn version_of(
    kind: NodeKind,
    size: u64,
    mtime_ns: i64,
    change_ns: i64,
    file_id: u64,
    mode: u32,
) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let kind_byte: u8 = match kind {
        NodeKind::File => 1,
        NodeKind::Dir => 2,
        NodeKind::Other => 3,
    };
    let mut h = OFFSET;
    let mut feed = |bytes: &[u8]| {
        for b in bytes {
            h ^= u64::from(*b);
            h = h.wrapping_mul(PRIME);
        }
    };
    feed(&[kind_byte]);
    feed(&size.to_le_bytes());
    feed(&mtime_ns.to_le_bytes());
    feed(&change_ns.to_le_bytes());
    feed(&file_id.to_le_bytes());
    feed(&mode.to_le_bytes());
    h
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn version_changes_with_content_and_is_stable_otherwise() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("f");
        std::fs::write(&f, b"one").unwrap();
        let a = attr_of(&std::fs::metadata(&f).unwrap());
        let b = attr_of(&std::fs::metadata(&f).unwrap());
        assert_eq!(a, b);
        assert_eq!(a.kind, NodeKind::File);
        assert_eq!(a.size, 3);
        std::fs::write(&f, b"three").unwrap();
        let c = attr_of(&std::fs::metadata(&f).unwrap());
        assert_ne!(a.version, c.version);
        let d = attr_of(&std::fs::metadata(dir.path()).unwrap());
        assert_eq!(d.kind, NodeKind::Dir);
    }

    #[test]
    fn version_hash_is_fixed() {
        // Pinned: a change here invalidates every client cache.
        assert_eq!(
            version_of(NodeKind::File, 1, 2, 3, 4, 5),
            0x366b6278ffbe957d
        );
    }

    #[test]
    fn times_before_the_epoch_are_negative() {
        let t = SystemTime::UNIX_EPOCH - std::time::Duration::from_secs(1);
        assert_eq!(system_time_ns(t), -1_000_000_000);
    }
}
