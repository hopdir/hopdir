//! The Windows side of a mount, as pure rules: how paths arrive, which
//! opens are refused, and how errors and attributes are reported (ADR
//! 0030). The Dokany adapter ([`crate::dokan`]) only glues these to the
//! driver, so they are tested on every OS.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hopdir_proto::fs::{Attr, NodeKind};

use crate::{Icon, VfsError};

/// NTSTATUS values used by the mount (from `ntstatus.h`).
pub mod status {
    #![allow(clippy::cast_possible_wrap)] // NTSTATUS is a signed view of these codes.
    /// A change on a computer that lets this device only read (ADR 0076):
    /// Explorer says "The media is write protected".
    pub const MEDIA_WRITE_PROTECTED: i32 = 0xC000_00A2_u32 as i32;
    /// No such file.
    pub const OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
    /// A folder on the way is missing or is a file.
    pub const OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003A_u32 as i32;
    /// Creating something that exists.
    pub const OBJECT_NAME_COLLISION: i32 = 0xC000_0035_u32 as i32;
    /// A folder was opened as a file.
    pub const FILE_IS_A_DIRECTORY: i32 = 0xC000_00BA_u32 as i32;
    /// A file was opened as a folder.
    pub const NOT_A_DIRECTORY: i32 = 0xC000_0103_u32 as i32;
    /// The owner refused.
    pub const ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;
    /// A folder that should be empty is not.
    pub const DIRECTORY_NOT_EMPTY: i32 = 0xC000_0101_u32 as i32;
    /// The owner's disk is full.
    pub const DISK_FULL: i32 = 0xC000_007F_u32 as i32;
    /// A move to another computer or disk: Explorer copies instead.
    pub const NOT_SAME_DEVICE: i32 = 0xC000_00D4_u32 as i32;
    /// Anything else (connection lost…).
    pub const UNEXPECTED_IO_ERROR: i32 = 0xC000_00E9_u32 as i32;
    /// The name is not a valid name (an alternate data stream, for one).
    pub const OBJECT_NAME_INVALID: i32 = 0xC000_0033_u32 as i32;
}

/// `ZwCreateFile` create dispositions.
pub mod disposition {
    /// Replace or create.
    pub const SUPERSEDE: u32 = 0;
    /// Open; fail if missing.
    pub const OPEN: u32 = 1;
    /// Create; fail if it exists.
    pub const CREATE: u32 = 2;
    /// Open or create.
    pub const OPEN_IF: u32 = 3;
    /// Open and truncate; fail if missing.
    pub const OVERWRITE: u32 = 4;
    /// Open and truncate, or create.
    pub const OVERWRITE_IF: u32 = 5;
}

/// `ZwCreateFile` create options that matter here.
pub mod options {
    /// The target must be a folder.
    pub const DIRECTORY_FILE: u32 = 0x0000_0001;
    /// The target must not be a folder.
    pub const NON_DIRECTORY_FILE: u32 = 0x0000_0040;
    /// Delete when the last handle closes.
    pub const DELETE_ON_CLOSE: u32 = 0x0000_1000;
}

/// Access rights that would change something. Asking for any of them on a
/// computer that lets this device only read is refused with
/// [`status::MEDIA_WRITE_PROTECTED`], so a save or a delete fails at once
/// with Windows' read-only message.
pub const WRITE_ACCESS: u32 = 0x0000_0002 // FILE_WRITE_DATA / ADD_FILE
    | 0x0000_0004 // FILE_APPEND_DATA / ADD_SUBDIRECTORY
    | 0x0000_0010 // FILE_WRITE_EA
    | 0x0000_0040 // FILE_DELETE_CHILD
    | 0x0000_0100 // FILE_WRITE_ATTRIBUTES
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE

/// File attributes reported for every entry.
pub mod attributes {
    /// Read-only.
    pub const READONLY: u32 = 0x0000_0001;
    /// Hidden (Unix dot files).
    pub const HIDDEN: u32 = 0x0000_0002;
    /// A folder.
    pub const DIRECTORY: u32 = 0x0000_0010;
    /// None of the others.
    pub const NORMAL: u32 = 0x0000_0080;
}

/// `GetVolumeInformation` flags: names keep their case and are Unicode.
pub const VOLUME_FLAGS: u32 = 0x0000_0002 // FILE_CASE_PRESERVED_NAMES
    | 0x0000_0004; // FILE_UNICODE_ON_DISK

/// The NTSTATUS for a failed operation.
pub fn status_of(e: &VfsError) -> i32 {
    match e {
        VfsError::NotFound => status::OBJECT_NAME_NOT_FOUND,
        VfsError::NotADirectory => status::OBJECT_PATH_NOT_FOUND,
        VfsError::IsADirectory => status::FILE_IS_A_DIRECTORY,
        VfsError::PermissionDenied => status::ACCESS_DENIED,
        VfsError::ReadOnly => status::MEDIA_WRITE_PROTECTED,
        VfsError::AlreadyExists => status::OBJECT_NAME_COLLISION,
        VfsError::NotEmpty => status::DIRECTORY_NOT_EMPTY,
        VfsError::NoSpace => status::DISK_FULL,
        VfsError::CrossDevice => status::NOT_SAME_DEVICE,
        VfsError::Io(_) => status::UNEXPECTED_IO_ERROR,
    }
}

/// The components of a path as Dokany passes it (`\dev\share\a.txt`).
/// A trailing `::$DATA` (the main data stream) is dropped; any other
/// stream is refused, as Hopdir has none.
pub fn split_path(path: &str) -> Result<Vec<&str>, i32> {
    let mut parts: Vec<&str> = path.split('\\').filter(|p| !p.is_empty()).collect();
    if let Some(last) = parts.last_mut()
        && let Some(i) = last.find(':')
    {
        if !last[i..].eq_ignore_ascii_case("::$DATA") {
            return Err(status::OBJECT_NAME_NOT_FOUND);
        }
        *last = &last[..i];
    }
    if parts.iter().any(|p| p.contains(':') || p.is_empty()) {
        return Err(status::OBJECT_NAME_INVALID);
    }
    Ok(parts)
}

/// What a `create_file` call wants.
#[derive(Clone, Copy, Debug)]
pub struct CreateRequest {
    /// Requested access rights.
    pub access: u32,
    /// One of [`disposition`].
    pub disposition: u32,
    /// Create options ([`options`]).
    pub options: u32,
}

/// What to do for a [`CreateRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Create {
    /// Open what is there.
    Open,
    /// Open the file that is there and empty it.
    Truncate,
    /// Make a new file.
    NewFile,
    /// Make a new folder.
    NewFolder,
}

/// Decides a `create_file` on an existing entry (`Some(is_dir)`) or a
/// missing one (`None`), in a place where this device may write or not.
pub fn check_create(
    req: CreateRequest,
    existing: Option<bool>,
    writable: bool,
) -> Result<Create, i32> {
    use disposition::{CREATE, OPEN, OPEN_IF, OVERWRITE, OVERWRITE_IF, SUPERSEDE};
    let Some(is_dir) = existing else {
        return match req.disposition {
            // Creating anything is a write.
            SUPERSEDE | CREATE | OPEN_IF | OVERWRITE_IF if !writable => {
                Err(status::MEDIA_WRITE_PROTECTED)
            }
            SUPERSEDE | CREATE | OPEN_IF | OVERWRITE_IF => {
                Ok(if req.options & options::DIRECTORY_FILE != 0 {
                    Create::NewFolder
                } else {
                    Create::NewFile
                })
            }
            _ => Err(status::OBJECT_NAME_NOT_FOUND),
        };
    };
    let empty = match req.disposition {
        CREATE => return Err(status::OBJECT_NAME_COLLISION),
        SUPERSEDE | OVERWRITE | OVERWRITE_IF => true,
        OPEN | OPEN_IF => false,
        _ => return Err(status::OBJECT_NAME_INVALID),
    };
    let changes =
        empty || req.access & WRITE_ACCESS != 0 || req.options & options::DELETE_ON_CLOSE != 0;
    if changes && !writable {
        return Err(status::MEDIA_WRITE_PROTECTED);
    }
    if is_dir && (empty || req.options & options::NON_DIRECTORY_FILE != 0) {
        return Err(status::FILE_IS_A_DIRECTORY);
    }
    if !is_dir && req.options & options::DIRECTORY_FILE != 0 {
        return Err(status::NOT_A_DIRECTORY);
    }
    Ok(if empty {
        Create::Truncate
    } else {
        Create::Open
    })
}

/// How much of a write of `len` bytes at `offset` counts, in a file of
/// `size` bytes. The cache manager writes whole pages (`paging`) and must
/// not make the file longer.
pub fn write_len(offset: u64, len: usize, size: u64, paging: bool) -> usize {
    if !paging {
        return len;
    }
    let room = size.saturating_sub(offset);
    len.min(usize::try_from(room).unwrap_or(usize::MAX))
}

/// The file Explorer reads a folder's icon from.
pub const DESKTOP_INI: &str = "desktop.ini";

/// What a shared drive's folder answers for [`DESKTOP_INI`] when the drive
/// has none of its own: Windows' icon of a disk (`SIID_DRIVEFIXED`).
pub const DRIVE_INI: &[u8] =
    b"[.ShellClassInfo]\r\nIconResource=%SystemRoot%\\System32\\imageres.dll,-32\r\n";

/// The content of `name` in the folder `parent`, where there is nothing of
/// that name, if the mount answers for it: [`DRIVE_INI`] in a shared drive,
/// and the icon of a computer (`icon`) in its folder.
pub fn made_up(parent: &Attr, icon: Option<Icon>, name: &str) -> Option<&'static [u8]> {
    if let Some(i) = icon {
        i.explorer_file(name)
    } else if parent.is_drive() && name.eq_ignore_ascii_case(DESKTOP_INI) {
        Some(DRIVE_INI)
    } else {
        None
    }
}

/// Whether `req` can open a made-up file. Only to read: writing makes a
/// real file, where one can be made.
pub fn only_reads(req: CreateRequest) -> bool {
    req.disposition == disposition::OPEN
        && req.access & WRITE_ACCESS == 0
        && req.options & (options::DELETE_ON_CLOSE | options::DIRECTORY_FILE) == 0
}

/// Windows attributes of an entry named `name`.
pub fn file_attributes(name: &str, attr: &Attr, writable: bool) -> u32 {
    // Explorer looks for a folder's own icon only if it is read-only, which
    // means nothing else on a folder.
    let mut a = if writable && !attr.is_drive() {
        0
    } else {
        attributes::READONLY
    };
    if attr.kind == NodeKind::Dir {
        a |= attributes::DIRECTORY;
    }
    if name.starts_with('.') && name.len() > 1 {
        a |= attributes::HIDDEN;
    }
    // "No attributes" has a value of its own.
    if a == 0 { attributes::NORMAL } else { a }
}

/// A modification time in nanoseconds since the Unix epoch as a
/// `SystemTime`.
pub fn system_time(ns: i64) -> SystemTime {
    let d = Duration::from_nanos(ns.unsigned_abs());
    if ns >= 0 {
        UNIX_EPOCH + d
    } else {
        UNIX_EPOCH.checked_sub(d).unwrap_or(UNIX_EPOCH)
    }
}

/// A `SystemTime` in nanoseconds since the Unix epoch.
pub fn unix_ns(t: SystemTime) -> i64 {
    let ns = |d: Duration| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX);
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => ns(d),
        Err(e) => -ns(e.duration()),
    }
}

/// A 64-bit file index for an entry, from where it is in the tree; stable
/// while the mount runs.
pub fn file_index(key: &impl std::hash::Hash) -> u64 {
    use std::hash::Hasher as _;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut h);
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(access: u32, disposition: u32, options: u32) -> CreateRequest {
        CreateRequest {
            access,
            disposition,
            options,
        }
    }

    const READ: u32 = 0x8000_0000 | 0x0012_0089; // GENERIC_READ | FILE_GENERIC_READ

    #[test]
    fn paths_split_and_streams_are_refused() {
        assert_eq!(split_path("\\").unwrap(), Vec::<&str>::new());
        assert_eq!(
            split_path("\\pc\\docs\\a.txt").unwrap(),
            ["pc", "docs", "a.txt"]
        );
        assert_eq!(split_path("\\pc\\a.txt::$DATA").unwrap(), ["pc", "a.txt"]);
        assert_eq!(split_path("\\pc\\a.txt::$data").unwrap(), ["pc", "a.txt"]);
        assert_eq!(
            split_path("\\pc\\a.txt:Zone.Identifier:$DATA"),
            Err(status::OBJECT_NAME_NOT_FOUND)
        );
        assert_eq!(split_path("\\pc:x\\a"), Err(status::OBJECT_NAME_INVALID));
        // A mapped colon is an ordinary character.
        assert_eq!(split_path("\\a\u{F03A}b").unwrap(), ["a\u{F03A}b"]);
    }

    #[test]
    fn opens_are_decided_by_the_device_rights() {
        use disposition::*;
        const ADD_FILE: u32 = 0x2;
        // Reading an existing file or folder, whatever the rights.
        for w in [false, true] {
            let open = |d, o, dir| check_create(req(READ, d, o), Some(dir), w);
            assert_eq!(open(OPEN, 0, false), Ok(Create::Open));
            assert_eq!(open(OPEN_IF, 0, true), Ok(Create::Open));
            assert_eq!(open(CREATE, 0, false), Err(status::OBJECT_NAME_COLLISION));
            // Missing, and the wrong kind.
            assert_eq!(
                check_create(req(READ, OPEN, 0), None, w),
                Err(status::OBJECT_NAME_NOT_FOUND)
            );
            assert_eq!(
                open(OPEN, options::NON_DIRECTORY_FILE, true),
                Err(status::FILE_IS_A_DIRECTORY)
            );
            assert_eq!(
                open(OPEN, options::DIRECTORY_FILE, false),
                Err(status::NOT_A_DIRECTORY)
            );
            // MAXIMUM_ALLOWED and SYNCHRONIZE are fine.
            assert_eq!(
                check_create(req(0x0210_0000, OPEN, 0), Some(false), w),
                Ok(Create::Open)
            );
        }

        // Only reading: any change fails with the read-only error.
        let ro = Err(status::MEDIA_WRITE_PROTECTED);
        for access in [0x2, 0x4, 0x100, 0x1_0000, 0x4000_0000, 0x1000_0000] {
            let r = req(access, OPEN, 0);
            assert_eq!(check_create(r, Some(false), false), ro, "{access:#x}");
            assert_eq!(check_create(r, Some(false), true), Ok(Create::Open));
        }
        for d in [OVERWRITE, SUPERSEDE, OVERWRITE_IF] {
            let r = req(READ, d, 0);
            assert_eq!(check_create(r, Some(false), false), ro);
            assert_eq!(check_create(r, Some(false), true), Ok(Create::Truncate));
            assert_eq!(
                check_create(r, Some(true), true),
                Err(status::FILE_IS_A_DIRECTORY)
            );
        }
        let del = req(READ, OPEN, options::DELETE_ON_CLOSE);
        assert_eq!(check_create(del, Some(false), false), ro);
        assert_eq!(check_create(del, Some(false), true), Ok(Create::Open));
        for d in [CREATE, OPEN_IF, OVERWRITE_IF, SUPERSEDE] {
            let file = req(ADD_FILE, d, 0);
            assert_eq!(check_create(file, None, false), ro, "new file, {d}");
            assert_eq!(check_create(file, None, true), Ok(Create::NewFile));
            let dir = req(READ, d, options::DIRECTORY_FILE);
            assert_eq!(check_create(dir, None, true), Ok(Create::NewFolder));
        }
    }

    #[test]
    fn a_shared_drive_has_an_icon() {
        let mut dir = Attr {
            kind: NodeKind::Dir,
            size: 0,
            mtime_ns: 0,
            mode: 0o555,
            file_id: 0,
            version: 0,
        };
        let req = |access, disposition| CreateRequest {
            access,
            disposition,
            options: 0,
        };
        let read = req(1, disposition::OPEN);
        assert_eq!(made_up(&dir, None, "desktop.ini"), None);
        assert_eq!(file_attributes("E", &dir, true), attributes::DIRECTORY);

        dir.mode |= hopdir_proto::fs::MODE_DRIVE;
        assert_eq!(made_up(&dir, None, "Desktop.ini"), Some(DRIVE_INI));
        assert_eq!(made_up(&dir, None, "a.txt"), None);
        assert!(only_reads(read));
        assert!(!only_reads(req(2, disposition::OPEN)));
        assert!(!only_reads(req(1, disposition::OPEN_IF)));
        assert_eq!(
            file_attributes("E", &dir, true),
            attributes::DIRECTORY | attributes::READONLY
        );
    }

    #[test]
    fn page_writes_never_grow_a_file() {
        assert_eq!(write_len(8, 100, 10, false), 100);
        assert_eq!(write_len(8, 100, 10, true), 2);
        assert_eq!(write_len(10, 100, 10, true), 0);
        assert_eq!(write_len(4096, 100, 10, true), 0);
    }

    #[test]
    fn attributes_errors_and_times() {
        // A multiple of 100 ns: Windows keeps file times in 100 ns steps,
        // so `SystemTime` there drops the rest.
        let file = Attr {
            kind: NodeKind::File,
            size: 1,
            mtime_ns: 1_500_000_000_123_456_700,
            mode: 0o644,
            file_id: 1,
            version: 1,
        };
        let dir = Attr {
            kind: NodeKind::Dir,
            ..file.clone()
        };
        assert_eq!(file_attributes("a.txt", &file, false), attributes::READONLY);
        assert_eq!(file_attributes("a.txt", &file, true), attributes::NORMAL);
        assert_eq!(
            file_attributes(".git", &dir, false),
            attributes::READONLY | attributes::DIRECTORY | attributes::HIDDEN
        );
        assert_eq!(
            status_of(&VfsError::ReadOnly),
            status::MEDIA_WRITE_PROTECTED
        );
        assert_eq!(
            status_of(&VfsError::NotFound),
            status::OBJECT_NAME_NOT_FOUND
        );
        assert_eq!(status::MEDIA_WRITE_PROTECTED as u32, 0xC000_00A2);
        assert_eq!(
            system_time(file.mtime_ns)
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            1_500_000_000_123_456_700
        );
        assert!(system_time(-1_000_000_000) < UNIX_EPOCH);
        for ns in [file.mtime_ns, -1_000_000_000, 0] {
            assert_eq!(unix_ns(system_time(ns)), ns);
        }
        assert_ne!(file_index(&("pc", "a")), file_index(&("pc", "b")));
    }
}
