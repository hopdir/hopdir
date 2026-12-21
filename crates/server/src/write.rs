//! Changing files (ADR 0075): the disk side. Every function takes the share
//! root and the path from the network, checks it ([`crate::path`]), and only
//! then touches the disk. They block; the server runs them on its blocking
//! threads. Whether the device may write at all was decided before
//! ([`crate::server`], ADR 0076).

use std::{
    fs::{File, Metadata, OpenOptions},
    io,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use hopdir_proto::{
    ErrorCode,
    fs::Attr,
    write::{Create, PART_PREFIX, SetAttr},
};

use crate::{
    attr::attr_of,
    path::ShareRoot,
    server::{Refusal, io_refusal, path_refusal},
    trash::{TrashBin, is_litter},
};

type Result<T> = std::result::Result<T, Refusal>;

/// Permission bits a device may set: no set-user-id and the like.
#[cfg(unix)]
const MODE_BITS: u32 = 0o777;

fn io_err(e: io::Error) -> Refusal {
    io_refusal(&e)
}

fn require_file(meta: &Metadata) -> Result<()> {
    if meta.is_file() {
        Ok(())
    } else if meta.is_dir() {
        Err(Refusal::new(ErrorCode::IS_A_DIRECTORY, "is a directory"))
    } else {
        Err(Refusal::new(ErrorCode::BAD_REQUEST, "not a regular file"))
    }
}

/// Opens an existing regular file for writing. `local` is fully resolved, so
/// a link there now was put there after the check: it is not followed.
fn open_existing(local: &Path) -> Result<File> {
    // Before opening: opening a pipe for writing would wait for a reader.
    require_file(&std::fs::symlink_metadata(local).map_err(io_err)?)?;
    let mut o = OpenOptions::new();
    o.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = o.open(local).map_err(io_err)?;
    require_file(&f.metadata().map_err(io_err)?)?;
    Ok(f)
}

/// `CREATE`.
pub fn create(root: &ShareRoot, path: &[String], req: &Create) -> Result<Attr> {
    let slot = root.slot(path).map_err(path_refusal)?;
    if path.last().is_some_and(|n| n.starts_with(PART_PREFIX))
        && let Some(dir) = slot.parent()
    {
        sweep_parts(dir);
    }
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    if let Some(mode) = req.mode {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(mode & MODE_BITS);
    }
    match o.open(&slot) {
        Ok(f) => Ok(attr_of(&f.metadata().map_err(io_err)?)),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && !req.exclusive => {
            let local = root.resolve(path).map_err(path_refusal)?;
            let meta = std::fs::metadata(local).map_err(io_err)?;
            require_file(&meta)?;
            Ok(attr_of(&meta))
        }
        Err(e) => Err(io_err(e)),
    }
}

/// Uploads that stopped this long ago never go on.
const PART_AGE: Duration = Duration::from_secs(24 * 3600);

/// Removes what interrupted uploads left in `dir`, when a new one starts.
fn sweep_parts(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let part = e.file_name().to_string_lossy().starts_with(PART_PREFIX);
        if part
            && e.metadata().is_ok_and(|m| {
                m.is_file()
                    && m.modified()
                        .is_ok_and(|t| t.elapsed().is_ok_and(|a| a > PART_AGE))
            })
        {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// `WRITE`.
pub fn write(root: &ShareRoot, path: &[String], offset: u64, data: &[u8]) -> Result<Attr> {
    let local = root.resolve(path).map_err(path_refusal)?;
    let f = open_existing(&local)?;
    write_at(&f, data, offset).map_err(io_err)?;
    Ok(attr_of(&f.metadata().map_err(io_err)?))
}

#[cfg(unix)]
fn write_at(f: &File, data: &[u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(f, data, offset)
}

#[cfg(windows)]
fn write_at(f: &File, mut data: &[u8], mut offset: u64) -> io::Result<()> {
    while !data.is_empty() {
        let n = std::os::windows::fs::FileExt::seek_write(f, data, offset)?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        data = &data[n..];
        offset += n as u64;
    }
    Ok(())
}

/// `FSYNC`.
pub fn fsync(root: &ShareRoot, path: &[String]) -> Result<Attr> {
    let local = root.resolve(path).map_err(path_refusal)?;
    let f = open_existing(&local)?;
    f.sync_all().map_err(io_err)?;
    Ok(attr_of(&f.metadata().map_err(io_err)?))
}

/// `MKDIR`.
pub fn mkdir(root: &ShareRoot, path: &[String]) -> Result<Attr> {
    let slot = root.slot(path).map_err(path_refusal)?;
    std::fs::create_dir(&slot).map_err(io_err)?;
    Ok(attr_of(&std::fs::metadata(&slot).map_err(io_err)?))
}

/// `SETATTR`.
pub fn setattr(root: &ShareRoot, path: &[String], req: &SetAttr) -> Result<Attr> {
    let local = root.resolve(path).map_err(path_refusal)?;
    if let Some(size) = req.size {
        open_existing(&local)?.set_len(size).map_err(io_err)?;
    }
    #[cfg(unix)]
    if let Some(mode) = req.mode {
        use std::os::unix::fs::PermissionsExt as _;
        let p = std::fs::Permissions::from_mode(mode & MODE_BITS);
        std::fs::set_permissions(&local, p).map_err(io_err)?;
    }
    if let Some(ns) = req.mtime_ns {
        let d = Duration::from_nanos(ns.unsigned_abs());
        let t = if ns >= 0 {
            UNIX_EPOCH.checked_add(d)
        } else {
            UNIX_EPOCH.checked_sub(d)
        };
        let t: SystemTime = t.ok_or_else(|| Refusal::new(ErrorCode::BAD_REQUEST, "bad time"))?;
        for_times(&local)
            .and_then(|f| f.set_modified(t))
            .map_err(io_err)?;
    }
    Ok(attr_of(&std::fs::metadata(&local).map_err(io_err)?))
}

/// A handle that may set times, on a file or a folder.
#[cfg(unix)]
fn for_times(local: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(local)
}

#[cfg(windows)]
fn for_times(local: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt as _;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000; // needed for folders
    OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(local)
}

/// `RENAME`. The caller holds the server's `tree` lock for writing.
pub fn rename(
    from: (&ShareRoot, &[String]),
    to: (&ShareRoot, &[String]),
    replace: bool,
) -> Result<Attr> {
    let (src, src_meta) = from.0.entry(from.1).map_err(path_refusal)?;
    let dst = to.0.slot(to.1).map_err(path_refusal)?;
    if src == dst {
        return Ok(attr_of(&std::fs::metadata(&src).map_err(io_err)?));
    }
    if let Ok(there) = std::fs::symlink_metadata(&dst) {
        // `a.txt` → `A.txt` on a disk that ignores case finds itself.
        if !same_entry(&src, &src_meta, &dst, &there) {
            if !replace {
                return Err(Refusal::new(
                    ErrorCode::ALREADY_EXISTS,
                    "there is already something with this name",
                ));
            }
            // A link that leaves the share is invisible: not replaced.
            to.0.entry(to.1).map_err(path_refusal)?;
            match (src_meta.is_dir(), there.is_dir()) {
                (false, true) => {
                    return Err(Refusal::new(ErrorCode::IS_A_DIRECTORY, "a folder is there"));
                }
                (true, false) => {
                    return Err(Refusal::new(ErrorCode::NOT_A_DIRECTORY, "a file is there"));
                }
                // Unix replaces an empty folder; Windows does not, and only
                // an empty one may go.
                (true, true) => std::fs::remove_dir(&dst).map_err(io_err)?,
                (false, false) => {}
            }
        }
    }
    std::fs::rename(&src, &dst).map_err(io_err)?;
    // A relative link may lead nowhere in its new place; it has moved.
    let meta = std::fs::metadata(&dst)
        .or_else(|_| std::fs::symlink_metadata(&dst))
        .map_err(io_err)?;
    Ok(attr_of(&meta))
}

#[cfg(unix)]
fn same_entry(pa: &Path, a: &Metadata, pb: &Path, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    // The names too: two hard links of one file are two entries.
    (a.dev(), a.ino()) == (b.dev(), b.ino()) && same_name(pa, pb)
}

#[cfg(not(unix))]
fn same_entry(a: &Path, _: &Metadata, b: &Path, _: &Metadata) -> bool {
    same_name(a, b)
}

/// Whether two paths are one on a disk that ignores case.
fn same_name(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
}

/// `TRASH`.
pub fn trash(
    root: &ShareRoot,
    path: &[String],
    empty_dir_only: bool,
    bin: &TrashBin,
) -> Result<()> {
    let (slot, meta) = root.entry(path).map_err(path_refusal)?;
    if empty_dir_only {
        if !meta.is_dir() {
            return Err(Refusal::new(ErrorCode::NOT_A_DIRECTORY, "not a directory"));
        }
        return std::fs::remove_dir(&slot).map_err(io_err);
    }
    let name = path.last().map_or("", String::as_str);
    // Nothing to get back from an empty file.
    if meta.is_file() && (meta.len() == 0 || is_litter(name)) {
        return std::fs::remove_file(&slot).map_err(io_err);
    }
    bin.put(&slot).map_err(|e| {
        tracing::warn!(error = %e, "could not move to the Trash");
        Refusal::new(
            ErrorCode::NO_TRASH,
            "the computer could not move it to its Trash, so it was not deleted",
        )
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn p(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| (*s).to_owned()).collect()
    }

    struct Fx {
        dir: tempfile::TempDir,
        root: ShareRoot,
        bin: TrashBin,
    }

    /// `secret/` outside, `share/{a.txt, d/b.txt}` inside.
    fn fx() -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let share = dir.path().join("share");
        std::fs::create_dir_all(share.join("d")).unwrap();
        std::fs::create_dir(dir.path().join("secret")).unwrap();
        std::fs::write(dir.path().join("secret/s.txt"), "secret").unwrap();
        std::fs::write(share.join("a.txt"), "hello").unwrap();
        std::fs::write(share.join("d/b.txt"), "world").unwrap();
        Fx {
            root: ShareRoot::new(&share).unwrap(),
            bin: TrashBin::Folder(dir.path().join("bin")),
            dir,
        }
    }

    impl Fx {
        fn at(&self, p: &str) -> std::path::PathBuf {
            self.dir.path().join("share").join(p)
        }
        fn create(&self, path: &[&str], exclusive: bool) -> Result<Attr> {
            let path = p(path);
            create(
                &self.root,
                &path,
                &Create {
                    node: hopdir_proto::fs::NodePath {
                        share: "S".into(),
                        path: path.clone(),
                    },
                    exclusive,
                    mode: None,
                },
            )
        }
        fn rename(&self, a: &[&str], b: &[&str], replace: bool) -> Result<Attr> {
            rename((&self.root, &p(a)), (&self.root, &p(b)), replace)
        }
        fn trash(&self, a: &[&str], empty: bool) -> Result<()> {
            trash(&self.root, &p(a), empty, &self.bin)
        }
        fn binned(&self) -> usize {
            std::fs::read_dir(self.dir.path().join("bin")).map_or(0, Iterator::count)
        }
    }

    fn code<T: std::fmt::Debug>(r: Result<T>) -> ErrorCode {
        r.unwrap_err().code
    }

    #[test]
    fn create_write_cut_and_set_times() {
        let f = fx();
        f.create(&["d", "n.bin"], true).unwrap();
        assert_eq!(code(f.create(&["a.txt"], true)), ErrorCode::ALREADY_EXISTS);
        // Not exclusive: kept as it is.
        assert_eq!(f.create(&["a.txt"], false).unwrap().size, 5);
        assert_eq!(code(f.create(&["d"], false)), ErrorCode::IS_A_DIRECTORY);

        let n = p(&["d", "n.bin"]);
        let a = write(&f.root, &n, 3, b"xyz").unwrap();
        assert_eq!(a.size, 6);
        let b = write(&f.root, &n, 0, b"abc").unwrap();
        assert_ne!(a.version, b.version);
        assert_eq!(std::fs::read(f.at("d/n.bin")).unwrap(), b"abcxyz");
        assert_eq!(
            code(write(&f.root, &p(&["no"]), 0, b"x")),
            ErrorCode::NOT_FOUND
        );
        assert_eq!(
            code(write(&f.root, &p(&["d"]), 0, b"x")),
            ErrorCode::IS_A_DIRECTORY
        );

        let set = |size, mtime_ns| SetAttr {
            node: hopdir_proto::fs::NodePath::root("S"),
            size,
            mtime_ns,
            mode: None,
        };
        let a = setattr(&f.root, &n, &set(Some(2), Some(1_000_000_000))).unwrap();
        assert_eq!((a.size, a.mtime_ns), (2, 1_000_000_000));
        setattr(&f.root, &p(&["d"]), &set(None, Some(2_000_000_000))).unwrap();
        fsync(&f.root, &n).unwrap();
    }

    #[test]
    fn rename_moves_and_replaces_only_when_asked() {
        let f = fx();
        mkdir(&f.root, &p(&["new"])).unwrap();
        assert_eq!(
            code(mkdir(&f.root, &p(&["new"]))),
            ErrorCode::ALREADY_EXISTS
        );
        assert_eq!(
            code(f.rename(&["a.txt"], &["d", "b.txt"], false)),
            ErrorCode::ALREADY_EXISTS
        );
        assert_eq!(std::fs::read(f.at("d/b.txt")).unwrap(), b"world");
        f.rename(&["a.txt"], &["d", "b.txt"], true).unwrap();
        assert_eq!(std::fs::read(f.at("d/b.txt")).unwrap(), b"hello");
        assert!(!f.at("a.txt").exists());
        // Case only.
        f.rename(&["d", "b.txt"], &["d", "B.txt"], false).unwrap();
        let names: Vec<_> = std::fs::read_dir(f.at("d"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["B.txt"]);
        // A folder: over an empty one, never over a full one or into itself.
        f.rename(&["d"], &["new"], true).unwrap();
        mkdir(&f.root, &p(&["d"])).unwrap();
        assert_eq!(code(f.rename(&["d"], &["new"], true)), ErrorCode::NOT_EMPTY);
        assert!(f.rename(&["new"], &["new", "in"], false).is_err());
        assert!(f.at("new/B.txt").exists());
    }

    #[test]
    fn delete_goes_to_the_trash() {
        let f = fx();
        f.trash(&["a.txt"], false).unwrap();
        assert!(!f.at("a.txt").exists());
        assert_eq!(f.binned(), 1);
        // rmdir: only an empty folder.
        assert_eq!(code(f.trash(&["d"], true)), ErrorCode::NOT_EMPTY);
        assert_eq!(
            code(f.trash(&["d", "b.txt"], true)),
            ErrorCode::NOT_A_DIRECTORY
        );
        // A whole folder is one item.
        f.trash(&["d"], false).unwrap();
        assert_eq!(f.binned(), 2);
        // Empty files and litter leave nothing behind.
        std::fs::write(f.at("e"), "").unwrap();
        std::fs::write(f.at("._x"), "meta").unwrap();
        f.trash(&["e"], false).unwrap();
        f.trash(&["._x"], false).unwrap();
        assert_eq!(f.binned(), 2);
        assert_eq!(code(f.trash(&["gone"], false)), ErrorCode::NOT_FOUND);
    }

    #[test]
    fn without_a_trash_nothing_is_deleted() {
        let mut f = fx();
        // A file where the Trash folder should be.
        std::fs::write(f.dir.path().join("bin"), "x").unwrap();
        f.bin = TrashBin::Folder(f.dir.path().join("bin"));
        assert_eq!(code(f.trash(&["a.txt"], false)), ErrorCode::NO_TRASH);
        assert!(f.at("a.txt").exists());
    }

    #[test]
    fn nothing_outside_the_share_or_the_share_itself() {
        let f = fx();
        for bad in [
            &["..", "x"][..],
            &["d", "..", "..", "x"],
            &["/x"],
            &["a/b"],
            &[""],
            &["."],
            &["x\0"],
        ] {
            assert!(f.create(bad, false).is_err(), "{bad:?}");
            assert!(mkdir(&f.root, &p(bad)).is_err(), "{bad:?}");
            assert!(write(&f.root, &p(bad), 0, b"x").is_err(), "{bad:?}");
            assert!(f.rename(&["a.txt"], bad, true).is_err(), "{bad:?}");
            assert!(f.rename(bad, &["z"], true).is_err(), "{bad:?}");
            assert!(f.trash(bad, false).is_err(), "{bad:?}");
        }
        assert_eq!(code(f.trash(&[], false)), ErrorCode::PERMISSION_DENIED);
        assert_eq!(code(f.trash(&[], true)), ErrorCode::PERMISSION_DENIED);
        assert_eq!(
            code(f.rename(&[], &["z"], true)),
            ErrorCode::PERMISSION_DENIED
        );
        assert_eq!(
            code(f.rename(&["d"], &[], true)),
            ErrorCode::PERMISSION_DENIED
        );
        assert!(f.at("a.txt").exists());
        assert_eq!(f.binned(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn links_are_never_a_way_out() {
        use std::os::unix::fs::symlink;
        let f = fx();
        symlink("../secret", f.at("out")).unwrap();
        symlink("../secret/s.txt", f.at("outfile")).unwrap();
        symlink("../secret/new.txt", f.at("dangling")).unwrap();
        symlink("a.txt", f.at("alias")).unwrap();
        // Through a link to a folder outside.
        assert_eq!(
            code(f.create(&["out", "x"], true)),
            ErrorCode::PERMISSION_DENIED
        );
        assert_eq!(
            code(mkdir(&f.root, &p(&["out", "x"]))),
            ErrorCode::PERMISSION_DENIED
        );
        assert_eq!(
            code(f.rename(&["a.txt"], &["out", "x"], true)),
            ErrorCode::PERMISSION_DENIED
        );
        assert_eq!(
            code(f.trash(&["out", "s.txt"], false)),
            ErrorCode::PERMISSION_DENIED
        );
        // The link itself is invisible, so it cannot be touched either.
        for l in ["out", "outfile"] {
            assert_eq!(
                code(f.trash(&[l], false)),
                ErrorCode::PERMISSION_DENIED,
                "{l}"
            );
            assert!(f.rename(&[l], &["z"], true).is_err(), "{l}");
            assert!(f.rename(&["a.txt"], &[l], true).is_err(), "{l}");
        }
        assert!(write(&f.root, &p(&["outfile"]), 0, b"x").is_err());
        // Creating over a dangling link must not create its target.
        assert!(f.create(&["dangling"], false).is_err());
        assert!(f.create(&["dangling"], true).is_err());
        assert!(!f.dir.path().join("secret/new.txt").exists());
        assert_eq!(
            std::fs::read(f.dir.path().join("secret/s.txt")).unwrap(),
            b"secret"
        );
        // A link inside the share: writing follows it, deleting removes the
        // link and keeps the file.
        write(&f.root, &p(&["alias"]), 0, b"J").unwrap();
        assert_eq!(std::fs::read(f.at("a.txt")).unwrap(), b"Jello");
        f.trash(&["alias"], false).unwrap();
        assert!(f.at("a.txt").exists());
        assert!(std::fs::symlink_metadata(f.at("alias")).is_err());
    }
}
