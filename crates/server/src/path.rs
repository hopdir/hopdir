//! Path safety (README §11, ADR 0020).
//!
//! Every path that arrives from the network is a list of name components. It
//! is checked in two stages before any file is touched:
//!
//! 1. **Names.** Each component must be a plain name under the rules of the
//!    owner's OS ([`PathRules`]). That rules out `..`, `.`, separators,
//!    absolute paths, drive letters, UNC prefixes, NTFS alternate data
//!    streams (`file:stream`) and Windows device names (`CON`, `NUL`, …).
//! 2. **Containment.** The joined path is resolved by the OS, following every
//!    symbolic link and junction, and must still lie inside the share root
//!    ([`ShareRoot::resolve`]). A link that leaves the share is not followed.
//!
//! What an operation creates, moves or deletes is the **entry** itself, never
//! what a link points to: [`ShareRoot::slot`] resolves the folder it is in
//! and checks its name, and [`ShareRoot::entry`] also requires that a link
//! there stays inside the share (ADR 0075). The share root has no slot, so
//! it can never be moved or deleted.
//!
//! Remaining race: a directory swapped for a link between the check and the
//! open. Other devices cannot make links, and their renames never run
//! between another request's check and its use (the server's `tree` lock),
//! so only a local process of the owner's own user could do it. Files are
//! opened with `O_NOFOLLOW` on Unix so a swapped final component fails.
//! Hardening with `openat2` (`RESOLVE_BENEATH`) on Linux is planned for
//! milestone 14.

use std::{
    fmt, io,
    path::{Path, PathBuf},
};

/// Longest accepted name component, in bytes of UTF-8. 255 is the usual
/// limit of Linux, macOS and NTFS (NTFS counts UTF-16 units; a 255-byte
/// UTF-8 name never exceeds that).
pub const MAX_NAME_LEN: usize = 255;

/// Most components in one path.
pub const MAX_DEPTH: usize = 256;

/// Which OS's naming rules apply. Chosen by the **owner's** OS: what is
/// dangerous is how the owner's file system interprets a name. Names that
/// are legal on the owner but not on a client (for example `a:b` from Linux
/// on Windows) are mapped by the client (README §12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathRules {
    /// Linux, macOS and other Unix systems.
    Unix,
    /// Windows.
    Windows,
}

impl PathRules {
    /// The rules of the OS this code runs on.
    pub const HOST: Self = if cfg!(windows) {
        Self::Windows
    } else {
        Self::Unix
    };

    /// Checks one name component.
    pub fn check_name(self, name: &str) -> Result<(), NameError> {
        if name.is_empty() {
            return Err(NameError::Empty);
        }
        if name == "." || name == ".." {
            return Err(NameError::DotOrDotDot);
        }
        if name.len() > MAX_NAME_LEN {
            return Err(NameError::TooLong);
        }
        for c in name.chars() {
            match c {
                '/' => return Err(NameError::Separator('/')),
                '\0' => return Err(NameError::Nul),
                _ => {}
            }
        }
        if self == Self::Windows {
            check_windows_name(name)?;
        }
        Ok(())
    }

    /// Checks every component of a path.
    pub fn check_path(self, path: &[String]) -> Result<(), PathError> {
        if path.len() > MAX_DEPTH {
            return Err(PathError::TooDeep);
        }
        for (index, name) in path.iter().enumerate() {
            self.check_name(name)
                .map_err(|error| PathError::Name { index, error })?;
        }
        Ok(())
    }
}

fn check_windows_name(name: &str) -> Result<(), NameError> {
    for c in name.chars() {
        match c {
            '\\' => return Err(NameError::Separator('\\')),
            // Drive letters (`C:`) and alternate data streams (`file:stream`).
            ':' => return Err(NameError::Colon),
            '<' | '>' | '"' | '|' | '?' | '*' => return Err(NameError::Forbidden(c)),
            c if (c as u32) < 0x20 => return Err(NameError::Control),
            _ => {}
        }
    }
    // Windows strips trailing dots and spaces, so `a.` would alias `a`.
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(NameError::TrailingDotOrSpace);
    }
    if is_windows_device_name(name) {
        return Err(NameError::Reserved);
    }
    Ok(())
}

/// Whether Windows treats `name` as a device (`CON`, `nul.txt`, `COM¹`…).
/// The device check applies to the part before the first dot, ignoring
/// trailing spaces, in any letter case.
fn is_windows_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let upper = stem.to_uppercase();
    match upper.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        _ => upper
            .strip_prefix("COM")
            .or_else(|| upper.strip_prefix("LPT"))
            .is_some_and(|digit| {
                matches!(
                    digit,
                    "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            }),
    }
}

/// Why a name component was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    /// An empty component (`a//b`, or an absolute path).
    #[error("empty name")]
    Empty,
    /// `.` or `..`.
    #[error("`.` and `..` are not allowed")]
    DotOrDotDot,
    /// Contains a path separator.
    #[error("name contains the separator {0:?}")]
    Separator(char),
    /// Contains a NUL byte.
    #[error("name contains NUL")]
    Nul,
    /// Contains `:` (Windows: drive letters and alternate data streams).
    #[error("name contains `:` (drive letter or alternate data stream)")]
    Colon,
    /// Contains a character Windows does not allow in names.
    #[error("name contains {0:?}, which Windows does not allow")]
    Forbidden(char),
    /// Contains a control character (Windows).
    #[error("name contains a control character")]
    Control,
    /// Ends with a dot or space (Windows would strip it).
    #[error("name ends with a dot or a space")]
    TrailingDotOrSpace,
    /// A Windows device name such as `CON` or `LPT1`.
    #[error("reserved Windows device name")]
    Reserved,
    /// Longer than [`MAX_NAME_LEN`].
    #[error("name longer than {MAX_NAME_LEN} bytes")]
    TooLong,
}

/// Why a path was refused.
#[derive(Debug, thiserror::Error)]
pub enum PathError {
    /// A component is not a valid name.
    #[error("component {index}: {error}")]
    Name {
        /// Which component.
        index: usize,
        /// What is wrong with it.
        error: NameError,
    },
    /// More than [`MAX_DEPTH`] components.
    #[error("path has more than {MAX_DEPTH} components")]
    TooDeep,
    /// The path resolves (through a link) to somewhere outside the share.
    #[error("path leaves the share")]
    Outside,
    /// The shared folder itself cannot be created, moved or deleted.
    #[error("the shared folder itself cannot be changed")]
    Root,
    /// The OS could not resolve the path (not found, permission, link loop…).
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// What [`ShareRoot::is_system`] leaves out.
const SYSTEM_FOLDERS: [&str; 2] = ["$RECYCLE.BIN", "System Volume Information"];

/// The root directory of a share, resolved once.
#[derive(Clone)]
pub struct ShareRoot {
    canonical: PathBuf,
    rules: PathRules,
}

impl fmt::Debug for ShareRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareRoot")
            .field("path", &self.canonical)
            .field("rules", &self.rules)
            .finish()
    }
}

impl ShareRoot {
    /// Resolves `path` (following links) and checks that it is a directory.
    pub fn new(path: &Path) -> io::Result<Self> {
        Self::with_rules(path, PathRules::HOST)
    }

    /// Like [`Self::new`] with explicit rules (for tests).
    pub fn with_rules(path: &Path, rules: PathRules) -> io::Result<Self> {
        let canonical = std::fs::canonicalize(path)?;
        if !std::fs::metadata(&canonical)?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                format!("{} is not a directory", canonical.display()),
            ));
        }
        Ok(Self { canonical, rules })
    }

    /// Whether the share is a whole drive (`E:\`, `/`), not a folder on one.
    pub fn is_drive(&self) -> bool {
        self.canonical.parent().is_none()
    }

    /// Whether the resolved `path` is, or is inside, one of the folders
    /// Windows keeps for itself on every drive: deleted files and restore
    /// points. A shared drive does not show them (ADR 0079).
    pub fn is_system(&self, path: &Path) -> bool {
        self.is_drive()
            && path
                .strip_prefix(&self.canonical)
                .ok()
                .and_then(|rest| rest.components().next())
                .and_then(|first| first.as_os_str().to_str())
                .is_some_and(|first| SYSTEM_FOLDERS.iter().any(|s| first.eq_ignore_ascii_case(s)))
    }

    /// The resolved root directory.
    pub fn path(&self) -> &Path {
        &self.canonical
    }

    /// The naming rules in force.
    pub fn rules(&self) -> PathRules {
        self.rules
    }

    /// Turns wire components into a local path inside the share, or refuses.
    ///
    /// The result is fully resolved (no links left), exists, and lies inside
    /// the share root.
    pub fn resolve(&self, path: &[String]) -> Result<PathBuf, PathError> {
        self.rules.check_path(path)?;
        let mut joined = self.canonical.clone();
        for name in path {
            joined.push(name);
        }
        let resolved = std::fs::canonicalize(&joined)?;
        self.contain(resolved)
    }

    /// The local path of an entry that may not exist (yet): its folder,
    /// fully resolved and inside the share, plus its checked name. A link
    /// with that name is **not** followed.
    pub fn slot(&self, path: &[String]) -> Result<PathBuf, PathError> {
        let (name, parent) = path.split_last().ok_or(PathError::Root)?;
        self.rules.check_path(path)?;
        let dir = self.resolve(parent)?;
        if !std::fs::metadata(&dir)?.is_dir() {
            return Err(io::Error::from(io::ErrorKind::NotADirectory).into());
        }
        let slot = dir.join(name);
        // Also by another name of it, such as `SYSTEM~1`.
        if self.is_drive()
            && dir == self.canonical
            && (self.is_system(&slot)
                || std::fs::canonicalize(&slot).is_ok_and(|p| self.is_system(&p)))
        {
            return Err(io::Error::from(io::ErrorKind::NotFound).into());
        }
        Ok(slot)
    }

    /// Like [`Self::slot`] for an entry that exists, with its own metadata
    /// (a link's, not its target's). A link that leaves the share or leads
    /// nowhere is refused: such entries are not shown either.
    pub fn entry(&self, path: &[String]) -> Result<(PathBuf, std::fs::Metadata), PathError> {
        let slot = self.slot(path)?;
        let meta = std::fs::symlink_metadata(&slot)?;
        if meta.is_symlink() {
            self.contain(std::fs::canonicalize(&slot)?)?;
        }
        Ok((slot, meta))
    }

    /// Resolves a directory entry found by listing `dir` (already resolved),
    /// for `readdirplus`. `is_symlink` comes from the listing's file type, so
    /// ordinary entries cost no extra system call. `None` if the entry must
    /// not be shown: its name is not valid UTF-8 or breaks the rules, it is a
    /// link leaving the share, or a broken link.
    pub fn resolve_entry(
        &self,
        dir: &Path,
        name: &std::ffi::OsStr,
        is_symlink: bool,
    ) -> Option<(String, PathBuf)> {
        let name = name.to_str()?;
        self.rules.check_name(name).ok()?;
        let joined = dir.join(name);
        if self.is_system(&joined) {
            return None;
        }
        if !is_symlink {
            return Some((name.to_owned(), joined));
        }
        let resolved = std::fs::canonicalize(&joined).ok()?;
        self.contain(resolved).ok().map(|p| (name.to_owned(), p))
    }

    fn contain(&self, resolved: PathBuf) -> Result<PathBuf, PathError> {
        if !resolved.starts_with(&self.canonical) {
            Err(PathError::Outside)
        } else if self.is_system(&resolved) {
            // Not listed, so not there.
            Err(io::Error::from(io::ErrorKind::NotFound).into())
        } else {
            Ok(resolved)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn p(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| (*s).to_owned()).collect()
    }

    const BOTH: [PathRules; 2] = [PathRules::Unix, PathRules::Windows];

    #[test]
    fn dot_dot_and_dot_are_refused_everywhere() {
        for rules in BOTH {
            assert_eq!(rules.check_name(".."), Err(NameError::DotOrDotDot));
            assert_eq!(rules.check_name("."), Err(NameError::DotOrDotDot));
            assert!(rules.check_path(&p(&["a", "..", "b"])).is_err());
            assert!(
                rules
                    .check_path(&p(&["..", "..", "etc", "passwd"]))
                    .is_err()
            );
        }
    }

    #[test]
    fn a_whole_drive_hides_the_systems_folders() {
        let tmp = tempfile::tempdir().unwrap();
        let top = std::fs::canonicalize(tmp.path())
            .unwrap()
            .ancestors()
            .last()
            .unwrap()
            .to_owned();
        let drive = ShareRoot::new(&top).unwrap();
        assert!(drive.is_drive());
        for name in ["$RECYCLE.BIN", "$Recycle.Bin", "system volume information"] {
            assert!(drive.is_system(&top.join(name)), "{name}");
            assert!(drive.is_system(&top.join(name).join("S-1-5-18")), "{name}");
            assert!(drive.resolve_entry(&top, name.as_ref(), false).is_none());
            assert!(drive.resolve(&p(&[name])).is_err());
            assert!(drive.slot(&p(&[name])).is_err());
        }
        assert!(!drive.is_system(&top));
        assert!(!drive.is_system(&top.join("Projects")));
        assert!(!drive.is_system(&top.join("Projects").join("$RECYCLE.BIN")));

        // In a shared folder the names mean nothing.
        let folder = ShareRoot::new(tmp.path()).unwrap();
        assert!(!folder.is_drive());
        assert!(folder.slot(&p(&["$RECYCLE.BIN"])).is_ok());
    }

    #[test]
    fn absolute_paths_and_separators_are_refused_everywhere() {
        for rules in BOTH {
            // An absolute path can only arrive as a component with a separator
            // or as an empty first component.
            assert_eq!(
                rules.check_name("/etc/passwd"),
                Err(NameError::Separator('/'))
            );
            assert_eq!(rules.check_name(""), Err(NameError::Empty));
            assert!(rules.check_path(&p(&["", "etc"])).is_err());
            assert_eq!(
                rules.check_name("a/../../b"),
                Err(NameError::Separator('/'))
            );
            assert_eq!(rules.check_name("a\0b"), Err(NameError::Nul));
        }
    }

    #[test]
    fn windows_drive_unc_and_streams_are_refused_on_windows() {
        let w = PathRules::Windows;
        assert_eq!(w.check_name("C:"), Err(NameError::Colon));
        assert!(w.check_name("C:\\Windows").is_err());
        assert_eq!(w.check_name("c:"), Err(NameError::Colon));
        assert_eq!(
            w.check_name("\\\\server\\share"),
            Err(NameError::Separator('\\'))
        );
        assert_eq!(
            w.check_name("\\\\?\\C:\\x"),
            Err(NameError::Separator('\\'))
        );
        assert_eq!(w.check_name("..\\..\\x"), Err(NameError::Separator('\\')));
        assert_eq!(w.check_name("file.txt:secret"), Err(NameError::Colon));
        assert_eq!(w.check_name("file.txt::$DATA"), Err(NameError::Colon));
        assert_eq!(
            w.check_name("dir:$I30:$INDEX_ALLOCATION"),
            Err(NameError::Colon)
        );
    }

    #[test]
    fn windows_device_names_and_aliases_are_refused_on_windows() {
        let w = PathRules::Windows;
        for name in [
            "CON",
            "con",
            "Con.txt",
            "NUL",
            "nul.tar.gz",
            "AUX",
            "PRN",
            "COM1",
            "com9.log",
            "LPT1",
            "lpt0",
            "COM¹",
            "CONIN$",
            "conout$",
            "NUL .txt",
        ]
        .into_iter()
        .chain(["lPt³.x"])
        {
            assert_eq!(w.check_name(name), Err(NameError::Reserved), "{name}");
        }
        // Multi-byte names must not trip the prefix check.
        for name in ["é", "éé", "€uro", "日本語"] {
            assert_eq!(w.check_name(name), Ok(()), "{name}");
        }
        for name in [
            "CONSOLE",
            "COM10",
            "LPT",
            "nullable",
            "auxiliary.txt",
            "COMA",
        ] {
            assert_eq!(w.check_name(name), Ok(()), "{name}");
        }
        assert_eq!(w.check_name("a."), Err(NameError::TrailingDotOrSpace));
        assert_eq!(w.check_name("a "), Err(NameError::TrailingDotOrSpace));
        assert_eq!(w.check_name("a*"), Err(NameError::Forbidden('*')));
        assert_eq!(w.check_name("a?"), Err(NameError::Forbidden('?')));
        assert_eq!(w.check_name("a\u{1}"), Err(NameError::Control));
    }

    #[test]
    fn unix_allows_names_that_are_only_special_on_windows() {
        // On a Unix owner these are ordinary file names; the OS never treats
        // them as drives, streams or devices.
        let u = PathRules::Unix;
        for name in [
            "a:b",
            "C:",
            "back\\slash",
            "CON",
            "trailing.",
            "q?",
            "...",
            ".hidden",
        ] {
            assert_eq!(u.check_name(name), Ok(()), "{name}");
        }
    }

    #[test]
    fn long_and_deep_paths_are_refused() {
        for rules in BOTH {
            assert_eq!(rules.check_name(&"x".repeat(256)), Err(NameError::TooLong));
            assert_eq!(rules.check_name(&"x".repeat(255)), Ok(()));
            let deep = vec!["d".to_owned(); MAX_DEPTH + 1];
            assert!(matches!(rules.check_path(&deep), Err(PathError::TooDeep)));
        }
    }

    #[test]
    fn resolves_inside_and_refuses_missing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub").join("f.txt"), b"x").unwrap();
        let root = ShareRoot::new(dir.path()).unwrap();
        let got = root.resolve(&p(&["sub", "f.txt"])).unwrap();
        assert!(got.starts_with(root.path()));
        assert_eq!(root.resolve(&[]).unwrap(), root.path());
        assert!(matches!(
            root.resolve(&p(&["missing"])),
            Err(PathError::Io(e)) if e.kind() == io::ErrorKind::NotFound
        ));
        assert!(matches!(
            root.resolve(&p(&["sub", ".."])),
            Err(PathError::Name { index: 1, .. })
        ));
    }

    #[test]
    fn a_share_root_must_be_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        assert!(ShareRoot::new(&file).is_err());
        assert!(ShareRoot::new(&dir.path().join("missing")).is_err());
    }

    #[cfg(unix)]
    mod links {
        use std::os::unix::fs::symlink;

        use super::*;

        struct Fixture {
            _outer: tempfile::TempDir,
            root: ShareRoot,
            secret: PathBuf,
        }

        /// outer/
        ///   secret.txt            (outside the share)
        ///   share/                (the share root)
        ///     inside.txt
        ///     sub/
        ///     ok_link   -> inside.txt
        ///     up_link   -> ../secret.txt
        ///     abs_link  -> /…/outer/secret.txt
        ///     dir_link  -> ..            (directory outside)
        ///     root_link -> /
        ///     loop_a -> loop_b, loop_b -> loop_a
        ///     broken -> nowhere
        ///     sub/back -> ../inside.txt (relative, stays inside)
        fn fixture() -> Fixture {
            let outer = tempfile::tempdir().unwrap();
            let secret = outer.path().join("secret.txt");
            std::fs::write(&secret, b"secret").unwrap();
            let share = outer.path().join("share");
            std::fs::create_dir_all(share.join("sub")).unwrap();
            std::fs::write(share.join("inside.txt"), b"ok").unwrap();
            symlink("inside.txt", share.join("ok_link")).unwrap();
            symlink("../secret.txt", share.join("up_link")).unwrap();
            symlink(&secret, share.join("abs_link")).unwrap();
            symlink("..", share.join("dir_link")).unwrap();
            symlink("/", share.join("root_link")).unwrap();
            symlink("loop_b", share.join("loop_a")).unwrap();
            symlink("loop_a", share.join("loop_b")).unwrap();
            symlink("nowhere", share.join("broken")).unwrap();
            symlink("../inside.txt", share.join("sub").join("back")).unwrap();
            let root = ShareRoot::new(&share).unwrap();
            Fixture {
                _outer: outer,
                root,
                secret,
            }
        }

        #[test]
        fn links_leaving_the_share_are_refused() {
            let f = fixture();
            for path in [
                p(&["up_link"]),
                p(&["abs_link"]),
                p(&["dir_link"]),
                p(&["dir_link", "secret.txt"]),
                p(&["root_link"]),
                p(&["root_link", "etc", "passwd"]),
            ] {
                match f.root.resolve(&path) {
                    Err(PathError::Outside) => {}
                    Err(PathError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {}
                    other => panic!("{path:?} resolved to {other:?}"),
                }
            }
            assert!(f.secret.exists());
        }

        #[test]
        fn links_staying_inside_are_followed() {
            let f = fixture();
            let inside = f.root.path().join("inside.txt");
            assert_eq!(f.root.resolve(&p(&["ok_link"])).unwrap(), inside);
            assert_eq!(f.root.resolve(&p(&["sub", "back"])).unwrap(), inside);
        }

        #[test]
        fn loops_and_broken_links_are_errors_not_hangs() {
            let f = fixture();
            assert!(matches!(
                f.root.resolve(&p(&["loop_a"])),
                Err(PathError::Io(_))
            ));
            assert!(matches!(
                f.root.resolve(&p(&["broken"])),
                Err(PathError::Io(_))
            ));
        }

        #[test]
        fn listing_hides_links_that_leave_the_share() {
            let f = fixture();
            let mut shown: Vec<String> = std::fs::read_dir(f.root.path())
                .unwrap()
                .filter_map(|e| {
                    let e = e.unwrap();
                    let link = e.file_type().unwrap().is_symlink();
                    f.root
                        .resolve_entry(f.root.path(), &e.file_name(), link)
                        .map(|(n, _)| n)
                })
                .collect();
            shown.sort();
            assert_eq!(shown, ["inside.txt", "ok_link", "sub"]);
        }

        #[test]
        fn a_share_root_given_through_a_link_is_resolved() {
            let f = fixture();
            let link = f.root.path().parent().unwrap().join("share_link");
            symlink(f.root.path(), &link).unwrap();
            let via = ShareRoot::new(&link).unwrap();
            assert_eq!(via.path(), f.root.path());
            assert!(matches!(
                via.resolve(&p(&["up_link"])),
                Err(PathError::Outside)
            ));
        }
    }

    #[cfg(windows)]
    #[test]
    fn host_rules_on_windows_refuse_streams_on_real_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f.txt"), b"x").unwrap();
        let root = ShareRoot::new(dir.path()).unwrap();
        assert!(root.resolve(&p(&["f.txt:stream"])).is_err());
        assert!(root.resolve(&p(&["f.txt::$DATA"])).is_err());
        assert!(root.resolve(&p(&["C:\\Windows"])).is_err());
        assert!(root.resolve(&p(&["..", "x"])).is_err());
        assert!(root.resolve(&p(&["NUL"])).is_err());
    }
}
