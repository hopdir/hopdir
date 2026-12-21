//! Editing `shares.toml`: which folders this device shares (README §5.3
//! `hopdir share` / `unshare`).

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
};

use hopdir_serve::{ShareEntry, ShareError, ShareRegistry, ShareRoot};

use crate::{devices::write_atomic, home::Home};

/// The current shares.
pub fn shares(home: &Home) -> Result<ShareRegistry, ShareError> {
    ShareRegistry::load(&home.shares_file())
}

/// `path` as people write it. Windows' `canonicalize` gives verbatim paths
/// (`\\?\C:\x`, `\\?\UNC\server\x`); show them as `C:\x` and `\\server\x`.
/// Other paths are unchanged.
pub fn display_path(path: &Path) -> String {
    let s = path.display().to_string();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\")
        && rest.as_bytes().get(1) == Some(&b':')
    {
        rest.to_owned()
    } else {
        s
    }
}

/// Whether `path` is `mount` or something inside it.
pub fn is_inside(path: &Path, mount: &Path) -> bool {
    let plain = |p: &Path| {
        let s = display_path(p);
        PathBuf::from(if cfg!(windows) { s.to_lowercase() } else { s })
    };
    plain(path).starts_with(plain(mount))
}

/// The name a share gets by itself: its folder's, or for a whole drive
/// "Disk E" (ADR 0079). `path` is canonical.
fn default_name(path: &Path) -> Option<String> {
    use std::path::{Component, Prefix};
    if let Some(name) = path.file_name() {
        return name.to_str().map(str::to_owned);
    }
    match path.components().next()? {
        Component::Prefix(p) => match p.kind() {
            Prefix::Disk(c) | Prefix::VerbatimDisk(c) => {
                Some(format!("Disk {}", char::from(c).to_ascii_uppercase()))
            }
            Prefix::UNC(_, share) | Prefix::VerbatimUNC(_, share) => {
                share.to_str().map(str::to_owned)
            }
            _ => None,
        },
        Component::RootDir => Some("Disk".to_owned()),
        _ => None,
    }
}

/// Shares `path` under `name` (default: the folder's name). Checks the name
/// and folder before writing.
pub fn add_share(home: &Home, path: &Path, name: Option<&str>) -> Result<String, ShareError> {
    let current = shares(home)?;
    // A missing folder is only tolerated for shares made earlier.
    ShareRoot::new(path).map_err(|e| {
        ShareError::BadFolder(name.unwrap_or_default().to_owned(), path.to_owned(), e)
    })?;
    if let Some(shared) = shared_as(&current, path) {
        return Err(ShareError::AlreadyShared(
            shared,
            display_path(&std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned())).into(),
        ));
    }
    let name = match name {
        Some(n) => n.to_owned(),
        None => std::fs::canonicalize(path)
            .ok()
            .and_then(|p| default_name(&p))
            .ok_or_else(|| {
                ShareError::BadName(path.display().to_string(), "give a name with --name".into())
            })?,
    };
    let mut entries: Vec<ShareEntry> = current.entries();
    entries.push(ShareEntry {
        name: name.clone(),
        path: path.to_owned(),
    });
    let next = ShareRegistry::from_entries(entries)?;
    save(home, &next)?;
    Ok(name)
}

/// The name `path` is shared under, if that folder is shared.
pub fn shared_as(reg: &ShareRegistry, path: &Path) -> Option<String> {
    let folder = std::fs::canonicalize(path).ok()?;
    reg.iter()
        .find(|s| std::fs::canonicalize(s.root.path()).is_ok_and(|p| p == folder))
        .map(|s| s.name.clone())
}

/// Stops sharing `name`. Returns whether it was shared.
pub fn remove_share(home: &Home, name: &str) -> Result<bool, ShareError> {
    let current = shares(home)?;
    if !current.contains(name) {
        return Ok(false);
    }
    let rest = current.entries().into_iter().filter(|e| e.name != name);
    save(home, &ShareRegistry::from_entries(rest)?)?;
    Ok(true)
}

fn save(home: &Home, reg: &ShareRegistry) -> Result<(), ShareError> {
    let mut out = String::from("# Folders this device shares (hopdir share / unshare).\n");
    // Missing shares too: they come back when their folder does.
    for s in reg.entries() {
        let path = s.path.to_str().ok_or_else(|| {
            ShareError::BadName(s.name.clone(), "folder path is not valid UTF-8".into())
        })?;
        // Literal strings keep Windows backslashes; a path with a quote
        // falls back to an escaped basic string.
        let quoted = if path.contains('\'') {
            format!("\"{}\"", path.replace('\\', "\\\\").replace('"', "\\\""))
        } else {
            format!("'{path}'")
        };
        let _ = write!(
            out,
            "\n[[share]]\nname = \"{}\"\npath = {quoted}\n",
            s.name.replace('\\', "\\\\").replace('"', "\\\"")
        );
    }
    home.ensure()
        .and_then(|()| write_atomic(&home.shares_file(), out.as_bytes()))
        .map_err(|e| ShareError::Read(home.shares_file(), e))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn add_list_remove() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().join("home"));
        let photos = dir.path().join("My Photos");
        let work = dir.path().join("it's work");
        std::fs::create_dir_all(&photos).unwrap();
        std::fs::create_dir_all(&work).unwrap();

        assert_eq!(add_share(&home, &photos, None).unwrap(), "My Photos");
        assert_eq!(add_share(&home, &work, Some("Work")).unwrap(), "Work");
        let other = dir.path().join("other");
        std::fs::create_dir_all(&other).unwrap();
        assert!(matches!(
            add_share(&home, &other, Some("work")),
            Err(ShareError::Duplicate(..))
        ));
        assert!(matches!(
            add_share(&home, &other, Some("Work")),
            Err(ShareError::NameTaken(..))
        ));
        assert!(matches!(
            add_share(&home, &work, Some("Again")),
            Err(ShareError::AlreadyShared(name, _)) if name == "Work"
        ));
        assert_eq!(
            shared_as(&shares(&home).unwrap(), &photos).as_deref(),
            Some("My Photos")
        );
        assert!(add_share(&home, &dir.path().join("missing"), Some("X")).is_err());
        let reg = shares(&home).unwrap();
        assert_eq!(reg.len(), 2);
        assert_eq!(
            reg.get("Work").unwrap().root.path(),
            std::fs::canonicalize(&work).unwrap()
        );

        assert!(remove_share(&home, "My Photos").unwrap());
        assert!(!remove_share(&home, "My Photos").unwrap());
        assert_eq!(shares(&home).unwrap().len(), 1);
    }

    #[test]
    fn a_deleted_folder_stays_listed_and_can_be_unshared() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().join("home"));
        let gone = dir.path().join("gone");
        let kept = dir.path().join("kept");
        std::fs::create_dir_all(&gone).unwrap();
        std::fs::create_dir_all(&kept).unwrap();
        add_share(&home, &gone, Some("Gone")).unwrap();
        add_share(&home, &kept, Some("Kept")).unwrap();
        std::fs::remove_dir(&gone).unwrap();

        // Loading does not fail; the other share is still served.
        let reg = shares(&home).unwrap();
        assert_eq!(reg.len(), 1);
        assert!(reg.get("Kept").is_some());
        assert_eq!(
            reg.missing()
                .map(|m| m.entry.name.as_str())
                .collect::<Vec<_>>(),
            ["Gone"]
        );
        // Sharing another folder keeps it in the file.
        let more = dir.path().join("more");
        std::fs::create_dir_all(&more).unwrap();
        add_share(&home, &more, Some("More")).unwrap();
        assert!(shares(&home).unwrap().contains("Gone"));
        // It comes back with its folder.
        std::fs::create_dir_all(&gone).unwrap();
        assert!(shares(&home).unwrap().get("Gone").is_some());
        std::fs::remove_dir(&gone).unwrap();
        // And it can be unshared while missing.
        assert!(remove_share(&home, "Gone").unwrap());
        assert!(!shares(&home).unwrap().contains("Gone"));
        assert_eq!(shares(&home).unwrap().len(), 2);
    }

    #[test]
    fn a_whole_drive_gets_a_name() {
        assert_eq!(
            default_name(Path::new("/home/me/Photos")).as_deref(),
            Some("Photos")
        );
        #[cfg(unix)]
        assert_eq!(default_name(Path::new("/")).as_deref(), Some("Disk"));
        #[cfg(windows)]
        for (path, name) in [
            (r"\\?\E:\", "Disk E"),
            (r"e:\", "Disk E"),
            (r"\\?\UNC\nas\media\", "media"),
        ] {
            assert_eq!(default_name(Path::new(path)).as_deref(), Some(name));
        }
    }

    #[test]
    fn the_mount_is_recognized() {
        let inside = |p: &str, m: &str| is_inside(Path::new(p), Path::new(m));
        assert!(inside("/home/me/Hopdir", "/home/me/Hopdir"));
        assert!(inside("/home/me/Hopdir/laptop/Photos", "/home/me/Hopdir"));
        assert!(!inside("/home/me/Hopdir2", "/home/me/Hopdir"));
        #[cfg(windows)]
        {
            assert!(inside(r"h:\", r"H:\"));
            assert!(inside(r"H:\laptop\Photos", r"H:\"));
            assert!(!inside(r"E:\", r"H:\"));
        }
    }

    #[test]
    fn verbatim_paths_display_plainly() {
        let show = |s: &str| display_path(Path::new(s));
        assert_eq!(show(r"\\?\C:\Users\me\Photos"), r"C:\Users\me\Photos");
        assert_eq!(show(r"\\?\UNC\nas\media"), r"\\nas\media");
        assert_eq!(show(r"\\?\Volume{1234}\x"), r"\\?\Volume{1234}\x");
        assert_eq!(show("/home/me/Photos"), "/home/me/Photos");
    }
}
