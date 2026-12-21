//! Deleting means moving to the Trash or Recycle Bin (ADR 0075). This is the
//! only place that does it, so the library behind it can be replaced.

use std::{
    io,
    path::{Path, PathBuf},
};

/// Where deleted items go.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum TrashBin {
    /// The system's Trash or Recycle Bin.
    #[default]
    System,
    /// A folder on the same disk as the shares: for machines without a
    /// Trash, and for tests.
    Folder(PathBuf),
}

impl TrashBin {
    /// Moves `path` (an absolute path; a link itself, not its target) there.
    /// On failure nothing has been deleted.
    pub fn put(&self, path: &Path) -> Result<(), String> {
        match self {
            Self::System => system(path),
            Self::Folder(dir) => folder(dir, path).map_err(|e| e.to_string()),
        }
    }
}

fn system(path: &Path) -> Result<(), String> {
    #[allow(unused_mut)]
    let mut ctx = trash::TrashContext::new();
    #[cfg(target_os = "macos")]
    {
        use trash::macos::{DeleteMethod, TrashContextExtMacos as _};
        // Not through Finder: that needs the user's permission and shows
        // progress windows.
        ctx.set_delete_method(DeleteMethod::NsFileManager);
    }
    ctx.delete(path).map_err(|e| e.to_string())
}

fn folder(dir: &Path, path: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    // Two items of one name must not replace each other.
    let place = dir.join(format!("{stamp}-{:08x}", rand::random::<u32>()));
    std::fs::create_dir(&place)?;
    std::fs::rename(path, place.join(name)).inspect_err(|_| {
        let _ = std::fs::remove_dir(&place);
    })
}

/// Leftovers of programs that hold nothing a user would look for: Finder's
/// and Explorer's own files, and Hopdir's unfinished uploads. They are
/// removed for good, so that working on a drive does not fill the Trash.
pub fn is_litter(name: &str) -> bool {
    name.starts_with("._")
        || name.starts_with(hopdir_proto::write::PART_PREFIX)
        || matches!(name, ".DS_Store" | "Thumbs.db" | "desktop.ini")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_trash_folder_keeps_items_of_one_name_apart() {
        let t = tempfile::tempdir().unwrap();
        let bin = TrashBin::Folder(t.path().join("bin"));
        for body in ["one", "two"] {
            let f = t.path().join("a.txt");
            std::fs::write(&f, body).unwrap();
            bin.put(&f).unwrap();
            assert!(!f.exists());
        }
        let mut found: Vec<String> = std::fs::read_dir(t.path().join("bin"))
            .unwrap()
            .map(|d| std::fs::read_to_string(d.unwrap().path().join("a.txt")).unwrap())
            .collect();
        found.sort();
        assert_eq!(found, ["one", "two"]);
        assert!(bin.put(&t.path().join("missing")).is_err());
    }

    #[test]
    fn litter() {
        for n in ["._a.txt", ".DS_Store", ".hopdir-part-1"] {
            assert!(is_litter(n), "{n}");
        }
        for n in ["a.txt", ".bashrc", ".hopdir", "Thumbs"] {
            assert!(!is_litter(n), "{n}");
        }
    }
}
