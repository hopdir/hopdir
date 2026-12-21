//! The share registry: share name → local root folder (README §5.1).
//!
//! Until the daemon and GUI manage shares (milestones 05 and 12), shares come
//! from a TOML file:
//!
//! ```toml
//! [[share]]
//! name = "Photos"
//! path = "/home/me/Pictures"
//!
//! [[share]]
//! name = "Work"
//! path = 'C:\Users\me\Work'
//! ```

use std::{
    collections::BTreeMap,
    fmt, io,
    path::{Path, PathBuf},
};

use serde::Deserialize;

use crate::path::{PathRules, ShareRoot};

/// The file format.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareFile {
    #[serde(default)]
    share: Vec<ShareEntry>,
}

/// One `[[share]]` entry as written in the file.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareEntry {
    /// Name shown to the user's other devices.
    pub name: String,
    /// Local folder.
    pub path: PathBuf,
}

/// A share being served.
#[derive(Debug, Clone)]
pub struct Share {
    /// Its name.
    pub name: String,
    /// Its resolved root.
    pub root: ShareRoot,
}

/// A share whose folder is not there (deleted, renamed, on a drive that
/// is not plugged in): kept in the file, not served.
#[derive(Debug, Clone)]
pub struct MissingShare {
    /// Its name and folder as written.
    pub entry: ShareEntry,
    /// Why the folder cannot be used.
    pub error: String,
}

/// The shares this device serves, by name.
#[derive(Debug, Clone, Default)]
pub struct ShareRegistry {
    shares: BTreeMap<String, Share>,
    missing: BTreeMap<String, MissingShare>,
}

impl ShareRegistry {
    /// Reads a share file. A missing file means no shares.
    pub fn load(file: &Path) -> Result<Self, ShareError> {
        let text = match std::fs::read_to_string(file) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(ShareError::Read(file.to_owned(), e)),
        };
        Self::parse(&text)
    }

    /// Parses a share file's text.
    pub fn parse(text: &str) -> Result<Self, ShareError> {
        let file: ShareFile =
            toml::from_str(text).map_err(|e| ShareError::Syntax(e.to_string()))?;
        Self::from_entries(file.share)
    }

    /// Builds the registry from entries, checking every name and folder.
    /// A share whose folder is not there is kept as missing, so the other
    /// shares still work and it comes back when the folder does.
    pub fn from_entries(entries: impl IntoIterator<Item = ShareEntry>) -> Result<Self, ShareError> {
        let mut shares = BTreeMap::new();
        let mut missing = BTreeMap::new();
        let mut folded = BTreeMap::new();
        for entry in entries {
            // Share names appear as folders on every client OS, so they must be
            // valid everywhere, not only on this owner.
            for rules in [PathRules::Unix, PathRules::Windows] {
                rules
                    .check_name(&entry.name)
                    .map_err(|e| ShareError::BadName(entry.name.clone(), e.to_string()))?;
            }
            if let Some(other) = folded.insert(entry.name.to_lowercase(), entry.name.clone()) {
                return Err(if other == entry.name {
                    ShareError::NameTaken(other)
                } else {
                    ShareError::Duplicate(other, entry.name)
                });
            }
            match ShareRoot::new(&entry.path) {
                Ok(root) => {
                    shares.insert(
                        entry.name.clone(),
                        Share {
                            name: entry.name,
                            root,
                        },
                    );
                }
                Err(e) => {
                    let error = ShareError::BadFolder(entry.name.clone(), entry.path.clone(), e);
                    tracing::warn!(%error, "not serving a share");
                    missing.insert(
                        entry.name.clone(),
                        MissingShare {
                            entry,
                            error: error.to_string(),
                        },
                    );
                }
            }
        }
        Ok(Self { shares, missing })
    }

    /// Shares whose folder is not there, sorted by name.
    pub fn missing(&self) -> impl Iterator<Item = &MissingShare> {
        self.missing.values()
    }

    /// Whether `name` is a share, served or missing.
    pub fn contains(&self, name: &str) -> bool {
        self.shares.contains_key(name) || self.missing.contains_key(name)
    }

    /// Every share as written, served and missing, sorted by name.
    pub fn entries(&self) -> Vec<ShareEntry> {
        let mut all: Vec<ShareEntry> = self
            .shares
            .values()
            .map(|s| ShareEntry {
                name: s.name.clone(),
                path: s.root.path().to_owned(),
            })
            .chain(self.missing.values().map(|m| m.entry.clone()))
            .collect();
        all.sort_by(|a, b| a.name.cmp(&b.name));
        all
    }

    /// A share by exact name.
    pub fn get(&self, name: &str) -> Option<&Share> {
        self.shares.get(name)
    }

    /// All shares, sorted by name.
    pub fn iter(&self) -> impl Iterator<Item = &Share> {
        self.shares.values()
    }

    /// Number of shares.
    pub fn len(&self) -> usize {
        self.shares.len()
    }

    /// Whether there are no shares.
    pub fn is_empty(&self) -> bool {
        self.shares.is_empty()
    }
}

/// A problem with the share configuration.
#[derive(Debug, thiserror::Error)]
pub enum ShareError {
    /// The file could not be read.
    #[error("cannot read {0}: {1}")]
    Read(PathBuf, io::Error),
    /// The file is not valid TOML or has unknown keys.
    #[error("share file: {0}")]
    Syntax(String),
    /// A share name is not usable as a folder name on every OS.
    #[error("share name {0:?} is not allowed: {1}")]
    BadName(String, String),
    /// Two shares differ only in letter case.
    #[error("share names {0:?} and {1:?} differ only in letter case")]
    Duplicate(String, String),
    /// Two shares have the same name.
    #[error("a folder is already shared as {0:?}; give this one another name")]
    NameTaken(String),
    /// The folder is already shared.
    #[error("{path} is already shared as {0:?}", path = DisplayPath(.1))]
    AlreadyShared(String, PathBuf),
    /// A share's folder does not exist or is not a directory.
    #[error("share {0:?}: folder {path}: {2}", path = DisplayPath(.1))]
    BadFolder(String, PathBuf, io::Error),
}

struct DisplayPath<'a>(&'a Path);

impl fmt::Display for DisplayPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.display().fmt(f)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn toml_path(p: &Path) -> String {
        // TOML literal strings keep Windows backslashes as they are.
        format!("'{}'", p.display())
    }

    #[test]
    fn parses_shares() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let text = format!(
            "[[share]]\nname = \"Photos\"\npath = {}\n\n[[share]]\nname = \"Work\"\npath = {}\n",
            toml_path(a.path()),
            toml_path(b.path())
        );
        let reg = ShareRegistry::parse(&text).unwrap();
        assert_eq!(reg.len(), 2);
        let names: Vec<_> = reg.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["Photos", "Work"]);
        assert_eq!(
            reg.get("Photos").unwrap().root.path(),
            std::fs::canonicalize(a.path()).unwrap()
        );
    }

    #[test]
    fn missing_file_means_no_shares() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            ShareRegistry::load(&dir.path().join("none.toml"))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn refuses_bad_configs() {
        let a = tempfile::tempdir().unwrap();
        let p = toml_path(a.path());
        for (text, what) in [
            (
                format!("[[share]]\nname = \"..\"\npath = {p}\n"),
                "dot-dot name",
            ),
            (format!("[[share]]\nname = \"a/b\"\npath = {p}\n"), "slash"),
            (
                format!("[[share]]\nname = \"CON\"\npath = {p}\n"),
                "device name",
            ),
            (format!("[[share]]\nname = \"a:b\"\npath = {p}\n"), "colon"),
            (
                format!(
                    "[[share]]\nname = \"X\"\npath = {p}\n[[share]]\nname = \"x\"\npath = {p}\n"
                ),
                "case duplicate",
            ),
            (
                format!("[[share]]\nname = \"X\"\npath = {p}\nwrite = true\n"),
                "unknown key",
            ),
            ("[[share]\n".to_owned(), "syntax"),
        ] {
            assert!(ShareRegistry::parse(&text).is_err(), "{what} accepted");
        }
    }

    #[test]
    fn a_missing_folder_is_kept_but_not_served() {
        let dir = tempfile::tempdir().unwrap();
        let p = toml_path(dir.path());
        let reg = ShareRegistry::parse(&format!(
            "[[share]]\nname = \"Here\"\npath = {p}\n\
             [[share]]\nname = \"Gone\"\npath = '/no/such/dir/hopdir'\n"
        ))
        .unwrap();
        assert_eq!(reg.len(), 1);
        assert!(reg.get("Gone").is_none());
        assert!(reg.contains("Gone"));
        let gone: Vec<_> = reg.missing().map(|m| m.entry.name.as_str()).collect();
        assert_eq!(gone, ["Gone"]);
        let names: Vec<_> = reg.entries().into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["Gone", "Here"]);
    }
}
