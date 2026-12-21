//! Remote paths as the user types them: `device/share/folder/file`.

use std::fmt;

use hopdir_proto::fs::NodePath;

/// A parsed remote path. `share` is `None` for the device itself (list its
/// shares).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemotePath {
    /// Device name from `devices.toml`.
    pub device: String,
    /// Share name, if given.
    pub share: Option<String>,
    /// Components below the share root.
    pub path: Vec<String>,
}

impl RemotePath {
    /// Parses `device[/share[/path…]]`. Empty components (`a//b`, a trailing
    /// slash) are ignored; `.` and `..` are refused here already, so a typo
    /// never reaches the owner.
    pub fn parse(s: &str) -> Result<Self, RemotePathError> {
        let mut parts = s.split('/').filter(|p| !p.is_empty());
        let device = parts.next().ok_or(RemotePathError::Empty)?.to_owned();
        let share = parts.next().map(str::to_owned);
        let path: Vec<String> = parts.map(str::to_owned).collect();
        if share.iter().chain(&path).any(|p| p == "." || p == "..") {
            return Err(RemotePathError::DotSegment(s.to_owned()));
        }
        Ok(Self {
            device,
            share,
            path,
        })
    }

    /// The node on the owner, if a share is named.
    pub fn node(&self) -> Option<NodePath> {
        self.share.as_ref().map(|share| NodePath {
            share: share.clone(),
            path: self.path.clone(),
        })
    }

    /// The last component (file name), if any.
    pub fn name(&self) -> &str {
        self.path
            .last()
            .or(self.share.as_ref())
            .unwrap_or(&self.device)
    }
}

impl fmt::Display for RemotePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.device)?;
        if let Some(s) = &self.share {
            write!(f, "/{s}")?;
        }
        for p in &self.path {
            write!(f, "/{p}")?;
        }
        Ok(())
    }
}

/// A remote path that cannot be used.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RemotePathError {
    /// Nothing given.
    #[error("empty remote path; expected device/share/path")]
    Empty,
    /// Contains `.` or `..`.
    #[error("{0:?}: `.` and `..` are not allowed in remote paths")]
    DotSegment(String),
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn parses() {
        let p = RemotePath::parse("laptop/Photos/2024/a.jpg").unwrap();
        assert_eq!(p.device, "laptop");
        assert_eq!(p.share.as_deref(), Some("Photos"));
        assert_eq!(p.path, ["2024", "a.jpg"]);
        assert_eq!(p.name(), "a.jpg");
        assert_eq!(p.to_string(), "laptop/Photos/2024/a.jpg");
        assert_eq!(p.node().unwrap().path.len(), 2);

        let d = RemotePath::parse("laptop/").unwrap();
        assert_eq!(d.share, None);
        assert!(d.node().is_none());
        assert_eq!(
            RemotePath::parse("nas//Music/").unwrap().share.as_deref(),
            Some("Music")
        );
        assert_eq!(RemotePath::parse(""), Err(RemotePathError::Empty));
        assert!(RemotePath::parse("nas/Music/../x").is_err());
    }
}
