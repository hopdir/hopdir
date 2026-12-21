//! The endpoint file, `daemon.json` in the configuration folder: where the
//! running daemon listens and the token a client must present (ADR 0023).
//!
//! Only this user can read the folder (0700 on Unix; the user profile's
//! ACL on Windows) and the file (0600 on Unix), so presenting the token
//! proves the client runs as this user.

use std::{
    io,
    path::{Path, PathBuf},
};

use rand::RngExt as _;
use serde::{Deserialize, Serialize};

/// File name in the configuration folder.
pub const FILE_NAME: &str = "daemon.json";

/// Contents of the endpoint file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    /// Unix socket path, or Windows pipe name.
    pub address: String,
    /// Secret the client sends in `Hello`.
    pub token: String,
    /// Daemon process id.
    pub pid: u32,
}

impl Endpoint {
    /// A fresh endpoint for a daemon using `dir`.
    pub fn generate(dir: &Path) -> Self {
        let mut rng = rand::rng();
        let token: String = (0..32)
            .map(|_| format!("{:02x}", rng.random::<u8>()))
            .collect();
        Self {
            address: crate::transport::address(dir, &rng.random::<u64>()),
            token,
            pid: std::process::id(),
        }
    }

    /// Path of the file in `dir`.
    pub fn file(dir: &Path) -> PathBuf {
        dir.join(FILE_NAME)
    }

    /// Reads the file in `dir`.
    pub fn load(dir: &Path) -> io::Result<Self> {
        let text = std::fs::read_to_string(Self::file(dir))?;
        serde_json::from_str(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Writes the file in `dir`, readable by this user only.
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let tmp = dir.join(format!(".{FILE_NAME}.tmp"));
        let _ = std::fs::remove_file(&tmp);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        io::Write::write_all(
            &mut f,
            &serde_json::to_vec_pretty(self).map_err(io::Error::other)?,
        )?;
        f.sync_all()?;
        std::fs::rename(&tmp, Self::file(dir))
    }

    /// Removes the file in `dir` if it is still this endpoint's.
    pub fn remove(&self, dir: &Path) {
        if Self::load(dir).is_ok_and(|e| e == *self) {
            let _ = std::fs::remove_file(Self::file(dir));
        }
    }
}

/// Constant-time comparison, so the token cannot be guessed byte by byte.
pub(crate) fn same_token(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}
