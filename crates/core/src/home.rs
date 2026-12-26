//! The per-user configuration folder (ADR 0021).
//!
//! | OS | Default |
//! |---|---|
//! | Linux | `$XDG_CONFIG_HOME/hopdir`, else `~/.config/hopdir` |
//! | macOS | `~/Library/Application Support/hopdir` |
//! | Windows | `%APPDATA%\hopdir` |
//!
//! `HOPDIR_HOME` overrides it (tests, several instances on one machine).
//!
//! Files:
//! - `device.key`: this device's secret key (created on first use, private);
//! - `devices.toml`: the user's other devices (until the coordinator, milestone 06);
//! - `shares.toml`: the folders this device shares (README §5.1);
//! - `access.toml`: which devices may change files here (ADR 0076);
//! - `config.toml`: optional settings (relay, port, cache size);
//! - `account.toml`: the coordinator sign-in (milestone 06);
//! - `cache/` and, without an OS credential store, `cache.key`: the block
//!   cache (milestone 07).

use std::{
    io,
    path::{Path, PathBuf},
};

pub use hopdir_ipc::paths::HOME_ENV;

/// A configuration folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Home {
    dir: PathBuf,
}

impl Home {
    /// Uses `dir`.
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// The folder from `HOPDIR_HOME`, or the OS default.
    pub fn locate() -> io::Result<Self> {
        hopdir_ipc::paths::config_dir().map(Self::at)
    }

    /// Creates the folder if needed (private to the user on Unix).
    pub fn ensure(&self) -> io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    /// The folder.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// `device.key`.
    pub fn key_file(&self) -> PathBuf {
        self.dir.join("device.key")
    }

    /// `devices.toml`.
    pub fn devices_file(&self) -> PathBuf {
        self.dir.join("devices.toml")
    }

    /// `shares.toml`.
    pub fn shares_file(&self) -> PathBuf {
        self.dir.join("shares.toml")
    }

    /// `access.toml`: what other devices may do here (ADR 0076).
    pub fn access_file(&self) -> PathBuf {
        self.dir.join("access.toml")
    }

    /// `account.toml`: the coordinator this device is signed in to, and its
    /// device token (ADR 0025).
    pub fn account_file(&self) -> PathBuf {
        self.dir.join("account.toml")
    }

    /// `account-devices.json`: the account's devices as the server last
    /// listed them, so they stay reachable while it cannot be reached.
    pub fn account_devices_file(&self) -> PathBuf {
        self.dir.join("account-devices.json")
    }

    /// `trust.json`: the devices of the account this one believes in
    /// (ADR 0107).
    pub fn trust_file(&self) -> PathBuf {
        self.dir.join("trust.json")
    }

    /// `config.toml`.
    pub fn config_file(&self) -> PathBuf {
        self.dir.join("config.toml")
    }

    /// `cache/`: the default block cache folder (milestone 07).
    pub fn cache_dir(&self) -> PathBuf {
        self.dir.join("cache")
    }

    /// `media/`: pieces of videos adapted while they play (ADR 0070),
    /// emptied at every start.
    pub fn media_dir(&self) -> PathBuf {
        self.dir.join("media")
    }

    /// `agent-access.log`: every call AI agents made (README §11a).
    pub fn agent_log(&self) -> PathBuf {
        self.dir.join("agent-access.log")
    }

    /// `cache.key`: the cache key when the OS has no credential store.
    pub fn cache_key_file(&self) -> PathBuf {
        self.dir.join("cache.key")
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn files_live_in_the_folder() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().join("h"));
        home.ensure().unwrap();
        assert!(home.dir().is_dir());
        assert_eq!(home.key_file(), dir.path().join("h").join("device.key"));
        assert!(home.devices_file().ends_with("devices.toml"));
    }

    #[test]
    fn os_default_exists() {
        // CI machines and developer machines all have a home folder.
        assert!(hopdir_ipc::paths::config_dir().is_ok());
    }
}
