//! Where Hopdir keeps its files on each OS (ADR 0021, ADR 0023).
//!
//! | OS | Configuration | Logs |
//! |---|---|---|
//! | Linux | `$XDG_CONFIG_HOME/hopdir`, else `~/.config/hopdir` | `$XDG_STATE_HOME/hopdir`, else `~/.local/state/hopdir` |
//! | macOS | `~/Library/Application Support/hopdir` | `~/Library/Logs/hopdir` |
//! | Windows | `%APPDATA%\hopdir` | `%LOCALAPPDATA%\hopdir\logs` |
//!
//! `HOPDIR_HOME` overrides the configuration folder, and logs then go to
//! its `logs` subfolder, so several instances can run side by side.

use std::{io, path::PathBuf};

/// Environment variable that overrides the configuration folder.
pub const HOME_ENV: &str = "HOPDIR_HOME";

fn not_found(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("cannot find the {what} folder; set {HOME_ENV}"),
    )
}

fn home_override() -> Option<PathBuf> {
    std::env::var_os(HOME_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// The configuration folder: `HOPDIR_HOME`, or the OS default.
pub fn config_dir() -> io::Result<PathBuf> {
    home_override()
        .or_else(os::config_dir)
        .ok_or_else(|| not_found("configuration"))
}

/// The log folder: `HOPDIR_HOME/logs`, or the OS default.
pub fn log_dir() -> io::Result<PathBuf> {
    match home_override() {
        Some(h) => Ok(h.join("logs")),
        None => os::log_dir().ok_or_else(|| not_found("log")),
    }
}

fn env_dir(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

#[cfg(target_os = "macos")]
mod os {
    use super::{PathBuf, env_dir};

    pub fn config_dir() -> Option<PathBuf> {
        env_dir("HOME").map(|h| h.join("Library").join("Application Support").join("hopdir"))
    }

    pub fn log_dir() -> Option<PathBuf> {
        env_dir("HOME").map(|h| h.join("Library").join("Logs").join("hopdir"))
    }
}

#[cfg(windows)]
mod os {
    use super::{PathBuf, env_dir};

    pub fn config_dir() -> Option<PathBuf> {
        env_dir("APPDATA").map(|d| d.join("hopdir"))
    }

    pub fn log_dir() -> Option<PathBuf> {
        env_dir("LOCALAPPDATA").map(|d| d.join("hopdir").join("logs"))
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod os {
    use super::{PathBuf, env_dir};

    pub fn config_dir() -> Option<PathBuf> {
        env_dir("XDG_CONFIG_HOME")
            .map(|x| x.join("hopdir"))
            .or_else(|| env_dir("HOME").map(|h| h.join(".config").join("hopdir")))
    }

    pub fn log_dir() -> Option<PathBuf> {
        env_dir("XDG_STATE_HOME")
            .map(|x| x.join("hopdir"))
            .or_else(|| env_dir("HOME").map(|h| h.join(".local").join("state").join("hopdir")))
    }
}

#[cfg(not(any(unix, windows)))]
mod os {
    use super::PathBuf;

    pub fn config_dir() -> Option<PathBuf> {
        None
    }

    pub fn log_dir() -> Option<PathBuf> {
        None
    }
}
