//! Hopdir core: the single facade that the daemon, the desktop app and the
//! mobile bindings build on (README §4, ADR 0009). All product logic must be
//! reachable from here.
//!
//! - [`home`]: the configuration folder.
//! - [`access`]: which devices may change files here.
//! - [`account`] and [`coord`]: signing in to the coordinator and the account's device list.
//! - [`devices`]: the user's other devices (static until milestone 06).
//! - [`instance`]: a running device: network node, optional serving, connections.
//! - [`client`]: typed file operations on a remote device.
//! - [`session`] and [`reader`]: leases, and reading through the local cache.
//! - [`copy`]: pipelined, resumable copies; [`upload`]: the other direction.
//! - [`remote`]: `device/share/path` parsing.
//! - [`ops`]: what `ls`, `cp`, `put`, `mkdir`, `mv` and `rm` do.
//! - [`daemon`]: what `hopdird` runs: serving, links and the local API.
//! - [`keep_awake`]: the optional sleep lock.
//! - [`mount`]: the combined file system as a folder (FUSE on Linux).
//! - [`service`]: installing `hopdird` with the OS service manager.

/// Name of this crate.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

pub mod access;
pub mod account;
pub mod agents;
pub mod client;
pub mod coord;
pub mod copy;
pub mod daemon;
pub mod devices;
pub mod home;
pub mod instance;
pub mod keep_awake;
pub mod media_relay;
pub mod mount;
pub mod ops;
pub mod pair;
pub mod phone;
pub mod reader;
pub mod remote;
pub mod service;
pub mod session;
pub mod sharing;
pub mod stats;
pub mod stream;
pub mod update;
pub mod upload;

pub use account::Account;
pub use client::{ClientError, RemoteFs};
pub use copy::{CopyError, CopyOptions, CopyReport, Progress, copy_file, copy_tree};
pub use daemon::{Daemon, Role};
pub use devices::{Device, DeviceBook, DeviceError};
pub use home::Home;
pub use instance::{DeviceState, Instance, Settings, StartError, StartOptions};
pub use reader::{ReadStats, RemoteFile};
pub use remote::{RemotePath, RemotePathError};
pub use upload::Upload;

// Re-exports so hosts depend on `core` only.
pub use hopdir_cache as cache;
pub use hopdir_ipc as ipc;
pub use hopdir_net as net;
pub use hopdir_proto as proto;
pub use hopdir_serve as serve;
pub use hopdir_vfs as vfs;

/// Names of the library crates that `core` ties together.
pub fn component_crates() -> [&'static str; 6] {
    [
        hopdir_proto::CRATE_NAME,
        hopdir_net::CRATE_NAME,
        hopdir_serve::CRATE_NAME,
        hopdir_cache::CRATE_NAME,
        hopdir_vfs::CRATE_NAME,
        hopdir_ipc::CRATE_NAME,
    ]
}

#[cfg(test)]
mod tests {
    #[test]
    fn links_every_component_crate() {
        assert_eq!(super::CRATE_NAME, "hopdir-core");
        assert!(
            super::component_crates()
                .iter()
                .all(|n| n.starts_with("hopdir-"))
        );
    }
}
