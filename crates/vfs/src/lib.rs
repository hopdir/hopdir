//! The virtual file system behind every Hopdir mount (README §9, ADR 0028).
//!
//! - [`backend`]: what a mount needs from the rest of Hopdir. `hopdir-core`
//!   implements it over a running device.
//! - [`tree`]: the OS-neutral file system: inode table, device folders that
//!   come and go with presence, reads through the backend.
//! - [`names`]: names as each OS can show them (Windows mapping, case
//!   collisions).
//! - `fuse` (Linux): the FUSE adapter.
//! - [`win`]: the Windows rules (paths, opens, errors, attributes), and
//!   `dokan` (Windows): the Dokany adapter that applies them (ADR 0030).
//! - [`nfs`]: the NFSv3 server behind the macOS mount (ADR 0031).
//! - [`icon`]: the icons of the computers' folders (ADR 0112).

/// Name of this crate.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

pub mod backend;
#[cfg(windows)]
pub mod dokan;
mod doubles;
#[cfg(target_os = "linux")]
pub mod fuse;
pub mod icon;
pub mod names;
pub mod nfs;
pub mod tree;
pub mod win;

pub use backend::{Backend, VfsError, VfsResult};
pub use icon::Icon;
pub use names::NameRules;
pub use tree::{Change, DirItem, Key, Opened, ROOT, TTL, Vfs, mode_of};

/// Size and free space a mount reports: the owners' disks are many, so a
/// number that never stops a copy before it starts. A full disk answers when
/// the bytes arrive.
pub const CLAIMED_SPACE: u64 = 1 << 50; // 1 PiB

#[cfg(test)]
mod tests {
    #[test]
    fn crate_name_is_set() {
        assert_eq!(super::CRATE_NAME, "hopdir-vfs");
    }
}
