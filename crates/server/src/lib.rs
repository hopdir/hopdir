//! Serving local shares to the user's other devices (README §7, §8.6, §11;
//! ADR 0020, and 0075 and 0076 for changing files).
//!
//! - [`shares`]: which folders are shared, from a config file.
//! - [`path`]: path safety. Every path from the network is checked here.
//! - [`server`]: answers protocol requests, and decides which device may
//!   change files.
//! - [`write`]: creating, writing, moving and deleting; [`trash`]: where
//!   deleted files go.
//! - [`io`]: file data through `compio` (io_uring / IOCP).
//! - [`watch`]: change notifications, which also recall leases.
//! - [`delta`]: content-defined chunk hashes; [`pack`]: selective zstd.
//! - [`media`]: adapting videos for the phone and the TV (ADR 0070).

/// Name of this crate.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

pub mod attr;
pub mod delta;
pub mod io;
pub mod media;
pub mod pack;
pub mod path;
pub mod server;
pub mod shares;
pub mod trash;
pub mod watch;
pub mod write;

pub use path::{NameError, PathError, PathRules, ShareRoot};
pub use server::{DataSink, HomeRouteHook, PhoneRouteHook, Refusal, ServeSession, Server};
pub use shares::{MissingShare, Share, ShareEntry, ShareError, ShareRegistry};
pub use trash::TrashBin;

#[cfg(test)]
mod tests {
    #[test]
    fn crate_name_is_set() {
        assert_eq!(super::CRATE_NAME, "hopdir-serve");
    }
}
