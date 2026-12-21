//! Local API between the daemon and its thin clients (README §5.2,
//! ADR 0023): message types, framing, transports, the client used by the
//! CLI and GUI, and the server loop the daemon runs with a handler from
//! `hopdir-core`.

pub mod app;
pub mod client;
pub mod endpoint;
pub mod frame;
pub mod msg;
pub mod paths;
pub mod server;
pub mod summary;
pub mod transport;
pub mod watch;

pub use client::{Client, ClientError};
pub use endpoint::Endpoint;
pub use msg::*;
pub use server::{Events, Handler, serve};
pub use transport::Listener;

/// Name of this crate, used by the skeleton smoke test.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");
