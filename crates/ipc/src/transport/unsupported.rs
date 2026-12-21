//! Other platforms have no local API (mobile embeds `core` directly).

use std::io;

use super::Stream;

/// Not available.
#[derive(Debug)]
pub struct Listener;

impl Listener {
    /// Always fails.
    pub async fn bind(_address: &str) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no local API on this platform",
        ))
    }

    /// Always fails.
    pub async fn accept(&mut self) -> io::Result<Stream> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no local API on this platform",
        ))
    }
}

/// Always fails.
pub async fn connect(_address: &str) -> io::Result<Stream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no local API on this platform",
    ))
}
