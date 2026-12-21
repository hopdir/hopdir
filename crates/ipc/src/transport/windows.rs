//! Named pipe transport. The pipe name is random and only written to the
//! user-only endpoint file; remote clients are rejected, and every client
//! must present the token from that file before anything else (ADR 0023).
//! The pipe's default ACL gives other local users read access at most, so
//! they cannot send the first message.

use std::{io, time::Duration};

use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};

use super::Stream;

/// `ERROR_PIPE_BUSY`: every instance is in use; retry shortly.
const ERROR_PIPE_BUSY: i32 = 231;

/// Listens for local clients.
#[derive(Debug)]
pub struct Listener {
    name: String,
    next: NamedPipeServer,
}

impl Listener {
    /// Creates the pipe. Fails if the name exists (another process owns it).
    pub async fn bind(address: &str) -> io::Result<Self> {
        let next = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(address)?;
        Ok(Self {
            name: address.to_owned(),
            next,
        })
    }

    /// The next client.
    pub async fn accept(&mut self) -> io::Result<Stream> {
        self.next.connect().await?;
        let fresh = ServerOptions::new()
            .reject_remote_clients(true)
            .create(&self.name)?;
        let connected = std::mem::replace(&mut self.next, fresh);
        Ok(Box::new(connected))
    }
}

/// Connects to the daemon at `address`.
pub async fn connect(address: &str) -> io::Result<Stream> {
    for _ in 0..50 {
        match ClientOptions::new().open(address) {
            Ok(c) => return Ok(Box::new(c)),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "the daemon is busy",
    ))
}
