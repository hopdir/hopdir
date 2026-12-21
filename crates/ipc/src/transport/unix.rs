//! Unix socket transport. The socket is mode 0600, and connections from
//! another user id are refused before any message is read.

use std::{io, os::unix::fs::MetadataExt as _, path::PathBuf};

use tokio::net::{UnixListener, UnixStream};

use super::Stream;

/// Listens for local clients.
#[derive(Debug)]
pub struct Listener {
    inner: UnixListener,
    path: PathBuf,
    uid: u32,
}

impl Listener {
    /// Listens on the socket at `address`. Fails if a daemon already
    /// answers there; replaces a stale socket file.
    pub async fn bind(address: &str) -> io::Result<Self> {
        let path = PathBuf::from(address);
        if path.exists() {
            if UnixStream::connect(&path).await.is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "another hopdird is already running",
                ));
            }
            std::fs::remove_file(&path)?;
        }
        let inner = UnixListener::bind(&path)?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        let uid = std::fs::metadata(&path)?.uid();
        Ok(Self { inner, path, uid })
    }

    /// The next client of this user. Other users' connections are closed.
    pub async fn accept(&mut self) -> io::Result<Stream> {
        loop {
            let (stream, _) = self.inner.accept().await?;
            match stream.peer_cred() {
                Ok(cred) if cred.uid() == self.uid => return Ok(Box::new(stream)),
                Ok(cred) => {
                    tracing::warn!(uid = cred.uid(), "refused a local client of another user");
                }
                Err(e) => tracing::warn!(error = %e, "cannot identify a local client"),
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Connects to the daemon at `address`.
pub async fn connect(address: &str) -> io::Result<Stream> {
    Ok(Box::new(UnixStream::connect(address).await?))
}
