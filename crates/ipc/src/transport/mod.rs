//! Local transports: a Unix socket on macOS and Linux, a named pipe on
//! Windows (README §5.2).

use std::path::Path;

use tokio::io::{AsyncRead, AsyncWrite};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{Listener, connect};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{Listener, connect};

#[cfg(not(any(unix, windows)))]
mod unsupported;
#[cfg(not(any(unix, windows)))]
pub use unsupported::{Listener, connect};

/// A connected local stream.
pub trait LocalStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> LocalStream for T {}

/// A boxed connected stream.
pub type Stream = Box<dyn LocalStream>;

/// The address a daemon using `dir` listens on.
pub(crate) fn address(dir: &Path, random: &u64) -> String {
    #[cfg(windows)]
    {
        let _ = dir;
        format!(r"\\.\pipe\hopdir-{random:016x}")
    }
    #[cfg(not(windows))]
    {
        // Unix socket paths are limited to about 100 bytes; fall back to
        // the temporary folder for long configuration paths. The peer's
        // user id and the token are checked either way.
        let p = dir.join("hopdird.sock");
        if p.as_os_str().len() < 100 {
            p.display().to_string()
        } else {
            std::env::temp_dir()
                .join(format!("hopdird-{random:016x}.sock"))
                .display()
                .to_string()
        }
    }
}
