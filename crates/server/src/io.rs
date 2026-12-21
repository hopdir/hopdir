//! Disk I/O for serving (README §8.6, ADR 0020).
//!
//! File **data** is read with completion-based I/O through `compio`
//! (io_uring on Linux, IOCP on Windows, a polling fallback on macOS),
//! on a small pool of dedicated threads. Each open file lives on one of
//! those threads as a small actor. It accepts read jobs from any thread and
//! keeps several reads in flight on the same file.
//!
//! **Metadata** (resolve, stat, list) uses ordinary blocking calls on
//! tokio's blocking pool. Path resolution needs the OS's `canonicalize`
//! anyway, and those calls are short.

use std::{io, num::NonZeroUsize, path::PathBuf, sync::Arc};

use bytes::{Bytes, BytesMut};
use compio::io::AsyncReadAt;
use tokio::sync::{mpsc, oneshot};

/// Size of one disk read. Large reads keep the disk busy with few calls.
pub const CHUNK: usize = 1024 * 1024;

/// Disk reads kept in flight for one `READ` request.
pub const READS_IN_FLIGHT: usize = 4;

/// The I/O thread pool.
#[derive(Clone)]
pub struct Io {
    dispatcher: Arc<compio::dispatcher::Dispatcher>,
}

impl std::fmt::Debug for Io {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Io")
    }
}

impl Io {
    /// Starts `threads` I/O threads.
    pub fn new(threads: NonZeroUsize) -> io::Result<Self> {
        let dispatcher = compio::dispatcher::Dispatcher::builder()
            .worker_threads(threads)
            .thread_names(|i| format!("hopdir-io-{i}"))
            .build()?;
        Ok(Self {
            dispatcher: Arc::new(dispatcher),
        })
    }

    /// Opens a regular file for reading. Refuses anything else (directories,
    /// devices, pipes) without blocking on it.
    pub async fn open(&self, path: PathBuf) -> io::Result<OpenFile> {
        let (jobs_tx, jobs_rx) = mpsc::unbounded_channel::<Job>();
        let (ready_tx, ready_rx) = oneshot::channel::<io::Result<()>>();
        // The actor reports through `ready`; its completion value is not needed.
        let done = self
            .dispatcher
            .dispatch(move || async move {
                // Run the actor as its own task so it outlives this dispatch.
                compio::runtime::spawn(file_actor(path, jobs_rx, ready_tx)).detach();
            })
            .map_err(|_| io::Error::other("I/O threads are gone"))?;
        drop(done);
        ready_rx
            .await
            .map_err(|_| io::Error::other("I/O thread stopped"))??;
        Ok(OpenFile {
            jobs: jobs_tx,
            _io: self.clone(),
        })
    }
}

/// An open file. Dropping it closes the file once pending reads finish.
#[derive(Debug, Clone)]
pub struct OpenFile {
    jobs: mpsc::UnboundedSender<Job>,
    /// Keeps the I/O threads running while the file is open.
    _io: Io,
}

struct Job {
    offset: u64,
    len: usize,
    reply: oneshot::Sender<io::Result<Bytes>>,
}

impl OpenFile {
    /// Starts reading up to `len` bytes at `offset`. The result has fewer
    /// bytes only at end of file.
    pub fn read(&self, offset: u64, len: usize) -> PendingRead {
        let (reply, rx) = oneshot::channel();
        // If the actor is gone, `rx` reports it.
        let _ = self.jobs.send(Job { offset, len, reply });
        PendingRead(rx)
    }
}

/// A read in progress.
#[derive(Debug)]
pub struct PendingRead(oneshot::Receiver<io::Result<Bytes>>);

impl PendingRead {
    /// Waits for the data.
    pub async fn wait(self) -> io::Result<Bytes> {
        self.0
            .await
            .map_err(|_| io::Error::other("file closed while reading"))?
    }
}

async fn file_actor(
    path: PathBuf,
    mut jobs: mpsc::UnboundedReceiver<Job>,
    ready: oneshot::Sender<io::Result<()>>,
) {
    let file = match open_regular(&path).await {
        Ok(f) => {
            let _ = ready.send(Ok(()));
            f
        }
        Err(e) => {
            let _ = ready.send(Err(e));
            return;
        }
    };
    while let Some(job) = jobs.recv().await {
        let file = file.clone();
        compio::runtime::spawn(async move {
            let result = read_full(&file, job.offset, job.len).await;
            let _ = job.reply.send(result);
        })
        .detach();
    }
}

async fn open_regular(path: &std::path::Path) -> io::Result<compio::fs::File> {
    let mut opts = compio::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        // O_NONBLOCK: a pipe swapped in after the type check must not hang
        // the open. O_NOFOLLOW: the path is already resolved, so a link at
        // the end now means the file was swapped (ADR 0020).
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = opts.open(path).await?;
    let meta = file.metadata().await?;
    if meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::IsADirectory,
            "is a directory",
        ));
    }
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

async fn read_full(file: &compio::fs::File, offset: u64, len: usize) -> io::Result<Bytes> {
    let mut out = BytesMut::with_capacity(len);
    let mut pos = offset;
    while out.len() < len {
        let want = len - out.len();
        let buf = Vec::with_capacity(want);
        let compio::BufResult(res, buf) = file.read_at(buf, pos).await;
        let n = res?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        pos += n as u64;
    }
    Ok(out.freeze())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn io() -> Io {
        Io::new(NonZeroUsize::new(2).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn reads_ranges_and_stops_at_eof() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        let data: Vec<u8> = (0..3 * CHUNK + 17).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &data).unwrap();
        let f = io().open(path).await.unwrap();
        let pending: Vec<_> = (0..4).map(|i| f.read((i * CHUNK) as u64, CHUNK)).collect();
        let mut got = Vec::new();
        for p in pending {
            got.extend_from_slice(&p.wait().await.unwrap());
        }
        assert_eq!(got, data);
        assert!(
            f.read(data.len() as u64 + 5, 10)
                .wait()
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn refuses_directories() {
        let dir = tempfile::tempdir().unwrap();
        let err = io().open(dir.path().to_owned()).await.unwrap_err();
        assert!(matches!(
            err.kind(),
            io::ErrorKind::IsADirectory | io::ErrorKind::PermissionDenied
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn refuses_a_fifo_without_hanging() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("pipe");
        let status = std::process::Command::new("mkfifo").arg(&fifo).status();
        if !status.is_ok_and(|s| s.success()) {
            return; // no mkfifo on this system
        }
        let res = tokio::time::timeout(std::time::Duration::from_secs(5), io().open(fifo))
            .await
            .expect("opening a FIFO hung");
        assert!(res.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn refuses_a_final_symlink() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("t"), b"x").unwrap();
        std::os::unix::fs::symlink("t", dir.path().join("l")).unwrap();
        assert!(io().open(dir.path().join("l")).await.is_err());
    }
}
