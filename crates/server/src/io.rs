//! Disk I/O for serving (README §8.6, ADR 0020).
//!
//! File **data** is read with completion-based I/O through `compio`
//! (io_uring on Linux, IOCP on Windows, a polling fallback on macOS),
//! on a small pool of dedicated threads. Each open file lives on one of
//! those threads as a small actor. It accepts read jobs from any thread and
//! keeps several reads in flight on the same file.
//!
//! On Linux before 5.13 the polling fallback is used instead of io_uring:
//! compio's io_uring driver needs multishot poll, which came with 5.13
//! (ADR 0093).
//!
//! **Metadata** (resolve, stat, list) uses ordinary blocking calls on
//! tokio's blocking pool. Path resolution needs the OS's `canonicalize`
//! anyway, and those calls are short.

use std::{io, num::NonZeroUsize, path::PathBuf, sync::Arc};

use bytes::{Bytes, BytesMut};
use compio::{driver::ProactorBuilder, io::AsyncReadAt};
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
        #[cfg(target_os = "linux")]
        let proactor = linux::proactor();
        #[cfg(not(target_os = "linux"))]
        let proactor = ProactorBuilder::new();
        Self::with_proactor(threads, proactor)
    }

    fn with_proactor(threads: NonZeroUsize, proactor: ProactorBuilder) -> io::Result<Self> {
        let dispatcher = compio::dispatcher::Dispatcher::builder()
            .worker_threads(threads)
            .proactor_builder(proactor)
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

/// Which compio driver the running Linux kernel can take (ADR 0093).
#[cfg(any(target_os = "linux", test))]
mod linux {
    use compio::driver::{DriverType, ProactorBuilder};

    /// The first kernel with multishot poll (`IORING_POLL_ADD_MULTI`).
    /// compio's io_uring driver waits for wake-ups with it. An older kernel
    /// answers `EINVAL`, which compio 0.19 ignores and retries at once, so
    /// each I/O thread would use a whole core while idle.
    const MULTISHOT_POLL: (u32, u32) = (5, 13);

    #[cfg(target_os = "linux")]
    pub(super) fn proactor() -> ProactorBuilder {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        let release = release.trim();
        if !has_multishot_poll(release) {
            tracing::info!(
                kernel = release,
                "kernel older than 5.13: reading files without io_uring"
            );
        }
        proactor_for(release)
    }

    /// compio's own choice on a new enough kernel, else its polling driver.
    pub(super) fn proactor_for(release: &str) -> ProactorBuilder {
        let mut builder = ProactorBuilder::new();
        if !has_multishot_poll(release) {
            builder.driver_type(DriverType::Poll);
        }
        builder
    }

    /// Whether a kernel release such as `5.11.0-49-generic` has multishot
    /// poll. A release that cannot be read counts as too old: polling works
    /// on every kernel.
    pub(super) fn has_multishot_poll(release: &str) -> bool {
        let mut parts = release.split(|c: char| !c.is_ascii_digit());
        let mut number = || parts.next().and_then(|p| p.parse::<u32>().ok());
        match (number(), number()) {
            (Some(major), Some(minor)) => (major, minor) >= MULTISHOT_POLL,
            _ => false,
        }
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

    #[test]
    fn io_uring_only_from_kernel_5_13() {
        for old in ["5.11.0-49-generic", "5.12.19", "4.19.0-27-amd64", "3.10.0"] {
            assert!(!linux::has_multishot_poll(old), "{old}");
        }
        for new in [
            "5.13.0",
            "5.15.0-1-generic",
            "6.8.0-31-generic",
            "6.1",
            "7.0-rc1",
        ] {
            assert!(linux::has_multishot_poll(new), "{new}");
        }
        for unknown in ["", "linux", "5", "5.x"] {
            assert!(!linux::has_multishot_poll(unknown), "{unknown}");
        }
    }

    #[tokio::test]
    async fn reads_with_the_driver_for_an_old_kernel() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        let data: Vec<u8> = (0..2 * CHUNK + 17).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &data).unwrap();
        let threads = NonZeroUsize::new(2).unwrap();
        let io = Io::with_proactor(threads, linux::proactor_for("5.11.0-49-generic")).unwrap();
        let f = io.open(path).await.unwrap();
        let pending: Vec<_> = (0..3).map(|i| f.read((i * CHUNK) as u64, CHUNK)).collect();
        let mut got = Vec::new();
        for p in pending {
            got.extend_from_slice(&p.wait().await.unwrap());
        }
        assert_eq!(got, data);
    }

    /// The bug behind ADR 0093: idle I/O threads that never slept.
    #[cfg(target_os = "linux")]
    #[test]
    fn idle_threads_sleep() {
        /// Processor time of this process's I/O threads, in clock ticks
        /// (100 per second).
        fn ticks() -> u64 {
            let mut sum = 0;
            for task in std::fs::read_dir("/proc/self/task").unwrap().flatten() {
                // A thread of another test may end while we look.
                let Ok(stat) = std::fs::read_to_string(task.path().join("stat")) else {
                    continue;
                };
                let (name, rest) = stat.rsplit_once(") ").unwrap();
                if name.contains("(hopdir-io-") {
                    let fields: Vec<&str> = rest.split(' ').collect();
                    sum += fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap();
                }
            }
            sum
        }
        let two = NonZeroUsize::new(2).unwrap();
        let _this_kernel = io();
        let _old_kernel = Io::with_proactor(two, linux::proactor_for("5.11.0")).unwrap();
        let before = ticks();
        std::thread::sleep(std::time::Duration::from_secs(1));
        let used = ticks().saturating_sub(before);
        assert!(used < 50, "idle I/O threads used {used} ticks in a second");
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
