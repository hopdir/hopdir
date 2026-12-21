//! Copying remote files to local disk: pipelined reads and resume
//! (README §7.2, ADR 0021).
//!
//! A copy writes to `<dest>.hopdir-part` and records the source's size and
//! version in `<dest>.hopdir-part.meta`. Chunks are written in order, so the
//! part file is always a correct prefix of the source. An interrupted copy
//! started again with the same source version continues where the part
//! file ends; if the source changed, it starts over. On success the part
//! file is renamed to `<dest>`.
//!
//! A file that fits in one read has nothing to resume: it gets no meta file
//! and no `fsync`, like `cp`. [`copy_tree`] copies several files at once.

use std::{
    collections::VecDeque,
    io::{self, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use hopdir_proto::fs::{Attr, NodeKind, NodePath};
use tokio::{sync::mpsc, task::JoinSet};

use crate::{
    client::{ClientError, RemoteFs},
    reader::RemoteFile,
};

/// How a copy runs.
#[derive(Clone, Copy, Debug)]
pub struct CopyOptions {
    /// Bytes per `READ` request.
    pub chunk: u32,
    /// `READ`s kept in flight.
    pub in_flight: usize,
    /// Continue an interrupted copy if possible.
    pub resume: bool,
}

impl Default for CopyOptions {
    fn default() -> Self {
        Self {
            chunk: 1 << 20,
            in_flight: 32,
            resume: true,
        }
    }
}

/// Progress of one file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// Bytes on disk so far (including resumed bytes).
    pub done: u64,
    /// File size.
    pub total: u64,
}

/// What a finished copy did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopyReport {
    /// Where the file went.
    pub dest: PathBuf,
    /// File size.
    pub bytes: u64,
    /// Bytes that were already there from an interrupted copy.
    pub resumed_from: u64,
    /// Time spent.
    pub elapsed: Duration,
}

impl CopyReport {
    /// Bytes per second over the network for this run.
    pub fn rate(&self) -> f64 {
        let s = self.elapsed.as_secs_f64();
        if s > 0.0 {
            (self.bytes - self.resumed_from) as f64 / s
        } else {
            0.0
        }
    }
}

/// A copy that failed.
#[derive(Debug, thiserror::Error)]
pub enum CopyError {
    /// The remote side failed.
    #[error(transparent)]
    Remote(ClientError),
    /// Local disk error.
    #[error("{path}: {err}", path = .0.display(), err = .1)]
    Local(PathBuf, io::Error),
    /// The source is not a regular file.
    #[error("{0} is a directory (use -r to copy folders)")]
    IsDirectory(String),
    /// The source changed while it was being copied.
    #[error("the file changed on the other device while copying; run the copy again")]
    Changed,
}

impl From<ClientError> for CopyError {
    fn from(e: ClientError) -> Self {
        match e {
            ClientError::Changed => Self::Changed,
            ClientError::Shared(inner) if matches!(*inner, ClientError::Changed) => Self::Changed,
            e => Self::Remote(e),
        }
    }
}

fn part_path(dest: &Path) -> PathBuf {
    let mut s = dest.as_os_str().to_owned();
    s.push(".hopdir-part");
    PathBuf::from(s)
}

fn meta_path(dest: &Path) -> PathBuf {
    let mut s = dest.as_os_str().to_owned();
    s.push(".hopdir-part.meta");
    PathBuf::from(s)
}

fn meta_text(attr: &Attr) -> String {
    format!(
        "hopdir-part v1\nsize {}\nversion {}\n",
        attr.size, attr.version
    )
}

/// Copies one remote file to `dest`.
pub async fn copy_file(
    fs: &RemoteFs,
    src: &NodePath,
    dest: &Path,
    opts: CopyOptions,
    mut progress: impl FnMut(Progress),
) -> Result<CopyReport, CopyError> {
    let start = Instant::now();
    let file = RemoteFile::open(fs, src)
        .await
        .map_err(|e| match e.code() {
            Some(hopdir_proto::ErrorCode::IS_A_DIRECTORY) => {
                CopyError::IsDirectory(dest.display().to_string())
            }
            _ => e.into(),
        })?;
    let attr = file.attr().clone();
    let result = copy_open(&file, &attr, dest, opts, &mut progress).await;
    // Confirm the file did not change during the copy (also closes it).
    let unchanged = file.finish().await?;
    let resumed_from = result?;
    if !unchanged {
        return Err(CopyError::Changed);
    }
    let stats = file.stats();
    tracing::debug!(
        cache = stats.cache,
        network = stats.network,
        delta = stats.delta,
        "copied"
    );
    let part = part_path(dest);
    std::fs::rename(&part, dest).map_err(|e| CopyError::Local(dest.to_owned(), e))?;
    let _ = std::fs::remove_file(meta_path(dest));
    Ok(CopyReport {
        dest: dest.to_owned(),
        bytes: attr.size,
        resumed_from,
        elapsed: start.elapsed(),
    })
}

async fn copy_open(
    src: &std::sync::Arc<RemoteFile>,
    attr: &Attr,
    dest: &Path,
    opts: CopyOptions,
    progress: &mut impl FnMut(Progress),
) -> Result<u64, CopyError> {
    if attr.kind == NodeKind::Dir {
        return Err(CopyError::IsDirectory(dest.display().to_string()));
    }
    let local = |p: &Path| {
        let p = p.to_owned();
        move |e| CopyError::Local(p, e)
    };
    let part = part_path(dest);
    let meta = meta_path(dest);
    let wanted = meta_text(attr);

    // Through the cache, reads follow its chunks.
    let chunk = if src.cached() {
        hopdir_cache::CHUNK
    } else {
        u64::from(opts.chunk.max(1))
    };
    // One read: nothing to resume, so no meta file and no fsync.
    let single = attr.size <= chunk;
    let mut start = 0u64;
    if opts.resume
        && !single
        && std::fs::read_to_string(&meta).is_ok_and(|m| m == wanted)
        && let Ok(m) = std::fs::metadata(&part)
        && m.len() <= attr.size
    {
        start = m.len();
    }
    if let Some(dir) = dest.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(local(dir))?;
    }
    let mut file = if start > 0 {
        std::fs::OpenOptions::new()
            .append(true)
            .open(&part)
            .map_err(local(&part))?
    } else {
        if !single {
            std::fs::write(&meta, &wanted).map_err(local(&meta))?;
        }
        std::fs::File::create(&part).map_err(local(&part))?
    };
    progress(Progress {
        done: start,
        total: attr.size,
    });

    let mut next = start;
    let mut done = start;
    let mut pending = VecDeque::with_capacity(opts.in_flight);
    // Buffered writes on a blocking thread would be faster still; a plain
    // write of 1 MiB chunks keeps up with gigabit links (milestone 04 notes).
    while done < attr.size {
        while pending.len() < opts.in_flight.max(1) && next < attr.size {
            // Up to the next chunk boundary, so a resumed copy realigns.
            let len = (attr.size - next).min(chunk - next % chunk);
            let len = u32::try_from(len).unwrap_or(u32::MAX);
            let src = std::sync::Arc::clone(src);
            let offset = next;
            pending.push_back((
                len,
                tokio::spawn(async move { src.read(offset, len).await }),
            ));
            next += u64::from(len);
        }
        let Some((len, task)) = pending.pop_front() else {
            break;
        };
        let data = task
            .await
            .map_err(|e| CopyError::Local(part.clone(), io::Error::other(e)))??;
        if data.len() != len as usize {
            // Shorter than expected: the file shrank.
            return Err(CopyError::Changed);
        }
        file.write_all(&data).map_err(local(&part))?;
        done += data.len() as u64;
        progress(Progress {
            done,
            total: attr.size,
        });
    }
    if !single {
        // The part file must be a correct prefix even after a power cut.
        file.sync_all().map_err(local(&part))?;
    }
    Ok(start)
}

/// Files [`copy_tree`] copies at once. Small files cost a few round trips
/// each, so one at a time leaves the link idle.
pub const TREE_FILES_IN_FLIGHT: usize = 8;

/// Copies a remote folder tree to `dest` (created if needed). Returns one
/// report per file. Symbolic links are already resolved by the owner;
/// `Other` nodes (devices, pipes) are skipped.
///
/// Up to [`TREE_FILES_IN_FLIGHT`] files are copied at once; reads in flight
/// are shared between them, so memory stays bounded by `opts.in_flight`
/// chunks (at least 4 per file).
pub async fn copy_tree(
    fs: &RemoteFs,
    src: &NodePath,
    dest: &Path,
    opts: CopyOptions,
    mut progress: impl FnMut(&NodePath, Progress),
) -> Result<Vec<CopyReport>, CopyError> {
    let per_file = CopyOptions {
        in_flight: (opts.in_flight / TREE_FILES_IN_FLIGHT).max(4),
        ..opts
    };
    let (ptx, mut prx) = mpsc::unbounded_channel::<(NodePath, Progress)>();
    let mut running: JoinSet<Result<CopyReport, CopyError>> = JoinSet::new();
    let mut reports = Vec::new();
    let mut stack = vec![(src.clone(), dest.to_owned())];
    while let Some((dir, local)) = stack.pop() {
        std::fs::create_dir_all(&local).map_err(|e| CopyError::Local(local.clone(), e))?;
        for entry in fs.readdir(&dir).await? {
            let Some(name) = local_name(&entry.name) else {
                tracing::warn!(name = %entry.name, "skipping an entry with an unusable name");
                continue;
            };
            let child = dir.child(entry.name.clone());
            let target = local.join(name);
            match entry.attr.kind {
                NodeKind::Dir => stack.push((child, target)),
                NodeKind::File => {
                    while running.len() >= TREE_FILES_IN_FLIGHT {
                        finish_one(&mut running, &mut prx, &mut progress, &mut reports).await?;
                    }
                    let (fs, ptx) = (fs.clone(), ptx.clone());
                    running.spawn(async move {
                        let tell = |p| {
                            let _ = ptx.send((child.clone(), p));
                        };
                        copy_file(&fs, &child, &target, per_file, tell).await
                    });
                }
                NodeKind::Other => {}
            }
        }
    }
    while !running.is_empty() {
        finish_one(&mut running, &mut prx, &mut progress, &mut reports).await?;
    }
    while let Ok((n, p)) = prx.try_recv() {
        progress(&n, p);
    }
    Ok(reports)
}

/// Waits for one running file copy, passing on progress meanwhile.
async fn finish_one(
    running: &mut JoinSet<Result<CopyReport, CopyError>>,
    prx: &mut mpsc::UnboundedReceiver<(NodePath, Progress)>,
    progress: &mut impl FnMut(&NodePath, Progress),
    reports: &mut Vec<CopyReport>,
) -> Result<(), CopyError> {
    loop {
        tokio::select! {
            Some((n, p)) = prx.recv() => progress(&n, p),
            done = running.join_next() => {
                if let Some(r) = done {
                    let report = r.map_err(|e| CopyError::Local(PathBuf::new(), io::Error::other(e)))??;
                    reports.push(report);
                }
                return Ok(());
            }
        }
    }
}

/// A remote name made safe for this OS, or `None` if it must not be used.
///
/// The client does not trust the owner: a name that is empty, `.`, `..` or
/// contains `/` or NUL is refused, so a misbehaving device cannot make a
/// copy write outside its destination. On Windows, characters Windows
/// refuses are replaced and device names get a `_` before the first dot
/// (`CON_`, `COM1_.txt`), so files from
/// Linux and macOS can still be copied (README §12).
pub fn local_name(name: &str) -> Option<String> {
    local_name_for(name, cfg!(windows))
}

/// [`local_name`] for Windows (`windows`) or Unix, whatever this OS is, so
/// both can be tested and fuzzed anywhere.
pub fn local_name_for(name: &str, windows: bool) -> Option<String> {
    use hopdir_serve::{NameError, PathRules};
    PathRules::Unix.check_name(name).ok()?;
    if !windows {
        return Some(name.to_owned());
    }
    let mut s: String = name
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*' => '_',
            c if (c as u32) < 0x20 => '_',
            c => c,
        })
        .collect();
    if s.ends_with('.') || s.ends_with(' ') {
        s.push('_');
    }
    // Windows decides on the part before the first dot (`COM1.txt` is the
    // device too), so the mark goes there.
    if PathRules::Windows.check_name(&s) == Err(NameError::Reserved) {
        let stem = s.find('.').unwrap_or(s.len());
        s.insert(stem, '_');
    }
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_names_are_refused() {
        for bad in ["", ".", "..", "a/b", "../x", "/etc", "a\0b"] {
            assert_eq!(local_name(bad), None, "{bad:?}");
        }
        assert_eq!(local_name("photo.jpg").as_deref(), Some("photo.jpg"));
    }

    #[test]
    fn windows_names_are_mapped() {
        let w = |n| local_name_for(n, true);
        assert_eq!(w("a:b").as_deref(), Some("a_b"));
        assert_eq!(w("CON").as_deref(), Some("CON_"));
        assert_eq!(w("x.").as_deref(), Some("x._"));
        assert_eq!(w("..."), Some("..._".into()));
        assert_eq!(w("COM1.txt").as_deref(), Some("COM1_.txt"));
        assert_eq!(w("nul .tar.gz").as_deref(), Some("nul _.tar.gz"));
        assert_eq!(w(".."), None);
    }
}
