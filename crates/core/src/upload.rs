//! Sending files to another device (ADR 0075). A file goes to a hidden name
//! next to its target and gets its real name once it is whole, so nobody
//! ever sees half a file, and a lost connection leaves the old one as it
//! was. Pieces are written in parallel, like the reads of a copy.

use std::{
    io,
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

use bytes::{Bytes, BytesMut};
use hopdir_proto::{
    ErrorCode,
    fs::{Attr, NodeKind, NodePath},
    write::{PART_PREFIX, SetAttr, WRITE_MAX_LEN},
};
use tokio::task::JoinSet;

use crate::{ClientError, Progress, RemoteFs, copy::CopyError};

/// Pieces written at once.
const IN_FLIGHT: usize = 16;

/// A file on its way. Dropped before [`Self::finish`], what was sent is
/// removed again.
#[derive(Debug)]
pub struct Upload {
    fs: RemoteFs,
    target: NodePath,
    part: NodePath,
    id: String,
    replace: bool,
    buffer: BytesMut,
    offset: u64,
    running: JoinSet<Result<Attr, ClientError>>,
    done: bool,
}

fn refused(code: ErrorCode, message: impl Into<String>) -> ClientError {
    ClientError::Remote {
        code,
        message: message.into(),
    }
}

/// The hidden file that upload `id` (16 hex digits) of `target` goes to.
pub fn part_of(target: &NodePath, id: &str) -> Result<NodePath, ClientError> {
    if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(refused(ErrorCode::BAD_REQUEST, "bad upload id"));
    }
    let dir = target.path.split_last().map_or(&[][..], |(_, dir)| dir);
    Ok(NodePath {
        share: target.share.clone(),
        path: dir
            .iter()
            .cloned()
            .chain([format!("{PART_PREFIX}{id}")])
            .collect(),
    })
}

/// Begins sending a file to `target`: checks that it may be there and makes
/// the hidden file. Returns the upload's id. Fails if something is there,
/// unless `replace`, and always if a folder is.
pub async fn begin(fs: &RemoteFs, target: &NodePath, replace: bool) -> Result<String, ClientError> {
    let Some(name) = target.path.last() else {
        return Err(refused(
            ErrorCode::BAD_REQUEST,
            "give the file a name inside a shared folder",
        ));
    };
    match fs.getattr(target).await {
        Ok(a) if a.kind == NodeKind::Dir => {
            return Err(refused(
                ErrorCode::IS_A_DIRECTORY,
                format!("there is a folder named {name:?}"),
            ));
        }
        Ok(_) if !replace => return Err(exists(name)),
        Ok(_) => {}
        Err(e) if e.code() == Some(ErrorCode::NOT_FOUND) => {}
        Err(e) => return Err(e),
    }
    let id = format!("{:016x}", rand::random::<u64>());
    fs.create(&part_of(target, &id)?, true, None).await?;
    Ok(id)
}

/// Every byte of upload `id` was written: puts it on the owner's disk and
/// gives it its name. A file it replaces goes to the Trash.
pub async fn complete(
    fs: &RemoteFs,
    target: &NodePath,
    id: &str,
    size: u64,
    replace: bool,
    mtime_ns: Option<i64>,
) -> Result<Attr, ClientError> {
    let part = part_of(target, id)?;
    let there = fs.fsync(&part).await?;
    if there.size != size {
        return Err(refused(
            ErrorCode::IO,
            "the file did not arrive whole; try again",
        ));
    }
    if mtime_ns.is_some() {
        fs.setattr(&SetAttr {
            node: part.clone(),
            size: None,
            mtime_ns,
            mode: None,
        })
        .await?;
    }
    if replace {
        match fs.trash(target, false).await {
            Err(e) if e.code() != Some(ErrorCode::NOT_FOUND) => return Err(e),
            _ => {}
        }
    }
    fs.rename(&part, target, false)
        .await
        .map_err(|e| match e.code() {
            Some(ErrorCode::ALREADY_EXISTS) => {
                exists(target.path.last().map_or("", String::as_str))
            }
            _ => e,
        })
}

impl Upload {
    /// Begins; see [`begin`].
    pub async fn start(
        fs: &RemoteFs,
        target: &NodePath,
        replace: bool,
    ) -> Result<Self, ClientError> {
        let id = begin(fs, target, replace).await?;
        Ok(Self {
            fs: fs.clone(),
            target: target.clone(),
            part: part_of(target, &id)?,
            id,
            replace,
            buffer: BytesMut::new(),
            offset: 0,
            running: JoinSet::new(),
            done: false,
        })
    }

    /// Takes the next bytes; waits while enough are on their way.
    pub async fn write(&mut self, data: &[u8]) -> Result<(), ClientError> {
        self.buffer.extend_from_slice(data);
        while self.buffer.len() >= WRITE_MAX_LEN as usize {
            let piece = self.buffer.split_to(WRITE_MAX_LEN as usize).freeze();
            self.send(piece).await?;
        }
        Ok(())
    }

    /// Bytes taken so far.
    pub fn taken(&self) -> u64 {
        self.offset + self.buffer.len() as u64
    }

    async fn send(&mut self, piece: Bytes) -> Result<(), ClientError> {
        while self.running.len() >= IN_FLIGHT {
            self.one().await?;
        }
        let (fs, node, at) = (self.fs.clone(), self.part.clone(), self.offset);
        self.offset += piece.len() as u64;
        self.running
            .spawn(async move { fs.write(&node, at, piece).await });
        Ok(())
    }

    async fn one(&mut self) -> Result<(), ClientError> {
        match self.running.join_next().await {
            Some(Ok(r)) => r.map(|_| ()),
            Some(Err(e)) => Err(refused(ErrorCode::INTERNAL, e.to_string())),
            None => Ok(()),
        }
    }

    /// Waits until everything is on the owner's disk and gives the file its
    /// name. A file it replaces goes to the Trash.
    pub async fn finish(mut self, mtime_ns: Option<i64>) -> Result<Attr, ClientError> {
        let rest = self.buffer.split().freeze();
        if !rest.is_empty() {
            self.send(rest).await?;
        }
        while !self.running.is_empty() {
            self.one().await?;
        }
        let attr = complete(
            &self.fs,
            &self.target,
            &self.id,
            self.offset,
            self.replace,
            mtime_ns,
        )
        .await?;
        self.done = true;
        Ok(attr)
    }
}

fn exists(name: &str) -> ClientError {
    refused(
        ErrorCode::ALREADY_EXISTS,
        format!("{name:?} is already there"),
    )
}

impl Drop for Upload {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let (fs, part) = (self.fs.clone(), self.part.clone());
        let mut running = std::mem::take(&mut self.running);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                running.shutdown().await;
                let _ = fs.trash(&part, false).await;
            });
        }
    }
}

/// Sends the local file `src` to `target`, keeping its modification time.
/// Returns its size.
pub async fn put_file(
    fs: &RemoteFs,
    src: &Path,
    target: &NodePath,
    replace: bool,
    mut progress: impl FnMut(Progress),
) -> Result<u64, CopyError> {
    use tokio::io::AsyncReadExt as _;
    let local = |e| CopyError::Local(src.to_owned(), e);
    let mut file = tokio::fs::File::open(src).await.map_err(local)?;
    let meta = file.metadata().await.map_err(local)?;
    if meta.is_dir() {
        return Err(CopyError::IsDirectory(src.display().to_string()));
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_nanos()).ok());
    let mut up = Upload::start(fs, target, replace).await?;
    let mut buf = vec![0; WRITE_MAX_LEN as usize];
    progress(Progress {
        done: 0,
        total: meta.len(),
    });
    loop {
        let n = file.read(&mut buf).await.map_err(local)?;
        if n == 0 {
            break;
        }
        up.write(&buf[..n]).await?;
        progress(Progress {
            done: up.taken(),
            total: meta.len().max(up.taken()),
        });
    }
    Ok(up.finish(mtime).await?.size)
}

/// Sends the folder `src` with everything in it to `target`, which is made
/// if it is not there. Links to folders and special files are skipped.
/// Returns the files and bytes sent.
pub async fn put_tree(
    fs: &RemoteFs,
    src: &Path,
    target: &NodePath,
    replace: bool,
    mut progress: impl FnMut(&str, Progress),
) -> Result<(usize, u64), CopyError> {
    let (mut files, mut bytes) = (0, 0);
    let mut stack: Vec<(PathBuf, NodePath)> = vec![(src.to_owned(), target.clone())];
    while let Some((dir, node)) = stack.pop() {
        match fs.mkdir(&node).await {
            // An existing folder is filled, like `cp -r`.
            Err(e) if e.code() == Some(ErrorCode::ALREADY_EXISTS) => {}
            r => {
                r?;
            }
        }
        let local = |e: io::Error| CopyError::Local(dir.clone(), e);
        let mut entries = std::fs::read_dir(&dir)
            .and_then(Iterator::collect::<io::Result<Vec<_>>>)
            .map_err(local)?;
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for e in entries {
            let Some(name) = e.file_name().to_str().map(str::to_owned) else {
                tracing::warn!(name = ?e.file_name(), "skipping a name that is not text");
                continue;
            };
            let Ok(meta) = std::fs::metadata(e.path()) else {
                continue; // a link to nothing
            };
            let child = node.child(name.clone());
            if meta.is_dir() {
                if !e.file_type().is_ok_and(|t| t.is_symlink()) {
                    stack.push((e.path(), child));
                }
            } else if meta.is_file() {
                bytes += put_file(fs, &e.path(), &child, replace, |p| progress(&name, p)).await?;
                files += 1;
            }
        }
    }
    Ok((files, bytes))
}
