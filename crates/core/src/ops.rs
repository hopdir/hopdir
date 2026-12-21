//! The user-level operations behind `hopdir ls`, `cp`, `put`, `mkdir`, `mv`
//! and `rm`, shared by the daemon and any embedding host.

use std::{
    path::{Path, PathBuf},
    time::Instant,
};

use hopdir_ipc::{CopySummary, EntryInfo};
use hopdir_proto::{
    ErrorCode,
    fs::{Attr, NodeKind, NodePath},
};

use crate::{ClientError, CopyOptions, Instance, Progress, RemoteFs, RemotePath, copy::local_name};

/// An entry as the local API shows it.
pub fn entry_info(name: String, a: &Attr) -> EntryInfo {
    EntryInfo {
        name,
        kind: match a.kind {
            NodeKind::File => "file",
            NodeKind::Dir => "dir",
            NodeKind::Other => "other",
        }
        .to_owned(),
        size: a.size,
        mtime_ns: a.mtime_ns,
        version: format!("{:016x}", a.version),
        drive: a.is_drive(),
    }
}

/// Lists `device`, `device/share` or `device/share/path` (a file lists as
/// itself).
pub async fn list(inst: &Instance, remote: &str) -> Result<Vec<EntryInfo>, String> {
    let path = RemotePath::parse(remote).map_err(|e| e.to_string())?;
    let fs = inst.remote(&path.device).await.map_err(|e| e.to_string())?;
    let Some(node) = path.node() else {
        return Ok(fs
            .list_shares()
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|s| entry_info(s.name, &s.attr))
            .collect());
    };
    let attr = fs
        .getattr(&node)
        .await
        .map_err(|e| format!("{path}: {e}"))?;
    if attr.kind != NodeKind::Dir {
        return Ok(vec![entry_info(path.name().to_owned(), &attr)]);
    }
    Ok(fs
        .readdir(&node)
        .await
        .map_err(|e| format!("{path}: {e}"))?
        .into_iter()
        .map(|e| entry_info(e.name, &e.attr))
        .collect())
}

/// Copies `device/share/path` to `local` (an existing folder receives it
/// under its own name). `progress` gets the remote name and progress of
/// each file.
pub async fn copy(
    inst: &Instance,
    remote: &str,
    local: PathBuf,
    recursive: bool,
    opts: CopyOptions,
    mut progress: impl FnMut(&str, Progress),
) -> Result<CopySummary, String> {
    let path = RemotePath::parse(remote).map_err(|e| e.to_string())?;
    let node = path.node().ok_or_else(|| {
        format!(
            "{remote}: give a share and a path, e.g. {}/Share/file",
            path.device
        )
    })?;
    if !local.is_absolute() {
        return Err(format!(
            "{}: the destination must be an absolute path",
            local.display()
        ));
    }
    let fs = inst.remote(&path.device).await.map_err(|e| e.to_string())?;
    let attr = fs
        .getattr(&node)
        .await
        .map_err(|e| format!("{path}: {e}"))?;
    let name = local_name(path.name()).ok_or_else(|| format!("{path}: unusable file name"))?;
    let dest = if local.is_dir() {
        local.join(&name)
    } else {
        local
    };
    let started = Instant::now();
    let reports = if attr.kind == NodeKind::Dir {
        if !recursive {
            return Err(format!("{path} is a folder; use -r"));
        }
        crate::copy_tree(&fs, &node, &dest, opts, |n, p| {
            progress(n.path.last().map_or("", String::as_str), p);
        })
        .await
        .map_err(|e| e.to_string())?
    } else {
        vec![
            crate::copy_file(&fs, &node, &dest, opts, |p| progress(&name, p))
                .await
                .map_err(|e| e.to_string())?,
        ]
    };
    Ok(CopySummary {
        files: reports.len(),
        bytes: reports.iter().map(|r| r.bytes).sum(),
        resumed_bytes: reports.iter().map(|r| r.resumed_from).sum(),
        seconds: started.elapsed().as_secs_f64(),
        dest: dest.display().to_string(),
    })
}

// ---- changing files (ADR 0075) ---------------------------------------------

/// A change that was not made: an HTTP status for the phone app's API, and
/// the reason for people.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct Refused {
    /// HTTP status.
    pub status: u16,
    /// For the user.
    pub message: String,
}

impl Refused {
    /// A refusal.
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn of(what: &RemotePath, e: &ClientError) -> Self {
        let status = match e.code() {
            Some(ErrorCode::READ_ONLY | ErrorCode::PERMISSION_DENIED) => 403,
            Some(ErrorCode::NOT_FOUND) => 404,
            Some(ErrorCode::ALREADY_EXISTS | ErrorCode::NOT_EMPTY) => 409,
            Some(ErrorCode::NO_SPACE) => 507,
            Some(
                ErrorCode::BAD_REQUEST
                | ErrorCode::IS_A_DIRECTORY
                | ErrorCode::NOT_A_DIRECTORY
                | ErrorCode::CROSS_DEVICE
                | ErrorCode::LIMIT,
            ) => 400,
            _ => 502,
        };
        let why = match e.code() {
            Some(ErrorCode::READ_ONLY) => {
                format!(
                    "{0} lets this device only read its files; to change that, open Hopdir on {0}, then Devices",
                    what.device
                )
            }
            Some(ErrorCode::NOT_FOUND) => "there is no such file or folder".to_owned(),
            Some(ErrorCode::ALREADY_EXISTS) => "this name is already taken".to_owned(),
            Some(ErrorCode::NO_SPACE) => format!("the disk of {} is full", what.device),
            Some(ErrorCode::CROSS_DEVICE) => {
                "the new place is on another disk; copy it there and delete the old one".to_owned()
            }
            _ => e.to_string(),
        };
        Self::new(status, format!("{what}: {why}"))
    }
}

/// The device and node of `device/share/path`, which may not be a whole
/// device or share.
async fn inside(
    inst: &Instance,
    remote: &str,
) -> Result<(RemotePath, RemoteFs, NodePath), Refused> {
    let path = RemotePath::parse(remote).map_err(|e| Refused::new(400, e.to_string()))?;
    let node = path.node().filter(|n| !n.path.is_empty()).ok_or_else(|| {
        Refused::new(
            400,
            format!("{remote}: give something inside a shared folder, as device/share/path"),
        )
    })?;
    let fs = inst
        .remote(&path.device)
        .await
        .map_err(|e| Refused::new(404, e.to_string()))?;
    Ok((path, fs, node))
}

/// Makes the folder `remote`; its parent must exist.
pub async fn make_dir(inst: &Instance, remote: &str) -> Result<(), Refused> {
    let (path, fs, node) = inside(inst, remote).await?;
    fs.mkdir(&node)
        .await
        .map(|_| ())
        .map_err(|e| Refused::of(&path, &e))
}

/// Moves `remote` to the Trash of the device it is on.
pub async fn trash(inst: &Instance, remote: &str) -> Result<(), Refused> {
    let (path, fs, node) = inside(inst, remote).await?;
    fs.trash(&node, false)
        .await
        .map_err(|e| Refused::of(&path, &e))
}

/// Renames or moves within one device. Nothing is replaced.
pub async fn rename(inst: &Instance, from: &str, to: &str) -> Result<(), Refused> {
    let (from, fs, a) = inside(inst, from).await?;
    let (to, _, b) = inside(inst, to).await?;
    if from.device != to.device {
        return Err(Refused::new(
            400,
            "renaming works within one device; copy it there and delete the old one",
        ));
    }
    fs.rename(&a, &b, false).await.map(|_| ()).map_err(|e| {
        let what = if e.code() == Some(ErrorCode::ALREADY_EXISTS) {
            &to
        } else {
            &from
        };
        Refused::of(what, &e)
    })
}

/// Begins sending a file to `remote` in pieces; returns the upload's id.
pub async fn upload_start(inst: &Instance, remote: &str, replace: bool) -> Result<String, Refused> {
    let (path, fs, node) = inside(inst, remote).await?;
    crate::upload::begin(&fs, &node, replace)
        .await
        .map_err(|e| Refused::of(&path, &e))
}

/// One piece of upload `id`, at `offset`. Pieces may come in any order.
pub async fn upload_piece(
    inst: &Instance,
    remote: &str,
    id: &str,
    offset: u64,
    data: bytes::Bytes,
) -> Result<(), Refused> {
    let (path, fs, node) = inside(inst, remote).await?;
    let write = async {
        let part = crate::upload::part_of(&node, id)?;
        fs.write(&part, offset, data).await
    };
    write.await.map(|_| ()).map_err(|e| Refused::of(&path, &e))
}

/// Every piece of upload `id` is there: the file gets its name.
pub async fn upload_finish(
    inst: &Instance,
    done: &hopdir_ipc::app::UploadFinish,
) -> Result<(), Refused> {
    let (path, fs, node) = inside(inst, &done.path).await?;
    let mtime = done.mtime_ms.and_then(|ms| ms.checked_mul(1_000_000));
    crate::upload::complete(&fs, &node, &done.id, done.size, done.replace, mtime)
        .await
        .map(|_| ())
        .map_err(|e| Refused::of(&path, &e))
}

/// Removes what upload `id` sent.
pub async fn upload_cancel(inst: &Instance, remote: &str, id: &str) -> Result<(), Refused> {
    let (path, fs, node) = inside(inst, remote).await?;
    let remove = async {
        let part = crate::upload::part_of(&node, id)?;
        fs.trash(&part, false).await
    };
    remove.await.map_err(|e| Refused::of(&path, &e))
}

/// Sends `local` to `device/share[/path]` (an existing folder receives it
/// under its own name). `progress` gets the name and progress of each file.
pub async fn put(
    inst: &Instance,
    local: &Path,
    remote: &str,
    recursive: bool,
    replace: bool,
    mut progress: impl FnMut(&str, Progress),
) -> Result<CopySummary, String> {
    let path = RemotePath::parse(remote).map_err(|e| e.to_string())?;
    let mut node = path.node().ok_or_else(|| {
        format!(
            "{remote}: give a shared folder to put it in, e.g. {}/Share",
            path.device
        )
    })?;
    if !local.is_absolute() {
        return Err(format!("{}: must be an absolute path", local.display()));
    }
    let meta = std::fs::metadata(local).map_err(|e| format!("{}: {e}", local.display()))?;
    if meta.is_dir() && !recursive {
        return Err(format!("{} is a folder; use -r", local.display()));
    }
    let name = local
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{}: give a file or folder with a name", local.display()))?;
    let fs = inst.remote(&path.device).await.map_err(|e| e.to_string())?;
    match fs.getattr(&node).await {
        Ok(a) if a.kind == NodeKind::Dir => node = node.child(name.to_owned()),
        Ok(_) => {}
        Err(e) if e.code() == Some(ErrorCode::NOT_FOUND) && !node.path.is_empty() => {}
        Err(e) => return Err(format!("{path}: {e}")),
    }
    let started = Instant::now();
    let (files, bytes) = if meta.is_dir() {
        crate::upload::put_tree(&fs, local, &node, replace, progress).await
    } else {
        crate::upload::put_file(&fs, local, &node, replace, |p| progress(name, p))
            .await
            .map(|b| (1, b))
    }
    .map_err(|e| e.to_string())?;
    let mut dest = format!("{}/{}", path.device, node.share);
    for p in &node.path {
        dest.push('/');
        dest.push_str(p);
    }
    Ok(CopySummary {
        files,
        bytes,
        resumed_bytes: 0,
        seconds: started.elapsed().as_secs_f64(),
        dest,
    })
}
