//! What AI agents may do through `hopdir mcp` (README §11a, ADR 0027).
//!
//! The MCP server is a thin client of the daemon, and every rule is
//! enforced here: agents see only the shares the user enabled, reads are
//! capped, non-text files return metadata only, and every call is logged.
//! A share that is not enabled answers exactly like one that does not
//! exist, so an agent cannot probe for it.

use std::{
    collections::VecDeque,
    io::Write as _,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use hopdir_ipc::{
    AgentAccess, AgentCall, AgentDevice, AgentMatch, AgentReply, AgentShare, EntryInfo,
};
use hopdir_proto::fs::{NodeKind, NodePath};

use crate::{CopyOptions, Instance, RemoteFile, RemotePath, ops::entry_info};

/// Most matches one search returns.
pub const SEARCH_MAX_RESULTS: u32 = 1000;
/// Matches one search returns by default.
pub const SEARCH_DEFAULT_RESULTS: u32 = 100;
/// Folders one search may open.
pub const SEARCH_MAX_DIRS: usize = 10_000;
/// Time one search may take.
pub const SEARCH_TIME: Duration = Duration::from_secs(20);
/// The log is rotated (one old file kept) past this size.
pub const LOG_MAX: u64 = 10 << 20;
/// Bytes looked at to tell text from binary.
const SNIFF: usize = 8192;

/// Answers one agent call under `access`.
pub async fn call(
    inst: &Instance,
    access: &AgentAccess,
    call: &AgentCall,
) -> Result<AgentReply, String> {
    if !access.enabled {
        return Err(
            "agent access is off; the user can turn it on with `hopdir agents on` \
             and choose shares with `hopdir agents allow device/share`"
                .into(),
        );
    }
    let v = Visible::new(access);
    match call {
        AgentCall::ListDevices => Ok(AgentReply::Devices {
            devices: inst
                .device_states()
                .into_iter()
                .filter(|d| v.device(&d.name))
                .map(|d| AgentDevice {
                    name: d.name,
                    online: d.online,
                })
                .collect(),
        }),
        AgentCall::ListShares { device } => {
            let online: std::collections::HashMap<String, bool> = inst
                .device_states()
                .into_iter()
                .map(|d| (d.name, d.online))
                .collect();
            Ok(AgentReply::Shares {
                shares: v
                    .shares
                    .iter()
                    .filter(|(d, _)| device.as_ref().is_none_or(|x| x == d))
                    .filter(|(d, _)| online.contains_key(d))
                    .map(|(d, s)| AgentShare {
                        path: format!("{d}/{s}"),
                        online: online.get(d).copied().unwrap_or(false),
                    })
                    .collect(),
            })
        }
        AgentCall::ListDir { path } => {
            let p = parse(path)?;
            let Some(share) = &p.share else {
                // A device lists as its visible shares.
                if !v.device(&p.device) {
                    return Err(not_found(path));
                }
                let entries = v
                    .shares
                    .iter()
                    .filter(|(d, _)| *d == p.device)
                    .map(|(_, s)| EntryInfo {
                        name: s.clone(),
                        kind: "dir".into(),
                        size: 0,
                        mtime_ns: 0,
                        version: String::new(),
                        drive: false,
                    })
                    .collect();
                return Ok(AgentReply::Entries {
                    path: p.to_string(),
                    entries,
                });
            };
            v.check(&p.device, share, path)?;
            let entries = crate::ops::list(inst, &p.to_string()).await?;
            Ok(AgentReply::Entries {
                path: p.to_string(),
                entries,
            })
        }
        AgentCall::Stat { path } => {
            let (p, node) = node(&v, path)?;
            let fs = inst.remote(&p.device).await.map_err(|e| e.to_string())?;
            let attr = fs.getattr(&node).await.map_err(|e| format!("{p}: {e}"))?;
            Ok(AgentReply::Entries {
                path: p.to_string(),
                entries: vec![entry_info(p.name().to_owned(), &attr)],
            })
        }
        AgentCall::ReadFile {
            path,
            offset,
            length,
        } => read(inst, access, &v, path, *offset, *length).await,
        AgentCall::Search {
            pattern,
            under,
            max_results,
        } => search(inst, &v, pattern, under.as_deref(), *max_results).await,
        AgentCall::CopyToLocal { path, dest } => copy(inst, access, &v, path, dest).await,
    }
}

/// The shares an agent may see.
struct Visible {
    shares: Vec<(String, String)>,
}

impl Visible {
    fn new(access: &AgentAccess) -> Self {
        Self {
            shares: access
                .shares
                .iter()
                .filter_map(|s| split_share(s))
                .collect(),
        }
    }

    fn device(&self, device: &str) -> bool {
        self.shares.iter().any(|(d, _)| d == device)
    }

    fn share(&self, device: &str, share: &str) -> bool {
        self.shares.iter().any(|(d, s)| d == device && s == share)
    }

    fn check(&self, device: &str, share: &str, asked: &str) -> Result<(), String> {
        if self.share(device, share) {
            Ok(())
        } else {
            Err(not_found(asked))
        }
    }
}

/// `device/share` → its two parts; anything else is `None`.
pub fn split_share(s: &str) -> Option<(String, String)> {
    let (d, sh) = s.split_once('/')?;
    (!d.is_empty()
        && !sh.is_empty()
        && !sh.contains('/')
        && d != "."
        && d != ".."
        && sh != "."
        && sh != "..")
        .then(|| (d.to_owned(), sh.to_owned()))
}

fn not_found(path: &str) -> String {
    format!("{path}: no such device, share or file")
}

fn parse(path: &str) -> Result<RemotePath, String> {
    RemotePath::parse(path).map_err(|e| e.to_string())
}

/// A path inside a visible share.
fn node(v: &Visible, path: &str) -> Result<(RemotePath, NodePath), String> {
    let p = parse(path)?;
    let Some(share) = &p.share else {
        return Err(format!("{path}: give device/share/path"));
    };
    v.check(&p.device, share, path)?;
    let node = p.node().ok_or_else(|| not_found(path))?;
    Ok((p, node))
}

async fn read(
    inst: &Instance,
    access: &AgentAccess,
    v: &Visible,
    path: &str,
    offset: u64,
    length: Option<u64>,
) -> Result<AgentReply, String> {
    let (p, node) = node(v, path)?;
    let fs = inst.remote(&p.device).await.map_err(|e| e.to_string())?;
    let file = RemoteFile::open(&fs, &node)
        .await
        .map_err(|e| format!("{p}: {e}"))?;
    let attr = file.attr().clone();
    if attr.kind != NodeKind::File {
        let _ = file.finish().await;
        return Err(format!("{p}: not a file"));
    }
    let cap = access.read_cap();
    let want = length.unwrap_or(cap).min(cap);
    let start = offset.min(attr.size);
    let data = if want == 0 {
        bytes::Bytes::new()
    } else {
        file.read(start, u32::try_from(want).unwrap_or(u32::MAX))
            .await
            .map_err(|e| format!("{p}: {e}"))?
    };
    let _ = file.finish().await;
    match text_of(&data, start > 0, start + (data.len() as u64) < attr.size) {
        Some((skip, text)) => {
            let first = start + skip as u64;
            let next = first + text.len() as u64;
            Ok(AgentReply::Text {
                path: p.to_string(),
                size: attr.size,
                offset: first,
                text,
                truncated: next < attr.size,
                next_offset: next,
            })
        }
        None => Ok(AgentReply::Binary {
            path: p.to_string(),
            entry: entry_info(p.name().to_owned(), &attr),
            reason: "not a text file (UTF-8 without NUL bytes); only its metadata is returned"
                .into(),
        }),
    }
}

/// `data` as text, or `None` if it is not text. With `mid_start`, up to
/// three bytes of a character cut by the offset are skipped; with
/// `more_after`, a character cut at the end is left for the next read.
/// Returns the bytes skipped at the start and the text.
pub fn text_of(data: &[u8], mid_start: bool, more_after: bool) -> Option<(usize, String)> {
    let skip = if mid_start {
        data.iter()
            .take(3)
            .take_while(|b| (**b & 0xC0) == 0x80)
            .count()
    } else {
        0
    };
    let body = &data[skip..];
    if body[..body.len().min(SNIFF)].contains(&0) {
        return None;
    }
    match std::str::from_utf8(body) {
        Ok(s) => Some((skip, s.to_owned())),
        // Cut inside the last character: keep what is whole.
        Err(e) if e.error_len().is_none() && more_after => {
            let ok = &body[..e.valid_up_to()];
            Some((skip, String::from_utf8_lossy(ok).into_owned()))
        }
        Err(_) => None,
    }
}

/// Glob match with `*` and `?`, ignoring case.
pub fn glob_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let n: Vec<char> = name.to_lowercase().chars().collect();
    let (mut pi, mut ni) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

async fn search(
    inst: &Instance,
    v: &Visible,
    pattern: &str,
    under: Option<&str>,
    max_results: Option<u32>,
) -> Result<AgentReply, String> {
    if pattern.is_empty() {
        return Err("empty pattern".into());
    }
    let max = max_results
        .unwrap_or(SEARCH_DEFAULT_RESULTS)
        .clamp(1, SEARCH_MAX_RESULTS) as usize;
    let online: Vec<String> = inst
        .device_states()
        .into_iter()
        .filter(|d| d.online)
        .map(|d| d.name)
        .collect();
    // Where to start: (device, node).
    let mut queue: VecDeque<(String, NodePath)> = VecDeque::new();
    match under {
        Some(u) => {
            let p = parse(u)?;
            match &p.share {
                Some(share) => {
                    v.check(&p.device, share, u)?;
                    queue.push_back((p.device.clone(), p.node().ok_or_else(|| not_found(u))?));
                }
                None => {
                    if !v.device(&p.device) {
                        return Err(not_found(u));
                    }
                    for (d, s) in v.shares.iter().filter(|(d, _)| *d == p.device) {
                        queue.push_back((d.clone(), root(s)));
                    }
                }
            }
        }
        None => {
            for (d, s) in &v.shares {
                if online.contains(d) {
                    queue.push_back((d.clone(), root(s)));
                }
            }
        }
    }
    let started = Instant::now();
    let mut matches = Vec::new();
    let mut opened = 0usize;
    let mut complete = true;
    while let Some((device, dir)) = queue.pop_front() {
        if matches.len() >= max || opened >= SEARCH_MAX_DIRS || started.elapsed() > SEARCH_TIME {
            complete = false;
            break;
        }
        opened += 1;
        let Ok(fs) = inst.remote(&device).await else {
            complete = false;
            continue;
        };
        let Ok(entries) = fs.readdir(&dir).await else {
            complete = false;
            continue;
        };
        for e in entries {
            let mut child = dir.clone();
            child.path.push(e.name.clone());
            if glob_match(pattern, &e.name) && matches.len() < max {
                let info = entry_info(e.name.clone(), &e.attr);
                matches.push(AgentMatch {
                    path: show(&device, &child),
                    kind: info.kind,
                    size: info.size,
                });
            }
            if e.attr.kind == NodeKind::Dir {
                queue.push_back((device.clone(), child));
            }
        }
    }
    if !queue.is_empty() {
        complete = false;
    }
    Ok(AgentReply::Found { matches, complete })
}

fn root(share: &str) -> NodePath {
    NodePath {
        share: share.to_owned(),
        path: Vec::new(),
    }
}

fn show(device: &str, n: &NodePath) -> String {
    let mut s = format!("{device}/{}", n.share);
    for p in &n.path {
        s.push('/');
        s.push_str(p);
    }
    s
}

async fn copy(
    inst: &Instance,
    access: &AgentAccess,
    v: &Visible,
    path: &str,
    dest: &str,
) -> Result<AgentReply, String> {
    let (p, _node) = node(v, path)?;
    if access.copy_dirs.is_empty() {
        return Err("copying is off: the user has not allowed any local folder \
                    (`hopdir agents allow-copy <folder>`)"
            .into());
    }
    let dest = PathBuf::from(dest);
    if !dest.is_absolute() {
        return Err(format!("{}: give an absolute path", dest.display()));
    }
    let target_dir = if dest.is_dir() {
        dest.clone()
    } else {
        dest.parent()
            .ok_or_else(|| format!("{}: no folder", dest.display()))?
            .to_owned()
    };
    if !inside_allowed(&target_dir, &access.copy_dirs) {
        return Err(format!(
            "{}: not inside a folder the user allowed for copies",
            dest.display()
        ));
    }
    let summary = crate::ops::copy(
        inst,
        &p.to_string(),
        dest,
        false,
        CopyOptions::default(),
        |_, _| {},
    )
    .await?;
    Ok(AgentReply::Copied {
        dest: summary.dest,
        bytes: summary.bytes,
    })
}

/// Whether `dir` (resolved, links followed) is one of `allowed` or below one.
pub fn inside_allowed(dir: &Path, allowed: &[String]) -> bool {
    let Ok(real) = std::fs::canonicalize(dir) else {
        return false;
    };
    allowed
        .iter()
        .any(|a| std::fs::canonicalize(a).is_ok_and(|root| real.starts_with(root)))
}

/// The local record of agent calls: one JSON object per line.
#[derive(Debug)]
pub struct AccessLog {
    path: PathBuf,
    lock: Mutex<()>,
}

impl AccessLog {
    /// A log at `path`.
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
        }
    }

    /// The file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Records one call and its outcome. A failure to write is reported to
    /// the caller: an access that cannot be logged is not served.
    pub fn record(
        &self,
        call: &AgentCall,
        outcome: &Result<AgentReply, String>,
    ) -> std::io::Result<()> {
        let mut line = serde_json::json!({
            "time": rfc3339(SystemTime::now()),
            "tool": call.tool(),
        });
        let args = serde_json::to_value(call).unwrap_or_default();
        if let (Some(obj), Some(a)) = (line.as_object_mut(), args.as_object()) {
            for (k, v) in a {
                if k != "tool" {
                    obj.insert(k.clone(), v.clone());
                }
            }
            match outcome {
                Ok(r) => {
                    obj.insert("ok".into(), true.into());
                    obj.insert("result".into(), summary(r).into());
                }
                Err(e) => {
                    obj.insert("ok".into(), false.into());
                    obj.insert("error".into(), e.clone().into());
                }
            }
        }
        let _g = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if std::fs::metadata(&self.path).is_ok_and(|m| m.len() > LOG_MAX) {
            let _ = std::fs::rename(&self.path, self.path.with_extension("log.1"));
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(f, "{line}")
    }
}

/// What a reply gave, in a few words.
fn summary(r: &AgentReply) -> String {
    match r {
        AgentReply::Devices { devices } => format!("{} devices", devices.len()),
        AgentReply::Shares { shares } => format!("{} shares", shares.len()),
        AgentReply::Entries { entries, .. } => format!("{} entries", entries.len()),
        AgentReply::Text {
            text, truncated, ..
        } => format!(
            "{} bytes of text{}",
            text.len(),
            if *truncated { ", truncated" } else { "" }
        ),
        AgentReply::Binary { .. } => "binary: metadata only".into(),
        AgentReply::Found { matches, complete } => format!(
            "{} matches{}",
            matches.len(),
            if *complete { "" } else { ", incomplete" }
        ),
        AgentReply::Copied { dest, bytes } => format!("{bytes} bytes to {dest}"),
    }
}

/// `t` as `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub fn rfc3339(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        d.subsec_millis()
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn globs() {
        assert!(glob_match("*.PDF", "report.pdf"));
        assert!(glob_match("rep?rt*", "Report-2024.txt"));
        assert!(glob_match("*", ""));
        assert!(!glob_match("*.pdf", "report.pdf.txt"));
        assert!(glob_match("a*b*c", "aXXbYYc"));
        assert!(!glob_match("a*b*c", "aXXbYY"));
    }

    #[test]
    fn text_and_binary() {
        assert_eq!(text_of(b"hello", false, false), Some((0, "hello".into())));
        assert_eq!(text_of(b"a\0b", false, false), None);
        assert_eq!(text_of(&[0xff, 0xfe, 0x41], false, false), None);
        // "é" is C3 A9: cut after C3 with more to come, the C3 waits.
        assert_eq!(text_of(b"ab\xC3", false, true), Some((0, "ab".into())));
        assert_eq!(text_of(b"ab\xC3", false, false), None);
        // Starting inside "é": its tail byte is skipped.
        assert_eq!(text_of(b"\xA9xyz", true, false), Some((1, "xyz".into())));
    }

    #[test]
    fn shares_and_times() {
        assert_eq!(
            split_share("laptop/Docs"),
            Some(("laptop".into(), "Docs".into()))
        );
        for bad in ["laptop", "laptop/", "/Docs", "a/b/c", "../x", "a/.."] {
            assert_eq!(split_share(bad), None, "{bad}");
        }
        assert_eq!(
            rfc3339(UNIX_EPOCH + Duration::from_millis(1_733_572_800_123)),
            "2024-12-07T12:00:00.123Z"
        );
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
    }

    #[test]
    fn copy_targets_must_be_inside_an_allowed_folder() {
        let d = tempfile::tempdir().unwrap();
        let ok = d.path().join("ok");
        let other = d.path().join("other");
        std::fs::create_dir_all(ok.join("sub")).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        let allowed = vec![ok.display().to_string()];
        assert!(inside_allowed(&ok, &allowed));
        assert!(inside_allowed(&ok.join("sub"), &allowed));
        assert!(!inside_allowed(&other, &allowed));
        assert!(!inside_allowed(
            &ok.join("sub").join("..").join(".."),
            &allowed
        ));
        assert!(!inside_allowed(&ok.join("missing"), &allowed));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&other, ok.join("link")).unwrap();
            assert!(!inside_allowed(&ok.join("link"), &allowed));
        }
    }
}
