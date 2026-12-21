//! Loopback HTTP streaming of remote files with byte ranges (ADR 0035), so
//! a system media player (AVPlayer, ExoPlayer) can play and seek a video
//! from another device while it arrives. Reads go through the cache and
//! read-ahead like every other read.
//!
//! The server listens on 127.0.0.1 only. Every URL starts with a random
//! 128-bit token, so other apps on the same machine cannot use it.
//!
//! [`Streamer`] answers one request without the server, for a host that
//! has its own HTTP server (the phone gateway in `hopdir-server`).

use std::{
    collections::HashMap,
    convert::Infallible,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use bytes::Bytes;
use futures_util::stream;
use hopdir_proto::fs::NodeKind;
use http_body_util::{BodyExt as _, Empty, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Frame, Incoming},
    header,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use rand::RngExt as _;

use crate::{Instance, reader::RemoteFile, remote::RemotePath};

/// Bytes read from the device per step of a response.
const STEP: u32 = 1 << 20;
/// An open file is reused for this long, so a player's many range requests
/// do not each open it again; then it is opened afresh (new version).
const REUSE: Duration = Duration::from_secs(30);

/// A response body.
pub type Body = UnsyncBoxBody<Bytes, io::Error>;

/// A running stream server. Dropping it stops it.
#[derive(Debug)]
pub struct StreamServer {
    addr: SocketAddr,
    token: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for StreamServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct State {
    streamer: Arc<Streamer>,
    token: String,
}

/// Answers byte-range requests for remote files, reusing open files.
pub struct Streamer {
    inst: Instance,
    open: Mutex<HashMap<String, (Arc<RemoteFile>, Instant)>>,
}

impl std::fmt::Debug for Streamer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Streamer").finish_non_exhaustive()
    }
}

impl StreamServer {
    /// Starts serving through `streamer`.
    pub async fn start(streamer: Arc<Streamer>) -> io::Result<Self> {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
        let addr = listener.local_addr()?;
        let token: String = {
            let mut rng = rand::rng();
            (0..16)
                .map(|_| format!("{:02x}", rng.random::<u8>()))
                .collect()
        };
        let state = Arc::new(State {
            streamer,
            token: token.clone(),
        });
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    continue;
                };
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let svc = service_fn(move |req| {
                        let state = Arc::clone(&state);
                        async move { Ok::<_, Infallible>(state.handle(req).await) }
                    });
                    if let Err(e) = http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await
                    {
                        tracing::debug!(error = %e, "stream connection");
                    }
                });
            }
        });
        Ok(Self { addr, token, task })
    }

    /// The URL of `device/share/path`.
    pub fn url(&self, remote: &RemotePath) -> String {
        let mut url = format!(
            "http://{}/{}/{}",
            self.addr,
            self.token,
            encode(&remote.device)
        );
        for part in remote.share.iter().chain(&remote.path) {
            url.push('/');
            url.push_str(&encode(part));
        }
        url
    }

    /// Where it listens.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A response with no body.
pub fn empty(status: StatusCode) -> Response<Body> {
    let mut r = Response::new(Empty::new().map_err(|never| match never {}).boxed_unsync());
    *r.status_mut() = status;
    r
}

impl State {
    async fn handle(&self, req: Request<Incoming>) -> Response<Body> {
        let Some(remote) = self.remote_of(req.uri().path()) else {
            return empty(StatusCode::NOT_FOUND);
        };
        let range = req
            .headers()
            .get(header::RANGE)
            .and_then(|v| v.to_str().ok());
        self.streamer.respond(req.method(), &remote, range).await
    }

    /// `/<token>/device/share/path…`, percent-decoded.
    fn remote_of(&self, path: &str) -> Option<RemotePath> {
        let rest = path.strip_prefix('/')?;
        let (token, rest) = rest.split_once('/')?;
        if !constant_time_eq(token.as_bytes(), self.token.as_bytes()) {
            return None;
        }
        let parts: Vec<String> = rest.split('/').map(decode).collect::<Option<_>>()?;
        if parts.iter().any(|p| p.is_empty() || p.contains('/')) {
            return None;
        }
        RemotePath::parse(&parts.join("/")).ok()
    }
}

impl Streamer {
    /// Streams the devices of `inst`.
    pub fn new(inst: Instance) -> Self {
        Self {
            inst,
            open: Mutex::new(HashMap::new()),
        }
    }

    /// Answers a `GET` or `HEAD` of `remote` with an optional `Range`
    /// header: 200, 206, 404 (no such file, or not a file), 405 or 416.
    pub async fn respond(
        &self,
        method: &Method,
        remote: &RemotePath,
        range: Option<&str>,
    ) -> Response<Body> {
        if method != Method::GET && method != Method::HEAD {
            return empty(StatusCode::METHOD_NOT_ALLOWED);
        }
        if remote.share.is_none() {
            return empty(StatusCode::NOT_FOUND);
        }
        let file = match self.open(remote).await {
            Ok(f) => f,
            Err(status) => return empty(status),
        };
        let size = file.attr().size;
        let range = range.map(|v| parse_range(v, size));
        let (status, start, end) = match range {
            None => (StatusCode::OK, 0, size),
            Some(Some((s, e))) => (StatusCode::PARTIAL_CONTENT, s, e),
            Some(None) => {
                let mut r = empty(StatusCode::RANGE_NOT_SATISFIABLE);
                if let Ok(v) = format!("bytes */{size}").parse() {
                    r.headers_mut().insert(header::CONTENT_RANGE, v);
                }
                return r;
            }
        };
        let body = if method == Method::HEAD {
            Empty::new().map_err(|never| match never {}).boxed_unsync()
        } else {
            body(file, start, end)
        };
        let mut r = Response::new(body);
        *r.status_mut() = status;
        let h = r.headers_mut();
        let mut set = |name, value: String| {
            if let Ok(v) = value.parse() {
                h.insert(name, v);
            }
        };
        set(header::CONTENT_LENGTH, (end - start).to_string());
        set(header::ACCEPT_RANGES, "bytes".to_owned());
        set(header::CONTENT_TYPE, content_type(remote.name()).to_owned());
        set(header::CACHE_CONTROL, "no-store".to_owned());
        if status == StatusCode::PARTIAL_CONTENT {
            set(
                header::CONTENT_RANGE,
                format!("bytes {start}-{}/{size}", end.saturating_sub(1)),
            );
        }
        r
    }

    async fn open(&self, remote: &RemotePath) -> Result<Arc<RemoteFile>, StatusCode> {
        let key = remote.to_string();
        let now = Instant::now();
        {
            let mut open = lock(&self.open);
            open.retain(|_, (_, at)| now.duration_since(*at) < REUSE);
            if let Some((f, _)) = open.get(&key) {
                return Ok(Arc::clone(f));
            }
        }
        let node = remote.node().ok_or(StatusCode::NOT_FOUND)?;
        let fs = self
            .inst
            .remote(&remote.device)
            .await
            .map_err(|_| StatusCode::NOT_FOUND)?;
        let file = RemoteFile::open(&fs, &node).await.map_err(|e| {
            tracing::debug!(error = %e, file = %key, "stream open");
            StatusCode::NOT_FOUND
        })?;
        if file.attr().kind != NodeKind::File {
            return Err(StatusCode::NOT_FOUND);
        }
        lock(&self.open).insert(key, (Arc::clone(&file), now));
        Ok(file)
    }
}

/// The body: bytes `start..end`, read a step at a time as the player takes
/// them (backpressure comes from the connection).
fn body(file: Arc<RemoteFile>, start: u64, end: u64) -> Body {
    let frames = stream::unfold((file, start), move |(file, pos)| async move {
        if pos >= end {
            return None;
        }
        let len = u32::try_from((end - pos).min(u64::from(STEP))).unwrap_or(STEP);
        match file.read(pos, len).await {
            Ok(b) if b.is_empty() => None,
            Ok(b) => {
                let next = pos + b.len() as u64;
                Some((Ok(Frame::data(b)), (file, next)))
            }
            Err(e) => Some((Err(io::Error::other(e.to_string())), (file, end))),
        }
    });
    StreamBody::new(frames).boxed_unsync()
}

/// The single range of a `Range` header as `start..end` (end exclusive),
/// or `None` if it cannot be satisfied. Only the first of several ranges is
/// served, which players accept.
fn parse_range(header: &str, size: u64) -> Option<(u64, u64)> {
    let spec = header.trim().strip_prefix("bytes=")?;
    let first = spec.split(',').next()?.trim();
    let (a, b) = first.split_once('-')?;
    let (start, end) = match (a.trim(), b.trim()) {
        ("", "") => return None,
        ("", suffix) => {
            let n: u64 = suffix.parse().ok()?;
            if n == 0 {
                return None;
            }
            (size.saturating_sub(n), size)
        }
        (s, "") => (s.parse().ok()?, size),
        (s, e) => {
            let e: u64 = e.parse().ok()?;
            (s.parse().ok()?, e.saturating_add(1).min(size))
        }
    };
    (start < end && start < size).then_some((start, end))
}

fn content_type(name: &str) -> &'static str {
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "mkv" => "video/x-matroska",
        "webm" => "video/webm",
        "avi" => "video/x-msvideo",
        "ts" => "video/mp2t",
        "mp3" => "audio/mpeg",
        "m4a" | "aac" => "audio/mp4",
        "wav" => "audio/wav",
        "flac" => "audio/flac",
        "ogg" | "oga" => "audio/ogg",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "heic" => "image/heic",
        "webp" => "image/webp",
        "pdf" => "application/pdf",
        "txt" | "md" | "log" | "csv" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Percent-encodes everything but unreserved characters (RFC 3986).
fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Percent-decodes one path component; `None` if malformed or not UTF-8.
pub(crate) fn decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-1", 100), Some((0, 2)));
        assert_eq!(parse_range("bytes=10-", 100), Some((10, 100)));
        assert_eq!(parse_range("bytes=-10", 100), Some((90, 100)));
        assert_eq!(parse_range("bytes=90-500", 100), Some((90, 100)));
        assert_eq!(parse_range("bytes=0-0,5-9", 100), Some((0, 1)));
        assert_eq!(parse_range("bytes=100-", 100), None);
        assert_eq!(parse_range("bytes=5-2", 100), None);
        assert_eq!(parse_range("bytes=-0", 100), None);
        assert_eq!(parse_range("items=0-1", 100), None);
        assert_eq!(parse_range("bytes=-200", 100), Some((0, 100)));
    }

    #[test]
    fn names_round_trip_through_urls() {
        for name in [
            "Holiday 2024 (1).mp4",
            "café/é",
            "a%2Fb",
            "100%",
            "日本.mkv",
        ] {
            assert_eq!(decode(&encode(name)).as_deref(), Some(name));
        }
        assert_eq!(decode("%zz"), None);
        assert_eq!(decode("%c3"), None);
        assert_eq!(content_type("A.MP4"), "video/mp4");
        assert_eq!(content_type("noext"), "application/octet-stream");
    }
}
