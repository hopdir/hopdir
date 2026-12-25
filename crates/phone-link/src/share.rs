//! AirPlay: a TV fetches the video itself, so it needs an address it can
//! reach. This serves one file, or one video the computer adapts, from the
//! phone to the TV on the home network (ADR 0106).
//!
//! That last hop is plain HTTP, because a TV accepts no certificate the phone
//! could make. So it is kept narrow: private addresses only, reading only,
//! one video at a time, under an address nobody can guess, and only until
//! the app ends it.

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::{AbortHandle, JoinSet},
};

use crate::{LinkError, random_hex};

/// Largest request head accepted from the TV.
const MAX_HEAD: usize = 16 * 1024;
const HEAD_TIME: Duration = Duration::from_secs(10);
/// Connections at once; players use a handful.
const MAX_OPEN: usize = 32;

/// Whether `ip` is on a private network (or this device).
pub(crate) fn is_private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => a.is_private() || a.is_link_local() || a.is_loopback(),
        IpAddr::V6(a) => a.is_unique_local() || a.is_unicast_link_local() || a.is_loopback(),
    }
}

/// What the TV may fetch.
#[derive(Debug)]
struct What {
    /// The link's local port.
    port: u16,
    token: String,
    /// The secret first part of every path.
    secret: String,
    /// A fixed path, or with a slash at the end a folder of plain names.
    path: String,
}

/// A running share; dropping it ends it.
#[derive(Debug)]
pub(crate) struct Share {
    url: String,
    task: AbortHandle,
}

impl Drop for Share {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Share {
    /// `path` is a path of the app API, already encoded. One that ends with
    /// `/` shares the files below it, and the address returned is to be
    /// completed with a name.
    pub(crate) async fn start(
        port: u16,
        path: &str,
        token: &str,
        on: IpAddr,
    ) -> Result<Self, LinkError> {
        if !is_private(on) {
            return Err(LinkError::Local("not on a home network".into()));
        }
        if !path.starts_with('/') || !path.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(LinkError::Route("path"));
        }
        let local = |e: std::io::Error| LinkError::Local(e.to_string());
        let listener = TcpListener::bind((on, 0)).await.map_err(local)?;
        let at = listener.local_addr().map_err(local)?;
        let what = Arc::new(What {
            port,
            token: token.to_owned(),
            secret: random_hex(),
            path: path.to_owned(),
        });
        let url = format!("http://{at}/{}/", what.secret);
        let task = tokio::spawn(serve(listener, what)).abort_handle();
        Ok(Self { url, task })
    }

    pub(crate) fn url(&self) -> &str {
        &self.url
    }
}

async fn serve(listener: TcpListener, what: Arc<What>) {
    // Ends with this function.
    let mut open = JoinSet::new();
    let slots = Arc::new(Semaphore::new(MAX_OPEN));
    loop {
        tokio::select! {
            Some(_) = open.join_next() => {}
            accepted = listener.accept() => match accepted {
                Ok((tcp, from)) => {
                    if let Some(slot) = admit(from, &slots) {
                        let what = Arc::clone(&what);
                        open.spawn(async move {
                            let _slot = slot;
                            answer(tcp, &what).await;
                        });
                    }
                }
                // iOS takes the socket away from a suspended app.
                Err(e) => {
                    tracing::info!(error = %e, "the share's port was lost");
                    return;
                }
            }
        }
    }
}

fn admit(from: SocketAddr, slots: &Arc<Semaphore>) -> Option<tokio::sync::OwnedSemaphorePermit> {
    is_private(from.ip())
        .then(|| Arc::clone(slots).try_acquire_owned().ok())
        .flatten()
}

/// One request, then the connection ends: the computer is asked anew with
/// nothing of the TV's request but its method, name and range.
async fn answer(mut tcp: TcpStream, what: &What) {
    let _ = tcp.set_nodelay(true);
    let Ok(Some(head)) = tokio::time::timeout(HEAD_TIME, read_head(&mut tcp)).await else {
        return;
    };
    let Some(request) = what.request(&head) else {
        refuse(&mut tcp, "404 Not Found").await;
        return;
    };
    let far = async {
        let mut far = TcpStream::connect(("127.0.0.1", what.port)).await?;
        far.write_all(request.as_bytes()).await?;
        std::io::Result::Ok(far)
    };
    let Ok(mut far) = far.await else {
        refuse(&mut tcp, "502 Bad Gateway").await;
        return;
    };
    // Ends when the computer has answered or the TV hangs up.
    let _ = tokio::io::copy_bidirectional_with_sizes(&mut tcp, &mut far, 4096, 256 * 1024).await;
}

async fn refuse(tcp: &mut TcpStream, status: &str) {
    let r = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = tcp.write_all(r.as_bytes()).await;
}

/// The request up to its empty line.
async fn read_head(from: &mut (impl AsyncRead + Unpin)) -> Option<String> {
    let mut head = Vec::new();
    let mut buf = [0; 2048];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = from.read(&mut buf).await.ok()?;
        if n == 0 || head.len() + n > MAX_HEAD {
            return None;
        }
        head.extend_from_slice(&buf[..n]);
    }
    String::from_utf8(head).ok()
}

impl What {
    /// What to ask the computer for the TV's request `head`, if it may.
    fn request(&self, head: &str) -> Option<String> {
        let mut lines = head.split("\r\n");
        let mut first = lines.next()?.split(' ');
        let (method, target) = (first.next()?, first.next()?);
        if !matches!(method, "GET" | "HEAD") {
            return None;
        }
        let target = target.split('?').next()?;
        let (secret, name) = target.strip_prefix('/')?.split_once('/')?;
        if !same(secret, &self.secret) {
            return None;
        }
        let path = if self.path.ends_with('/') {
            let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
            if name.is_empty() || name.starts_with('.') || !name.bytes().all(plain) {
                return None;
            }
            format!("{}{name}", self.path)
        } else {
            self.path.clone()
        };
        let range = lines
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("range"))
            .map(|(_, v)| v.trim())
            .filter(|v| v.bytes().all(|b| b.is_ascii_graphic()))
            .map(|v| format!("Range: {v}\r\n"))
            .unwrap_or_default();
        Some(format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\n{range}Connection: close\r\n\r\n",
            self.token
        ))
    }
}

/// Compares without telling by the time how much of it was right.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn what(path: &str) -> What {
        What {
            port: 1,
            token: "tok".into(),
            secret: "abc".into(),
            path: path.into(),
        }
    }

    #[test]
    fn only_reads_of_the_shared_thing_pass() {
        let file = what("/v1/app/file?path=pc%2Fa.mp4");
        let r = file.request("GET /abc/a.mp4 HTTP/1.1\r\nrange: bytes=0-1\r\nAuthorization: Bearer x\r\nX: y\r\n\r\n");
        assert_eq!(
            r.as_deref(),
            Some(
                "GET /v1/app/file?path=pc%2Fa.mp4 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok\r\nRange: bytes=0-1\r\nConnection: close\r\n\r\n"
            )
        );
        for bad in [
            "GET /abd/a.mp4 HTTP/1.1\r\n\r\n",
            "GET /abc HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1\r\n\r\n",
            "POST /abc/a.mp4 HTTP/1.1\r\n\r\n",
            "DELETE /abc/a.mp4 HTTP/1.1\r\n\r\n",
            "\r\n\r\n",
        ] {
            assert_eq!(file.request(bad), None, "{bad}");
        }
        let video = what("/v1/app/media/s/1/");
        let r = video.request("HEAD /abc/seg0.m4s?x=1 HTTP/1.1\r\n\r\n");
        assert!(r.is_some_and(|r| r.starts_with("HEAD /v1/app/media/s/1/seg0.m4s HTTP/1.1\r\n")));
        for bad in ["", "..", "../2/seg0.m4s", "a/b", "%2e%2e", ".x"] {
            let head = format!("GET /abc/{bad} HTTP/1.1\r\n\r\n");
            assert_eq!(video.request(&head), None, "{bad}");
        }
    }

    #[test]
    fn only_home_networks() {
        for (ip, home) in [
            ("192.168.1.4", true),
            ("10.0.0.1", true),
            ("::ffff:172.16.0.1", true),
            ("fd00::1", true),
            ("100.64.0.1", false),
            ("8.8.8.8", false),
            ("2001:db8::1", false),
        ] {
            assert_eq!(ip.parse().map(is_private), Ok(home), "{ip}");
        }
    }
}
