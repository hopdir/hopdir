//! An established, handshaken connection to another device (ADR 0017, 0018).
//!
//! Stream model:
//!
//! - **One control stream** per connection, opened by the dialer. It starts
//!   with the handshake and then carries framed requests, responses and
//!   events in both directions. Requests are pipelined: many can be in
//!   flight, matched to responses by request id.
//! - **Data streams** for bulk bytes, one per transfer, opened by whichever
//!   side asks for data. The opener sends one request frame; the other side
//!   answers on the same stream with raw bytes. A large read therefore never
//!   blocks control messages, and cancelling it is a stream reset.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use hopdir_proto::{
    ErrorBody, ErrorCode, Frame, FrameHeader, HEADER_LEN, MessageKind, Ping, Pong, ProtoError,
    Session, StreamKind,
};
use iroh::{
    PublicKey, TransportAddr,
    endpoint::{Connection, LocalTransportAddr, RecvStream, SendStream},
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

use crate::close_code;

/// Queue length for incoming requests and data streams awaiting a consumer.
const QUEUE: usize = 256;

/// Errors on an established connection.
#[derive(Debug, thiserror::Error)]
pub enum ConnError {
    /// The connection is closed.
    #[error("connection closed: {0}")]
    Closed(String),
    /// A stream failed.
    #[error("stream error: {0}")]
    Stream(String),
    /// The peer sent something malformed.
    #[error(transparent)]
    Proto(#[from] ProtoError),
    /// The peer answered with an error.
    #[error("the other device answered with error {code:?}: {message}")]
    Remote {
        /// Error code.
        code: ErrorCode,
        /// Message from the peer.
        message: String,
    },
    /// No answer in time.
    #[error("timed out")]
    Timeout,
}

/// Which network path a connection currently uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// Direct UDP between the two devices (LAN or hole-punched).
    Direct,
    /// Through a relay server.
    Relay,
    /// No path selected right now.
    None,
}

/// A connection to another device after a successful handshake. Cheap to
/// clone; the connection closes when the last clone is dropped.
#[derive(Clone)]
pub struct PeerConnection {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for PeerConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConnection")
            .field("peer", &self.inner.peer.fmt_short().to_string())
            .field("version", &self.inner.session.version)
            .finish()
    }
}

struct Inner {
    conn: Connection,
    peer: PublicKey,
    session: Session,
    control_tx: mpsc::UnboundedSender<Frame>,
    pending: Pending,
    next_id: AtomicU64,
    requests: tokio::sync::Mutex<mpsc::Receiver<IncomingRequest>>,
    data: tokio::sync::Mutex<mpsc::Receiver<IncomingData>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
        self.conn.close(close_code::NORMAL, b"closed");
    }
}

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Frame>>>>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // Each critical section is a single map operation; a poisoned lock holds
    // consistent data.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A request from the peer, waiting for an answer.
#[derive(Debug)]
pub struct IncomingRequest {
    /// The request frame.
    pub frame: Frame,
    reply: mpsc::UnboundedSender<Frame>,
}

impl IncomingRequest {
    /// Sends the response. `frame.request_id` is set to the request's id and
    /// the response bit is set on the kind.
    pub fn respond(self, mut frame: Frame) -> Result<(), ConnError> {
        frame.request_id = self.frame.request_id;
        frame.kind = frame.kind.response();
        self.reply
            .send(frame)
            .map_err(|_| ConnError::Closed("control stream gone".into()))
    }

    /// Answers with an error.
    pub fn respond_error(
        self,
        code: ErrorCode,
        message: impl Into<String>,
    ) -> Result<(), ConnError> {
        let frame = Frame::new(
            MessageKind::ERROR,
            0,
            &ErrorBody {
                code,
                message: message.into(),
            },
        )?;
        self.respond(frame)
    }
}

/// A data stream the peer opened, with its request frame.
#[derive(Debug)]
pub struct IncomingData {
    /// The request that opened the stream.
    pub frame: Frame,
    /// Write the answer here.
    pub send: SendStream,
    /// Further bytes from the peer, if the request has any.
    pub recv: RecvStream,
}

impl PeerConnection {
    /// Wraps a QUIC connection whose control stream has completed the
    /// handshake, and starts its background tasks.
    pub(crate) fn start(
        conn: Connection,
        session: Session,
        control_send: SendStream,
        control_recv: RecvStream,
    ) -> Self {
        let peer = conn.remote_id();
        let pending: Pending = Arc::default();
        let (control_tx, control_rx) = mpsc::unbounded_channel();
        let (req_tx, req_rx) = mpsc::channel(QUEUE);
        let (data_tx, data_rx) = mpsc::channel(QUEUE);

        let writer = tokio::spawn(write_control(control_send, control_rx, conn.clone()));
        let reader = tokio::spawn(read_control(
            control_recv,
            pending.clone(),
            control_tx.clone(),
            req_tx,
            conn.clone(),
        ));
        let acceptor = tokio::spawn(accept_data_streams(conn.clone(), data_tx));

        Self {
            inner: Arc::new(Inner {
                conn,
                peer,
                session,
                control_tx,
                pending,
                next_id: AtomicU64::new(1),
                requests: tokio::sync::Mutex::new(req_rx),
                data: tokio::sync::Mutex::new(data_rx),
                tasks: vec![writer, reader, acceptor],
            }),
        }
    }

    /// The other device's id.
    pub fn peer(&self) -> PublicKey {
        self.inner.peer
    }

    /// Negotiated session parameters.
    pub fn session(&self) -> &Session {
        &self.inner.session
    }

    /// Sends a request and waits for its response. An error response from
    /// the peer becomes [`ConnError::Remote`].
    pub async fn request(&self, mut frame: Frame) -> Result<Frame, ConnError> {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        frame.request_id = id;
        let (tx, rx) = oneshot::channel();
        lock(&self.inner.pending).insert(id, tx);
        if self.inner.control_tx.send(frame).is_err() {
            lock(&self.inner.pending).remove(&id);
            return Err(self.closed_error());
        }
        let response = rx.await.map_err(|_| self.closed_error())?;
        if response.kind.request() == MessageKind::ERROR {
            let err: ErrorBody = response.decode_body()?;
            return Err(ConnError::Remote {
                code: err.code,
                message: err.message,
            });
        }
        Ok(response)
    }

    /// Sends a one-way message (request id 0, no response expected).
    pub fn send_event(&self, mut frame: Frame) -> Result<(), ConnError> {
        frame.request_id = 0;
        self.inner
            .control_tx
            .send(frame)
            .map_err(|_| self.closed_error())
    }

    /// Measures the application-level round trip over the control stream.
    pub async fn ping(&self, timeout: Duration) -> Result<Duration, ConnError> {
        let nonce = rand::random();
        let start = Instant::now();
        let reply =
            tokio::time::timeout(timeout, self.request(Frame::request(0, &Ping { nonce })?))
                .await
                .map_err(|_| ConnError::Timeout)??;
        let pong: Pong = reply.decode()?;
        if pong.nonce != nonce {
            return Err(ConnError::Proto(ProtoError::UnexpectedKind {
                expected: MessageKind::PONG,
                got: reply.kind,
            }));
        }
        Ok(start.elapsed())
    }

    /// The next request from the peer (other than pings, which are answered
    /// automatically). `None` once the connection is closed.
    pub async fn next_request(&self) -> Option<IncomingRequest> {
        self.inner.requests.lock().await.recv().await
    }

    /// Opens a data stream and sends `frame` as its request.
    pub async fn open_data(&self, frame: &Frame) -> Result<(SendStream, RecvStream), ConnError> {
        let (mut send, recv) = self
            .inner
            .conn
            .open_bi()
            .await
            .map_err(|e| ConnError::Closed(e.to_string()))?;
        let mut head = Vec::with_capacity(1 + HEADER_LEN + frame.body.len());
        head.push(StreamKind::DATA.0);
        head.extend_from_slice(&frame.encode());
        send.write_all(&head)
            .await
            .map_err(|e| ConnError::Stream(e.to_string()))?;
        Ok((send, recv))
    }

    /// The next data stream the peer opened. `None` once the connection is closed.
    pub async fn next_data(&self) -> Option<IncomingData> {
        self.inner.data.lock().await.recv().await
    }

    /// The path the connection currently sends on.
    pub fn path_kind(&self) -> PathKind {
        for p in self.inner.conn.paths().iter() {
            if p.is_selected() {
                return if p.is_ip() {
                    PathKind::Direct
                } else {
                    PathKind::Relay
                };
            }
        }
        PathKind::None
    }

    /// Whether the connection runs directly over a network both devices are
    /// on, not over the internet.
    pub fn same_network(&self) -> bool {
        self.inner.conn.paths().iter().any(|p| {
            let TransportAddr::Ip(far) = p.remote_addr() else {
                return false;
            };
            let near = match p.local_addr() {
                LocalTransportAddr::Ip(ip) => *ip,
                _ => None,
            };
            p.is_selected() && on_one_network(far.ip(), near)
        })
    }

    /// Round-trip time estimate of the path in use, if any.
    pub fn rtt(&self) -> Option<Duration> {
        self.inner
            .conn
            .paths()
            .iter()
            .find(|p| p.is_selected())
            .map(|p| p.rtt())
    }

    /// Short description of every path, for logs and diagnostics.
    pub fn describe_paths(&self) -> Vec<String> {
        self.inner
            .conn
            .paths()
            .iter()
            .map(|p| {
                format!(
                    "{:?}{}",
                    p.remote_addr(),
                    if p.is_selected() { " (selected)" } else { "" }
                )
            })
            .collect()
    }

    /// Resolves when the connection is closed, with the reason.
    pub async fn closed(&self) -> String {
        self.inner.conn.closed().await.to_string()
    }

    /// Whether the connection is already closed.
    pub fn is_closed(&self) -> bool {
        self.inner.conn.close_reason().is_some()
    }

    /// Closes the connection.
    pub fn close(&self) {
        self.inner.conn.close(close_code::NORMAL, b"closed");
    }

    /// The underlying QUIC connection, for diagnostics.
    pub fn quic(&self) -> &Connection {
        &self.inner.conn
    }

    fn closed_error(&self) -> ConnError {
        ConnError::Closed(
            self.inner
                .conn
                .close_reason()
                .map(|r| r.to_string())
                .unwrap_or_else(|| "control stream ended".into()),
        )
    }
}

/// Reads one frame. `Ok(None)` on a clean end of stream between frames.
pub(crate) async fn read_frame(recv: &mut RecvStream) -> Result<Option<Frame>, ConnError> {
    let mut head = [0u8; HEADER_LEN];
    match recv.read_exact(&mut head).await {
        Ok(()) => {}
        Err(iroh::endpoint::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => return Err(ConnError::Stream(e.to_string())),
    }
    let header = FrameHeader::parse(&head)?;
    let mut body = vec![0u8; header.body_len as usize];
    recv.read_exact(&mut body)
        .await
        .map_err(|e| ConnError::Stream(e.to_string()))?;
    Ok(Some(Frame {
        kind: header.kind,
        request_id: header.request_id,
        body: body.into(),
    }))
}

/// Writes one frame.
pub(crate) async fn write_frame(send: &mut SendStream, frame: &Frame) -> Result<(), ConnError> {
    send.write_all(&frame.encode())
        .await
        .map_err(|e| ConnError::Stream(e.to_string()))
}

async fn write_control(
    mut send: SendStream,
    mut rx: mpsc::UnboundedReceiver<Frame>,
    conn: Connection,
) {
    while let Some(frame) = rx.recv().await {
        if let Err(e) = write_frame(&mut send, &frame).await {
            tracing::debug!(error = %e, "control stream write failed");
            conn.close(close_code::PROTOCOL_ERROR, b"control stream write failed");
            return;
        }
    }
}

async fn read_control(
    mut recv: RecvStream,
    pending: Pending,
    control_tx: mpsc::UnboundedSender<Frame>,
    req_tx: mpsc::Sender<IncomingRequest>,
    conn: Connection,
) {
    loop {
        let frame = match read_frame(&mut recv).await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                tracing::debug!(error = %e, "control stream read failed");
                if matches!(e, ConnError::Proto(_)) {
                    conn.close(close_code::PROTOCOL_ERROR, b"malformed control frame");
                }
                break;
            }
        };
        if frame.kind.is_response() {
            match lock(&pending).remove(&frame.request_id) {
                Some(tx) => {
                    let _ = tx.send(frame);
                }
                None => tracing::debug!(id = frame.request_id, "response to unknown request"),
            }
            continue;
        }
        if frame.kind == MessageKind::PING {
            if let Ok(ping) = frame.decode::<Ping>()
                && let Ok(pong) = Frame::response(frame.request_id, &Pong { nonce: ping.nonce })
            {
                let _ = control_tx.send(pong);
            }
            continue;
        }
        let request = IncomingRequest {
            frame,
            reply: control_tx.clone(),
        };
        if let Err(e) = req_tx.try_send(request) {
            let request = match e {
                mpsc::error::TrySendError::Full(r) | mpsc::error::TrySendError::Closed(r) => r,
            };
            let _ = request.respond_error(ErrorCode::INTERNAL, "too many requests queued");
        }
    }
    // Wake every waiting requester with "closed".
    lock(&pending).clear();
}

async fn accept_data_streams(conn: Connection, data_tx: mpsc::Sender<IncomingData>) {
    loop {
        let Ok((send, mut recv)) = conn.accept_bi().await else {
            return;
        };
        let tx = data_tx.clone();
        // Read the header off the accept loop so a slow opener cannot stall it.
        tokio::spawn(async move {
            let mut kind = [0u8; 1];
            if recv.read_exact(&mut kind).await.is_err() || StreamKind(kind[0]) != StreamKind::DATA
            {
                return;
            }
            match read_frame(&mut recv).await {
                Ok(Some(frame)) => {
                    let _ = tx.send(IncomingData { frame, send, recv }).await;
                }
                _ => tracing::debug!("data stream without a valid request frame"),
            }
        });
    }
}

/// Whether `far` is on the same network as this device, whose own address on
/// the path is `near`: a private address, or a public IPv6 one with the same
/// /64, which homes give to every device. The same address is this computer.
fn on_one_network(far: IpAddr, near: Option<IpAddr>) -> bool {
    match (far.to_canonical(), near.map(|a| a.to_canonical())) {
        (f, Some(n)) if f == n => true,
        (IpAddr::V4(f), _) => f.is_private() || f.is_link_local() || f.is_loopback(),
        (IpAddr::V6(f), _)
            if f.is_unique_local() || f.is_unicast_link_local() || f.is_loopback() =>
        {
            true
        }
        (IpAddr::V6(f), Some(IpAddr::V6(n))) => f.segments()[..4] == n.segments()[..4],
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_network_is_told_from_the_internet() {
        let on = |far: &str, near: Option<&str>| {
            on_one_network(far.parse().unwrap(), near.map(|n| n.parse().unwrap()))
        };
        for far in [
            "192.168.0.69",
            "10.1.2.3",
            "172.16.0.1",
            "169.254.1.1",
            "::ffff:192.168.0.69",
            "fe80::1",
            "fd00::1",
            "127.0.0.1",
        ] {
            assert!(on(far, None), "{far}");
        }
        for far in ["203.0.113.7", "100.64.0.1", "172.32.0.1", "2001:db8:1:2::5"] {
            assert!(!on(far, None), "{far}");
        }
        assert!(on("2001:db8:1:2::5", Some("2001:db8:1:2::9")));
        assert!(!on("2001:db8:1:2::5", Some("2001:db8:1:3::9")));
        assert!(on("203.0.113.7", Some("203.0.113.7")));
    }
}
