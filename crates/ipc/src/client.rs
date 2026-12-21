//! The client side, shared by the CLI and the desktop GUI (README §5.2).

use std::{
    collections::HashMap,
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use tokio::sync::{mpsc, oneshot};

use crate::{
    endpoint::Endpoint,
    frame,
    msg::{API_VERSION, ApiError, ClientMsg, Event, Request, Response, ServerMsg},
    transport,
};

/// Why a call failed.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// No daemon answers.
    #[error(
        "the Hopdir daemon is not running (no answer at {0}); start it with `hopdir start` \
         or install the service with `hopdir service install`"
    )]
    NotRunning(PathBuf),
    /// The daemon refused the request or it failed.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// The connection broke.
    #[error("lost the connection to the daemon")]
    Closed,
    /// Local I/O.
    #[error("local API: {0}")]
    Io(#[from] io::Error),
}

struct Waiter {
    reply: oneshot::Sender<Result<Response, ApiError>>,
    events: Option<mpsc::UnboundedSender<Event>>,
}

type Waiters = Arc<Mutex<HashMap<u64, Waiter>>>;

/// A connection to the daemon.
#[derive(Debug)]
pub struct Client {
    tx: mpsc::UnboundedSender<ClientMsg>,
    waiters: Waiters,
    next: AtomicU64,
    daemon: String,
    _io: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for Waiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Waiter")
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Client {
    /// Connects to the daemon whose configuration folder is `dir`.
    pub async fn connect(dir: &Path) -> Result<Self, ClientError> {
        let not_running = || ClientError::NotRunning(Endpoint::file(dir));
        let endpoint = match Endpoint::load(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(not_running()),
            Err(e) => return Err(e.into()),
        };
        let stream = match transport::connect(&endpoint.address).await {
            Ok(s) => s,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                return Err(not_running());
            }
            Err(e) => return Err(e.into()),
        };
        let (mut r, mut w) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::unbounded_channel::<ClientMsg>();
        let waiters: Waiters = Arc::default();
        let io_task = {
            let waiters = Arc::clone(&waiters);
            tokio::spawn(async move {
                let writer = async {
                    while let Some(m) = rx.recv().await {
                        if frame::write(&mut w, &m).await.is_err() {
                            break;
                        }
                    }
                };
                let reader = async {
                    while let Ok(Some(msg)) = frame::read::<_, ServerMsg>(&mut r).await {
                        match msg {
                            ServerMsg::Reply { id, result } => {
                                if let Some(w) = lock(&waiters).remove(&id) {
                                    let _ = w.reply.send(result);
                                }
                            }
                            ServerMsg::Event { id, event } => {
                                if let Some(tx) =
                                    lock(&waiters).get(&id).and_then(|w| w.events.as_ref())
                                {
                                    let _ = tx.send(event);
                                }
                            }
                        }
                    }
                };
                tokio::select! {
                    () = writer => {}
                    () = reader => {}
                }
                // Waking every caller with `Closed`.
                lock(&waiters).clear();
            })
        };
        let mut client = Self {
            tx,
            waiters,
            next: AtomicU64::new(1),
            daemon: String::new(),
            _io: io_task,
        };
        match client
            .call(Request::Hello {
                api: API_VERSION,
                token: endpoint.token,
            })
            .await?
        {
            Response::Hello { daemon, .. } => client.daemon = daemon,
            other => {
                return Err(ClientError::Io(io::Error::other(format!(
                    "unexpected answer to hello: {other:?}"
                ))));
            }
        }
        Ok(client)
    }

    /// Connects using the default configuration folder (`HOPDIR_HOME`, or
    /// the OS default).
    pub async fn connect_default() -> Result<Self, ClientError> {
        Self::connect(&crate::paths::config_dir()?).await
    }

    /// The daemon's version string.
    pub fn daemon_version(&self) -> &str {
        &self.daemon
    }

    /// Sends a request and waits for its answer.
    pub async fn call(&self, request: Request) -> Result<Response, ClientError> {
        self.call_with_events(request, |_| {}).await
    }

    /// Sends a request, passing its events to `on_event` until the answer
    /// arrives.
    pub async fn call_with_events(
        &self,
        request: Request,
        mut on_event: impl FnMut(Event),
    ) -> Result<Response, ClientError> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (reply_tx, mut reply_rx) = oneshot::channel();
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        lock(&self.waiters).insert(
            id,
            Waiter {
                reply: reply_tx,
                events: Some(ev_tx),
            },
        );
        if self.tx.send(ClientMsg { id, request }).is_err() {
            lock(&self.waiters).remove(&id);
            return Err(ClientError::Closed);
        }
        let result = loop {
            tokio::select! {
                biased;
                Some(ev) = ev_rx.recv() => on_event(ev),
                r = &mut reply_rx => break r,
            }
        };
        // Events sent before the reply are already queued.
        while let Ok(ev) = ev_rx.try_recv() {
            on_event(ev);
        }
        Ok(result.map_err(|_| ClientError::Closed)??)
    }
}
