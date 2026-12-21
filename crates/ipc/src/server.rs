//! The daemon side: accept local clients, check their token, and run each
//! request on its own task.

use std::{future::Future, io, sync::Arc};

use tokio::{sync::mpsc, task::JoinSet};

use crate::{
    endpoint::{Endpoint, same_token},
    frame,
    msg::{API_VERSION, ApiError, ClientMsg, Event, Request, Response, ServerMsg},
    transport::{Listener, Stream},
};

/// Answers requests. Implemented in `hopdir-core` (all logic lives there).
pub trait Handler: Send + Sync + 'static {
    /// Answers one request. `events` reaches the client that asked, for as
    /// long as the request runs. A request is cancelled (its future
    /// dropped) when its client disconnects.
    fn handle(
        &self,
        request: Request,
        events: Events,
    ) -> impl Future<Output = Result<Response, ApiError>> + Send;
}

/// Sends events for one request.
#[derive(Clone, Debug)]
pub struct Events {
    id: u64,
    tx: mpsc::UnboundedSender<ServerMsg>,
}

impl Events {
    /// Events for request `id`, sent as [`ServerMsg::Event`] on `tx`. For
    /// hosts that answer requests in-process (the phone app, ADR 0035).
    pub fn new(id: u64, tx: mpsc::UnboundedSender<ServerMsg>) -> Self {
        Self { id, tx }
    }

    /// Sends an event. Returns false if the client is gone.
    pub fn send(&self, event: Event) -> bool {
        self.tx
            .send(ServerMsg::Event { id: self.id, event })
            .is_ok()
    }
}

/// Serves clients until the listener fails. Each connection runs on its
/// own task; dropping the returned future stops accepting, and running
/// connections end with their tasks.
pub async fn serve<H: Handler>(
    mut listener: Listener,
    endpoint: Endpoint,
    handler: Arc<H>,
) -> io::Result<()> {
    let endpoint = Arc::new(endpoint);
    let mut conns = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let stream = accepted?;
                conns.spawn(connection(stream, Arc::clone(&endpoint), Arc::clone(&handler)));
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    }
}

async fn connection<H: Handler>(stream: Stream, endpoint: Arc<Endpoint>, handler: Arc<H>) {
    let (mut r, mut w) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::unbounded_channel::<ServerMsg>();
    let writer = tokio::spawn(async move {
        while let Some(m) = rx.recv().await {
            if frame::write(&mut w, &m).await.is_err() {
                break;
            }
        }
    });
    let reply = |id, result| {
        let _ = tx.send(ServerMsg::Reply { id, result });
    };

    // The first message must be Hello with the token.
    match frame::read::<_, ClientMsg>(&mut r).await {
        Ok(Some(ClientMsg {
            id,
            request: Request::Hello { api, token },
        })) if same_token(&token, &endpoint.token) => {
            if api != API_VERSION {
                reply(
                    id,
                    Err(ApiError::new(format!(
                        "this daemon speaks local API version {API_VERSION}, the client {api}; \
                         update so both are the same version"
                    ))),
                );
            } else {
                reply(
                    id,
                    Ok(Response::Hello {
                        daemon: format!("hopdir {}", env!("CARGO_PKG_VERSION")),
                        api: API_VERSION,
                    }),
                );
                requests(&mut r, &tx, &handler).await;
            }
        }
        Ok(Some(msg)) => {
            tracing::warn!("refused a local client without the right token");
            reply(msg.id, Err(ApiError::new("not authorized")));
        }
        Ok(None) | Err(_) => {}
    }
    drop(tx);
    let _ = writer.await;
}

async fn requests<H: Handler>(
    r: &mut (impl tokio::io::AsyncRead + Unpin),
    tx: &mpsc::UnboundedSender<ServerMsg>,
    handler: &Arc<H>,
) {
    // Dropped when the client goes: its running requests are cancelled.
    let mut running = JoinSet::new();
    loop {
        let msg = tokio::select! {
            msg = frame::read::<_, ClientMsg>(r) => msg,
            Some(_) = running.join_next(), if !running.is_empty() => continue,
        };
        let Ok(Some(ClientMsg { id, request })) = msg else {
            return;
        };
        if matches!(request, Request::Hello { .. }) {
            let _ = tx.send(ServerMsg::Reply {
                id,
                result: Err(ApiError::new("already said hello")),
            });
            continue;
        }
        let (handler, events) = (Arc::clone(handler), Events { id, tx: tx.clone() });
        running.spawn(async move {
            let result = handler.handle(request, events.clone()).await;
            let _ = events.tx.send(ServerMsg::Reply { id, result });
        });
    }
}
