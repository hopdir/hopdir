//! A connection to the daemon that comes back by itself, with the latest
//! status: what the desktop GUI shows (milestone 12). The daemon may stop
//! and start at any time (service restarts, updates); the GUI keeps
//! running and reconnects.

use std::{path::PathBuf, sync::Arc, time::Duration};

use tokio::sync::{Notify, watch};

use crate::{
    client::{Client, ClientError},
    msg::{Request, Response, Status},
};

/// How often the status is asked for when nothing happens.
pub const POLL: Duration = Duration::from_secs(2);
/// Wait before the first reconnection attempt; doubles up to [`RETRY_MAX`].
pub const RETRY_MIN: Duration = Duration::from_millis(250);
/// Longest wait between reconnection attempts.
pub const RETRY_MAX: Duration = Duration::from_secs(3);

/// What the watcher knows.
#[derive(Clone, Debug, PartialEq)]
pub enum State {
    /// Not connected yet, or reconnecting; the message says why.
    Disconnected(String),
    /// The daemon's latest status.
    Connected(Box<Status>),
}

impl State {
    /// The status, if connected.
    pub fn status(&self) -> Option<&Status> {
        match self {
            Self::Connected(s) => Some(s),
            Self::Disconnected(_) => None,
        }
    }
}

/// Keeps a connection to the daemon and its latest [`State`]. Dropping it
/// stops the background task.
#[derive(Debug)]
pub struct Watch {
    state: watch::Receiver<State>,
    client: watch::Receiver<Option<Arc<Client>>>,
    poke: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Watch {
    /// Starts watching the daemon whose configuration folder is `dir`.
    /// Must be called inside a Tokio runtime.
    pub fn spawn(dir: PathBuf) -> Self {
        let (state_tx, state) = watch::channel(State::Disconnected("connecting".into()));
        let (client_tx, client) = watch::channel(None);
        let poke = Arc::new(Notify::new());
        let task = tokio::spawn(run(dir, state_tx, client_tx, Arc::clone(&poke)));
        Self {
            state,
            client,
            poke,
            task,
        }
    }

    /// The latest state.
    pub fn state(&self) -> State {
        self.state.borrow().clone()
    }

    /// A receiver that wakes on every change of state.
    pub fn subscribe(&self) -> watch::Receiver<State> {
        self.state.clone()
    }

    /// The current connection, if any, for requests.
    pub fn client(&self) -> Result<Arc<Client>, ClientError> {
        self.client.borrow().clone().ok_or(ClientError::Closed)
    }

    /// Asks for the status now (after a change made through [`Self::client`]).
    pub fn refresh(&self) {
        self.poke.notify_one();
    }
}

async fn run(
    dir: PathBuf,
    state: watch::Sender<State>,
    client_slot: watch::Sender<Option<Arc<Client>>>,
    poke: Arc<Notify>,
) {
    let mut wait = RETRY_MIN;
    loop {
        let client = match Client::connect(&dir).await {
            Ok(c) => Arc::new(c),
            Err(e) => {
                state.send_if_modified(|s| {
                    let new = State::Disconnected(e.to_string());
                    let changed = *s != new;
                    *s = new;
                    changed
                });
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(RETRY_MAX);
                continue;
            }
        };
        wait = RETRY_MIN;
        client_slot.send_replace(Some(Arc::clone(&client)));
        // Device changes arrive at once; everything else on the next poll.
        let events = {
            let client = Arc::clone(&client);
            let poke = Arc::clone(&poke);
            tokio::spawn(async move {
                let _ = client
                    .call_with_events(Request::Subscribe, |_| poke.notify_one())
                    .await;
                // The subscription ends only when the connection does.
                poke.notify_one();
            })
        };
        let why = loop {
            match client.call(Request::Status).await {
                Ok(Response::Status(s)) => {
                    state.send_if_modified(|old| {
                        let new = State::Connected(Box::new(s));
                        let changed = *old != new;
                        *old = new;
                        changed
                    });
                }
                Ok(other) => break format!("unexpected answer: {other:?}"),
                Err(e) => break e.to_string(),
            }
            tokio::select! {
                () = poke.notified() => {}
                () = tokio::time::sleep(POLL) => {}
            }
        };
        events.abort();
        client_slot.send_replace(None);
        state.send_replace(State::Disconnected(why));
    }
}
