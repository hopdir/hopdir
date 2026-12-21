//! Keeping a connection to one device alive (ADR 0018).
//!
//! A [`PeerLink`] dials a device, hands out the connection while it lives,
//! and dials again with exponential backoff when it drops. Liveness comes
//! from QUIC keep-alives ([`crate::Timing`]): a dead connection is closed by
//! its idle timeout, which wakes the link.

use std::time::Duration;

use iroh::PublicKey;
use tokio::{sync::watch, task::JoinHandle};

use crate::{Node, PeerConnection};

/// Retry delays for reconnecting.
#[derive(Debug, Clone, Copy)]
pub struct Backoff {
    /// First delay after a failure.
    pub initial: Duration,
    /// Upper bound for transient failures. Kept short so a restored network
    /// is noticed quickly (acceptance: reconnect in < 5 s).
    pub max: Duration,
    /// Delay after a permanent failure such as a version mismatch.
    pub permanent: Duration,
    /// Each connection attempt is abandoned after this long, so a stuck
    /// attempt from during an outage does not delay recovery.
    pub attempt_timeout: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            initial: Duration::from_millis(100),
            max: Duration::from_secs(1),
            permanent: Duration::from_secs(60),
            attempt_timeout: Duration::from_secs(3),
        }
    }
}

impl Backoff {
    /// The delay before attempt number `failures` (1-based), with ±20% jitter.
    pub fn delay(&self, failures: u32) -> Duration {
        let exp = 1u32 << failures.saturating_sub(1).min(16);
        let base = self.initial.saturating_mul(exp).min(self.max);
        let jitter = 0.8 + 0.4 * rand::random::<f64>();
        base.mul_f64(jitter)
    }
}

/// The state of a [`PeerLink`].
#[derive(Debug, Clone)]
pub enum LinkState {
    /// Trying to connect.
    Connecting {
        /// Failed attempts since the last success.
        failures: u32,
        /// Why the last attempt failed.
        last_error: Option<String>,
    },
    /// Connected.
    Connected(PeerConnection),
}

/// Keeps a connection to one device, reconnecting with backoff.
/// Dropping the link stops it and closes its connection.
#[derive(Debug)]
pub struct PeerLink {
    state: watch::Receiver<LinkState>,
    task: JoinHandle<()>,
}

impl Drop for PeerLink {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl PeerLink {
    /// Starts keeping a connection to `peer`.
    pub fn spawn(node: Node, peer: PublicKey, backoff: Backoff) -> Self {
        let (tx, rx) = watch::channel(LinkState::Connecting {
            failures: 0,
            last_error: None,
        });
        let task = tokio::spawn(run(node, peer, backoff, tx));
        Self { state: rx, task }
    }

    /// The current connection, if connected.
    pub fn current(&self) -> Option<PeerConnection> {
        match &*self.state.borrow() {
            LinkState::Connected(c) if !c.is_closed() => Some(c.clone()),
            _ => None,
        }
    }

    /// Waits until connected and returns the connection.
    pub async fn connection(&self) -> PeerConnection {
        let mut rx = self.state.clone();
        loop {
            if let LinkState::Connected(c) = &*rx.borrow_and_update()
                && !c.is_closed()
            {
                return c.clone();
            }
            if rx.changed().await.is_err() {
                // The task ended; it only does so when aborted, which happens on drop.
                std::future::pending::<()>().await;
            }
        }
    }

    /// Subscribes to state changes.
    pub fn watch(&self) -> watch::Receiver<LinkState> {
        self.state.clone()
    }
}

async fn run(node: Node, peer: PublicKey, backoff: Backoff, tx: watch::Sender<LinkState>) {
    let mut failures = 0u32;
    loop {
        let attempt = tokio::time::timeout(backoff.attempt_timeout, node.connect(peer)).await;
        match attempt {
            Ok(Ok(conn)) => {
                failures = 0;
                tracing::debug!(peer = %peer.fmt_short(), "link up");
                tx.send_replace(LinkState::Connected(conn.clone()));
                let reason = conn.closed().await;
                tracing::debug!(peer = %peer.fmt_short(), %reason, "link down");
                tx.send_replace(LinkState::Connecting {
                    failures: 0,
                    last_error: Some(reason),
                });
                // Reconnect at once; back off only if that fails.
            }
            Ok(Err(e)) => {
                failures += 1;
                let delay = if e.is_permanent() {
                    backoff.permanent
                } else {
                    backoff.delay(failures)
                };
                tracing::debug!(peer = %peer.fmt_short(), error = %e, ?delay, "connect failed");
                tx.send_replace(LinkState::Connecting {
                    failures,
                    last_error: Some(e.to_string()),
                });
                tokio::time::sleep(delay).await;
            }
            Err(_) => {
                failures += 1;
                tx.send_replace(LinkState::Connecting {
                    failures,
                    last_error: Some("connection attempt timed out".into()),
                });
                // The attempt already took `attempt_timeout`; retry right away.
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_is_capped() {
        let b = Backoff::default();
        let d1 = b.delay(1);
        assert!(d1 >= Duration::from_millis(80) && d1 <= Duration::from_millis(120));
        let d3 = b.delay(3);
        assert!(d3 >= Duration::from_millis(320) && d3 <= Duration::from_millis(480));
        for n in [5, 10, 40, u32::MAX] {
            assert!(b.delay(n) <= Duration::from_millis(1200), "{n}");
        }
    }
}
