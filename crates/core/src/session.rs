//! Client-side state of one connection to an owner: the leases it holds
//! (README §8.2, ADR 0026), kept current by a task that reads the owner's
//! events. Every [`crate::RemoteFs`] on a connection shares one session.

use std::{
    collections::HashMap,
    sync::{
        Arc, LazyLock, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use hopdir_net::PeerConnection;
use hopdir_proto::{
    ErrorCode, MessageKind,
    fs::{Attr, DeviceName, LeaseRecall, NodePath},
    write::Access,
};
use tokio::sync::watch;

/// Leases held on one connection, and the name the owner gives itself.
#[derive(Debug)]
pub struct ClientSession {
    leases: Mutex<Leases>,
    recalls: AtomicU64,
    closed: AtomicBool,
    /// From the owner's `DEVICE_NAME` events (ADR 0041), as sent.
    name: watch::Sender<Option<String>>,
    /// From the owner's `ACCESS` events (ADR 0076).
    read_only: AtomicBool,
}

impl Default for ClientSession {
    fn default() -> Self {
        Self {
            leases: Mutex::default(),
            recalls: AtomicU64::default(),
            closed: AtomicBool::default(),
            name: watch::Sender::new(None),
            read_only: AtomicBool::default(),
        }
    }
}

#[derive(Debug, Default)]
struct Leases {
    by_node: HashMap<NodePath, (u64, Attr)>,
    by_id: HashMap<u64, NodePath>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Sessions by connection, so each connection has one event reader.
type Sessions = HashMap<(iroh::PublicKey, usize), Weak<ClientSession>>;

static SESSIONS: LazyLock<Mutex<Sessions>> = LazyLock::new(Mutex::default);

impl ClientSession {
    /// The session of `conn`, starting its event reader the first time.
    pub fn of(conn: &PeerConnection) -> Arc<Self> {
        let key = (conn.peer(), conn.quic().stable_id());
        let mut all = lock(&SESSIONS);
        all.retain(|_, w| w.strong_count() > 0);
        if let Some(s) = all.get(&key).and_then(Weak::upgrade)
            && !s.closed.load(Ordering::Relaxed)
        {
            return s;
        }
        let s = Arc::new(Self::default());
        all.insert(key, Arc::downgrade(&s));
        drop(all);
        tokio::spawn(pump(conn.clone(), Arc::downgrade(&s)));
        s
    }

    /// The lease on `node`, if held: its id and the attributes it covers.
    pub fn lease(&self, node: &NodePath) -> Option<(u64, Attr)> {
        if self.closed.load(Ordering::Relaxed) {
            return None;
        }
        lock(&self.leases).by_node.get(node).cloned()
    }

    /// Whether lease `id` is still held.
    pub fn holds(&self, id: u64) -> bool {
        !self.closed.load(Ordering::Relaxed) && lock(&self.leases).by_id.contains_key(&id)
    }

    /// Records a granted lease. Returns a lease it replaced, to release.
    pub fn insert(&self, node: NodePath, id: u64, attr: Attr) -> Option<u64> {
        let mut l = lock(&self.leases);
        l.by_id.insert(id, node.clone());
        let old = l.by_node.insert(node, (id, attr)).map(|(old, _)| old);
        if let Some(old) = old {
            l.by_id.remove(&old);
        }
        old
    }

    /// Drops the leases on `nodes`, on what is inside them, and on the
    /// folders they are in, which changed too. Returns them, to release.
    pub fn forget(&self, nodes: &[&NodePath]) -> Vec<u64> {
        let related = |held: &NodePath| {
            nodes.iter().any(|n| {
                held.share == n.share
                    && (held.path.starts_with(&n.path)
                        || n.path.split_last().is_some_and(|(_, dir)| held.path == dir))
            })
        };
        let mut l = lock(&self.leases);
        let gone: Vec<(NodePath, u64)> = l
            .by_node
            .iter()
            .filter(|(n, _)| related(n))
            .map(|(n, (id, _))| (n.clone(), *id))
            .collect();
        for (node, id) in &gone {
            l.by_node.remove(node);
            l.by_id.remove(id);
        }
        gone.into_iter().map(|(_, id)| id).collect()
    }

    /// Whether the owner lets this device change files. `true` until it says
    /// otherwise; it checks every request itself.
    pub fn may_write(&self) -> bool {
        !self.read_only.load(Ordering::Relaxed)
    }

    /// The name the owner last gave itself on this connection, and its
    /// changes. Ends when the connection closes.
    pub fn peer_name(&self) -> watch::Receiver<Option<String>> {
        self.name.subscribe()
    }

    /// Whether the connection's events have stopped (it closed).
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    /// Number of recalls received (tests, status).
    pub fn recalls(&self) -> u64 {
        self.recalls.load(Ordering::Relaxed)
    }

    fn recall(&self, ids: &[u64]) {
        let mut l = lock(&self.leases);
        for id in ids {
            if let Some(node) = l.by_id.remove(id)
                && l.by_node.get(&node).is_some_and(|(cur, _)| cur == id)
            {
                l.by_node.remove(&node);
            }
        }
        self.recalls.fetch_add(ids.len() as u64, Ordering::Relaxed);
    }
}

/// Reads the owner's events until the connection closes. A closed
/// connection loses every lease.
async fn pump(conn: PeerConnection, session: Weak<ClientSession>) {
    while let Some(req) = conn.next_request().await {
        let Some(s) = session.upgrade() else {
            break;
        };
        if req.frame.request_id != 0 {
            // Owners do not send requests to clients.
            let _ = req.respond_error(ErrorCode::UNSUPPORTED, "not an owner");
            continue;
        }
        if req.frame.kind == MessageKind::LEASE_RECALL
            && let Ok(r) = req.frame.decode_body::<LeaseRecall>()
        {
            tracing::debug!(peer = %conn.peer(), n = r.leases.len(), "leases recalled");
            s.recall(&r.leases);
        } else if req.frame.kind == MessageKind::DEVICE_NAME
            && let Ok(n) = req.frame.decode_body::<DeviceName>()
        {
            tracing::debug!(peer = %conn.peer(), name = %n.name, "device name");
            s.name.send_replace(Some(n.name));
        } else if req.frame.kind == MessageKind::ACCESS
            && let Ok(a) = req.frame.decode_body::<Access>()
        {
            tracing::debug!(peer = %conn.peer(), write = a.write, "access");
            s.read_only.store(!a.write, Ordering::Relaxed);
        }
    }
    if let Some(s) = session.upgrade() {
        s.closed.store(true, Ordering::Relaxed);
        // Wakes whoever waits for a name, so it sees the close.
        s.name.send_modify(|_| {});
        let mut l = lock(&s.leases);
        l.by_id.clear();
        l.by_node.clear();
    }
}
