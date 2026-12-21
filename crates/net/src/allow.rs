//! Which devices may connect (README §11, ADR 0018).
//!
//! The list is checked right after the TLS handshake, for incoming and
//! outgoing connections alike, before any Hopdir message is exchanged.
//! Removing a device closes its open connections (revocation).

use std::{
    collections::HashSet,
    sync::{Arc, RwLock},
};

use iroh::{
    PublicKey,
    endpoint::{AfterHandshakeOutcome, Connection, EndpointHooks},
};
use tokio::sync::watch;

use crate::close_code;

/// A shared, updatable set of allowed device keys. Cloning shares the set.
#[derive(Debug, Clone)]
pub struct AllowList {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    keys: RwLock<HashSet<PublicKey>>,
    /// Bumped on every change, so connection owners can re-check.
    generation: watch::Sender<u64>,
}

impl Default for AllowList {
    fn default() -> Self {
        Self {
            inner: Arc::new(Inner {
                keys: RwLock::new(HashSet::new()),
                generation: watch::Sender::new(0),
            }),
        }
    }
}

impl AllowList {
    /// A list holding `keys`.
    pub fn from_keys(keys: impl IntoIterator<Item = PublicKey>) -> Self {
        let list = Self::default();
        list.replace(keys);
        list
    }

    /// Whether `key` may connect.
    pub fn contains(&self, key: &PublicKey) -> bool {
        self.read().contains(key)
    }

    /// Allows `key`.
    pub fn insert(&self, key: PublicKey) {
        let changed = self.write().insert(key);
        if changed {
            self.bump();
        }
    }

    /// Revokes `key`. Its open connections are closed.
    pub fn remove(&self, key: &PublicKey) {
        let changed = self.write().remove(key);
        if changed {
            self.bump();
        }
    }

    /// Replaces the whole list, e.g. with a fresh device list from the coordinator.
    pub fn replace(&self, keys: impl IntoIterator<Item = PublicKey>) {
        *self.write() = keys.into_iter().collect();
        self.bump();
    }

    /// The current keys.
    pub fn keys(&self) -> Vec<PublicKey> {
        self.read().iter().copied().collect()
    }

    /// A receiver that changes whenever the list changes.
    pub(crate) fn subscribe(&self) -> watch::Receiver<u64> {
        self.inner.generation.subscribe()
    }

    fn bump(&self) {
        self.inner.generation.send_modify(|g| *g += 1);
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, HashSet<PublicKey>> {
        // A panic while holding the lock cannot leave the set half-updated
        // (each update is a single operation), so a poisoned lock is safe to use.
        self.inner
            .keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, HashSet<PublicKey>> {
        self.inner
            .keys
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Endpoint hook that rejects any connection whose remote key is not allowed.
#[derive(Debug)]
pub(crate) struct AllowHook(pub AllowList);

impl EndpointHooks for AllowHook {
    async fn after_handshake<'a>(&'a self, conn: &'a Connection) -> AfterHandshakeOutcome {
        let remote = conn.remote_id();
        if self.0.contains(&remote) {
            AfterHandshakeOutcome::accept()
        } else {
            tracing::warn!(peer = %remote.fmt_short(), "refused connection from a device that is not allowed");
            AfterHandshakeOutcome::Reject {
                error_code: close_code::NOT_ALLOWED,
                reason: b"device not allowed".to_vec(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DeviceKey;

    #[test]
    fn insert_remove_replace_and_notify() {
        let list = AllowList::default();
        let mut rx = list.subscribe();
        let a = DeviceKey::generate().public();
        let b = DeviceKey::generate().public();
        list.insert(a);
        assert!(list.contains(&a));
        assert!(rx.has_changed().unwrap());
        rx.borrow_and_update();
        list.insert(a); // no change, no notification
        assert!(!rx.has_changed().unwrap());
        list.replace([b]);
        assert!(!list.contains(&a) && list.contains(&b));
        list.remove(&b);
        assert!(list.keys().is_empty());
        assert!(rx.has_changed().unwrap());
    }
}
