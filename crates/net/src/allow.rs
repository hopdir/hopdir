//! Which devices may connect (README §11, ADR 0018).
//!
//! The list is checked right after the TLS handshake, for incoming and
//! outgoing connections alike, before any Hopdir message is exchanged.
//! Removing a device closes its open connections (revocation).

use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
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
    /// Phones let in by their gateways (ADR 0095): the phone's key and its
    /// gateway's. Good only while the gateway itself is allowed.
    phones: RwLock<HashMap<PublicKey, PublicKey>>,
    /// Bumped on every change, so connection owners can re-check.
    generation: watch::Sender<u64>,
    /// The pairing window is open: any device may connect to pair
    /// (ADR 0086), and only for that.
    pairing: AtomicBool,
}

impl Default for AllowList {
    fn default() -> Self {
        Self {
            inner: Arc::new(Inner {
                keys: RwLock::new(HashSet::new()),
                phones: RwLock::default(),
                generation: watch::Sender::new(0),
                pairing: AtomicBool::new(false),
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

    /// Lets the phone behind `gateway` connect with `phone`, its own key, and
    /// [`hopdir_proto::PHONE_ALPN`] (ADR 0095). The key it had before is
    /// revoked.
    pub fn allow_phone(&self, phone: PublicKey, gateway: PublicKey) {
        let changed = {
            let mut phones = self
                .inner
                .phones
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // One phone cannot take over the key of another.
            if phones.get(&phone).is_some_and(|g| *g != gateway) {
                return;
            }
            let before = phones.len();
            phones.retain(|k, g| k == &phone || *g != gateway);
            phones.insert(phone, gateway).is_none() || phones.len() != before
        };
        if changed {
            self.bump();
        }
    }

    /// The gateway of a phone that may connect; `None` once the gateway is
    /// no longer allowed.
    pub fn phone_gateway(&self, phone: &PublicKey) -> Option<PublicKey> {
        let gateway = *self
            .inner
            .phones
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(phone)?;
        self.contains(&gateway).then_some(gateway)
    }

    /// Opens or closes the pairing window: while open, any device may
    /// connect with [`crate::PAIR_ALPN`], which only pairs.
    pub fn set_pairing(&self, open: bool) {
        self.inner.pairing.store(open, Ordering::SeqCst);
    }

    /// Whether the pairing window is open.
    pub fn pairing(&self) -> bool {
        self.inner.pairing.load(Ordering::SeqCst)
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
        if conn.alpn() == crate::PAIR_ALPN {
            // Pairing is separate: allowed only while its window is open,
            // and that connection can do nothing else (ADR 0086).
            return if self.0.pairing() {
                AfterHandshakeOutcome::accept()
            } else {
                tracing::debug!(peer = %remote.fmt_short(), "refused pairing: the pairing window is closed");
                AfterHandshakeOutcome::Reject {
                    error_code: close_code::NOT_ALLOWED,
                    reason: b"not pairing".to_vec(),
                }
            };
        }
        // A phone's key opens the phone server and nothing else (ADR 0095).
        let allowed = if conn.alpn() == hopdir_proto::PHONE_ALPN {
            self.0.phone_gateway(&remote).is_some()
        } else {
            self.0.contains(&remote)
        };
        if allowed {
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

    #[test]
    fn a_phone_is_let_in_while_its_gateway_is() {
        let list = AllowList::default();
        let [gateway, other, old, new] = [(); 4].map(|()| DeviceKey::generate().public());
        list.replace([gateway, other]);
        list.allow_phone(old, gateway);
        assert_eq!(list.phone_gateway(&old), Some(gateway));
        // It is not a device: it may not speak Hopdir's own protocol.
        assert!(!list.contains(&old));
        // Another gateway cannot claim it.
        list.allow_phone(old, other);
        assert_eq!(list.phone_gateway(&old), Some(gateway));
        // The app started again, with a new key.
        let mut rx = list.subscribe();
        rx.borrow_and_update();
        list.allow_phone(new, gateway);
        assert!(rx.has_changed().unwrap());
        assert_eq!(list.phone_gateway(&old), None);
        assert_eq!(list.phone_gateway(&new), Some(gateway));
        rx.borrow_and_update();
        list.allow_phone(new, gateway);
        assert!(!rx.has_changed().unwrap());
        list.replace([other]);
        assert_eq!(list.phone_gateway(&new), None);
    }
}
