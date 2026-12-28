//! Who is online, kept in memory and rebuilt as devices reconnect (README
//! §5.6). Each device holds one event channel; every change to an account's
//! devices pushes the full list to all of that account's channels.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use hopdir_proto::coord::{AccountDevice, AccountPhone, DeviceKind, DeviceList, ServerEvent};
use tokio::sync::mpsc;

use crate::{
    billing,
    config::BillingConfig,
    store::{Device, Store, StoreError},
};

/// What an online device reported.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reach {
    /// Direct addresses.
    pub addrs: Vec<String>,
    /// Home relay.
    pub relay_url: Option<String>,
}

#[derive(Debug)]
struct Session {
    /// Distinguishes a reconnect from the session it replaces.
    serial: u64,
    reach: Reach,
    tx: mpsc::UnboundedSender<ServerEvent>,
}

#[derive(Debug, Default)]
struct Inner {
    /// account id → device id → session.
    accounts: HashMap<String, HashMap<String, Session>>,
    next_serial: u64,
    /// account id → the newest list sent to it, by the order in which the
    /// lists were begun.
    told: HashMap<String, u64>,
    next_list: u64,
}

/// The presence table.
#[derive(Clone, Debug)]
pub struct Presence {
    inner: Arc<Mutex<Inner>>,
    store: Store,
    relay: Option<String>,
    billing: BillingConfig,
}

/// A device's registration in the table; removing it marks the device
/// offline.
#[derive(Debug)]
pub struct Online {
    presence: Presence,
    account_id: String,
    device_id: String,
    serial: u64,
}

impl Presence {
    /// An empty table.
    pub fn new(store: Store, relay: Option<String>, billing: BillingConfig) -> Self {
        Self {
            inner: Arc::default(),
            store,
            relay,
            billing,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether a device has a live channel.
    pub fn is_online(&self, account_id: &str, device_id: &str) -> bool {
        self.lock()
            .accounts
            .get(account_id)
            .is_some_and(|m| m.contains_key(device_id))
    }

    /// Registers a device's channel (replacing an older one of the same
    /// device) and tells the account.
    pub async fn connect(
        &self,
        device: &Device,
        reach: Reach,
        tx: mpsc::UnboundedSender<ServerEvent>,
    ) -> Result<Online, StoreError> {
        let serial = {
            let mut inner = self.lock();
            inner.next_serial += 1;
            let serial = inner.next_serial;
            inner
                .accounts
                .entry(device.account_id.clone())
                .or_default()
                .insert(device.id.clone(), Session { serial, reach, tx });
            serial
        };
        self.broadcast(&device.account_id).await?;
        Ok(Online {
            presence: self.clone(),
            account_id: device.account_id.clone(),
            device_id: device.id.clone(),
            serial,
        })
    }

    /// Updates where an online device can be reached.
    pub async fn update(&self, online: &Online, reach: Reach) -> Result<(), StoreError> {
        let changed = {
            let mut inner = self.lock();
            match inner
                .accounts
                .get_mut(&online.account_id)
                .and_then(|m| m.get_mut(&online.device_id))
                .filter(|s| s.serial == online.serial)
            {
                Some(s) if s.reach != reach => {
                    s.reach = reach;
                    true
                }
                _ => false,
            }
        };
        if changed {
            self.broadcast(&online.account_id).await?;
        }
        Ok(())
    }

    /// Cuts a device off at once (after revocation): its channel gets
    /// [`ServerEvent::Revoked`] and closes; the others get the new list.
    pub async fn revoke(&self, account_id: &str, device_id: &str) -> Result<(), StoreError> {
        self.cut(account_id, device_id);
        self.broadcast(account_id).await
    }

    /// The same, without telling the others.
    pub fn cut(&self, account_id: &str, device_id: &str) {
        let session = self
            .lock()
            .accounts
            .get_mut(account_id)
            .and_then(|m| m.remove(device_id));
        if let Some(s) = session {
            let _ = s.tx.send(ServerEvent::Revoked);
        }
    }

    /// Cuts off every device of a deleted account at once.
    pub fn revoke_account(&self, account_id: &str) {
        let sessions = {
            let mut inner = self.lock();
            inner.told.remove(account_id);
            inner.accounts.remove(account_id)
        };
        for s in sessions.into_iter().flat_map(HashMap::into_values) {
            let _ = s.tx.send(ServerEvent::Revoked);
        }
    }

    /// The account's device list as `you` sees it.
    pub async fn device_list(
        &self,
        account_id: &str,
        email: &str,
        you: &str,
    ) -> Result<DeviceList, StoreError> {
        let trust = self.store.trust_view(account_id).await?;
        // Those not confirmed yet are only in `trust`: computers from before
        // ADR 0107 would let them in.
        let devices: Vec<Device> = self
            .store
            .devices(account_id)
            .await?
            .into_iter()
            .filter(|d| !d.waiting)
            .collect();
        let plan = billing::access(&self.store, &self.billing, account_id, crate::now())
            .await?
            .plan();
        let inner = self.lock();
        let online = inner.accounts.get(account_id);
        let phones = devices
            .iter()
            .filter(|d| d.kind == "phone")
            .map(|d| AccountPhone {
                id: d.id.clone(),
                name: d.name.clone(),
                os: d.os.clone(),
                public_key: d.public_key.clone(),
            })
            .collect();
        Ok(DeviceList {
            account: email.to_owned(),
            you: you.to_owned(),
            devices: devices
                .into_iter()
                .filter(Device::is_computer)
                .map(|d| {
                    let s = online.and_then(|m| m.get(&d.id));
                    AccountDevice {
                        online: s.is_some(),
                        addrs: s.map(|s| s.reach.addrs.clone()).unwrap_or_default(),
                        relay_url: s.and_then(|s| s.reach.relay_url.clone()),
                        last_seen: d.last_seen_at,
                        id: d.id,
                        name: d.name,
                        os: d.os,
                        icon: d.icon,
                        public_key: d.public_key,
                        kind: DeviceKind::Device,
                    }
                })
                .collect(),
            phones,
            relay: self.relay.clone(),
            plan,
            trust: Some(trust),
        })
    }

    /// Sends the current list to every online device of the account.
    pub async fn broadcast(&self, account_id: &str) -> Result<(), StoreError> {
        let turn = {
            let mut inner = self.lock();
            inner.next_list += 1;
            inner.next_list
        };
        let Some(account) = self.store.account(account_id).await? else {
            return Ok(());
        };
        let base = self.device_list(account_id, &account.email, "").await?;
        let mut inner = self.lock();
        // One begun later has gone out: this one may be older than it.
        if inner.told.get(account_id).is_some_and(|t| *t > turn) {
            return Ok(());
        }
        if inner.accounts.contains_key(account_id) {
            inner.told.insert(account_id.to_owned(), turn);
        }
        if let Some(m) = inner.accounts.get(account_id) {
            for (id, s) in m {
                let mut list = base.clone();
                list.you.clone_from(id);
                let _ = s.tx.send(ServerEvent::Devices(list));
            }
        }
        Ok(())
    }

    fn remove(&self, online: &Online) -> bool {
        let mut inner = self.lock();
        let Some(m) = inner.accounts.get_mut(&online.account_id) else {
            return false;
        };
        if m.get(&online.device_id)
            .is_some_and(|s| s.serial == online.serial)
        {
            m.remove(&online.device_id);
            if m.is_empty() {
                inner.accounts.remove(&online.account_id);
                inner.told.remove(&online.account_id);
            }
            true
        } else {
            false
        }
    }
}

impl Online {
    /// Marks the device offline and tells the account.
    pub async fn disconnect(self) {
        if self.presence.remove(&self)
            && let Err(e) = self.presence.broadcast(&self.account_id).await
        {
            tracing::warn!(error = %e, "presence broadcast failed");
        }
    }

    /// The device's id.
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
}
