//! Pairing two devices on the LAN (ADR 0086).
//!
//! Both open a short pairing window. While it is open, a device announces
//! its name over mDNS and accepts pairing connections from any device;
//! nothing else is possible on such a connection. Two pairing devices
//! find each other, the one with the smaller id dials, and both show the
//! other's name and the same six-digit code, made from both ids. When the
//! user accepts on both, each adds the other as a device.

use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
    time::{Duration, Instant},
};

use iroh::{PublicKey, endpoint::Connection};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::sync::oneshot;

/// How long the pairing window stays open.
pub const WINDOW: Duration = Duration::from_secs(600);

/// Longest message on a pairing connection.
const MAX_MESSAGE: usize = 1024;

/// Close code: pairing ended normally.
const DONE: u32 = 0;

/// The code both devices show: six digits made from both ids, the same on
/// both sides, different for any other pair.
pub fn code(a: &PublicKey, b: &PublicKey) -> String {
    let (lo, hi) = if a.as_bytes() <= b.as_bytes() {
        (a, b)
    } else {
        (b, a)
    };
    let mut h = blake3::Hasher::new_derive_key("hopdir pairing code v1");
    h.update(lo.as_bytes());
    h.update(hi.as_bytes());
    let d = h.finalize();
    let b = d.as_bytes();
    let n = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) % 1_000_000;
    format!("{:03} {:03}", n / 1000, n % 1000)
}

/// The other device in a pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Its id.
    pub key: PublicKey,
    /// The name it gave.
    pub name: String,
    /// The code both show.
    pub code: String,
}

#[derive(Serialize, Deserialize)]
struct Hello {
    name: String,
}

#[derive(Serialize, Deserialize)]
struct Answer {
    accept: bool,
}

async fn write<T: Serialize>(send: &mut iroh::endpoint::SendStream, m: &T) -> Result<(), String> {
    let body = serde_json::to_vec(m).map_err(|e| e.to_string())?;
    let len = u16::try_from(body.len()).map_err(|_| "message too long")?;
    send.write_all(&len.to_be_bytes())
        .await
        .map_err(|e| e.to_string())?;
    send.write_all(&body).await.map_err(|e| e.to_string())
}

async fn read<T: DeserializeOwned>(recv: &mut iroh::endpoint::RecvStream) -> Result<T, String> {
    let mut len = [0u8; 2];
    recv.read_exact(&mut len).await.map_err(|e| e.to_string())?;
    let len = usize::from(u16::from_be_bytes(len));
    if len > MAX_MESSAGE {
        return Err("message too long".into());
    }
    let mut body = vec![0u8; len];
    recv.read_exact(&mut body)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&body).map_err(|e| e.to_string())
}

/// Runs one pairing over `conn`: names are exchanged, `decide` is told
/// the other device and answers with the user's decision, and the answers
/// are exchanged. `Some` with the other device when both accepted.
pub async fn run(
    conn: Connection,
    dialer: bool,
    my_key: &PublicKey,
    my_name: &str,
    decide: impl FnOnce(&Peer) -> oneshot::Receiver<bool>,
) -> Result<Option<Peer>, String> {
    let key = conn.remote_id();
    let result = tokio::time::timeout(WINDOW + Duration::from_secs(10), async {
        let (mut send, mut recv) = if dialer {
            conn.open_bi().await.map_err(|e| e.to_string())?
        } else {
            conn.accept_bi().await.map_err(|e| e.to_string())?
        };
        let me = Hello {
            name: my_name.to_owned(),
        };
        let them: Hello = if dialer {
            write(&mut send, &me).await?;
            read(&mut recv).await?
        } else {
            let them = read(&mut recv).await?;
            write(&mut send, &me).await?;
            them
        };
        let name = crate::devices::clean_name(&them.name)
            .unwrap_or_else(|| crate::devices::placeholder_name(&key));
        let peer = Peer {
            key,
            name,
            code: code(&key, my_key),
        };
        let accept = decide(&peer).await.unwrap_or(false);
        write(&mut send, &Answer { accept }).await?;
        let theirs: Answer = read(&mut recv).await?;
        // The dialer waits for the listener's word that it read the answer
        // and closes; the listener waits for that close.
        if dialer {
            let _ = recv.read_exact(&mut [0u8; 1]).await;
            conn.close(DONE.into(), b"paired");
        } else {
            let _ = send.write_all(&[1]).await;
            let _ = send.finish();
            let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
        }
        Ok((accept && theirs.accept).then_some(peer))
    })
    .await;
    match result {
        Ok(r) => r,
        Err(_) => {
            conn.close(DONE.into(), b"timed out");
            Err("the other device did not answer in time".into())
        }
    }
}

/// An offer waiting for the user: pair with this device?
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// Its number, to answer it.
    pub id: u64,
    /// The other device.
    pub peer: Peer,
}

/// The pairing window and what happens in it.
#[derive(Debug, Default)]
pub struct Pairing {
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    until: Option<Instant>,
    /// Bumped each time the window opens, so an old timer does not close
    /// a newer window.
    generation: u64,
    next: u64,
    offers: Vec<(Offer, Option<oneshot::Sender<bool>>)>,
    /// Devices on the LAN with their pairing window open, by name.
    lan: HashMap<PublicKey, String>,
    /// Devices dialed in this window.
    tried: HashSet<PublicKey>,
    /// Devices a pairing runs with now.
    active: HashSet<PublicKey>,
}

impl Pairing {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Opens the window for [`WINDOW`]; returns its generation.
    pub fn open(&self) -> u64 {
        let mut s = self.lock();
        s.until = Some(Instant::now() + WINDOW);
        s.generation += 1;
        s.tried.clear();
        s.generation
    }

    /// Closes the window if `generation` is still the current one (any,
    /// with `None`). Waiting offers are declined. Whether it closed.
    pub fn close(&self, generation: Option<u64>) -> bool {
        let mut s = self.lock();
        if generation.is_some_and(|g| g != s.generation) || s.until.is_none() {
            return false;
        }
        s.until = None;
        s.offers.clear();
        s.tried.clear();
        true
    }

    /// Time left, while open.
    pub fn left(&self) -> Option<Duration> {
        let s = self.lock();
        s.until
            .map(|u| u.saturating_duration_since(Instant::now()))
            .filter(|d| !d.is_zero())
    }

    /// Offers waiting for an answer.
    pub fn offers(&self) -> Vec<Offer> {
        self.lock()
            .offers
            .iter()
            .filter(|(_, tx)| tx.is_some())
            .map(|(o, _)| o.clone())
            .collect()
    }

    /// Notes what mDNS says about a device on the LAN.
    pub fn seen(&self, e: &hopdir_net::LanEvent) {
        let mut s = self.lock();
        match e {
            hopdir_net::LanEvent::Seen {
                key,
                pairing: Some(name),
            } => {
                s.lan.insert(*key, name.clone());
            }
            hopdir_net::LanEvent::Seen { key, pairing: None }
            | hopdir_net::LanEvent::Gone { key } => {
                s.lan.remove(key);
            }
        }
    }

    /// Devices to dial now: pairing on the LAN, not tried in this window,
    /// not known yet, and with a larger id than ours (the smaller dials,
    /// so a pair meets once). Marked as tried.
    pub fn to_dial(&self, me: &PublicKey, known: impl Fn(&PublicKey) -> bool) -> Vec<PublicKey> {
        let mut s = self.lock();
        if s.until.is_none() {
            return Vec::new();
        }
        let keys: Vec<_> = s
            .lan
            .keys()
            .filter(|k| me.as_bytes() < k.as_bytes() && !s.tried.contains(*k) && !known(k))
            .copied()
            .collect();
        s.tried.extend(keys.iter().copied());
        keys
    }

    /// Notes a pairing with `key` starting; `false` if one already runs or
    /// the window is closed.
    pub fn begin(&self, key: &PublicKey) -> bool {
        let mut s = self.lock();
        s.until.is_some() && s.active.insert(*key)
    }

    /// Notes the pairing with `key` ended.
    pub fn end(&self, key: &PublicKey) {
        self.lock().active.remove(key);
    }

    /// Forgets that `key` was tried, so it is dialed again.
    pub fn untry(&self, key: &PublicKey) {
        self.lock().tried.remove(key);
    }

    /// Asks the user about `peer`; the receiver gets the answer, or is
    /// dropped when the window closes.
    pub fn offer(&self, peer: &Peer) -> (u64, oneshot::Receiver<bool>) {
        let (tx, rx) = oneshot::channel();
        let mut s = self.lock();
        s.next += 1;
        let id = s.next;
        if s.until.is_some() {
            s.offers.push((
                Offer {
                    id,
                    peer: peer.clone(),
                },
                Some(tx),
            ));
        }
        (id, rx)
    }

    /// The user's answer to offer `id`. `false` if there is no such offer.
    pub fn answer(&self, id: u64, accept: bool) -> bool {
        let mut s = self.lock();
        let Some((_, tx)) = s.offers.iter_mut().find(|(o, _)| o.id == id) else {
            return false;
        };
        tx.take().is_some_and(|tx| tx.send(accept).is_ok())
    }

    /// Drops offer `id` once its pairing ended.
    pub fn done(&self, id: u64) {
        self.lock().offers.retain(|(o, _)| o.id != id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> PublicKey {
        iroh::SecretKey::from_bytes(&[n; 32]).public()
    }

    #[test]
    fn both_sides_show_the_same_code() {
        let (a, b, c) = (key(1), key(2), key(3));
        assert_eq!(code(&a, &b), code(&b, &a));
        assert_ne!(code(&a, &b), code(&a, &c));
        assert_eq!(code(&a, &b).len(), 7);
    }

    #[test]
    fn only_the_smaller_id_dials_each_device_once() {
        let p = Pairing::default();
        let (lo, hi) = {
            let (a, b) = (key(1), key(2));
            if a.as_bytes() < b.as_bytes() {
                (a, b)
            } else {
                (b, a)
            }
        };
        p.seen(&hopdir_net::LanEvent::Seen {
            key: hi,
            pairing: Some("mac".into()),
        });
        assert!(p.to_dial(&lo, |_| false).is_empty(), "window closed");
        p.open();
        assert_eq!(p.to_dial(&lo, |_| false), vec![hi]);
        assert!(p.to_dial(&lo, |_| false).is_empty(), "already tried");
        p.seen(&hopdir_net::LanEvent::Seen {
            key: lo,
            pairing: Some("pc".into()),
        });
        assert!(
            p.to_dial(&hi, |_| false).is_empty(),
            "the smaller one dials"
        );
        p.untry(&hi);
        assert!(
            p.to_dial(&lo, |k| *k == hi).is_empty(),
            "known devices are skipped"
        );
    }

    #[tokio::test]
    async fn answers_reach_the_offer_and_closing_declines() {
        let p = Pairing::default();
        p.open();
        let peer = Peer {
            key: key(1),
            name: "mac".into(),
            code: "123 456".into(),
        };
        let (id, rx) = p.offer(&peer);
        assert_eq!(p.offers().len(), 1);
        assert!(p.answer(id, true));
        assert!(rx.await.unwrap());
        assert!(p.offers().is_empty(), "answered offers are not shown");
        let (_, rx) = p.offer(&peer);
        let g = p.open();
        assert!(!p.close(Some(g - 1)), "an old timer does not close it");
        assert!(p.close(None));
        assert!(rx.await.is_err(), "closing declines");
        assert!(p.left().is_none());
    }
}
