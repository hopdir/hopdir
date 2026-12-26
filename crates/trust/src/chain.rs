//! The signed list: every entry names the one before it by its hash and is
//! signed by a device that was on the list by then, or by the recovery key.

use std::collections::BTreeMap;

use hopdir_proto::coord::{TrustEntry, TrustKind};
use iroh_base::{PublicKey, SecretKey, Signature};
use serde::{Deserialize, Serialize};

/// Before every signed body, so that a signature means nothing elsewhere.
const PREFIX: &[u8] = b"hopdir-trust-v1:";

/// Most entries of a list; a person's devices never come near it.
pub const MAX_ENTRIES: usize = 2000;
/// Longest body of an entry, in bytes.
pub const MAX_BODY: usize = 48 * 1024;

/// A device on the list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    /// Public key, hex.
    pub key: String,
    /// What it may do.
    pub kind: TrustKind,
}

/// What an entry does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "act", rename_all = "snake_case")]
pub enum Act {
    /// The first entry, and only that: the devices the list starts with.
    Start {
        /// Random, so that no two lists are the same.
        id: String,
        /// The signer among them.
        devices: Vec<Member>,
    },
    /// A confirmed device.
    Add(Member),
    /// A device that was signed out.
    Remove {
        /// Its public key.
        key: String,
    },
    /// The key made from the recovery code, instead of any before.
    Recovery {
        /// Its public half.
        key: String,
    },
}

#[derive(Serialize, Deserialize)]
struct Body {
    prev: String,
    #[serde(flatten)]
    act: Act,
}

/// Why a list is not believed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadChain(pub &'static str);

impl std::fmt::Display for BadChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the list of devices is not valid: {}", self.0)
    }
}

impl std::error::Error for BadChain {}

/// The hash that names an entry.
pub fn hash(e: &TrustEntry) -> String {
    let mut h = blake3::Hasher::new_derive_key("hopdir device list entry v1");
    for part in [&e.signer, &e.body] {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part.as_bytes());
    }
    h.finalize().to_hex().to_string()
}

fn message(body: &str) -> Vec<u8> {
    [PREFIX, body.as_bytes()].concat()
}

/// A public key in the one form used here.
pub(crate) fn key(s: &str) -> Option<PublicKey> {
    s.parse::<PublicKey>().ok().filter(|k| k.to_string() == s)
}

fn signed(by: &str, body: &str, signature: &str) -> bool {
    let bytes = hex::decode(signature)
        .ok()
        .and_then(|b| <[u8; 64]>::try_from(b.as_slice()).ok());
    match (key(by), bytes) {
        (Some(k), Some(b)) => k.verify(&message(body), &Signature::from_bytes(&b)).is_ok(),
        _ => false,
    }
}

/// Signs `act` as the entry after `prev` (empty for the first). `recovery` is
/// the new recovery key, for [`Act::Recovery`].
pub fn sign(with: &SecretKey, prev: &str, act: Act, recovery: Option<&SecretKey>) -> TrustEntry {
    let body = serde_json::to_string(&Body {
        prev: prev.to_owned(),
        act,
    })
    .unwrap_or_default();
    let by = |k: &SecretKey| hex::encode(k.sign(&message(&body)).to_bytes());
    TrustEntry {
        signer: with.public().to_string(),
        signature: by(with),
        proof: recovery.map(by),
        body,
    }
}

/// A list that has been checked, entry by entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Chain {
    members: BTreeMap<String, TrustKind>,
    recovery: Option<String>,
    hashes: Vec<String>,
    started_with: Vec<Member>,
}

impl Chain {
    /// Checks a whole list.
    pub fn check(entries: &[TrustEntry]) -> Result<Self, BadChain> {
        let mut c = Self::default();
        for e in entries {
            c.push(e)?;
        }
        Ok(c)
    }

    /// Checks the next entry and applies it.
    pub fn push(&mut self, e: &TrustEntry) -> Result<(), BadChain> {
        if self.hashes.len() >= MAX_ENTRIES || e.body.len() > MAX_BODY {
            return Err(BadChain("it is too long"));
        }
        let Ok(Body { prev, act }) = serde_json::from_str(&e.body) else {
            return Err(BadChain("an entry cannot be read; update Hopdir"));
        };
        if prev != self.head() {
            return Err(BadChain("an entry does not follow the one before it"));
        }
        if !signed(&e.signer, &e.body, &e.signature) {
            return Err(BadChain("a signature is wrong"));
        }
        let member = self.members.contains_key(&e.signer);
        let not_allowed = Err(BadChain("an entry is signed by a device not on it"));
        match act {
            Act::Start { devices, .. } => {
                if !self.hashes.is_empty() {
                    return Err(BadChain("it starts twice"));
                }
                if !devices.iter().any(|d| d.key == e.signer) {
                    return not_allowed;
                }
                if devices.iter().any(|d| key(&d.key).is_none()) {
                    return Err(BadChain("a key is wrong"));
                }
                self.members = devices.iter().map(|d| (d.key.clone(), d.kind)).collect();
                self.started_with = devices;
            }
            Act::Add(m) => {
                // The recovery key confirms devices, and does nothing else.
                if !member && self.recovery.as_ref() != Some(&e.signer) {
                    return not_allowed;
                }
                if key(&m.key).is_none() {
                    return Err(BadChain("a key is wrong"));
                }
                if self.members.contains_key(&m.key) {
                    return Err(BadChain("a device is added twice"));
                }
                self.members.insert(m.key, m.kind);
            }
            Act::Remove { key } => {
                if !member {
                    return not_allowed;
                }
                if self.members.remove(&key).is_none() {
                    return Err(BadChain("a removed device is not on it"));
                }
            }
            Act::Recovery { key } => {
                if !member {
                    return not_allowed;
                }
                // Whoever types the code later knows by this that the list up
                // to here is their own.
                if !e.proof.as_ref().is_some_and(|p| signed(&key, &e.body, p)) {
                    return Err(BadChain("a recovery key did not sign"));
                }
                self.recovery = Some(key);
            }
        }
        self.hashes.push(hash(e));
        Ok(())
    }

    /// The last entry's hash; empty for an empty list.
    pub fn head(&self) -> &str {
        self.hashes.last().map_or("", String::as_str)
    }

    /// The first entry's hash.
    pub fn start(&self) -> Option<&str> {
        self.hashes.first().map(String::as_str)
    }

    /// Whether the entry with this hash is on it.
    pub fn has(&self, hash: &str) -> bool {
        self.hashes.iter().any(|h| h == hash)
    }

    /// The devices it started with.
    pub fn started_with(&self) -> &[Member] {
        &self.started_with
    }

    /// The devices on it now.
    pub fn members(&self) -> impl Iterator<Item = (&str, TrustKind)> {
        self.members.iter().map(|(k, v)| (k.as_str(), *v))
    }

    /// What `key` is on it, if it is.
    pub fn kind(&self, key: &str) -> Option<TrustKind> {
        self.members.get(key).copied()
    }

    /// The recovery key's public half, if a recovery code was made.
    pub fn recovery(&self) -> Option<&str> {
        self.recovery.as_deref()
    }

    /// No entries.
    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }
}
