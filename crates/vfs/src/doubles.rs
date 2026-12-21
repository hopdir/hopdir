//! What macOS notes about files in `._name` twins next to them (ADR 0075).
//!
//! NFS has no extended attributes, so macOS writes them to a hidden file
//! `._name`, and since it marks every file a program makes with where it
//! came from, every file made on the drive gets such a twin. On the owner
//! they would only be litter, and plainly visible on Windows.
//!
//! So a twin as small as one that holds only notes stays here in memory,
//! and is gone with the mount. One that grows larger holds a resource fork,
//! which is data, and goes to the owner like any file.

use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
};

use hopdir_proto::fs::{Attr, NodeKind};

use crate::Key;

/// The size macOS gives a twin that holds only attributes.
const NOTES_MAX: u64 = 4096;
/// Most twins kept; the one used longest ago goes first.
const KEPT: usize = 4096;

#[derive(Debug, Default)]
struct Double {
    data: Vec<u8>,
    mtime_ns: i64,
    used: u64,
}

#[derive(Debug, Default)]
struct Inner {
    files: HashMap<Key, Double>,
    /// Counts uses, to know the oldest.
    clock: u64,
}

impl Inner {
    fn used(&mut self, key: &Key) -> Option<&mut Double> {
        self.clock += 1;
        let d = self.files.get_mut(key)?;
        d.used = self.clock;
        Some(d)
    }
}

/// The twins of one mount.
#[derive(Debug, Default)]
pub struct Doubles(Mutex<Inner>);

/// Whether a change to a twin was kept here.
#[derive(Debug, PartialEq, Eq)]
pub enum Kept {
    /// There is no such twin here.
    No,
    /// It was, and these are its attributes.
    Yes(Attr),
    /// It outgrew the notes: it is no longer here, and what it held has to
    /// go to the owner before the change.
    Outgrown(Vec<u8>),
}

fn attr_of(d: &Double) -> Attr {
    Attr {
        kind: NodeKind::File,
        size: d.data.len() as u64,
        mtime_ns: d.mtime_ns,
        mode: 0o644,
        file_id: 0,
        version: 0,
    }
}

impl Doubles {
    /// Whether `name` is the twin of another file.
    pub fn is_name(name: &str) -> bool {
        name.len() > 2 && name.starts_with("._")
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The attributes of `key`, if it is here.
    pub fn attr(&self, key: &Key) -> Option<Attr> {
        self.lock().used(key).map(|d| attr_of(d))
    }

    /// Makes an empty twin, unless it is here already.
    pub fn create(&self, key: Key, now_ns: i64) -> Attr {
        let mut i = self.lock();
        if i.files.len() >= KEPT
            && !i.files.contains_key(&key)
            && let Some(oldest) = i
                .files
                .iter()
                .min_by_key(|(_, d)| d.used)
                .map(|(k, _)| k.clone())
        {
            i.files.remove(&oldest);
        }
        i.clock += 1;
        let used = i.clock;
        let d = i.files.entry(key).or_insert_with(|| Double {
            mtime_ns: now_ns,
            ..Double::default()
        });
        d.used = used;
        attr_of(d)
    }

    /// Up to `count` bytes at `offset`, and whether the end was reached.
    pub fn read(&self, key: &Key, offset: u64, count: usize) -> Option<(Vec<u8>, bool)> {
        let mut i = self.lock();
        let data = &i.used(key)?.data;
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(data.len());
        let end = start.saturating_add(count).min(data.len());
        Some((data[start..end].to_vec(), end == data.len()))
    }

    /// Writes `data` at `offset`.
    pub fn write(&self, key: &Key, offset: u64, data: &[u8], now_ns: i64) -> Kept {
        self.change(key, offset.saturating_add(data.len() as u64), |d| {
            let at = usize::try_from(offset).unwrap_or(usize::MAX);
            let end = at + data.len();
            if d.data.len() < end {
                d.data.resize(end, 0);
            }
            d.data[at..end].copy_from_slice(data);
            d.mtime_ns = now_ns;
        })
    }

    /// Sets the size, the time, or both.
    pub fn set(&self, key: &Key, size: Option<u64>, mtime_ns: Option<i64>) -> Kept {
        self.change(key, size.unwrap_or(0), |d| {
            if let Some(n) = size.and_then(|n| usize::try_from(n).ok()) {
                d.data.resize(n, 0);
            }
            if let Some(t) = mtime_ns {
                d.mtime_ns = t;
            }
        })
    }

    fn change(&self, key: &Key, size: u64, f: impl FnOnce(&mut Double)) -> Kept {
        let mut i = self.lock();
        if size > NOTES_MAX {
            return i
                .files
                .remove(key)
                .map_or(Kept::No, |d| Kept::Outgrown(d.data));
        }
        i.used(key).map_or(Kept::No, |d| {
            f(d);
            Kept::Yes(attr_of(d))
        })
    }

    /// Takes `key` out; its content, if it was here.
    pub fn take(&self, key: &Key) -> Option<Vec<u8>> {
        self.lock().files.remove(key).map(|d| d.data)
    }

    /// `key`, a file or a folder, is gone: so is what was noted in it.
    pub fn forget(&self, key: &Key) {
        self.lock().files.retain(|k, _| !k.within(key));
    }

    /// `from`, a twin here or a folder, became `to`. Whether `from` itself
    /// was here.
    pub fn renamed(&self, from: &Key, to: &Key) -> bool {
        let mut i = self.lock();
        let here = i.files.contains_key(from);
        i.files.retain(|k, _| !k.within(to) || k.within(from));
        let moved: Vec<(Key, Key)> = i
            .files
            .keys()
            .filter_map(|k| k.moved(from, to).map(|n| (k.clone(), n)))
            .collect();
        for (old, new) in moved {
            if let Some(d) = i.files.remove(&old) {
                i.files.insert(new, d);
            }
        }
        here
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn notes_stay_and_resource_forks_go() {
        let d = Doubles::default();
        let docs = Key::Root.child("pc").child("Docs");
        let k = docs.child("._a");
        assert!(Doubles::is_name("._a") && !Doubles::is_name("._") && !Doubles::is_name("a"));
        assert_eq!(d.attr(&k), None);
        assert_eq!(d.write(&k, 0, b"x", 1), Kept::No);
        d.create(k.clone(), 5);
        let Kept::Yes(a) = d.write(&k, 2, b"notes", 7) else {
            panic!("not kept");
        };
        assert_eq!((a.size, a.mtime_ns), (7, 7));
        assert_eq!(d.read(&k, 2, 3).unwrap(), (b"not".to_vec(), false));
        assert_eq!(d.read(&k, 2, 99).unwrap(), (b"notes".to_vec(), true));
        assert!(
            matches!(d.set(&k, Some(1), Some(9)), Kept::Yes(a) if (a.size, a.mtime_ns) == (1, 9))
        );

        // With the folder it is in, and over another one.
        let sub = docs.child("sub");
        d.create(sub.child("._b"), 0);
        assert!(!d.renamed(&sub, &docs.child("new")));
        assert!(d.attr(&docs.child("new").child("._b")).is_some());
        assert!(d.renamed(&k, &docs.child("new").child("._b")));
        assert_eq!(d.attr(&docs.child("new").child("._b")).unwrap().size, 1);
        d.forget(&docs.child("new"));
        assert_eq!(d.0.lock().unwrap().files.len(), 0);

        d.create(k.clone(), 0);
        d.write(&k, 0, b"head", 0);
        assert_eq!(
            d.write(&k, 4095, b"ab", 0),
            Kept::Outgrown(b"head".to_vec())
        );
        assert_eq!(d.attr(&k), None);

        // Only so many are kept, the latest ones.
        for i in 0..=KEPT {
            d.create(docs.child(&format!("._{i}")), 0);
        }
        assert!(d.attr(&docs.child("._0")).is_none());
        assert!(d.attr(&docs.child("._1")).is_some());
    }
}
