//! Change notifications for shares (README §8.2).
//!
//! One recursive OS watcher (inotify, FSEvents, ReadDirectoryChangesW via
//! `notify`) per share, created when the first client watches it. Raw
//! events are batched for [`BATCH`] and sent to every subscriber as
//! [`Changed`] messages with share-relative paths. Leases (milestone 07)
//! build on this.

use std::{
    collections::{BTreeSet, HashMap},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use hopdir_proto::fs::Changed;
use notify::{EventKind, RecursiveMode, Watcher};
use tokio::sync::{broadcast, mpsc};

use crate::shares::Share;

/// How long events are collected before they are sent.
pub const BATCH: Duration = Duration::from_millis(50);

/// Most paths in one [`Changed`]; more become `overflow`.
pub const MAX_PATHS: usize = 256;

/// Watchers for all shares, shared by all connections.
#[derive(Clone, Default)]
pub struct WatchHub {
    shares: Arc<Mutex<HashMap<String, ShareWatch>>>,
}

impl std::fmt::Debug for WatchHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WatchHub")
    }
}

struct ShareWatch {
    root: PathBuf,
    _watcher: notify::RecommendedWatcher,
    tx: broadcast::Sender<Arc<Changed>>,
}

impl WatchHub {
    /// Stops watching shares that `keep` rejects (unshared, or now another
    /// folder). Their subscribers see the channel close.
    pub fn retain(&self, keep: impl Fn(&str, &std::path::Path) -> bool) {
        self.shares
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|name, w| keep(name, &w.root));
    }

    /// Subscribes to a share's changes, starting its watcher if needed.
    /// Must be called inside a tokio runtime. Starting a watcher walks the
    /// share's folders, so call it from a blocking context.
    pub fn subscribe(
        &self,
        share: &Share,
    ) -> Result<broadcast::Receiver<Arc<Changed>>, notify::Error> {
        let mut shares = self
            .shares
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(w) = shares.get(&share.name) {
            return Ok(w.tx.subscribe());
        }
        let (raw_tx, raw_rx) = mpsc::unbounded_channel::<Raw>();
        // Never follow links: a link to `/` inside a share would otherwise
        // make the watcher walk (and watch) the whole disk. Links that stay
        // inside the share point at folders that are watched anyway.
        let config = notify::Config::default().with_follow_symlinks(false);
        let root = share.root.clone();
        let handler = move |res: notify::Result<notify::Event>| {
            let raw = match res {
                Ok(ev) if matches!(ev.kind, EventKind::Access(_)) => return,
                // Windows (and FSEvents at times) also reports a folder as
                // modified when a file in it changes. A changed folder
                // recalls every lease below it, so writing one file would
                // drop its siblings' cache. The change inside arrives as its
                // own event, which recalls the folder's lease too. Renames
                // (`ModifyKind::Name`), creates and removes are kept.
                Ok(ev) if folder_modified(&ev) => return,
                Ok(ev) if ev.need_rescan() => Raw::Overflow,
                Ok(mut ev) => {
                    // Not shown, so not reported (ADR 0079).
                    ev.paths.retain(|p| !root.is_system(p));
                    Raw::Paths(ev.paths)
                }
                Err(_) => Raw::Overflow,
            };
            let _ = raw_tx.send(raw);
        };
        let mut watcher = notify::RecommendedWatcher::new(handler, config)?;
        watcher.watch(share.root.path(), RecursiveMode::Recursive)?;
        let (tx, rx) = broadcast::channel(64);
        tokio::spawn(batch_loop(
            share.name.clone(),
            share.root.path().to_owned(),
            raw_rx,
            tx.clone(),
        ));
        shares.insert(
            share.name.clone(),
            ShareWatch {
                root: share.root.path().to_owned(),
                _watcher: watcher,
                tx,
            },
        );
        Ok(rx)
    }
}

enum Raw {
    Paths(Vec<PathBuf>),
    Overflow,
}

async fn batch_loop(
    share: String,
    root: PathBuf,
    mut raw: mpsc::UnboundedReceiver<Raw>,
    tx: broadcast::Sender<Arc<Changed>>,
) {
    while let Some(first) = raw.recv().await {
        let mut batch = Batch::default();
        batch.add(&root, first);
        let deadline = tokio::time::sleep(BATCH);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                () = &mut deadline => break,
                next = raw.recv() => match next {
                    Some(r) => batch.add(&root, r),
                    None => break,
                },
            }
        }
        if batch.overflow || !batch.paths.is_empty() {
            let msg = Changed {
                share: share.clone(),
                paths: if batch.overflow {
                    Vec::new()
                } else {
                    batch.paths.into_iter().collect()
                },
                overflow: batch.overflow,
            };
            // No subscribers left is fine; the watcher stays for the next one.
            let _ = tx.send(Arc::new(msg));
        }
    }
}

#[derive(Default)]
struct Batch {
    paths: BTreeSet<Vec<String>>,
    overflow: bool,
}

impl Batch {
    fn add(&mut self, root: &Path, raw: Raw) {
        if self.overflow {
            return;
        }
        match raw {
            Raw::Overflow => self.overflow = true,
            Raw::Paths(paths) => {
                for p in paths {
                    match relative(root, &p) {
                        Some(rel) => {
                            self.paths.insert(rel);
                        }
                        None if p.starts_with(root) => self.overflow = true,
                        None => {}
                    }
                    if self.paths.len() > MAX_PATHS {
                        self.overflow = true;
                    }
                }
            }
        }
        if self.overflow {
            self.paths.clear();
        }
    }
}

/// Whether `ev` only says that existing folders were modified (contents or
/// metadata, not renamed).
fn folder_modified(ev: &notify::Event) -> bool {
    matches!(ev.kind, EventKind::Modify(k) if !matches!(k, notify::event::ModifyKind::Name(_)))
        && !ev.paths.is_empty()
        && ev
            .paths
            .iter()
            .all(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()))
}

/// `p` as components below `root`, if it is inside and every name is UTF-8.
fn relative(root: &Path, p: &Path) -> Option<Vec<String>> {
    let rest = p.strip_prefix(root).ok()?;
    rest.components()
        .map(|c| match c {
            std::path::Component::Normal(n) => n.to_str().map(str::to_owned),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::path::ShareRoot;

    #[test]
    fn batch_maps_paths_and_overflows() {
        let root = Path::new("/r");
        let mut b = Batch::default();
        b.add(
            root,
            Raw::Paths(vec!["/r/a/b".into(), "/elsewhere/x".into(), "/r".into()]),
        );
        assert_eq!(
            b.paths.iter().cloned().collect::<Vec<_>>(),
            vec![vec![], vec!["a".to_owned(), "b".to_owned()]]
        );
        assert!(!b.overflow);
        let many = (0..=MAX_PATHS)
            .map(|i| PathBuf::from(format!("/r/{i}")))
            .collect();
        b.add(root, Raw::Paths(many));
        assert!(b.overflow);
        assert!(b.paths.is_empty());
    }

    async fn next_matching(
        rx: &mut broadcast::Receiver<Arc<Changed>>,
        want: impl Fn(&[String]) -> bool,
    ) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let msg = tokio::time::timeout_at(deadline, rx.recv())
                .await
                .expect("no matching change event")
                .unwrap();
            assert_eq!(msg.share, "S");
            if msg.overflow || msg.paths.iter().any(|p| want(p)) {
                return;
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn does_not_follow_links_out_of_the_share() {
        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("/", dir.path().join("root")).unwrap();
        let share = Share {
            name: "S".into(),
            root: ShareRoot::new(dir.path()).unwrap(),
        };
        let hub = WatchHub::default();
        let start = std::time::Instant::now();
        let _rx = hub.subscribe(&share).unwrap();
        // Following the link would walk the whole disk: minutes. Watching
        // takes 0.4 s alone on macOS 27, and up to 6 s while every test
        // program runs side by side, so the limit leaves room for that.
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "{:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn reports_new_and_modified_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("old.txt"), b"x").unwrap();
        let share = Share {
            name: "S".into(),
            root: ShareRoot::new(dir.path()).unwrap(),
        };
        let hub = WatchHub::default();
        let mut rx = hub.subscribe(&share).unwrap();
        let mut rx2 = hub.subscribe(&share).unwrap();

        std::fs::write(share.root.path().join("old.txt"), b"changed").unwrap();
        next_matching(&mut rx, |p| p == ["old.txt"]).await;

        // A file created right after its new folder may be reported as the
        // folder only (the watch on the folder is added a moment later); the
        // client then lists the folder.
        std::fs::create_dir(share.root.path().join("d")).unwrap();
        std::fs::write(share.root.path().join("d").join("new.txt"), b"x").unwrap();
        next_matching(&mut rx, |p| p.first().is_some_and(|n| n == "d")).await;

        // The second subscriber gets the same messages.
        next_matching(&mut rx2, |p| p == ["old.txt"]).await;
    }
}
