//! The media sessions of one computer: ids, idle end and a size cap on
//! their folder (ADR 0070).

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use rand::RngExt as _;

use super::{Recipe, Session, SessionError, Tools};

/// A session the player has not used for this long ends.
pub const IDLE: Duration = Duration::from_secs(10 * 60);

/// Default size cap of the sessions' folder.
pub const DEFAULT_CAP: u64 = 4 << 30;

/// Most sessions at once; opening another ends the least recently used.
pub const MAX_SESSIONS: usize = 8;

/// The sessions, in a folder of their own (`media-cache` in Hopdir's data
/// folder), emptied at start.
pub struct Sessions {
    dir: PathBuf,
    cap: u64,
    map: Mutex<HashMap<String, Arc<Session>>>,
}

impl Sessions {
    /// Sessions in `dir`, which is emptied (left over from a crash).
    pub fn new(dir: PathBuf, cap: u64) -> Self {
        let _ = std::fs::remove_dir_all(&dir);
        Self {
            dir,
            cap,
            map: Mutex::new(HashMap::new()),
        }
    }

    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<Session>>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Opens a session; its id is 128 random bits in hex, unguessable,
    /// since players fetch HLS without our credentials (ADR 0070).
    pub async fn open(
        &self,
        tools: Tools,
        file: PathBuf,
        recipe: Recipe,
        duration_ms: u64,
    ) -> Result<(String, Arc<Session>), SessionError> {
        let id = new_id();
        let s = Arc::new(Session::new(tools, file, self.dir.join(&id), recipe, duration_ms).await?);
        let ended = {
            let mut map = self.map();
            map.insert(id.clone(), s.clone());
            let mut ended = Vec::new();
            while map.len() > MAX_SESSIONS {
                let Some(oldest) = map
                    .iter()
                    .max_by_key(|(_, s)| s.idle())
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                ended.extend(map.remove(&oldest));
            }
            ended
        };
        for s in ended {
            s.end().await;
        }
        Ok((id, s))
    }

    /// The session with this id.
    pub fn get(&self, id: &str) -> Option<Arc<Session>> {
        self.map().get(id).cloned()
    }

    /// Ends a session.
    pub async fn close(&self, id: &str) {
        let s = self.map().remove(id);
        if let Some(s) = s {
            s.end().await;
        }
    }

    /// Number of open sessions.
    pub fn len(&self) -> usize {
        self.map().len()
    }

    /// True without sessions.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Ends idle sessions, deletes pieces far behind the players, and ends
    /// the least recently used sessions while the folder is over its cap.
    /// Call every half minute or so.
    pub async fn tick(&self) {
        let all: Vec<(String, Arc<Session>)> = self
            .map()
            .iter()
            .map(|(k, s)| (k.clone(), s.clone()))
            .collect();
        for (id, s) in &all {
            if s.idle() > IDLE {
                self.close(id).await;
            } else {
                s.trim().await;
            }
        }
        while dir_size(&self.dir) > self.cap {
            let oldest = self
                .map()
                .iter()
                .max_by_key(|(_, s)| s.idle())
                .map(|(k, _)| k.clone());
            match oldest {
                Some(id) => self.close(&id).await,
                None => break,
            }
        }
    }

    /// Ends every session.
    pub async fn close_all(&self) {
        let all: Vec<Arc<Session>> = self.map().drain().map(|(_, s)| s).collect();
        for s in all {
            s.end().await;
        }
    }
}

fn new_id() -> String {
    let mut b = [0u8; 16];
    rand::rng().fill(&mut b[..]);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Bytes in the files under `dir`.
fn dir_size(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .map(|e| match e.file_type() {
            Ok(t) if t.is_dir() => dir_size(&e.path()),
            Ok(t) if t.is_file() => e.metadata().map_or(0, |m| m.len()),
            _ => 0,
        })
        .sum()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn ids_are_random_and_long() {
        let a = new_id();
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, new_id());
    }

    #[test]
    fn the_folder_is_emptied_at_start() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("media-cache");
        std::fs::create_dir_all(dir.join("old")).unwrap();
        std::fs::write(dir.join("old").join("p0.m4s"), [0u8; 10]).unwrap();
        assert_eq!(dir_size(&dir), 10);
        let s = Sessions::new(dir.clone(), DEFAULT_CAP);
        assert!(!dir.exists());
        assert!(s.is_empty());
    }
}
