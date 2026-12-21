//! Content-defined chunk hashes for delta transfer (README §8.4, ADR 0026):
//! FastCDC 2020 boundaries and a BLAKE3 hash per chunk. Hashing a file
//! reads it whole, so recent answers are kept.

use std::{
    collections::VecDeque,
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use hopdir_proto::fs::{CDC_AVG, CDC_MAX, CDC_MIN};

/// `(length, hash)` per chunk, in file order.
pub type Chunks = Vec<(u32, [u8; 32])>;

/// Chunks `data` the way the owner does. Clients use it on bytes they hold.
pub fn chunk_bytes(data: &[u8]) -> Chunks {
    fastcdc::v2020::FastCDC::new(data, CDC_MIN as usize, CDC_AVG as usize, CDC_MAX as usize)
        .map(|c| {
            let bytes = &data[c.offset..c.offset + c.length];
            (c.length as u32, *blake3::hash(bytes).as_bytes())
        })
        .collect()
}

/// Chunks a file by reading it from the start.
pub fn chunk_file(path: &Path) -> io::Result<Chunks> {
    let file = std::fs::File::open(path)?;
    let reader = io::BufReader::with_capacity(1 << 20, file);
    let mut out = Vec::new();
    for c in
        fastcdc::v2020::StreamCDC::new(reader, CDC_MIN as usize, CDC_AVG as usize, CDC_MAX as usize)
    {
        let c = c.map_err(|e| match e {
            fastcdc::v2020::Error::IoError(e) => e,
            other => io::Error::other(other.to_string()),
        })?;
        out.push((c.length as u32, *blake3::hash(&c.data).as_bytes()));
    }
    Ok(out)
}

/// Remembers the chunk lists of the last few files hashed.
#[derive(Debug, Default)]
pub struct ChunkCache {
    recent: Mutex<VecDeque<(PathBuf, u64, Arc<Chunks>)>>,
}

/// How many lists are kept.
const KEEP: usize = 16;

impl ChunkCache {
    /// The list for `path` at `version`, if hashed recently.
    pub fn get(&self, path: &Path, version: u64) -> Option<Arc<Chunks>> {
        let recent = self
            .recent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        recent
            .iter()
            .find(|(p, v, _)| p == path && *v == version)
            .map(|(_, _, c)| Arc::clone(c))
    }

    /// Remembers a list.
    pub fn put(&self, path: PathBuf, version: u64, chunks: Arc<Chunks>) {
        let mut recent = self
            .recent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        recent.retain(|(p, _, _)| *p != path);
        recent.push_front((path, version, chunks));
        recent.truncate(KEEP);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn data(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    #[test]
    fn file_and_bytes_agree_and_an_insert_changes_few_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let a = data(8 << 20, 1);
        std::fs::write(dir.path().join("a"), &a).unwrap();
        let from_file = chunk_file(&dir.path().join("a")).unwrap();
        assert_eq!(from_file, chunk_bytes(&a));
        let total: u64 = from_file.iter().map(|c| u64::from(c.0)).sum();
        assert_eq!(total, a.len() as u64);

        // 100 bytes inserted in the middle: only the chunks around it change.
        let mut b = a.clone();
        b.splice(4 << 20..4 << 20, data(100, 2));
        let cb = chunk_bytes(&b);
        let old: std::collections::HashSet<_> = from_file.iter().map(|c| c.1).collect();
        let new = cb.iter().filter(|c| !old.contains(&c.1)).count();
        assert!(new <= 3, "{new} new chunks of {}", cb.len());
    }
}
