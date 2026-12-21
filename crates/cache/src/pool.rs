//! Reused chunk buffers. A reader keeps dozens of 1 MiB chunks alive at
//! once and frees them on other threads, so fresh allocations would fault
//! in new pages for every chunk (about a third of the time of a cached
//! read in the milestone 07 measurements). Buffers come back here instead.

use std::sync::{Arc, Mutex, Weak};

use bytes::Bytes;

/// Buffers kept for reuse at most (about 16 MiB).
const KEEP: usize = 16;

#[derive(Debug, Default)]
pub(crate) struct Pool {
    free: Mutex<Vec<Vec<u8>>>,
}

impl Pool {
    /// An empty buffer that can hold `cap` bytes.
    pub(crate) fn take(&self, cap: usize) -> Vec<u8> {
        let mut buf = self
            .free
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop()
            .unwrap_or_default();
        buf.clear();
        buf.reserve(cap);
        buf
    }

    /// `buf[range]` as [`Bytes`]; `buf` returns here when the last
    /// reference is dropped.
    pub(crate) fn share(self: &Arc<Self>, buf: Vec<u8>, range: std::ops::Range<usize>) -> Bytes {
        Bytes::from_owner(Pooled {
            buf,
            pool: Arc::downgrade(self),
        })
        .slice(range)
    }
}

struct Pooled {
    buf: Vec<u8>,
    pool: Weak<Pool>,
}

impl AsRef<[u8]> for Pooled {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for Pooled {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.upgrade() {
            let mut free = pool
                .free
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if free.len() < KEEP {
                free.push(std::mem::take(&mut self.buf));
            }
        }
    }
}
