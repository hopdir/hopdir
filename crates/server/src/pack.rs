//! Selective zstd for `READ_PACKED` (README §8.5, ADR 0026): data that is
//! already compressed (by extension, or because a sample does not shrink)
//! goes raw.

use std::path::Path;

use bytes::{BufMut as _, Bytes, BytesMut};
use hopdir_proto::fs::{PACK_RAW, PACK_ZSTD};

/// zstd level: the fastest, so the owner's CPU never limits a fast link.
const LEVEL: i32 = 1;

/// A block is sent compressed only if it shrinks to this fraction or less.
const WORTH: f64 = 0.9;

/// Extensions of formats that are already compressed.
const COMPRESSED: &[&str] = &[
    "7z", "aac", "apk", "avi", "avif", "br", "bz2", "cab", "deb", "dmg", "docx", "epub", "flac",
    "gif", "gz", "heic", "heif", "iso", "jar", "jpeg", "jpg", "jxl", "lz", "lz4", "lzma", "m4a",
    "m4v", "mkv", "mov", "mp3", "mp4", "msi", "odp", "ods", "odt", "ogg", "opus", "png", "pptx",
    "rar", "rpm", "tgz", "txz", "webm", "webp", "whl", "wmv", "xlsx", "xz", "zip", "zst",
];

/// Whether a file name says its content is already compressed.
pub fn precompressed(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| COMPRESSED.iter().any(|c| e.eq_ignore_ascii_case(c)))
}

/// Per-request state: stops trying after two blocks that did not shrink.
#[derive(Debug)]
pub struct Packer {
    misses: u8,
}

impl Packer {
    /// For a file at `path`.
    pub fn new(path: &Path) -> Self {
        Self {
            misses: if precompressed(path) { 2 } else { 0 },
        }
    }

    /// Encodes one block: `[encoding][len u32 BE][bytes]`. CPU work: call
    /// from a blocking context.
    pub fn pack(&mut self, data: &[u8]) -> Bytes {
        if self.misses < 2
            && let Ok(z) = zstd::bulk::compress(data, LEVEL)
        {
            if (z.len() as f64) <= data.len() as f64 * WORTH {
                self.misses = 0;
                return frame(PACK_ZSTD, &z);
            }
            self.misses += 1;
        }
        frame(PACK_RAW, data)
    }
}

fn frame(encoding: u8, data: &[u8]) -> Bytes {
    let mut b = BytesMut::with_capacity(5 + data.len());
    b.put_u8(encoding);
    b.put_u32(data.len() as u32);
    b.put_slice(data);
    b.freeze()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn compresses_text_not_noise_nor_photos() {
        let text = "hello hopdir ".repeat(80_000).into_bytes();
        let mut p = Packer::new(Path::new("a.txt"));
        let b = p.pack(&text);
        assert_eq!(b[0], PACK_ZSTD);
        assert!(b.len() < text.len() / 10);

        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let noise: Vec<u8> = (0..1 << 20)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect();
        let mut p = Packer::new(Path::new("b.bin"));
        assert_eq!(p.pack(&noise)[0], PACK_RAW);
        assert_eq!(p.pack(&noise)[0], PACK_RAW);
        // Gave up: even text is now sent raw for this request.
        assert_eq!(p.pack(&text)[0], PACK_RAW);

        let mut p = Packer::new(Path::new("IMG_1.JPG"));
        assert_eq!(p.pack(&text)[0], PACK_RAW);
    }
}
