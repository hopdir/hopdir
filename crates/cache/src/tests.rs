#![allow(clippy::unwrap_used)]

use super::*;

fn key(b: u8) -> CacheKey {
    CacheKey::from_bytes([b; 32])
}

fn bytes(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn file(c: &Cache, name: &str, version: u64, size: u64) -> FileRef {
    c.file(b"device", "S", &[name.to_owned()], 7, version, size)
}

#[test]
fn round_trip_versions_and_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let c = Cache::open(dir.path(), &key(1), 1 << 30).unwrap();
    let f = file(&c, "a", 1, CHUNK + 10);
    assert_eq!(f.chunks(), 2);
    assert!(c.get(&f, 0).unwrap().is_none());
    let (c0, c1) = (bytes(CHUNK as usize, 1), bytes(10, 2));
    c.put(&f, 0, &c0).unwrap();
    c.put(&f, 1, &c1).unwrap();
    assert_eq!(c.get(&f, 0).unwrap().unwrap(), c0);
    assert_eq!(c.get(&f, 1).unwrap().unwrap(), c1);
    // Wrong length for the chunk.
    assert!(c.put(&f, 1, &c0).is_err());

    // Another version is another file; the old one is still there for delta.
    let g = file(&c, "a", 2, CHUNK + 10);
    assert_ne!(f.file_key, g.file_key);
    assert_eq!(f.path_key, g.path_key);
    assert!(c.get(&g, 0).unwrap().is_none());
    c.put(&g, 0, &c0).unwrap();
    assert_eq!(c.other_versions(&g).unwrap(), vec![f]);
    // A third version drops the first.
    let h = file(&c, "a", 3, 5);
    c.put(&h, 0, &bytes(5, 3)).unwrap();
    assert!(c.get(&f, 0).unwrap().is_none());
    assert_eq!(c.other_versions(&h).unwrap(), vec![g]);

    // Names on disk reveal nothing, and contents are encrypted.
    let mut found = 0;
    for sub in std::fs::read_dir(dir.path().join("chunks")).unwrap() {
        for f in std::fs::read_dir(sub.unwrap().path()).unwrap() {
            let f = f.unwrap();
            let name = f.file_name().into_string().unwrap();
            assert_eq!(name.len(), 64);
            let raw = std::fs::read(f.path()).unwrap();
            assert!(!raw.windows(64).any(|w| w == &c0[..64]));
            found += 1;
        }
    }
    assert_eq!(found, 2);

    // A damaged chunk is never served.
    let id = c.chunk_id(&g, 0);
    let p = c.path_of(&id);
    let mut raw = std::fs::read(&p).unwrap();
    raw[100] ^= 1;
    std::fs::write(&p, raw).unwrap();
    assert!(c.get(&g, 0).unwrap().is_none());
    assert!(!p.exists());

    c.forget(&h).unwrap();
    assert!(c.get(&h, 0).unwrap().is_none());
    assert_eq!(c.usage().chunks, 0);
    assert_eq!(c.usage().bytes, 0);
}

#[test]
fn never_exceeds_the_limit_and_evicts_least_recently_used() {
    let dir = tempfile::tempdir().unwrap();
    let per = CHUNK + (HEAD + 16) as u64; // bytes on disk per chunk
    let c = Cache::open(dir.path(), &key(1), 5 * per).unwrap();
    let files: Vec<_> = (0..12)
        .map(|i| file(&c, &format!("f{i}"), 1, CHUNK))
        .collect();
    let data = bytes(CHUNK as usize, 9);
    for (i, f) in files.iter().enumerate() {
        c.put(f, 0, &data).unwrap();
        // Keep f0 in use.
        assert!(c.get(&files[0], 0).unwrap().is_some(), "after {i}");
        let u = c.usage();
        assert!(u.bytes <= u.limit, "{u:?}");
        let on_disk: u64 = walk(dir.path());
        assert!(on_disk <= u.limit, "{on_disk} on disk");
    }
    assert_eq!(c.usage().chunks, 5);
    // The most recently used survive; the oldest went.
    assert!(c.get(&files[11], 0).unwrap().is_some());
    assert!(c.get(&files[1], 0).unwrap().is_none());

    // Shrinking the limit evicts at once; a chunk bigger than the limit is
    // not stored.
    c.set_limit(2 * per).unwrap();
    assert!(c.usage().bytes <= 2 * per);
    c.set_limit(100).unwrap();
    c.put(&files[3], 0, &data).unwrap();
    assert_eq!(c.usage().chunks, 0);
}

fn walk(dir: &std::path::Path) -> u64 {
    let mut n = 0;
    for sub in std::fs::read_dir(dir.join("chunks")).unwrap() {
        for f in std::fs::read_dir(sub.unwrap().path()).unwrap() {
            n += f.unwrap().metadata().unwrap().len();
        }
    }
    n
}

#[test]
fn reopening_keeps_data_and_another_key_starts_empty() {
    let dir = tempfile::tempdir().unwrap();
    let data = bytes(1000, 4);
    {
        let c = Cache::open(dir.path(), &key(1), 1 << 30).unwrap();
        let f = file(&c, "a", 1, 1000);
        c.put(&f, 0, &data).unwrap();
        // A stray file from a crash.
        std::fs::create_dir_all(dir.path().join("chunks/00")).unwrap();
        std::fs::write(dir.path().join("chunks/00/stray"), b"x").unwrap();
    }
    {
        let c = Cache::open(dir.path(), &key(1), 1 << 30).unwrap();
        let f = file(&c, "a", 1, 1000);
        assert_eq!(c.get(&f, 0).unwrap().unwrap(), data);
        assert_eq!(c.usage().chunks, 1);
        assert!(!dir.path().join("chunks/00/stray").exists());
    }
    let c = Cache::open(dir.path(), &key(2), 1 << 30).unwrap();
    let f = file(&c, "a", 1, 1000);
    assert!(c.get(&f, 0).unwrap().is_none());
    assert_eq!(c.usage().bytes, 0);
    drop(c);
    Cache::wipe(dir.path()).unwrap();
    assert!(!dir.path().exists());
}

#[test]
fn file_key_fallback_is_private_and_stable() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("cache.key");
    let a = key::CacheKey::load_or_create_file_only(&p).unwrap();
    let b = key::CacheKey::load_or_create_file_only(&p).unwrap();
    assert_eq!(a.derive("x"), b.derive("x"));
    assert_eq!(a.source(), KeySource::File);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(!format!("{a:?}").contains(&format!("{:?}", a.derive("x"))));
}
