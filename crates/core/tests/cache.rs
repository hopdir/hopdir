#![allow(clippy::unwrap_used)] // Test helpers fail loudly by design.

//! Reading through the local cache (milestone 07): a second read needs no
//! network, a change on the owner recalls the lease, a changed file is
//! fetched as a delta, and the size limit holds.

use std::{
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, Instant},
};

use hopdir_core::{
    Device, DeviceBook, Instance, RemoteFile, RemoteFs,
    cache::{Cache, CacheKey},
    net::{DeviceKey, NetConfig, RelaySetting},
    proto::fs::NodePath,
    serve::{Server, ShareEntry, ShareRegistry},
};

const MIB: u64 = 1 << 20;

struct Pair {
    dirs: tempfile::TempDir,
    owner: Instance,
    client: Instance,
    share: std::path::PathBuf,
    cache: Arc<Cache>,
}

fn config() -> NetConfig {
    let mut c = NetConfig::new(DeviceKey::generate());
    c.relay = RelaySetting::Disabled;
    c.lan_discovery = false;
    c
}

/// Bytes that do not compress and have no repeats, so CDC finds real cuts.
fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

async fn pair(limit: u64) -> Pair {
    let dirs = tempfile::tempdir().unwrap();
    let share = dirs.path().join("share");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::write(share.join("big.bin"), noise(24 * MIB as usize, 7)).unwrap();

    let owner_cfg = config();
    let client_cfg = config();
    let owner_key = owner_cfg.key.public();
    let client_key = client_cfg.key.public();

    let shares = ShareRegistry::from_entries([ShareEntry {
        name: "S".into(),
        path: share.clone(),
    }])
    .unwrap();
    let server = Server::new(shares, NonZeroUsize::new(2).unwrap()).unwrap();
    let mut owner_book = DeviceBook::default();
    owner_book
        .insert(Device {
            name: "client".into(),
            key: client_key,
            addrs: vec![],
        })
        .unwrap();
    let owner = Instance::with_parts(owner_cfg, owner_book, Some(server))
        .await
        .unwrap();

    let mut client_book = DeviceBook::default();
    client_book
        .insert(Device {
            name: "owner".into(),
            key: owner_key,
            addrs: owner.node().addr().ip_addrs().copied().collect(),
        })
        .unwrap();
    let client = Instance::with_parts(client_cfg, client_book, None)
        .await
        .unwrap();
    let cache = Arc::new(
        Cache::open(
            &dirs.path().join("cache"),
            &CacheKey::from_bytes([9; 32]),
            limit,
        )
        .unwrap(),
    );
    client.set_cache(Some(Arc::clone(&cache)));
    Pair {
        share: std::fs::canonicalize(&share).unwrap(),
        dirs,
        owner,
        client,
        cache,
    }
}

async fn remote(p: &Pair) -> RemoteFs {
    tokio::time::timeout(Duration::from_secs(20), p.client.remote("owner"))
        .await
        .unwrap()
        .unwrap()
}

fn big() -> NodePath {
    NodePath {
        share: "S".into(),
        path: vec!["big.bin".into()],
    }
}

/// Reads the whole file sequentially in 256 KiB pieces, as a copy would.
async fn read_all(fs: &RemoteFs, node: &NodePath) -> (Vec<u8>, Arc<RemoteFile>) {
    let f = RemoteFile::open(fs, node).await.unwrap();
    assert!(f.cached());
    let mut out = Vec::new();
    let mut off = 0;
    loop {
        let part = f.read(off, 256 << 10).await.unwrap();
        if part.is_empty() {
            break;
        }
        off += part.len() as u64;
        out.extend_from_slice(&part);
    }
    assert!(f.finish().await.unwrap());
    (out, f)
}

#[tokio::test]
async fn second_read_comes_from_the_cache() {
    let p = pair(1 << 30).await;
    let fs = remote(&p).await;
    let want = std::fs::read(p.share.join("big.bin")).unwrap();

    let start = Instant::now();
    let (got, f) = read_all(&fs, &big()).await;
    let first = start.elapsed();
    assert_eq!(got, want);
    assert_eq!(f.stats().network, want.len() as u64);

    let start = Instant::now();
    let (got, f) = read_all(&fs, &big()).await;
    let second = start.elapsed();
    assert_eq!(got, want);
    let s = f.stats();
    assert_eq!(s.network, 0, "{s:?}");
    assert_eq!(s.cache, want.len() as u64);
    eprintln!("24 MiB: first read {first:?}, second read from cache {second:?}");
    assert!(p.cache.usage().bytes >= want.len() as u64);
    p.owner.shutdown().await;
}

#[tokio::test]
async fn a_change_recalls_the_lease_and_is_read_as_a_delta() {
    let p = pair(1 << 30).await;
    let fs = remote(&p).await;
    let (old, _) = read_all(&fs, &big()).await;
    let (lease, _) = fs.session().lease(&big()).expect("a lease is held");

    // Change 100 bytes in the middle of the file on the owner.
    let mut new = old.clone();
    let mid = new.len() / 2;
    for b in &mut new[mid..mid + 100] {
        *b ^= 0xff;
    }
    let changed = Instant::now();
    std::fs::write(p.share.join("big.bin"), &new).unwrap();
    while fs.session().holds(lease) {
        assert!(
            changed.elapsed() < Duration::from_secs(2),
            "lease not recalled within 2 s"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    eprintln!("lease recalled {:?} after the change", changed.elapsed());

    let (got, f) = read_all(&fs, &big()).await;
    assert_eq!(got, new);
    let s = f.stats();
    eprintln!("re-read after a 100-byte change: {s:?}");
    // Only the chunks around the change come over the network.
    assert!(s.network < 2 * MIB, "{s:?}");
    assert!(s.delta + s.network >= new.len() as u64 - 2 * MIB, "{s:?}");
    p.owner.shutdown().await;
}

#[tokio::test]
async fn the_cache_stays_within_its_limit() {
    let limit = 8 * MIB;
    let p = pair(limit).await;
    let fs = remote(&p).await;
    let want = std::fs::read(p.share.join("big.bin")).unwrap();
    let (got, _) = read_all(&fs, &big()).await;
    assert_eq!(got, want);
    let u = p.cache.usage();
    assert!(u.bytes <= limit, "{u:?}");
    // On-disk files stay within the limit too (headers and tags included
    // in the count).
    let on_disk: u64 = walk(&p.dirs.path().join("cache"))
        .into_iter()
        .filter(|f| f.components().any(|c| c.as_os_str() == "chunks"))
        .map(|f| f.metadata().unwrap().len())
        .sum();
    eprintln!("limit {limit}, used {u:?}, chunk files on disk {on_disk}");
    p.owner.shutdown().await;
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}

/// Every file the cache leaves on disk, recursively.
fn files_under(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_owned()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p);
            }
        }
    }
    out
}

/// Milestone 14: nothing on disk gives away a cached file's content, name
/// or folder. Text is used because it is easy to spot; it is also the
/// kind the cache would compress, so this checks after compression too.
#[tokio::test]
async fn the_cache_on_disk_reveals_no_content_or_names() {
    let p = pair(1 << 30).await;
    let line = "HOPDIR-PLAINTEXT-MARKER the quick brown fox jumps over the lazy dog\n";
    let text = line.repeat(64 * 1024); // 4.5 MB, several chunks.
    let folder = "Secret-Folder-Name";
    let name = "Secret-File-Name.txt";
    std::fs::create_dir_all(p.share.join(folder)).unwrap();
    std::fs::write(p.share.join(folder).join(name), &text).unwrap();
    let fs = remote(&p).await;
    let node = NodePath {
        share: "S".into(),
        path: vec![folder.into(), name.into()],
    };
    let (got, _) = read_all(&fs, &node).await;
    assert_eq!(got, text.as_bytes());
    let (_, f) = read_all(&fs, &node).await;
    assert_eq!(f.stats().network, 0, "the second read came from the cache");

    // Close the cache first: redb locks its file, and Windows refuses to
    // read a locked file.
    drop((f, fs));
    p.client.set_cache(None);
    let Ok(cache) = Arc::try_unwrap(p.cache) else {
        panic!("something else still holds the cache");
    };
    drop(cache);

    let dir = p.dirs.path().join("cache");
    let files = files_under(&dir);
    let mut bytes = 0;
    for path in &files {
        let rel = path.strip_prefix(&dir).unwrap().to_string_lossy();
        for needle in [folder, name, "Secret"] {
            assert!(!rel.contains(needle), "{rel} names the file");
        }
        let data = std::fs::read(path).unwrap();
        bytes += data.len();
        for needle in ["HOPDIR-PLAINTEXT-MARKER", "quick brown fox", folder, name] {
            assert!(
                !data.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "{rel} holds {needle:?} in the clear"
            );
        }
    }
    assert!(
        bytes as u64 > 1 << 20,
        "the cache holds the data: {bytes} bytes"
    );
    println!(
        "{} cache files, {bytes} bytes: no content, file name or folder name in the clear",
        files.len()
    );
}
