//! Second read of a large file through the local cache, against reading
//! the same bytes from local disk (milestone 07).
//!
//! ```text
//! cargo run --release -p hopdir-core --example cache_bench -- [MiB] [rounds]
//! ```
//!
//! Defaults: a 1024 MiB file, 3 rounds. The first read fills the cache over
//! loopback; later reads must need no network. "Local" reads the file the
//! owner shares, and the cache's chunk files sit on the same disk, so both
//! sides of the comparison see the same storage and page cache.
//!
//! With `HOPDIR_BENCH_COLD=1` or `=3` (Linux, as root) the page cache is
//! dropped before every timed read, so both sides read from the disk
//! itself (see `level`).
//! `cp` is compared with a local copy that also ends with an fsync, as
//! `hopdir cp` does for resumable copies.

#![allow(clippy::unwrap_used, clippy::print_stdout)]

use std::{io::Read, num::NonZeroUsize, sync::Arc, time::Instant};

use hopdir_core::{
    CopyOptions, Device, DeviceBook, Instance, RemoteFile,
    cache::{Cache, CacheKey},
    net::{DeviceKey, NetConfig, RelaySetting},
    proto::fs::NodePath,
    serve::{Server, ShareEntry, ShareRegistry},
};

const MIB: u64 = 1 << 20;

fn config() -> NetConfig {
    let mut c = NetConfig::new(DeviceKey::generate());
    c.relay = RelaySetting::Disabled;
    c.lan_discovery = false;
    c
}

/// `HOPDIR_BENCH_COLD=1` drops file data only (inodes and folders stay
/// cached, as after a file was pushed out of memory); `=3` drops those too.
fn level() -> String {
    std::env::var("HOPDIR_BENCH_COLD").unwrap_or_default()
}

/// Empties the page cache when asked to, so reads come from the disk.
fn cold() {
    if !level().is_empty() {
        let ok = std::process::Command::new("sh")
            .args([
                "-c",
                &format!("sync && echo {} > /proc/sys/vm/drop_caches", level()),
            ])
            .status()
            .unwrap()
            .success();
        assert!(ok, "could not drop the page cache (needs Linux and root)");
    }
}

fn mbps(bytes: u64, secs: f64) -> f64 {
    bytes as f64 / secs / 1e6
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let mib: u64 = args.next().map_or(1024, |s| s.parse().unwrap());
    let rounds: usize = args.next().map_or(3, |s| s.parse().unwrap());
    let size = mib * MIB;

    let dir =
        tempfile::tempdir_in(std::env::var_os("HOPDIR_BENCH_DIR").unwrap_or_else(|| ".".into()))
            .unwrap();
    let share = dir.path().join("share");
    std::fs::create_dir_all(&share).unwrap();
    // Incompressible, so compression cannot flatter the numbers.
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut f = std::fs::File::create(share.join("big.bin")).unwrap();
    let mut block = vec![0u8; MIB as usize];
    for _ in 0..mib {
        for w in block.chunks_exact_mut(8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            w.copy_from_slice(&x.to_le_bytes());
        }
        std::io::Write::write_all(&mut f, &block).unwrap();
    }
    drop(f);

    let (owner_cfg, client_cfg) = (config(), config());
    let (owner_key, client_key) = (owner_cfg.key.public(), client_cfg.key.public());
    let shares = ShareRegistry::from_entries([ShareEntry {
        name: "S".into(),
        path: share.clone(),
    }])
    .unwrap();
    let server = Server::new(shares, NonZeroUsize::new(2).unwrap()).unwrap();
    let mut book = DeviceBook::default();
    book.insert(Device {
        name: "client".into(),
        key: client_key,
        addrs: vec![],
    })
    .unwrap();
    let owner = Instance::with_parts(owner_cfg, book, Some(server))
        .await
        .unwrap();
    let mut book = DeviceBook::default();
    book.insert(Device {
        name: "owner".into(),
        key: owner_key,
        addrs: owner.node().addr().ip_addrs().copied().collect(),
    })
    .unwrap();
    let client = Instance::with_parts(client_cfg, book, None).await.unwrap();
    let cache = Arc::new(
        Cache::open(
            &dir.path().join("cache"),
            &CacheKey::from_bytes([7; 32]),
            4 * size,
        )
        .unwrap(),
    );
    client.set_cache(Some(Arc::clone(&cache)));
    let fs = client.remote("owner").await.unwrap();
    let big = NodePath {
        share: "S".into(),
        path: vec!["big.bin".into()],
    };

    // Reads the whole file through hopdir with 1 MiB reads, one at a time,
    // as a program reading a file would.
    let read = |label: &'static str| {
        let fs = fs.clone();
        let big = big.clone();
        async move {
            cold();
            let t = Instant::now();
            let f = RemoteFile::open(&fs, &big).await.unwrap();
            let mut off = 0;
            while off < size {
                let n = f.read(off, MIB as u32).await.unwrap().len() as u64;
                assert!(n > 0);
                off += n;
            }
            assert!(f.finish().await.unwrap());
            let s = t.elapsed().as_secs_f64();
            let st = f.stats();
            println!(
                "{label}: {:.0} MB/s ({:.2} s; cache {} MiB, network {} MiB)",
                mbps(size, s),
                s,
                st.cache / MIB,
                st.network / MIB
            );
            (mbps(size, s), st)
        }
    };
    read("first read (fills the cache)").await;

    let local_read = || {
        cold();
        let t = Instant::now();
        let mut f = std::fs::File::open(share.join("big.bin")).unwrap();
        let mut buf = vec![0u8; MIB as usize];
        let mut total = 0u64;
        loop {
            let n = f.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            total += n as u64;
        }
        assert_eq!(total, size);
        mbps(size, t.elapsed().as_secs_f64())
    };

    let out = dir.path().join("out.bin");
    for round in 0..rounds {
        let local = local_read();
        println!("round {round}: local read: {local:.0} MB/s");
        let (cached, st) = read("  hopdir second read").await;
        assert_eq!(st.network, 0, "a cached read used the network");
        println!("  = {:.0}% of local", 100.0 * cached / local);

        cold();
        let t = Instant::now();
        std::fs::copy(share.join("big.bin"), &out).unwrap();
        std::fs::File::open(&out).unwrap().sync_all().unwrap();
        let local_cp = mbps(size, t.elapsed().as_secs_f64());
        std::fs::remove_file(&out).unwrap();
        cold();
        let r = hopdir_core::copy_file(&fs, &big, &out, CopyOptions::default(), |_| {})
            .await
            .unwrap();
        let hop_cp = r.rate() / 1e6;
        std::fs::remove_file(&out).unwrap();
        println!(
            "  local cp {local_cp:.0} MB/s, hopdir cp from cache {hop_cp:.0} MB/s = {:.0}%",
            100.0 * hop_cp / local_cp
        );
    }
    // The cache layer alone: whole chunks, N at a time, no copying out.
    for n in [1usize, 4, 16, 64] {
        cold();
        let t = Instant::now();
        let f = RemoteFile::open(&fs, &big).await.unwrap();
        let chunks = size.div_ceil(MIB);
        let mut set = tokio::task::JoinSet::new();
        let mut next = 0;
        while next < chunks || !set.is_empty() {
            while set.len() < n && next < chunks {
                let f = Arc::clone(&f);
                let i = next;
                set.spawn(async move { f.chunk(i).await.unwrap().len() });
                next += 1;
            }
            set.join_next().await.unwrap().unwrap();
        }
        println!(
            "chunks only, {n:>2} at a time: {:.0} MB/s",
            mbps(size, t.elapsed().as_secs_f64())
        );
    }
    println!("cache usage: {:?}", cache.usage());
    owner.shutdown().await;
}
