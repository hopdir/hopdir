//! Sequential reads through the FUSE mount vs the milestone 04 copy path,
//! between two devices on this machine (milestone 09). Linux only; needs
//! the right to mount.
//!
//! ```text
//! cargo run --release -p hopdir-core --example mount_bench -- [MiB] [rounds]
//! ```
//!
//! Defaults: a 1024 MiB file, 3 rounds. Each round mounts afresh, so no
//! read is served by the kernel's page cache. Measured:
//!
//! - `copy_file`: what `hopdir cp` does (32 × 1 MiB reads in flight), the
//!   milestone 04 reference;
//! - `cp` through the mount: 1 MiB reads, written to a file;
//! - `read` through the mount: 1 MiB reads, discarded.
//!
//! - seeks: 50 reads of 256 KiB at random offsets (what a video player
//!   does when the user jumps), median and worst time to data.
//!
//! `HOPDIR_BENCH_CACHE=1` reads through the encrypted cache (first read:
//! fetched, stored and read ahead), as the daemon does by default.

#![allow(clippy::unwrap_used, clippy::print_stdout)]

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() {
    linux::run().await;
}

#[cfg(target_os = "linux")]
mod linux {
    use std::{
        io::{Read as _, Write as _},
        num::NonZeroUsize,
        path::Path,
        sync::Arc,
        time::{Duration, Instant},
    };

    use hopdir_core::{
        CopyOptions, Device, DeviceBook, Instance,
        cache::{Cache, CacheKey},
        net::{DeviceKey, NetConfig, RelaySetting},
        proto::fs::NodePath,
        serve::{Server, ShareEntry, ShareRegistry},
    };

    fn config() -> NetConfig {
        let mut c = NetConfig::new(DeviceKey::generate());
        c.relay = RelaySetting::Disabled;
        c.lan_discovery = false;
        c
    }

    fn rate(bytes: u64, d: Duration) -> f64 {
        bytes as f64 / d.as_secs_f64() / 1e6
    }

    /// Reads `path` in 1 MiB pieces, writing them to `out` if given.
    fn read_through(path: &Path, out: Option<&Path>) -> (u64, Duration) {
        let t = Instant::now();
        let mut f = std::fs::File::open(path).unwrap();
        let mut w = out.map(|o| std::fs::File::create(o).unwrap());
        let mut buf = vec![0u8; 1 << 20];
        let mut n = 0u64;
        loop {
            let got = f.read(&mut buf).unwrap();
            if got == 0 {
                break;
            }
            if let Some(w) = w.as_mut() {
                w.write_all(&buf[..got]).unwrap();
            }
            n += got as u64;
        }
        (n, t.elapsed())
    }

    pub(crate) async fn run() {
        let mut args = std::env::args().skip(1);
        let mib: u64 = args.next().map_or(1024, |s| s.parse().unwrap());
        let rounds: usize = args.next().map_or(3, |s| s.parse().unwrap());
        let cached = std::env::var("HOPDIR_BENCH_CACHE").is_ok_and(|v| v == "1");

        let dir = tempfile::tempdir().unwrap();
        let share = dir.path().join("share");
        std::fs::create_dir_all(&share).unwrap();
        let block: Vec<u8> = (0..1u32 << 20).map(|i| (i % 251) as u8).collect();
        let mut f = std::fs::File::create(share.join("big.bin")).unwrap();
        for _ in 0..mib {
            f.write_all(&block).unwrap();
        }
        drop(f);

        let (owner_cfg, client_cfg) = (config(), config());
        let (owner_key, client_key) = (owner_cfg.key.public(), client_cfg.key.public());
        let shares = ShareRegistry::from_entries([ShareEntry {
            name: "S".into(),
            path: share,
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
        let client = Instance::with_parts(client_cfg, book, None)
            .await
            .unwrap()
            .keep_connected();
        let cache_dir = dir.path().join("cache");
        let fs = loop {
            if let Ok(fs) = client.remote("owner").await
                && client.device_states().iter().all(|d| d.online)
            {
                break fs;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let big = NodePath {
            share: "S".into(),
            path: vec!["big.bin".into()],
        };
        let out = dir.path().join("out.bin");
        let mnt = dir.path().join("mnt");
        let bytes = mib << 20;
        println!(
            "{mib} MiB, {}",
            if cached {
                "through the cache (first read)"
            } else {
                "no cache"
            }
        );

        for round in 0..rounds {
            let r = hopdir_core::copy_file(&fs, &big, &out, CopyOptions::default(), |_| {})
                .await
                .unwrap();
            std::fs::remove_file(&out).unwrap();
            let reference = r.rate() / 1e6;

            let mut results = Vec::new();
            for write in [true, false] {
                // A fresh cache and mount: every byte comes over the network.
                if cached {
                    let _ = std::fs::remove_dir_all(&cache_dir);
                    let cache =
                        Cache::open(&cache_dir, &CacheKey::from_bytes([7; 32]), 4 * bytes).unwrap();
                    client.set_cache(Some(Arc::new(cache)));
                }
                let m = hopdir_core::mount::mount(&client, &mnt).await.unwrap();
                let file = mnt.join("owner/S/big.bin");
                let o = out.clone();
                let (n, took) = tokio::task::spawn_blocking(move || {
                    read_through(&file, write.then_some(o.as_path()))
                })
                .await
                .unwrap();
                assert_eq!(n, bytes);
                m.unmount().await.unwrap();
                client.set_cache(None);
                let _ = std::fs::remove_file(&out);
                results.push(rate(n, took));
            }
            println!(
                "round {round}: copy_file {reference:.0} MB/s; mount cp {:.0} MB/s ({:.0}%); mount read {:.0} MB/s ({:.0}%)",
                results[0],
                results[0] / reference * 100.0,
                results[1],
                results[1] / reference * 100.0,
            );
        }
        // Seeks on a fresh mount: each lands where nothing was read yet.
        if cached {
            let _ = std::fs::remove_dir_all(&cache_dir);
            let cache = Cache::open(&cache_dir, &CacheKey::from_bytes([7; 32]), 4 * bytes).unwrap();
            client.set_cache(Some(Arc::new(cache)));
        }
        let m = hopdir_core::mount::mount(&client, &mnt).await.unwrap();
        let file = mnt.join("owner/S/big.bin");
        let mut times = tokio::task::spawn_blocking(move || {
            use std::io::{Seek as _, SeekFrom};
            let mut f = std::fs::File::open(&file).unwrap();
            let mut buf = vec![0u8; 256 << 10];
            let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
            (0..50)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    let at = x % (bytes - (1 << 20));
                    let t = Instant::now();
                    f.seek(SeekFrom::Start(at)).unwrap();
                    f.read_exact(&mut buf).unwrap();
                    t.elapsed()
                })
                .collect::<Vec<_>>()
        })
        .await
        .unwrap();
        m.unmount().await.unwrap();
        times.sort();
        println!(
            "seeks: 50 × 256 KiB at random offsets: median {:.1?}, worst {:.1?}",
            times[times.len() / 2],
            times[times.len() - 1]
        );
        client.shutdown().await;
        owner.shutdown().await;
    }
}
