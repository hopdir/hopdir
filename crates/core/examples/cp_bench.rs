//! `hopdir cp` and `hopdir ls` speed between two devices on this machine
//! (milestone 04).
//!
//! ```text
//! cargo run --release -p hopdir-core --example cp_bench -- [MiB] [in_flight,…] [chunk KiB,…]
//! ```
//!
//! Defaults: a 1024 MiB file; in flight 1,4,16,32,64; chunks 256,1024,4096
//! KiB. Also times a 10,000-entry listing. Both devices share the CPU, and
//! QUIC encrypts every byte, so this measures the software path, not a
//! network.

#![allow(clippy::unwrap_used, clippy::print_stdout)]

use std::{num::NonZeroUsize, time::Instant};

use hopdir_core::{
    CopyOptions, Device, DeviceBook, Instance,
    net::{Congestion, DeviceKey, NetConfig, RelaySetting},
    proto::fs::NodePath,
    serve::{Server, ShareEntry, ShareRegistry},
};

fn config() -> NetConfig {
    let mut c = NetConfig::new(DeviceKey::generate());
    // HOPDIR_BENCH_CC=cubic|newreno compares congestion controllers.
    c.congestion = match std::env::var("HOPDIR_BENCH_CC").as_deref() {
        Ok("cubic") => Congestion::Cubic,
        Ok("newreno") => Congestion::NewReno,
        _ => Congestion::Bbr,
    };
    c.relay = RelaySetting::Disabled;
    c.lan_discovery = false;
    c
}

fn list(arg: Option<String>, default: &[usize]) -> Vec<usize> {
    arg.map_or_else(
        || default.to_vec(),
        |s| s.split(',').map(|x| x.parse().unwrap()).collect(),
    )
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let mib: usize = args.next().map_or(1024, |s| s.parse().unwrap());
    let in_flight = list(args.next(), &[1, 4, 16, 32, 64]);
    let chunks = list(args.next(), &[256, 1024, 4096]);

    let dir = tempfile::tempdir().unwrap();
    let share = dir.path().join("share");
    std::fs::create_dir_all(share.join("many")).unwrap();
    let block: Vec<u8> = (0..1u32 << 20).map(|i| (i % 251) as u8).collect();
    let mut f = std::fs::File::create(share.join("big.bin")).unwrap();
    for _ in 0..mib {
        std::io::Write::write_all(&mut f, &block).unwrap();
    }
    drop(f);
    for i in 0..10_000 {
        std::fs::write(share.join("many").join(format!("f{i:05}")), b"x").unwrap();
    }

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
    let client = Instance::with_parts(client_cfg, book, None).await.unwrap();
    let fs = client.remote("owner").await.unwrap();

    let many = NodePath {
        share: "S".into(),
        path: vec!["many".into()],
    };
    for round in 0..3 {
        let t = Instant::now();
        let n = fs.readdir(&many).await.unwrap().len();
        println!("listing round {round}: {n} entries in {:?}", t.elapsed());
    }

    let big = NodePath {
        share: "S".into(),
        path: vec!["big.bin".into()],
    };
    let out = dir.path().join("out.bin");
    for &chunk_kib in &chunks {
        for &n in &in_flight {
            let opts = CopyOptions {
                chunk: (chunk_kib as u32) << 10,
                in_flight: n,
                resume: false,
            };
            let r = hopdir_core::copy_file(&fs, &big, &out, opts, |_| {})
                .await
                .unwrap();
            println!(
                "cp {mib} MiB, chunk {chunk_kib:>4} KiB, {n:>2} in flight: {:.2} s = {:.0} MB/s",
                r.elapsed.as_secs_f64(),
                r.rate() / 1e6
            );
            std::fs::remove_file(&out).unwrap();
        }
    }
    client.shutdown().await;
    owner.shutdown().await;
}
