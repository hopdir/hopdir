//! `hopdir cp` and `hopdir ls` over the reference WAN (milestone 04), using
//! the user-space [`LinkEmulator`], so it runs on any OS.
//!
//! ```text
//! cargo run --release -p hopdir-testnet --example wan_cp -- [MiB] [in_flight,…] [bbr|cubic|newreno] [loss %]
//! ```
//!
//! Reference WAN (docs/progress/README.md): 50 ms round trip, 100 Mbit/s
//! down / 20 Mbit/s up, 0.5% loss. Two cases:
//! - the client is on that line, so the copy is capped by its 100 Mbit/s
//!   download;
//! - the owner is on it, so the copy is capped by its 20 Mbit/s upload.
//!
//! "Efficiency" is file bytes per second divided by the line rate (the line
//! rate counts packet headers too, so 100% is out of reach; about 95% is the
//! ceiling for QUIC over IPv4).

#![allow(clippy::unwrap_used, clippy::print_stdout)]

use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use hopdir_core::{
    CopyOptions, Device, DeviceBook, Instance,
    net::{Congestion, DeviceKey, NetConfig, RelaySetting},
    proto::fs::NodePath,
    serve::{Server, ShareEntry, ShareRegistry},
};
use hopdir_testnet::emulator::{Direction, LinkEmulator};

/// How the two devices are kept from reaching each other directly.
/// iroh learns the other side's real addresses over the connection and
/// would switch to them, bypassing the emulator.
#[derive(Clone, Copy, Debug)]
enum Isolation {
    /// The owner listens on IPv6 loopback only, the client on IPv4 loopback
    /// only; the emulator (IPv4 in front, IPv6 behind) is the only route.
    Families,
    /// No IPv6 (some Linux containers): everything on IPv4 loopback, the
    /// emulator on fixed ports, and a firewall rule set up by
    /// `scripts/bench-wan.sh` drops UDP that does not touch those ports.
    FixedPorts,
}

/// Emulator ports for [`Isolation::FixedPorts`] (scripts/bench-wan.sh).
const FRONT_PORT: u16 = 47_000;
const BACK_PORT: u16 = 47_001;

impl Isolation {
    fn detect() -> Self {
        if std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_ok() {
            Self::Families
        } else {
            Self::FixedPorts
        }
    }

    fn owner(self) -> SocketAddr {
        match self {
            Self::Families => SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
            Self::FixedPorts => SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        }
    }

    fn client(self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
    }

    fn emulator(self) -> (SocketAddr, SocketAddr) {
        match self {
            Self::Families => (
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
            ),
            Self::FixedPorts => (
                SocketAddr::from((Ipv4Addr::LOCALHOST, FRONT_PORT)),
                SocketAddr::from((Ipv4Addr::LOCALHOST, BACK_PORT)),
            ),
        }
    }
}

fn config(bind: SocketAddr, congestion: Congestion) -> NetConfig {
    let mut c = NetConfig::new(DeviceKey::generate());
    c.congestion = congestion;
    c.relay = RelaySetting::Disabled;
    c.lan_discovery = false;
    c.bind_addrs = vec![bind];
    c
}

/// UDP datagrams the kernel dropped because a socket buffer was full
/// (Linux only; elsewhere 0).
fn udp_buffer_drops() -> u64 {
    let Ok(t) = std::fs::read_to_string("/proc/net/snmp") else {
        return 0;
    };
    let mut lines = t.lines().filter(|l| l.starts_with("Udp:"));
    let (Some(h), Some(v)) = (lines.next(), lines.next()) else {
        return 0;
    };
    h.split_whitespace()
        .zip(v.split_whitespace())
        .find(|(k, _)| *k == "RcvbufErrors")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0)
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let mib: u64 = args.next().map_or(64, |s| s.parse().unwrap());
    let in_flight: Vec<usize> = args.next().map_or(vec![4, 16, 32, 64], |s| {
        s.split(',').map(|x| x.parse().unwrap()).collect()
    });
    let congestion = match args.next().as_deref() {
        None | Some("bbr") => Congestion::Bbr,
        Some("cubic") => Congestion::Cubic,
        Some("newreno") => Congestion::NewReno,
        Some(other) => panic!("unknown congestion controller {other:?}"),
    };
    let loss: f64 = args.next().map_or(0.5, |s| s.parse().unwrap());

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

    let isolation = Isolation::detect();
    println!("isolation: {isolation:?}, congestion control: {congestion:?}");
    let down = Direction::new(100, 25, loss);
    let up = Direction::new(20, 25, loss);
    // (case, owner→client, client→owner, bottleneck Mbit/s, file MiB)
    let cases = [
        ("client on reference WAN", down, up, 100.0, mib),
        ("owner on reference WAN", up, down, 20.0, mib.div_ceil(4)),
    ];

    for (name, to_client, to_owner, mbit, size) in cases {
        let owner_cfg = config(isolation.owner(), congestion);
        let client_cfg = config(isolation.client(), congestion);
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
        let target = *owner.node().addr().ip_addrs().next().unwrap();
        let (front, back) = isolation.emulator();
        let emu = LinkEmulator::start_on(front, back, target, to_owner, to_client)
            .await
            .unwrap();

        let mut book = DeviceBook::default();
        book.insert(Device {
            name: "owner".into(),
            key: owner_key,
            addrs: vec![emu.addr()],
        })
        .unwrap();
        let client = Instance::with_parts(client_cfg, book, None).await.unwrap();
        let fs = client.remote("owner").await.unwrap();
        let rtt = fs
            .connection()
            .expect("remote")
            .ping(Duration::from_secs(5))
            .await
            .unwrap();
        println!("\n{name}: ping {rtt:.0?}");
        assert!(
            rtt >= Duration::from_millis(45),
            "ping {rtt:?} is below the emulated 50 ms: the devices reach each other \
             directly (on Linux without IPv6, run scripts/bench-wan.sh)"
        );

        let many = NodePath {
            share: "S".into(),
            path: vec!["many".into()],
        };
        for round in 0..2 {
            let t = Instant::now();
            let n = fs.readdir(&many).await.unwrap().len();
            println!(
                "  listing round {round}: {n} entries in {:.0?}",
                t.elapsed()
            );
        }

        // A file of `size` MiB: the first `size` MiB of big.bin is not a
        // separate node, so copy all of it only when sizes match.
        let src = if size == mib {
            "big.bin".to_owned()
        } else {
            let small = format!("big-{size}.bin");
            std::fs::write(
                share.join(&small),
                &std::fs::read(share.join("big.bin")).unwrap()[..(size << 20) as usize],
            )
            .unwrap();
            small
        };
        let node = NodePath {
            share: "S".into(),
            path: vec![src],
        };
        let out = dir.path().join("out.bin");
        for &n in &in_flight {
            let drops = udp_buffer_drops();
            let opts = CopyOptions {
                chunk: 1 << 20,
                in_flight: n,
                resume: false,
            };
            let r = hopdir_core::copy_file(&fs, &node, &out, opts, |_| {})
                .await
                .unwrap();
            let mbs = r.rate() / 1e6;
            println!(
                "  cp {size} MiB, {n:>2} × 1 MiB in flight: {:.1} s = {mbs:.2} MB/s = {:.0}% of {mbit} Mbit/s \
                 (emulator lost {}/{}, queue drops {}/{}, kernel buffer drops {})",
                r.elapsed.as_secs_f64(),
                mbs * 8.0 / mbit * 100.0,
                emu.from_target().lost.load(Ordering::Relaxed),
                emu.to_target().lost.load(Ordering::Relaxed),
                emu.from_target().overflow.load(Ordering::Relaxed),
                emu.to_target().overflow.load(Ordering::Relaxed),
                udp_buffer_drops() - drops,
            );
            std::fs::remove_file(&out).unwrap();
        }
        let paths = fs.connection().expect("remote").describe_paths();
        println!("  paths: {paths:?} (emulator at {})", emu.addr());
        let via = format!("({})", emu.addr());
        assert!(
            paths
                .iter()
                .any(|p| p.contains(&via) && p.ends_with("(selected)")),
            "the copy did not run through the emulator: {paths:?}"
        );
        client.shutdown().await;
        owner.shutdown().await;
    }
}
