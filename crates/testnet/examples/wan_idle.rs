//! Single 1 MiB reads over an emulated internet link after the connection
//! sat idle, like a phone's video through the server's gateway.
//!
//! ```text
//! cargo run --release -p hopdir-testnet --example wan_idle -- [bbr|cubic|newreno] [idle s] [jitter ms] [loss %]
//! ```
//!
//! The owner has a 20 Mbit/s upload and a 50 ms round trip (plus jitter each
//! way). Needs IPv6 loopback, which keeps the devices from bypassing the
//! emulator.

#![allow(clippy::unwrap_used, clippy::print_stdout)]

use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
    time::{Duration, Instant},
};

use hopdir_core::{
    Device, DeviceBook, Instance,
    net::{Congestion, DeviceKey, NetConfig, RelaySetting},
    proto::fs::NodePath,
    serve::{Server, ShareEntry, ShareRegistry},
};
use hopdir_testnet::emulator::{Direction, LinkEmulator};

const MIB: u32 = 1 << 20;

fn config(bind: SocketAddr, congestion: Congestion) -> NetConfig {
    let mut c = NetConfig::new(DeviceKey::generate());
    c.congestion = congestion;
    c.relay = RelaySetting::Disabled;
    c.lan_discovery = false;
    c.bind_addrs = vec![bind];
    c
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let congestion = match args.next().as_deref() {
        None | Some("bbr") => Congestion::Bbr,
        Some("cubic") => Congestion::Cubic,
        Some("newreno") => Congestion::NewReno,
        Some(other) => panic!("unknown congestion controller {other:?}"),
    };
    let idle = Duration::from_secs(args.next().map_or(30, |s| s.parse().unwrap()));
    let jitter = Duration::from_millis(args.next().map_or(10, |s| s.parse().unwrap()));
    let loss: f64 = args.next().map_or(0.0, |s| s.parse().unwrap());

    let dir = tempfile::tempdir().unwrap();
    let data: Vec<u8> = (0..4 * MIB).map(|i| (i % 251) as u8).collect();
    std::fs::write(dir.path().join("big.bin"), data).unwrap();

    let owner_cfg = config(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)), congestion);
    let client_cfg = config(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), congestion);
    let (owner_key, client_key) = (owner_cfg.key.public(), client_cfg.key.public());
    let shares = ShareRegistry::from_entries([ShareEntry {
        name: "S".into(),
        path: dir.path().to_owned(),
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
    let link = |mbit| Direction {
        jitter,
        ..Direction::new(mbit, 25, loss)
    };
    // Front on IPv4, back on IPv6: the only route between the two.
    let emu = LinkEmulator::start_on(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        target,
        link(100),
        link(20),
    )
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
    let node = NodePath {
        share: "S".into(),
        path: vec!["big.bin".into()],
    };
    println!("{congestion:?}, jitter {jitter:?}, loss {loss}%");
    for wait in [Duration::ZERO, idle, idle] {
        tokio::time::sleep(wait).await;
        let h = fs.open(&node).await.unwrap().handle;
        let mut line = format!("  after {wait:?} idle, 1 MiB reads:");
        for i in 0..3u64 {
            let t = Instant::now();
            let n = fs.read(h, i * u64::from(MIB), MIB).await.unwrap().len();
            let s = t.elapsed().as_secs_f64();
            line += &format!(" {:.0} KB/s ({s:.1} s)", n as f64 / s / 1e3);
        }
        println!("{line}");
        let _ = fs.close(h).await;
    }
    println!("  {:?}", fs.connection().expect("remote").describe_paths());
    client.shutdown().await;
    owner.shutdown().await;
}
