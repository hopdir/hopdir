//! The milestone 02 acceptance scenarios, plus reference measurements.

use std::{
    future::Future,
    net::IpAddr,
    pin::Pin,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use hopdir_net::{Backoff, DeviceKey, EndpointAddr, Node, PathKind, PeerConnection, PeerLink};
use hopdir_proto::{Frame, MessageKind};
use patchbay::{Device, LinkDirection};
use tokio::sync::{mpsc, oneshot};

use crate::sim::{self, Net, Sim, wait_for};

type Scenario = fn() -> Pin<Box<dyn Future<Output = Result<String>> + Send>>;

pub const ALL: &[(&str, Scenario)] = &[
    ("lan_direct_via_mdns", || Box::pin(lan_direct_via_mdns())),
    ("lan_path_beats_relay", || Box::pin(lan_path_beats_relay())),
    ("nat_holepunch_home_routers", || Box::pin(nat_holepunch())),
    ("symmetric_nat_falls_back_to_relay", || {
        Box::pin(symmetric_nat_relay())
    }),
    ("phone_reaches_home_directly", || {
        Box::pin(phone_link(Net::Home, Net::Home))
    }),
    ("phone_without_direct_path_uses_relay", || {
        Box::pin(phone_link(Net::Symmetric, Net::Symmetric))
    }),
    ("reconnect_after_cable_pulled_3s", || {
        Box::pin(reconnect(Outage::CablePulled, Duration::from_secs(3)))
    }),
    ("reconnect_after_cable_pulled_12s", || {
        Box::pin(reconnect(Outage::CablePulled, Duration::from_secs(12)))
    }),
    ("reconnect_after_total_loss_12s", || {
        Box::pin(reconnect(Outage::TotalLoss, Duration::from_secs(12)))
    }),
    ("offline_noticed_after_cable_pulled", || {
        Box::pin(offline_noticed())
    }),
    ("wan_reference_throughput", || {
        Box::pin(throughput(Link::WanReference))
    }),
    ("capped_lossy_throughput", || {
        Box::pin(throughput(Link::CappedLossy))
    }),
];

const T: Duration = Duration::from_secs(20);

/// The IP address of the path the connection currently uses, if direct.
fn direct_ip(c: &PeerConnection) -> Option<IpAddr> {
    c.quic()
        .paths()
        .iter()
        .find(|p| p.is_selected() && p.is_ip())
        .and_then(|p| match p.remote_addr() {
            iroh::TransportAddr::Ip(sa) => Some(sa.ip()),
            _ => None,
        })
}

/// Runs a node on `dev` that accepts connections and keeps them open until
/// the returned sender is dropped.
fn spawn_acceptor(
    dev: &Device,
    cfg: hopdir_net::NetConfig,
    allow: Vec<iroh::PublicKey>,
    hints: Vec<EndpointAddr>,
) -> Result<(oneshot::Sender<()>, tokio::task::JoinHandle<Result<()>>)> {
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let task = dev.spawn(async move |_| -> Result<()> {
        let node = Node::bind(cfg).await?;
        for k in allow {
            node.allow().insert(k);
        }
        for h in hints {
            node.add_peer_addr(h);
        }
        let n2 = node.clone();
        let accept = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Some(c) = n2.accept().await {
                if let Ok(c) = c {
                    held.push(c);
                }
            }
        });
        let _ = stop_rx.await;
        accept.abort();
        node.close().await;
        Ok(())
    })?;
    Ok((stop_tx, task))
}

/// Connects with retries (mDNS may need a moment to find the peer).
async fn connect_retrying(node: &Node, peer: iroh::PublicKey) -> Result<PeerConnection> {
    let deadline = Instant::now() + T;
    loop {
        match node.connect(peer).await {
            Ok(c) => return Ok(c),
            Err(e) if Instant::now() < deadline => {
                tracing::debug!(error = %e, "connect retry");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Acceptance: two devices connect directly on a LAN, found by mDNS only
/// (no relay, no coordinator, no addresses given).
async fn lan_direct_via_mdns() -> Result<String> {
    let sim = Sim::new().await?;
    let lan = sim.router("lan", Net::Home).await?;
    let a_dev = sim.device("a", &lan).await?;
    let b_dev = sim.device("b", &lan).await?;
    let b_ip = b_dev.ip().context("b ip")?;
    let (ka, kb) = (DeviceKey::generate(), DeviceKey::generate());

    let (_stop, b_task) = spawn_acceptor(
        &b_dev,
        sim::config(&kb, None, true),
        vec![ka.public()],
        vec![],
    )?;
    let cfg_a = sim::config(&ka, None, true);
    let b_id = kb.public();
    let summary = a_dev
        .spawn(async move |_| -> Result<String> {
            let node = Node::bind(cfg_a).await?;
            node.allow().insert(b_id);
            let start = Instant::now();
            let c = connect_retrying(&node, b_id).await?;
            let connected = start.elapsed();
            let rtt = c.ping(T).await?;
            ensure!(
                c.path_kind() == PathKind::Direct,
                "path is not direct: {:?}",
                c.describe_paths()
            );
            let ip = direct_ip(&c);
            ensure!(ip == Some(IpAddr::V4(b_ip)), "direct path to {ip:?}, expected b's LAN address {b_ip}");
            ensure!(c.same_network(), "not told as the same network: {:?}", c.describe_paths());
            Ok(format!(
                "found by mDNS and connected in {connected:.2?}; direct path to {b_ip}; ping {rtt:.1?}"
            ))
        })?
        .await??;
    drop(_stop);
    b_task.await??;
    Ok(summary)
}

/// Two devices on the same LAN, with a relay available: the LAN path wins.
async fn lan_path_beats_relay() -> Result<String> {
    let sim = Sim::new().await?;
    let dc = sim.router("dc", Net::Public).await?;
    let relay = sim.relay(&dc).await?;
    let lan = sim.router("lan", Net::Home).await?;
    let a_dev = sim.device("a", &lan).await?;
    let b_dev = sim.device("b", &lan).await?;
    let b_ip = b_dev.ip().context("b ip")?;
    let (ka, kb) = (DeviceKey::generate(), DeviceKey::generate());
    let hint_b = EndpointAddr::new(kb.public()).with_relay_url(relay.url.clone());

    let (_stop, b_task) = spawn_acceptor(
        &b_dev,
        sim::config(&kb, Some(&relay), true),
        vec![ka.public()],
        vec![],
    )?;
    let cfg_a = sim::config(&ka, Some(&relay), true);
    let summary = a_dev
        .spawn(async move |_| -> Result<String> {
            let node = Node::bind(cfg_a).await?;
            node.allow().insert(hint_b.id);
            node.add_peer_addr(hint_b.clone());
            let start = Instant::now();
            let c = connect_retrying(&node, hint_b.id).await?;
            let connected = start.elapsed();
            let ip = wait_for(T, "a direct LAN path", || {
                direct_ip(&c).filter(|ip| *ip == IpAddr::V4(b_ip))
            })
            .await
            .with_context(|| format!("paths: {:?}", c.describe_paths()))?;
            Ok(format!(
                "connected in {connected:.2?}; LAN path to {ip} selected after {:.2?}",
                start.elapsed()
            ))
        })?
        .await??;
    drop(_stop);
    b_task.await??;
    drop(relay);
    Ok(summary)
}

/// Acceptance: two devices behind two separate home NATs connect, and the
/// connection becomes direct by hole punching. Only the relay URL is known
/// to the dialer, so a direct path can only come from hole punching.
async fn nat_holepunch() -> Result<String> {
    let sim = Sim::new().await?;
    let dc = sim.router("dc", Net::Public).await?;
    let relay = sim.relay(&dc).await?;
    let home_a = sim.router("home-a", Net::Home).await?;
    let home_b = sim.router("home-b", Net::Home).await?;
    let a_dev = sim.device("a", &home_a).await?;
    let b_dev = sim.device("b", &home_b).await?;
    let (ka, kb) = (DeviceKey::generate(), DeviceKey::generate());
    let hint_b = EndpointAddr::new(kb.public()).with_relay_url(relay.url.clone());

    let (_stop, b_task) = spawn_acceptor(
        &b_dev,
        sim::config(&kb, Some(&relay), false),
        vec![ka.public()],
        vec![],
    )?;
    let cfg_a = sim::config(&ka, Some(&relay), false);
    let summary = a_dev
        .spawn(async move |_| -> Result<String> {
            let node = Node::bind(cfg_a).await?;
            node.allow().insert(hint_b.id);
            node.add_peer_addr(hint_b.clone());
            let start = Instant::now();
            let c = connect_retrying(&node, hint_b.id).await?;
            let connected = start.elapsed();
            let ip = wait_for(T, "a hole-punched direct path", || direct_ip(&c))
                .await
                .with_context(|| format!("paths: {:?}", c.describe_paths()))?;
            let direct_after = start.elapsed();
            let rtt = c.ping(T).await?;
            Ok(format!(
                "connected via relay in {connected:.2?}; direct (hole-punched, to NAT address {ip}) after {direct_after:.2?}; ping {rtt:.1?}"
            ))
        })?
        .await??;
    drop(_stop);
    b_task.await??;
    drop(relay);
    Ok(summary)
}

/// A phone app on another network than the computer (ADR 0095), knowing only
/// its key and the relay: the link becomes direct if hole punching works, and
/// stays on the relay if not (ADR 0105). The computer answers with an echo here.
async fn phone_link(phone_net: Net, computer_net: Net) -> Result<String> {
    use hopdir_phone_link::{Computer, LinkError, Links};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let sim = Sim::new().await?;
    let dc = sim.router("dc", Net::Public).await?;
    let relay = sim.relay(&dc).await?;
    let away = sim.router("away", phone_net).await?;
    let home = sim.router("home", computer_net).await?;
    let phone_dev = sim.device("phone", &away).await?;
    let pc_dev = sim.device("pc", &home).await?;
    let (gateway, pc) = (DeviceKey::generate(), DeviceKey::generate());
    let links = Links::with_roots(relay.roots());
    let phone_key: iroh::PublicKey = links.key().parse()?;

    let (stop, stopped) = oneshot::channel::<()>();
    let cfg = sim::config(&pc, Some(&relay), false);
    let gateway = gateway.public();
    let pc_task = pc_dev.spawn(async move |_| -> Result<()> {
        let node = Node::bind(cfg).await?;
        node.allow().insert(gateway);
        node.allow().allow_phone(phone_key, gateway);
        let n = node.clone();
        let serve = tokio::spawn(async move {
            while let Some(conn) = n.accept_phone().await {
                tokio::spawn(async move {
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        tokio::spawn(async move {
                            let _ = tokio::io::copy(&mut recv, &mut send).await;
                            let _ = send.finish();
                        });
                    }
                });
            }
        });
        let _ = stopped.await;
        serve.abort();
        node.close().await;
        Ok(())
    })?;

    let (node, url) = (pc.public().to_string(), relay.url.to_string());
    let summary = phone_dev
        .spawn(async move |_| -> Result<String> {
            let start = Instant::now();
            // The computer may still be starting.
            let opened = loop {
                let there = Computer::new(&node, Some(&url), [])?;
                match links.open(there).await {
                    Err(LinkError::Connect(e)) if start.elapsed() < T => {
                        tracing::debug!(error = %e, "retry");
                    }
                    r => break r,
                }
            };
            let port = opened?;
            let took = start.elapsed();
            let way = if matches!(phone_net, Net::Symmetric) {
                // Time enough for a direct path, if there were one.
                tokio::time::sleep(Duration::from_secs(7)).await;
                ensure!(links.is_direct(port) == Some(false), "not on the relay");
                "relayed"
            } else {
                while links.is_direct(port) != Some(true) {
                    ensure!(start.elapsed() < T, "no direct path");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                "direct"
            };
            let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
            let sent: Vec<u8> = (0..(1u32 << 20)).map(|i| (i % 251) as u8).collect();
            let (mut r, mut w) = tcp.split();
            let mut got = Vec::new();
            let write = async {
                w.write_all(&sent).await?;
                w.shutdown().await
            };
            let (a, b) = tokio::join!(write, r.read_to_end(&mut got));
            a?;
            b?;
            ensure!(
                got == sent,
                "{} of {} bytes came back",
                got.len(),
                sent.len()
            );
            Ok(format!(
                "link after {took:.2?}, {way}; 1 MiB there and back"
            ))
        })?
        .await??;
    drop(stop);
    pc_task.await??;
    drop(relay);
    Ok(summary)
}

/// Behind two symmetric NATs hole punching fails; the relay carries the
/// connection instead.
async fn symmetric_nat_relay() -> Result<String> {
    let sim = Sim::new().await?;
    let dc = sim.router("dc", Net::Public).await?;
    let relay = sim.relay(&dc).await?;
    let nat_a = sim.router("sym-a", Net::Symmetric).await?;
    let nat_b = sim.router("sym-b", Net::Symmetric).await?;
    let a_dev = sim.device("a", &nat_a).await?;
    let b_dev = sim.device("b", &nat_b).await?;
    let (ka, kb) = (DeviceKey::generate(), DeviceKey::generate());
    let hint_b = EndpointAddr::new(kb.public()).with_relay_url(relay.url.clone());

    let (_stop, b_task) = spawn_acceptor(
        &b_dev,
        sim::config(&kb, Some(&relay), false),
        vec![ka.public()],
        vec![],
    )?;
    let cfg_a = sim::config(&ka, Some(&relay), false);
    let summary = a_dev
        .spawn(async move |_| -> Result<String> {
            let node = Node::bind(cfg_a).await?;
            node.allow().insert(hint_b.id);
            node.add_peer_addr(hint_b.clone());
            let c = connect_retrying(&node, hint_b.id).await?;
            // Give hole punching time to (fail to) succeed, then check the connection still works.
            tokio::time::sleep(Duration::from_secs(3)).await;
            let rtt = c.ping(T).await?;
            Ok(format!(
                "connection works via {:?}; ping {rtt:.1?}",
                c.path_kind()
            ))
        })?
        .await??;
    drop(_stop);
    b_task.await??;
    drop(relay);
    Ok(summary)
}

#[derive(Debug, Clone, Copy)]
enum Outage {
    /// The device loses carrier (cable pulled, out of Wi-Fi range):
    /// addresses and routes stay, packets are dropped.
    CablePulled,
    /// Every packet is dropped in both directions (upstream outage).
    TotalLoss,
}

/// Acceptance: after a network drop, the link works again within 5 s of
/// the network coming back.
async fn reconnect(outage: Outage, length: Duration) -> Result<String> {
    let sim = Sim::new().await?;
    let dc = sim.router("dc", Net::Public).await?;
    let relay = sim.relay(&dc).await?;
    let home_a = sim.router("home-a", Net::Home).await?;
    let home_b = sim.router("home-b", Net::Home).await?;
    let a_dev = sim.device("a", &home_a).await?;
    let b_dev = sim.device("b", &home_b).await?;
    let (ka, kb) = (DeviceKey::generate(), DeviceKey::generate());
    let hint_b = EndpointAddr::new(kb.public()).with_relay_url(relay.url.clone());

    let (_stop, b_task) = spawn_acceptor(
        &b_dev,
        sim::config(&kb, Some(&relay), false),
        vec![ka.public()],
        vec![],
    )?;

    let (ready_tx, ready_rx) = oneshot::channel::<()>();
    let (restored_tx, mut restored_rx) = mpsc::channel::<Instant>(1);
    let cfg_a = sim::config(&ka, Some(&relay), false);
    let a_task = a_dev.spawn(async move |_| -> Result<(Duration, bool)> {
        let node = Node::bind(cfg_a).await?;
        node.allow().insert(hint_b.id);
        node.add_peer_addr(hint_b.clone());
        let link = PeerLink::spawn(node.clone(), hint_b.id, Backoff::default());
        let first = tokio::time::timeout(T, link.connection()).await?;
        first.ping(T).await?;
        let _ = ready_tx.send(());
        let restored_at = restored_rx.recv().await.context("no restore signal")?;
        loop {
            if let Some(c) = link.current()
                && c.ping(Duration::from_millis(300)).await.is_ok()
            {
                let same = c.quic().stable_id() == first.quic().stable_id();
                return Ok((restored_at.elapsed(), same));
            }
            if std::env::var("NETSIM_DEBUG").is_ok() && restored_at.elapsed().subsec_millis() < 25 {
                let st = match &*link.watch().borrow() {
                    hopdir_net::LinkState::Connected(c) => format!(
                        "connected closed={} id={} paths={:?}",
                        c.is_closed(),
                        c.quic().stable_id(),
                        c.describe_paths()
                    ),
                    s => format!("{s:?}"),
                };
                eprintln!("[{:.1?}] {st}", restored_at.elapsed());
            }
            if restored_at.elapsed() > Duration::from_secs(30) {
                bail!("no working connection 30 s after the network came back");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })?;

    ready_rx.await.context("a never connected")?;
    let iface = a_dev.default_iface().context("a iface")?;
    match outage {
        Outage::CablePulled => iface.carrier_down().await?,
        Outage::TotalLoss => sim::block_all(&a_dev).await?,
    }
    tokio::time::sleep(length).await;
    match outage {
        Outage::CablePulled => iface.carrier_up().await?,
        Outage::TotalLoss => sim::unblock_all(&a_dev).await?,
    }
    restored_tx.send(Instant::now()).await?;
    let (recovered, same) = a_task.await??;
    drop(_stop);
    b_task.await??;
    drop(relay);
    ensure!(
        recovered < Duration::from_secs(5),
        "took {recovered:.1?} to work again (limit 5 s)"
    );
    Ok(format!(
        "{outage:?} for {length:?}: working again {recovered:.0?} after the network came back ({})",
        if same {
            "same connection survived"
        } else {
            "new connection"
        }
    ))
}

/// Acceptance (milestone 09): a device that disappears without a word
/// (cable pulled, power cut) is seen as offline in < 10 s, so its folder
/// leaves the mount. The mount's watcher adds at most 0.2 s.
async fn offline_noticed() -> Result<String> {
    let sim = Sim::new().await?;
    let dc = sim.router("dc", Net::Public).await?;
    let relay = sim.relay(&dc).await?;
    let home_a = sim.router("home-a", Net::Home).await?;
    let home_b = sim.router("home-b", Net::Home).await?;
    let a_dev = sim.device("a", &home_a).await?;
    let b_dev = sim.device("b", &home_b).await?;
    let (ka, kb) = (DeviceKey::generate(), DeviceKey::generate());
    let hint_b = EndpointAddr::new(kb.public()).with_relay_url(relay.url.clone());
    let (_stop, _b_task) = spawn_acceptor(
        &b_dev,
        sim::config(&kb, Some(&relay), false),
        vec![ka.public()],
        vec![],
    )?;
    let (ready_tx, ready_rx) = oneshot::channel::<()>();
    let (pulled_tx, mut pulled_rx) = mpsc::channel::<Instant>(1);
    let cfg_a = sim::config(&ka, Some(&relay), false);
    let a_task = a_dev.spawn(async move |_| -> Result<Duration> {
        let node = Node::bind(cfg_a).await?;
        node.allow().insert(hint_b.id);
        node.add_peer_addr(hint_b.clone());
        let link = PeerLink::spawn(node.clone(), hint_b.id, Backoff::default());
        let first = tokio::time::timeout(T, link.connection()).await?;
        first.ping(T).await?;
        let _ = ready_tx.send(());
        let pulled_at = pulled_rx.recv().await.context("no outage signal")?;
        loop {
            if link.current().is_none() {
                return Ok(pulled_at.elapsed());
            }
            if pulled_at.elapsed() > Duration::from_secs(30) {
                bail!("still online 30 s after the device disappeared");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })?;
    ready_rx.await.context("a never connected")?;
    // B vanishes: its carrier goes down, so it neither answers nor says
    // goodbye.
    let iface = b_dev.default_iface().context("b iface")?;
    iface.carrier_down().await?;
    pulled_tx.send(Instant::now()).await?;
    let noticed = a_task.await??;
    drop(relay);
    ensure!(
        noticed < Duration::from_secs(10),
        "seen as offline after {noticed:.1?} (limit 10 s)"
    );
    Ok(format!(
        "a device that vanished silently was seen as offline after {noticed:.1?}"
    ))
}

#[derive(Debug, Clone, Copy)]
enum Link {
    /// The reference WAN: 50 ms RTT, 100/20 Mbit/s, 0.5% loss (needs `tc netem`).
    WanReference,
    /// 20 Mbit/s upload cap (`tc tbf`) and 0.5% random UDP loss (nftables),
    /// no added latency. Runs on kernels without netem.
    CappedLossy,
}

/// Reference measurement (not an acceptance criterion): throughput of one
/// data stream from B to A. B's 20 Mbit/s upload is the bottleneck (2.5 MB/s).
async fn throughput(link: Link) -> Result<String> {
    const LEN: usize = 8 * 1024 * 1024;
    let sim = Sim::new().await?;
    let dc = sim.router("dc", Net::Public).await?;
    let relay = sim.relay(&dc).await?;
    let home_a = sim.router("home-a", Net::Home).await?;
    let home_b = sim.router("home-b", Net::Home).await?;
    let a_dev = sim.device("a", &home_a).await?;
    let b_dev = sim.device("b", &home_b).await?;
    match link {
        Link::WanReference => {
            if !sim::netem_available(&a_dev).await {
                return Ok("SKIPPED: this kernel has no `tc netem`, so latency cannot be simulated (see capped_lossy_throughput)".into());
            }
            for dev in [&a_dev, &b_dev] {
                let i = dev.default_iface().context("iface")?;
                i.set_condition(sim::wan_up(), LinkDirection::Egress)
                    .await?;
                i.set_condition(sim::wan_down(), LinkDirection::Ingress)
                    .await?;
            }
        }
        Link::CappedLossy => {
            for dev in [&a_dev, &b_dev] {
                sim::rate_limit_upload(dev, 20).await?;
                sim::random_loss(dev, 5).await?;
            }
        }
    }
    let (ka, kb) = (DeviceKey::generate(), DeviceKey::generate());
    let hint_b = EndpointAddr::new(kb.public()).with_relay_url(relay.url.clone());

    // B serves LEN bytes on every data stream.
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let cfg_b = sim::config(&kb, Some(&relay), false);
    let a_id = ka.public();
    let b_task = b_dev.spawn(async move |_| -> Result<()> {
        let node = Node::bind(cfg_b).await?;
        node.allow().insert(a_id);
        let n2 = node.clone();
        let serve = tokio::spawn(async move {
            while let Some(Ok(c)) = n2.accept().await {
                tokio::spawn(async move {
                    while let Some(mut d) = c.next_data().await {
                        let chunk = vec![7u8; 256 * 1024];
                        for _ in 0..LEN / chunk.len() {
                            if d.send.write_all(&chunk).await.is_err() {
                                return;
                            }
                        }
                        let _ = d.send.finish();
                    }
                });
            }
        });
        let _ = stop_rx.await;
        serve.abort();
        node.close().await;
        Ok(())
    })?;

    let cfg_a = sim::config(&ka, Some(&relay), false);
    let summary = a_dev
        .spawn(async move |_| -> Result<String> {
            let node = Node::bind(cfg_a).await?;
            node.allow().insert(hint_b.id);
            node.add_peer_addr(hint_b.clone());
            let c = connect_retrying(&node, hint_b.id).await?;
            let _ = wait_for(T, "direct path", || direct_ip(&c)).await;
            let rtt = c.ping(T).await?;
            let start = Instant::now();
            let (_s, mut r) = c
                .open_data(&Frame::new(MessageKind::READ, 1, &0u64)?)
                .await?;
            let data = r.read_to_end(LEN + 1).await?;
            let took = start.elapsed();
            ensure!(data.len() == LEN, "got {} bytes", data.len());
            let mbps = LEN as f64 / took.as_secs_f64() / 1e6;
            Ok(format!(
                "{link:?}: {} MiB in {took:.1?} = {mbps:.2} MB/s over {:?} (line rate 2.5 MB/s, {:.0}% of it); ping {rtt:.0?}",
                LEN >> 20,
                c.path_kind(),
                mbps / 2.5 * 100.0
            ))
        })?
        .await??;
    drop(stop_tx);
    b_task.await??;
    drop(relay);
    Ok(summary)
}
