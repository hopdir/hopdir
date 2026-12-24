//! The simulation harness: labs, routers, a relay and devices running Hopdir
//! nodes, each in its own Linux network namespace (ADR 0019).

use std::{net::SocketAddr, time::Duration};

use anyhow::{Context, Result};
use hopdir_net::{DeviceKey, NetConfig, RelayServer, RelaySetting, TlsRoots};
use iroh::RelayUrl;
use iroh_relay::server::{self as rs, CertConfig, RelayUrls};
use patchbay::{Device, IpSupport, Lab, LinkCondition, Nat, Router, RouterPreset};
use tokio::sync::oneshot;

/// The milestone-wide "simulated WAN" reference link
/// (docs/progress/README.md): 50 ms round trip, 100 Mbit/s down,
/// 20 Mbit/s up, 0.5% loss. Applied to a device's uplink: egress is its
/// upload.
pub fn wan_up() -> LinkCondition {
    LinkCondition::new()
        .rate_mbit(20)
        .latency_ms(25)
        .random_loss(0.5)
}

/// Download direction of [`wan_up`].
pub fn wan_down() -> LinkCondition {
    LinkCondition::new()
        .rate_mbit(100)
        .latency_ms(25)
        .random_loss(0.5)
}

/// The kinds of network a router provides.
#[derive(Debug, Clone, Copy)]
pub enum Net {
    /// Public addresses, no NAT (a datacenter).
    Public,
    /// A home router: NAT with endpoint-independent mapping (hole-punchable).
    Home,
    /// Symmetric NAT with random ports: hole punching fails, relay needed.
    Symmetric,
}

/// One simulated internet.
pub struct Sim {
    pub lab: Lab,
}

impl Sim {
    pub async fn new() -> Result<Self> {
        Ok(Self {
            lab: Lab::new().await.context("creating lab")?,
        })
    }

    pub async fn router(&self, name: &str, net: Net) -> Result<Router> {
        let b = self.lab.add_router(name);
        let b = match net {
            Net::Public => b.preset(RouterPreset::Public),
            Net::Home => b.preset(RouterPreset::Home),
            Net::Symmetric => b.preset(RouterPreset::Home).nat(Nat::Strict),
        };
        // IPv4 only: some CI kernels (and this project's dev container) have no IPv6.
        b.ip_support(IpSupport::V4Only)
            .build()
            .await
            .with_context(|| format!("router {name}"))
    }

    pub async fn device(&self, name: &str, router: &Router) -> Result<Device> {
        self.lab
            .add_device(name)
            .uplink(router.id())
            .build()
            .await
            .with_context(|| format!("device {name}"))
    }

    /// Runs an iroh relay (with QUIC address discovery) on a new device behind `router`.
    pub async fn relay(&self, router: &Router) -> Result<Relay> {
        let dev = self.device("relay", router).await?;
        let ip = dev.ip().context("relay ip")?;
        let cert = rcgen::generate_simple_self_signed(vec![ip.to_string()])?;
        let cert_der = cert.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::from(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let tls = rustls::ServerConfig::builder_with_provider(iroh::tls::default_provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key)?;
        let url: RelayUrl = format!("https://{ip}:443").parse()?;
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let (ready_tx, ready_rx) = oneshot::channel::<Result<()>>();
        let relay_urls = RelayUrls::new([url.clone()]).context("relay url")?;
        let task = dev.spawn(async move |_| {
            let mut relay = rs::RelayConfig::new(SocketAddr::from((ip, 80)));
            relay.tls = Some(rs::TlsConfig::new(
                SocketAddr::from((ip, 443)),
                CertConfig::Manual {
                    server_config: tls.clone(),
                },
            ));
            relay.relay_urls = Some(relay_urls);
            let mut cfg = rs::ServerConfig::default();
            cfg.relay = Some(relay);
            let mut quic =
                rs::QuicConfig::new(SocketAddr::from((ip, hopdir_net::DEFAULT_RELAY_QUIC_PORT)));
            quic.server_config = Some(tls);
            cfg.quic = Some(quic);
            match rs::Server::spawn(cfg).await {
                Ok(server) => {
                    let _ = ready_tx.send(Ok(()));
                    let _ = stop_rx.await;
                    drop(server);
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(e.into()));
                }
            }
        })?;
        ready_rx.await.context("relay task died")??;
        Ok(Relay {
            url,
            cert: cert_der,
            _stop: stop_tx,
            _task: task,
            _dev: dev,
        })
    }
}

/// A running relay server.
pub struct Relay {
    pub url: RelayUrl,
    cert: rustls::pki_types::CertificateDer<'static>,
    _stop: oneshot::Sender<()>,
    _task: tokio::task::JoinHandle<()>,
    _dev: Device,
}

impl Relay {
    /// What a phone trusts to use this relay.
    pub fn roots(&self) -> iroh::tls::CaTlsConfig {
        iroh::tls::CaTlsConfig::custom_roots([self.cert.clone()])
    }

    /// Client settings for this relay, trusting its self-signed certificate.
    pub fn setting(&self) -> RelaySetting {
        RelaySetting::Relays {
            servers: vec![RelayServer {
                url: self.url.clone(),
                quic_port: Some(hopdir_net::DEFAULT_RELAY_QUIC_PORT),
            }],
            roots: TlsRoots::Custom(vec![self.cert.clone()]),
        }
    }
}

/// A node configuration for a simulated device.
pub fn config(key: &DeviceKey, relay: Option<&Relay>, lan_discovery: bool) -> NetConfig {
    let mut c = NetConfig::new(key.clone());
    c.relay = relay.map_or(RelaySetting::Disabled, Relay::setting);
    c.lan_discovery = lan_discovery;
    c
}

/// Polls `f` until it returns `Some`, or fails after `limit`.
pub async fn wait_for<T>(
    limit: Duration,
    what: &str,
    mut f: impl FnMut() -> Option<T>,
) -> Result<T> {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        if let Some(v) = f() {
            return Ok(v);
        }
        if tokio::time::Instant::now() > deadline {
            anyhow::bail!("timed out after {limit:?} waiting for {what}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Runs a command inside `dev`'s namespace and fails if it fails.
async fn run_in(dev: &Device, program: &str, args: &[&str]) -> Result<()> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    let out = dev.spawn_command(cmd)?.wait_with_output().await?;
    anyhow::ensure!(
        out.status.success(),
        "{program} {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

const BLOCK_TABLE: &str = "hopdir_sim_block";

/// Drops every packet in and out of `dev` (an upstream outage). Uses an
/// nftables rule rather than `tc netem`, which some kernels lack.
pub async fn block_all(dev: &Device) -> Result<()> {
    run_in(dev, "nft", &["add", "table", "inet", BLOCK_TABLE]).await?;
    for (chain, hook) in [("in", "input"), ("out", "output")] {
        let spec = format!(
            "add chain inet {BLOCK_TABLE} {chain} {{ type filter hook {hook} priority -300; policy drop; }}"
        );
        run_in(dev, "nft", &[&spec]).await?;
    }
    Ok(())
}

/// Undoes [`block_all`].
pub async fn unblock_all(dev: &Device) -> Result<()> {
    run_in(dev, "nft", &["delete", "table", "inet", BLOCK_TABLE]).await
}

/// Whether the kernel has `tc netem`, which latency and loss conditions
/// need. patchbay does not report a failure to apply them, so check first.
pub async fn netem_available(dev: &Device) -> bool {
    let ok = run_in(
        dev,
        "tc",
        &["qdisc", "add", "dev", "lo", "root", "netem", "delay", "1ms"],
    )
    .await
    .is_ok();
    if ok {
        let _ = run_in(dev, "tc", &["qdisc", "del", "dev", "lo", "root"]).await;
    }
    ok
}

/// Caps `dev`'s upload at `mbit` Mbit/s with `tc tbf` (works without netem).
pub async fn rate_limit_upload(dev: &Device, mbit: u32) -> Result<()> {
    let iface = dev.default_iface().context("iface")?;
    let name = iface.name().to_string();
    let rate = format!("{mbit}mbit");
    run_in(
        dev,
        "tc",
        &[
            "qdisc", "replace", "dev", &name, "root", "tbf", "rate", &rate, "burst", "64kb",
            "latency", "100ms",
        ],
    )
    .await
}

const LOSS_TABLE: &str = "hopdir_sim_loss";

/// Drops `permille`/1000 of packets in each direction at random, with
/// nftables (works without netem).
pub async fn random_loss(dev: &Device, permille: u32) -> Result<()> {
    run_in(dev, "nft", &["add", "table", "inet", LOSS_TABLE]).await?;
    for (chain, hook) in [("in", "input"), ("out", "output")] {
        let spec = format!(
            "add chain inet {LOSS_TABLE} {chain} {{ type filter hook {hook} priority -250; policy accept; }}"
        );
        run_in(dev, "nft", &[&spec]).await?;
        let rule = format!(
            "add rule inet {LOSS_TABLE} {chain} meta l4proto udp numgen random mod 1000 < {permille} drop"
        );
        run_in(dev, "nft", &[&rule]).await?;
    }
    Ok(())
}
