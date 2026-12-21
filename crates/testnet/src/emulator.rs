//! A user-space link emulator: a UDP relay on this machine that adds
//! one-way delay, a rate limit with a bounded queue, and random loss, in each
//! direction (milestone 04).
//!
//! It works on every OS, so the owner can reproduce WAN numbers on Windows
//! and macOS, and on Linux kernels without `tc netem` (this dev container).
//!
//! ```text
//! client ──▶ [front socket] ──to_target──▶ [back socket] ──▶ target
//! client ◀── [front socket] ◀─from_target─ [back socket] ◀── target
//! ```
//!
//! The first address that sends to the front socket is the client; packets
//! from anywhere else are dropped. Each direction schedules every packet's
//! departure as `max(now, previous departure) + size / rate`, drops it if
//! that queue would exceed `queue_bytes` (tail drop, like a router buffer),
//! and delivers it `delay` after departure. Timers have about 1 ms
//! resolution, so packets leave in small bursts; the average rate is exact.

use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use rand::RngExt as _;
use tokio::{
    net::UdpSocket,
    sync::{OnceCell, mpsc},
    task::JoinSet,
    time::Instant,
};

/// Conditions of one direction.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Direction {
    /// Bits per second; 0 means unlimited.
    pub rate_bps: u64,
    /// One-way delay added to every packet.
    pub delay: Duration,
    /// Up to this much more delay, random per packet. Packets stay in order.
    pub jitter: Duration,
    /// Probability of dropping a packet, 0.0–1.0.
    pub loss: f64,
    /// Bytes that may wait for the rate limit before packets are dropped.
    pub queue_bytes: u64,
}

impl Direction {
    /// No limit, no delay, no loss.
    pub const CLEAR: Self = Self {
        rate_bps: 0,
        delay: Duration::ZERO,
        jitter: Duration::ZERO,
        loss: 0.0,
        queue_bytes: u64::MAX,
    };

    /// `mbit` Mbit/s with `delay_ms` one way and `loss_percent` loss. The
    /// queue holds 50 ms at that rate, like `tbf … latency 50ms`.
    pub fn new(mbit: u64, delay_ms: u64, loss_percent: f64) -> Self {
        let rate_bps = mbit * 1_000_000;
        Self {
            rate_bps,
            delay: Duration::from_millis(delay_ms),
            jitter: Duration::ZERO,
            loss: loss_percent / 100.0,
            queue_bytes: (rate_bps / 8 / 20).max(64 * 1024),
        }
    }
}

/// Packet counts of one direction.
#[derive(Debug, Default)]
pub struct Counters {
    /// Packets forwarded.
    pub sent: AtomicU64,
    /// Packets dropped as random loss.
    pub lost: AtomicU64,
    /// Packets dropped because the queue was full.
    pub overflow: AtomicU64,
}

/// A running emulator. Dropping it stops it.
#[derive(Debug)]
pub struct LinkEmulator {
    addr: SocketAddr,
    to_target: Arc<Counters>,
    from_target: Arc<Counters>,
    _tasks: JoinSet<()>,
}

impl LinkEmulator {
    /// Starts relaying to `target`, listening on loopback of the same
    /// address family. Clients send to [`Self::addr`].
    pub async fn start(
        target: SocketAddr,
        to_target: Direction,
        from_target: Direction,
    ) -> io::Result<Self> {
        let local = loopback(target);
        Self::start_on(local, local, target, to_target, from_target).await
    }

    /// Like [`Self::start`], with the front socket (clients send here) on
    /// `front_addr` and the back socket (talks to the target) on
    /// `back_addr`. Fixed ports let a firewall rule drop everything else;
    /// a client on IPv4 and a target on IPv6 only need no rule at all.
    pub async fn start_on(
        front_addr: SocketAddr,
        back_addr: SocketAddr,
        target: SocketAddr,
        to_target: Direction,
        from_target: Direction,
    ) -> io::Result<Self> {
        let front = Arc::new(UdpSocket::bind(front_addr).await?);
        let back = Arc::new(UdpSocket::bind(back_addr).await?);
        back.connect(target).await?;
        let addr = front.local_addr()?;
        let client: Arc<OnceCell<SocketAddr>> = Arc::default();
        let (c_to, c_from) = (Arc::<Counters>::default(), Arc::<Counters>::default());
        let mut tasks = JoinSet::new();

        // Client → target.
        let (tx, rx) = mpsc::unbounded_channel();
        tasks.spawn(shape(to_target, rx, Arc::clone(&c_to), {
            let back = Arc::clone(&back);
            move |p| {
                let back = Arc::clone(&back);
                async move {
                    let _ = back.send(&p).await;
                }
            }
        }));
        tasks.spawn({
            let (front, client) = (Arc::clone(&front), Arc::clone(&client));
            async move {
                let mut buf = vec![0u8; 65_536];
                while let Ok((n, from)) = front.recv_from(&mut buf).await {
                    if *client.get_or_init(|| async { from }).await == from
                        && tx.send(buf[..n].to_vec()).is_err()
                    {
                        break;
                    }
                }
            }
        });

        // Target → client.
        let (tx, rx) = mpsc::unbounded_channel();
        tasks.spawn(shape(from_target, rx, Arc::clone(&c_from), {
            let (front, client) = (Arc::clone(&front), Arc::clone(&client));
            move |p| {
                let (front, client) = (Arc::clone(&front), Arc::clone(&client));
                async move {
                    if let Some(to) = client.get() {
                        let _ = front.send_to(&p, to).await;
                    }
                }
            }
        }));
        tasks.spawn(async move {
            let mut buf = vec![0u8; 65_536];
            while let Ok(n) = back.recv(&mut buf).await {
                if tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            addr,
            to_target: c_to,
            from_target: c_from,
            _tasks: tasks,
        })
    }

    /// The address clients send to instead of the target.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Counts for client → target.
    pub fn to_target(&self) -> &Counters {
        &self.to_target
    }

    /// Counts for target → client.
    pub fn from_target(&self) -> &Counters {
        &self.from_target
    }
}

/// Loopback, port 0, in the family of `addr`.
fn loopback(addr: SocketAddr) -> SocketAddr {
    if addr.is_ipv4() {
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0))
    } else {
        SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0))
    }
}

/// Applies one direction's conditions to the packets from `rx`, handing each
/// survivor to `send` at its delivery time.
async fn shape<F, Fut>(
    dir: Direction,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    counters: Arc<Counters>,
    send: F,
) where
    F: Fn(Vec<u8>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    // Scheduling and delivery are separate tasks, so a packet waiting for
    // its delivery time never delays the scheduling of the next one.
    let (due_tx, mut due_rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    let deliver = tokio::spawn(async move {
        while let Some((at, p)) = due_rx.recv().await {
            tokio::time::sleep_until(at).await;
            send(p).await;
        }
    });
    let mut last_departure = Instant::now();
    while let Some(p) = rx.recv().await {
        if dir.loss > 0.0 && rand::rng().random_bool(dir.loss.min(1.0)) {
            counters.lost.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let now = Instant::now();
        let start = last_departure.max(now);
        if dir.rate_bps > 0 {
            let queued = (start - now).as_secs_f64() * dir.rate_bps as f64 / 8.0;
            if queued > dir.queue_bytes as f64 {
                counters.overflow.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let wire = (p.len() as u64 + 28) * 8; // IP + UDP headers
            last_departure = start + Duration::from_secs_f64(wire as f64 / dir.rate_bps as f64);
        } else {
            last_departure = start;
        }
        counters.sent.fetch_add(1, Ordering::Relaxed);
        let jitter = dir.jitter.mul_f64(rand::rng().random_range(0.0..=1.0));
        if due_tx
            .send((last_departure + dir.delay + jitter, p))
            .is_err()
        {
            break;
        }
    }
    drop(due_tx);
    let _ = deliver.await;
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    async fn echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = s.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, from)) = s.recv_from(&mut buf).await {
                let _ = s.send_to(&buf[..n], from).await;
            }
        });
        (addr, task)
    }

    #[tokio::test]
    async fn adds_delay_both_ways() {
        let (target, _t) = echo().await;
        let d = Direction {
            delay: Duration::from_millis(20),
            ..Direction::CLEAR
        };
        let emu = LinkEmulator::start(target, d, d).await.unwrap();
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let start = Instant::now();
        c.send_to(b"ping", emu.addr()).await.unwrap();
        let mut buf = [0u8; 16];
        let n = c.recv(&mut buf).await.unwrap();
        let rtt = start.elapsed();
        assert_eq!(&buf[..n], b"ping");
        assert!(rtt >= Duration::from_millis(40), "{rtt:?}");
        assert!(rtt < Duration::from_millis(200), "{rtt:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn limits_rate_and_drops() {
        let (target, _t) = echo().await;
        // 8 Mbit/s = 1 MB/s; 200 packets of 972 + 28 bytes take 0.2 s.
        let slow = Direction {
            rate_bps: 8_000_000,
            queue_bytes: u64::MAX,
            ..Direction::CLEAR
        };
        let emu = LinkEmulator::start(target, slow, Direction::CLEAR)
            .await
            .unwrap();
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let start = Instant::now();
        // Yield after each send so the emulator reads before the kernel's
        // socket buffer fills (that loss would not be the emulator's).
        for _ in 0..200 {
            c.send_to(&[1u8; 972], emu.addr()).await.unwrap();
            tokio::task::yield_now().await;
        }
        let mut buf = [0u8; 2048];
        for _ in 0..200 {
            tokio::time::timeout(Duration::from_secs(5), c.recv(&mut buf))
                .await
                .expect("all 200 packets come back")
                .unwrap();
        }
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(190), "{took:?}");
        assert!(took < Duration::from_millis(600), "{took:?}");

        // A full queue and random loss drop packets.
        let lossy = Direction {
            loss: 0.5,
            ..Direction::new(1, 0, 0.0)
        };
        let emu = LinkEmulator::start(target, lossy, Direction::CLEAR)
            .await
            .unwrap();
        for _ in 0..400 {
            c.send_to(&[1u8; 972], emu.addr()).await.unwrap();
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let lost = emu.to_target().lost.load(Ordering::Relaxed);
        let overflow = emu.to_target().overflow.load(Ordering::Relaxed);
        assert!((120..280).contains(&lost), "{lost}");
        assert!(overflow > 0, "a 64 KiB queue at 1 Mbit/s overflows");
    }
}
