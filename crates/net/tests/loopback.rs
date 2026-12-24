#![allow(clippy::unwrap_used)] // Test helpers fail loudly by design.

//! End-to-end tests over real sockets on this machine. They run on every OS.
//! NAT, relay and bad-network scenarios live in `crates/testnet` (Linux).

use std::time::{Duration, Instant};

use hopdir_net::{
    Backoff, ConnectError, DeviceKey, NetConfig, Node, PathKind, PeerLink, RelaySetting,
};
use hopdir_proto::{Frame, MessageKind, Offer, VersionRange};

const T: Duration = Duration::from_secs(20);

fn config() -> NetConfig {
    let mut c = NetConfig::new(DeviceKey::generate());
    c.relay = RelaySetting::Disabled;
    c.lan_discovery = false;
    c
}

/// Two nodes that know each other's direct addresses and allow each other.
async fn pair_with(a: NetConfig, b: NetConfig) -> (Node, Node) {
    let a = Node::bind(a).await.unwrap();
    let b = Node::bind(b).await.unwrap();
    a.allow().insert(b.id());
    b.allow().insert(a.id());
    a.add_peer_addr(b.addr());
    b.add_peer_addr(a.addr());
    (a, b)
}

async fn pair() -> (Node, Node) {
    pair_with(config(), config()).await
}

async fn connect(a: &Node, b: &Node) -> (hopdir_net::PeerConnection, hopdir_net::PeerConnection) {
    let (ca, cb) = tokio::time::timeout(T, async {
        tokio::join!(a.connect(b.id()), async { b.accept().await.unwrap() })
    })
    .await
    .expect("connect timed out");
    (ca.unwrap(), cb.unwrap())
}

#[tokio::test]
async fn connect_ping_and_direct_path() {
    let (a, b) = pair().await;
    let (ca, cb) = connect(&a, &b).await;
    assert_eq!(ca.peer(), b.id());
    assert_eq!(cb.peer(), a.id());
    assert_eq!(ca.session().version, hopdir_proto::ProtocolVersion::CURRENT);
    let rtt = ca.ping(T).await.unwrap();
    assert!(rtt < Duration::from_secs(1), "{rtt:?}");
    cb.ping(T).await.unwrap(); // the control stream works both ways
    assert_eq!(
        ca.path_kind(),
        PathKind::Direct,
        "{:?}",
        ca.describe_paths()
    );
    assert!(ca.same_network(), "{:?}", ca.describe_paths());
}

#[tokio::test]
async fn requests_are_pipelined_and_errors_come_back() {
    let (a, b) = pair().await;
    let (ca, cb) = connect(&a, &b).await;

    // Server: echo LOOKUP bodies, refuse writes as read-only.
    tokio::spawn(async move {
        while let Some(req) = cb.next_request().await {
            if req.frame.kind.is_write() {
                req.respond_error(hopdir_proto::ErrorCode::READ_ONLY, "read-only")
                    .unwrap();
            } else {
                let echo = Frame::new(req.frame.kind, 0, &req.frame.decode_body::<u64>().unwrap())
                    .unwrap();
                req.respond(echo).unwrap();
            }
        }
    });

    let calls = (0..64u64).map(|i| {
        let ca = ca.clone();
        async move {
            let r = ca
                .request(Frame::new(MessageKind::LOOKUP, 0, &i).unwrap())
                .await
                .unwrap();
            assert_eq!(r.kind, MessageKind::LOOKUP.response());
            assert_eq!(r.decode_body::<u64>().unwrap(), i);
        }
    });
    futures_join_all(calls).await;

    let err = ca
        .request(Frame::new(MessageKind::WRITE, 0, &0u64).unwrap())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("read-only"), "{err}");
}

#[tokio::test]
async fn data_stream_does_not_block_control_messages() {
    let (a, b) = pair().await;
    let (ca, cb) = connect(&a, &b).await;
    const LEN: usize = 32 * 1024 * 1024;

    // Server: answer each data request with LEN bytes.
    tokio::spawn(async move {
        while let Some(mut d) = cb.next_data().await {
            assert_eq!(d.frame.kind, MessageKind::READ);
            let chunk = vec![0xA5u8; 1 << 20];
            for _ in 0..LEN / chunk.len() {
                d.send.write_all(&chunk).await.unwrap();
            }
            d.send.finish().unwrap();
        }
    });

    let req = Frame::new(MessageKind::READ, 1, &0u64).unwrap();
    let (_send, mut recv) = ca.open_data(&req).await.unwrap();
    let reader = tokio::spawn(async move {
        let start = Instant::now();
        let data = recv.read_to_end(LEN + 1).await.unwrap();
        (data, start.elapsed())
    });
    // Pings keep flowing while the transfer runs.
    for _ in 0..5 {
        ca.ping(Duration::from_secs(2)).await.unwrap();
    }
    let (data, took) = reader.await.unwrap();
    assert_eq!(data.len(), LEN);
    assert!(data.iter().all(|&b| b == 0xA5));
    eprintln!(
        "loopback data stream: {} MiB in {took:?} ({:.0} MB/s, {} build)",
        LEN >> 20,
        LEN as f64 / took.as_secs_f64() / 1e6,
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    );
}

#[tokio::test]
async fn unknown_devices_are_refused() {
    let (a, b) = pair().await;
    b.allow().remove(&a.id());
    let err = tokio::time::timeout(T, a.connect(b.id()))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(err, ConnectError::Connect { .. } | ConnectError::Conn(_)),
        "{err}"
    );
    // Nothing reaches the application on the refusing side.
    assert!(
        tokio::time::timeout(Duration::from_millis(500), b.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn version_mismatch_gives_a_clear_error_on_both_sides() {
    let mut old = config();
    old.offer = Offer {
        versions: VersionRange::new(1, 1),
        // Fixed here so the message does not follow the workspace version.
        software: "hopdir 0.0.0".into(),
        ..old.offer
    };
    let mut new = config();
    new.offer = Offer {
        versions: VersionRange::new(2, 3),
        software: "hopdir 9.0.0".into(),
        ..new.offer
    };
    let (old, new) = pair_with(old, new).await;

    let (dial, accept) = tokio::time::timeout(T, async {
        tokio::join!(new.connect(old.id()), async { old.accept().await.unwrap() })
    })
    .await
    .unwrap();

    let dial = dial.unwrap_err();
    assert!(dial.is_permanent());
    assert_eq!(
        dial.to_string(),
        "incompatible Hopdir versions: this device speaks protocol 2 to 3, the other device speaks protocol 1. Update Hopdir on the other device. (other device runs hopdir 0.0.0)"
    );
    let accept = accept.unwrap_err();
    assert_eq!(
        accept.to_string(),
        "incompatible Hopdir versions: this device speaks protocol 1, the other device speaks protocol 2 to 3. Update Hopdir on this device. (other device runs hopdir 9.0.0)"
    );
}

#[tokio::test]
async fn revoking_a_device_closes_its_connection_quickly() {
    let (a, b) = pair().await;
    let (ca, _cb) = connect(&a, &b).await;
    let start = Instant::now();
    b.allow().remove(&a.id());
    tokio::time::timeout(Duration::from_secs(5), ca.closed())
        .await
        .expect("connection not closed after revocation");
    eprintln!("revocation closed the connection in {:?}", start.elapsed());
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn link_reconnects_after_the_connection_drops() {
    let (a, b) = pair().await;
    // B keeps accepting and answering pings (answered automatically).
    let b2 = b.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Some(Ok(c)) = b2.accept().await {
            held.push(c);
        }
    });
    let link = PeerLink::spawn(a.clone(), b.id(), Backoff::default());
    let first = tokio::time::timeout(T, link.connection()).await.unwrap();
    first.ping(T).await.unwrap();

    let start = Instant::now();
    first.close();
    let second = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let c = link.connection().await;
            if !c.is_closed() && c.quic().stable_id() != first.quic().stable_id() {
                return c;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("no reconnect within 5 s");
    second.ping(T).await.unwrap();
    eprintln!("link reconnected in {:?}", start.elapsed());
}

#[tokio::test]
async fn device_key_is_the_node_identity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("device.key");
    let key = DeviceKey::load_or_create(&path).unwrap();
    let mut c = config();
    c.key = key.clone();
    let node = Node::bind(c).await.unwrap();
    assert_eq!(node.id(), key.public());
    assert_eq!(
        DeviceKey::load_or_create(&path).unwrap().public(),
        node.id()
    );
}

/// Runs all futures concurrently, so the requests really are in flight together.
async fn futures_join_all<F>(futs: impl Iterator<Item = F>)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let handles: Vec<_> = futs.map(tokio::spawn).collect();
    for h in handles {
        h.await.unwrap();
    }
}
