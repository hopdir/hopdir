#![allow(clippy::unwrap_used, clippy::print_stdout)] // Test helpers fail loudly by design.

//! Owner side of milestone 07: leases recalled on change, chunk hashes for
//! delta transfer, and `READ_PACKED` with selective zstd.

use std::{
    num::NonZeroUsize,
    time::{Duration, Instant},
};

use hopdir_proto::{
    Body, ErrorBody, Frame, MessageKind,
    fs::{
        ChunkHashes, ChunkList, LeaseAcquire, LeaseRecall, LeaseRelease, Leased, NodePath, Open,
        Opened, PACK_RAW, PACK_ZSTD, Read, ReadPacked, Released,
    },
};
use hopdir_serve::{ServeSession, Server, ShareEntry, ShareRegistry, delta::chunk_bytes};
use tokio::sync::mpsc;

fn setup() -> (tempfile::TempDir, Server) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("docs")).unwrap();
    std::fs::write(dir.path().join("docs/a.txt"), b"one").unwrap();
    std::fs::write(dir.path().join("docs/b.txt"), b"two").unwrap();
    let shares = ShareRegistry::from_entries([ShareEntry {
        name: "S".into(),
        path: dir.path().to_owned(),
    }])
    .unwrap();
    (
        dir,
        Server::new(shares, NonZeroUsize::new(2).unwrap()).unwrap(),
    )
}

fn node(path: &[&str]) -> NodePath {
    NodePath {
        share: "S".into(),
        path: path.iter().map(|s| (*s).to_owned()).collect(),
    }
}

async fn ok<T: Body, R: Body>(s: &ServeSession, req: &T) -> R {
    let reply = s.handle(&Frame::request(9, req).unwrap()).await;
    assert_ne!(
        reply.kind.request(),
        MessageKind::ERROR,
        "{:?}",
        reply.decode_body::<ErrorBody>()
    );
    reply.decode_body().unwrap()
}

async fn recall(rx: &mut mpsc::UnboundedReceiver<Frame>, within: Duration) -> Option<Vec<u64>> {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        let f = tokio::time::timeout_at(deadline, rx.recv()).await.ok()??;
        if f.kind == MessageKind::LEASE_RECALL {
            return Some(f.decode_body::<LeaseRecall>().unwrap().leases);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leases_are_recalled_when_the_owner_changes_files() {
    let (dir, server) = setup();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let s = server.session(tx);

    // Start the watcher and let it go quiet first. macOS FSEvents keeps the
    // setup's writes back and delivers them with the next change, even
    // seconds later, which would also recall b.txt's lease below. That
    // extra recall is harmless (the client checks the version again), but
    // this test wants exact recalls.
    let w: Leased = ok(
        &s,
        &LeaseAcquire {
            node: node(&["docs"]),
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    std::fs::write(dir.path().join("docs/warm-up"), b"x").unwrap();
    assert_eq!(
        recall(&mut rx, Duration::from_secs(5)).await,
        Some(vec![w.lease])
    );
    assert_eq!(s.lease_count(), 0);

    let a: Leased = ok(
        &s,
        &LeaseAcquire {
            node: node(&["docs", "a.txt"]),
        },
    )
    .await;
    let b: Leased = ok(
        &s,
        &LeaseAcquire {
            node: node(&["docs", "b.txt"]),
        },
    )
    .await;
    let d: Leased = ok(
        &s,
        &LeaseAcquire {
            node: node(&["docs"]),
        },
    )
    .await;
    assert_eq!(a.attr.size, 3);
    assert_eq!(s.lease_count(), 3);

    // A local change on the owner recalls the file's lease and its folder's,
    // not the other file's.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let t = Instant::now();
    std::fs::write(dir.path().join("docs/a.txt"), b"changed").unwrap();
    // FSEvents may split them over two messages (one can carry a late
    // warm-up event for the folder), so collect until both are seen.
    let mut ids = Vec::new();
    while !(ids.contains(&a.lease) && ids.contains(&d.lease)) {
        let left = Duration::from_secs(5).saturating_sub(t.elapsed());
        ids.extend(recall(&mut rx, left).await.expect("no recall"));
    }
    let took = t.elapsed();
    ids.sort_unstable();
    assert_eq!(ids, vec![a.lease, d.lease]);
    println!("lease recalled {took:?} after the owner's change");
    assert!(took < Duration::from_secs(2));
    assert_eq!(s.lease_count(), 1);

    // Released leases are not recalled.
    let _: Released = ok(
        &s,
        &LeaseRelease {
            leases: vec![b.lease],
        },
    )
    .await;
    std::fs::write(dir.path().join("docs/b.txt"), b"changed").unwrap();
    assert_eq!(recall(&mut rx, Duration::from_millis(500)).await, None);
    assert_eq!(s.lease_count(), 0);

    // A missing node gets an error and no lease.
    let r = s
        .handle(
            &Frame::request(
                1,
                &LeaseAcquire {
                    node: node(&["nope"]),
                },
            )
            .unwrap(),
        )
        .await;
    assert_eq!(r.kind.request(), MessageKind::ERROR);
    assert_eq!(s.lease_count(), 0);

    // Unsharing recalls everything.
    let c: Leased = ok(
        &s,
        &LeaseAcquire {
            node: node(&["docs", "a.txt"]),
        },
    )
    .await;
    server.set_shares(ShareRegistry::default());
    assert_eq!(
        recall(&mut rx, Duration::from_secs(2)).await,
        Some(vec![c.lease])
    );
}

fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

#[tokio::test]
async fn chunk_hashes_describe_the_file() {
    let (dir, server) = setup();
    let data = noise(3 << 20, 7);
    std::fs::write(dir.path().join("f.bin"), &data).unwrap();
    let (tx, _rx) = mpsc::unbounded_channel();
    let s = server.session(tx);
    let o: Opened = ok(
        &s,
        &Open {
            node: node(&["f.bin"]),
        },
    )
    .await;
    let list: ChunkList = ok(&s, &ChunkHashes { handle: o.handle }).await;
    assert_eq!(list.version, o.attr.version);
    assert_eq!(list.chunks, chunk_bytes(&data));
    // Second time from the owner's memory.
    let again: ChunkList = ok(&s, &ChunkHashes { handle: o.handle }).await;
    assert_eq!(again, list);
}

fn unpack(mut raw: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut zstd_blocks = 0;
    while !raw.is_empty() {
        let enc = raw[0];
        let len = u32::from_be_bytes(raw[1..5].try_into().unwrap()) as usize;
        let body = &raw[5..5 + len];
        match enc {
            PACK_RAW => out.extend_from_slice(body),
            PACK_ZSTD => {
                zstd_blocks += 1;
                out.extend(zstd::decode_all(body).unwrap());
            }
            e => panic!("encoding {e}"),
        }
        raw = &raw[5 + len..];
    }
    (out, zstd_blocks)
}

#[tokio::test]
async fn packed_reads_compress_only_what_compresses() {
    let (dir, server) = setup();
    let text = "the quick brown fox jumps over the lazy dog\n"
        .repeat(60_000)
        .into_bytes();
    std::fs::write(dir.path().join("log.txt"), &text).unwrap();
    let rnd = noise(3 << 20, 9);
    std::fs::write(dir.path().join("rnd.bin"), &rnd).unwrap();
    std::fs::write(dir.path().join("photo.jpg"), &text).unwrap();
    let (tx, _rx) = mpsc::unbounded_channel();
    let s = server.session(tx);

    for (name, data, compressed) in [
        ("log.txt", &text, true),
        ("rnd.bin", &rnd, false),
        ("photo.jpg", &text, false),
    ] {
        let o: Opened = ok(
            &s,
            &Open {
                node: node(&[name]),
            },
        )
        .await;
        let read = Read {
            handle: o.handle,
            offset: 1000,
            len: 4 << 20,
        };
        let mut wire = Vec::new();
        s.handle_data(&Frame::request(0, &ReadPacked(read)).unwrap(), &mut wire)
            .await
            .unwrap();
        let (got, z) = unpack(&wire);
        assert_eq!(got, data[1000..].to_vec(), "{name}");
        assert_eq!(z > 0, compressed, "{name}");
        println!(
            "{name}: {} bytes of data, {} on the wire",
            got.len(),
            wire.len()
        );
    }
}
