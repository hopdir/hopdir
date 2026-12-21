//! Read throughput of the serving path (README §8.6).
//!
//! ```text
//! cargo run --release -p hopdir-serve --example read_bench -- [file] [MiB per READ]
//! ```
//!
//! Without a file it creates a 1 GiB file in a temporary folder. It reports:
//! 1. the handler alone: `READ` requests answered into memory
//!    (compio reads, several in flight);
//! 2. end to end over iroh on this machine: open, then pipelined `READ`s
//!    on parallel data streams.

#![allow(clippy::unwrap_used, clippy::print_stdout)]

use std::{num::NonZeroUsize, path::PathBuf, time::Instant};

use hopdir_net::{DeviceKey, NetConfig, Node, RelaySetting};
use hopdir_proto::{
    Frame,
    fs::{NodePath, Open, Opened, Read},
};
use hopdir_serve::{Server, ShareEntry, ShareRegistry};

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let tmp = tempfile::tempdir().unwrap();
    let file = match args.next() {
        Some(f) => PathBuf::from(f),
        None => {
            let f = tmp.path().join("bench.bin");
            let chunk: Vec<u8> = (0..1 << 20).map(|i: u32| (i * 7) as u8).collect();
            let mut out = std::fs::File::create(&f).unwrap();
            for _ in 0..1024 {
                std::io::Write::write_all(&mut out, &chunk).unwrap();
            }
            f
        }
    };
    let per_read: u32 = args.next().map_or(4, |s| s.parse().unwrap()) << 20;
    let file = std::fs::canonicalize(file).unwrap();
    let size = std::fs::metadata(&file).unwrap().len();
    let shares = ShareRegistry::from_entries([ShareEntry {
        name: "B".into(),
        path: file.parent().unwrap().to_owned(),
    }])
    .unwrap();
    let server = Server::new(shares, NonZeroUsize::new(2).unwrap()).unwrap();
    let node = NodePath::root("B").child(file.file_name().unwrap().to_str().unwrap());
    println!(
        "file {} ({} MiB), {} MiB per READ",
        file.display(),
        size >> 20,
        per_read >> 20
    );

    // 1. Handler only.
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let session = server.session(tx);
    let opened: Opened = session
        .handle(&Frame::request(1, &Open { node: node.clone() }).unwrap())
        .await
        .decode_body()
        .unwrap();
    for round in 0..3 {
        let start = Instant::now();
        let mut total = 0usize;
        let mut offset = 0u64;
        while offset < size {
            let req = Frame::request(
                1,
                &Read {
                    handle: opened.handle,
                    offset,
                    len: per_read,
                },
            )
            .unwrap();
            let mut out = Vec::with_capacity(per_read as usize);
            session.handle_data(&req, &mut out).await.unwrap();
            total += out.len();
            offset += u64::from(per_read);
        }
        let s = start.elapsed().as_secs_f64();
        println!(
            "handler round {round}: {} MiB in {s:.3} s = {:.0} MB/s",
            total >> 20,
            total as f64 / s / 1e6
        );
    }

    // 2. End to end over iroh on loopback.
    let config = || {
        let mut c = NetConfig::new(DeviceKey::generate());
        c.relay = RelaySetting::Disabled;
        c.lan_discovery = false;
        c
    };
    let owner = Node::bind(config()).await.unwrap();
    let client = Node::bind(config()).await.unwrap();
    owner.allow().insert(client.id());
    client.allow().insert(owner.id());
    client.add_peer_addr(owner.addr());
    let owner_id = owner.id();
    let serving = server.clone();
    tokio::spawn(async move {
        while let Some(Ok(conn)) = owner.accept().await {
            let s = serving.clone();
            tokio::spawn(async move { s.serve(conn).await });
        }
    });
    let conn = client.connect(owner_id).await.unwrap();
    let opened: Opened = conn
        .request(Frame::request(0, &Open { node }).unwrap())
        .await
        .unwrap()
        .decode()
        .unwrap();
    for in_flight in [1usize, 4, 16] {
        let start = Instant::now();
        let mut offsets = (0..size).step_by(per_read as usize);
        let mut tasks = std::collections::VecDeque::new();
        let mut total = 0usize;
        loop {
            while tasks.len() < in_flight {
                let Some(offset) = offsets.next() else { break };
                let conn = conn.clone();
                tasks.push_back(tokio::spawn(async move {
                    let req = Frame::request(
                        0,
                        &Read {
                            handle: opened.handle,
                            offset,
                            len: per_read,
                        },
                    )
                    .unwrap();
                    let (_send, mut recv) = conn.open_data(&req).await.unwrap();
                    recv.read_to_end(per_read as usize).await.unwrap().len()
                }));
            }
            let Some(t) = tasks.pop_front() else { break };
            total += t.await.unwrap();
        }
        let s = start.elapsed().as_secs_f64();
        println!(
            "iroh loopback, {in_flight:2} READs in flight: {} MiB in {s:.2} s = {:.0} MB/s",
            total >> 20,
            total as f64 / s / 1e6
        );
    }
}
