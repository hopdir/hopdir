#![allow(clippy::unwrap_used)] // Test helpers fail loudly by design.

//! Two devices on this machine: listing, copying, and resuming an
//! interrupted copy (milestone 04).

use std::{num::NonZeroUsize, path::Path, time::Duration};

use hopdir_core::{
    CopyOptions, Device, DeviceBook, Instance, Progress, RemoteFs,
    net::{DeviceKey, NetConfig, RelaySetting},
    proto::fs::{NodeKind, NodePath},
    serve::{Server, ShareEntry, ShareRegistry},
};

struct Pair {
    _dirs: tempfile::TempDir,
    owner: Instance,
    client: Instance,
    share: std::path::PathBuf,
}

fn config() -> NetConfig {
    let mut c = NetConfig::new(DeviceKey::generate());
    c.relay = RelaySetting::Disabled;
    c.lan_discovery = false;
    c
}

async fn pair() -> Pair {
    let dirs = tempfile::tempdir().unwrap();
    let share = dirs.path().join("share");
    std::fs::create_dir_all(share.join("folder").join("deep")).unwrap();
    std::fs::write(share.join("folder").join("one.txt"), b"one").unwrap();
    std::fs::write(share.join("folder").join("deep").join("two.txt"), b"two").unwrap();
    let big: Vec<u8> = (0..(48u32 << 20)).map(|i| (i % 249) as u8).collect();
    std::fs::write(share.join("big.bin"), &big).unwrap();
    for i in 0..10_000 {
        if i == 0 {
            std::fs::create_dir(share.join("many")).unwrap();
        }
        std::fs::write(share.join("many").join(format!("f{i:05}")), b"x").unwrap();
    }

    let owner_cfg = config();
    let client_cfg = config();
    let owner_key = owner_cfg.key.public();
    let client_key = client_cfg.key.public();

    let shares = ShareRegistry::from_entries([ShareEntry {
        name: "S".into(),
        path: share.clone(),
    }])
    .unwrap();
    let server = Server::new(shares, NonZeroUsize::new(2).unwrap()).unwrap();
    let mut owner_book = DeviceBook::default();
    owner_book
        .insert(Device {
            name: "client".into(),
            key: client_key,
            addrs: vec![],
        })
        .unwrap();
    let owner = Instance::with_parts(owner_cfg, owner_book, Some(server))
        .await
        .unwrap();

    let mut client_book = DeviceBook::default();
    client_book
        .insert(Device {
            name: "owner".into(),
            key: owner_key,
            addrs: owner.node().addr().ip_addrs().copied().collect(),
        })
        .unwrap();
    let client = Instance::with_parts(client_cfg, client_book, None)
        .await
        .unwrap();
    Pair {
        _dirs: dirs,
        owner,
        client,
        share: std::fs::canonicalize(share).unwrap(),
    }
}

async fn remote(p: &Pair) -> RemoteFs {
    tokio::time::timeout(Duration::from_secs(20), p.client.remote("owner"))
        .await
        .unwrap()
        .unwrap()
}

fn node(path: &[&str]) -> NodePath {
    NodePath {
        share: "S".into(),
        path: path.iter().map(|s| (*s).to_owned()).collect(),
    }
}

#[tokio::test]
async fn lists_shares_and_a_10k_folder() {
    let p = pair().await;
    let fs = remote(&p).await;
    let shares = fs.list_shares().await.unwrap();
    assert_eq!(shares.len(), 1);
    let start = std::time::Instant::now();
    let many = fs.readdir(&node(&["many"])).await.unwrap();
    let took = start.elapsed();
    assert_eq!(many.len(), 10_000);
    assert!(many.windows(2).all(|w| w[0].name < w[1].name));
    assert!(
        many.iter()
            .all(|e| e.attr.kind == NodeKind::File && e.attr.size == 1)
    );
    eprintln!("listing 10,000 entries on loopback took {took:?}");
    // Unknown devices are refused by name before any network traffic.
    assert!(p.client.remote("nobody").await.is_err());
    p.owner.shutdown().await;
}

#[tokio::test]
async fn copies_a_file_and_a_tree() {
    let p = pair().await;
    let fs = remote(&p).await;
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("big.bin");
    let report = hopdir_core::copy_file(
        &fs,
        &node(&["big.bin"]),
        &dest,
        CopyOptions::default(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(report.bytes, 48 << 20);
    assert_eq!(report.resumed_from, 0);
    assert_same(&p.share.join("big.bin"), &dest);
    assert!(!out.path().join("big.bin.hopdir-part").exists());
    assert!(!out.path().join("big.bin.hopdir-part.meta").exists());
    eprintln!("48 MiB over loopback: {:.0} MB/s", report.rate() / 1e6);

    let tree = out.path().join("copy");
    let reports = hopdir_core::copy_tree(
        &fs,
        &node(&["folder"]),
        &tree,
        CopyOptions::default(),
        |_, _| {},
    )
    .await
    .unwrap();
    assert_eq!(reports.len(), 2);
    assert_eq!(
        std::fs::read(tree.join("deep").join("two.txt")).unwrap(),
        b"two"
    );

    // A folder is refused by copy_file.
    let err = hopdir_core::copy_file(
        &fs,
        &node(&["folder"]),
        &out.path().join("x"),
        CopyOptions::default(),
        |_| {},
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("directory"), "{err}");
}

#[tokio::test]
async fn an_interrupted_copy_resumes() {
    let p = pair().await;
    let fs = remote(&p).await;
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("big.bin");
    let slow = CopyOptions {
        chunk: 256 << 10,
        in_flight: 2,
        resume: true,
    };

    // Interrupt after about 16 MiB by dropping the copy future, as a killed
    // process or a lost connection would.
    let big = node(&["big.bin"]);
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let mut stop_tx = Some(stop_tx);
    let copy = hopdir_core::copy_file(&fs, &big, &dest, slow, |pr: Progress| {
        if pr.done >= 16 << 20
            && let Some(tx) = stop_tx.take()
        {
            let _ = tx.send(());
        }
    });
    tokio::select! {
        r = copy => panic!("copy finished before the interruption: {r:?}"),
        _ = stop_rx => {}
    }
    let part = out.path().join("big.bin.hopdir-part");
    let partial = std::fs::metadata(&part).unwrap().len();
    assert!((16 << 20..48 << 20).contains(&partial), "{partial}");
    assert!(!dest.exists());

    let report = hopdir_core::copy_file(
        &fs,
        &node(&["big.bin"]),
        &dest,
        CopyOptions::default(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(report.resumed_from, partial);
    assert_same(&p.share.join("big.bin"), &dest);
}

#[tokio::test]
async fn a_changed_source_restarts_the_copy() {
    let p = pair().await;
    let fs = remote(&p).await;
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("one.txt");
    // A stale part file from another version of the file.
    std::fs::write(out.path().join("one.txt.hopdir-part"), b"stale-data").unwrap();
    std::fs::write(
        out.path().join("one.txt.hopdir-part.meta"),
        "hopdir-part v1\nsize 3\nversion 1\n",
    )
    .unwrap();
    let report = hopdir_core::copy_file(
        &fs,
        &node(&["folder", "one.txt"]),
        &dest,
        CopyOptions::default(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(report.resumed_from, 0);
    assert_eq!(std::fs::read(&dest).unwrap(), b"one");
}

fn assert_same(a: &Path, b: &Path) {
    let (x, y) = (std::fs::read(a).unwrap(), std::fs::read(b).unwrap());
    assert!(
        x.len() == y.len() && x == y,
        "{} and {} differ",
        a.display(),
        b.display()
    );
}
