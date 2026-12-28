#![allow(clippy::unwrap_used, clippy::print_stdout)] // Test helpers fail loudly by design.

//! The macOS mount's NFS server over two real devices (milestone 11),
//! driven by an NFS client library, so it runs on every OS: browsing, a
//! 10,000-file tree, reads against the milestone-04 copy path, changes that
//! reach the owner's disk and Trash (ADR 0075) or are refused with
//! `NFS3ERR_ROFS` (ADR 0076), and a device that goes offline vanishing.
//! Only `mount_nfs` itself needs macOS (checked by the owner).

use std::{
    io::Write as _,
    net::SocketAddr,
    num::NonZeroUsize,
    path::Path,
    time::{Duration, Instant},
};

use hopdir_core::{
    CopyOptions, Device, DeviceBook, Instance,
    net::{DeviceKey, NetConfig, RelaySetting},
    proto::fs::NodePath,
    serve::{Server, ShareEntry, ShareRegistry, TrashBin},
};
use nfs3_client::{
    Nfs3Connection, Nfs3ConnectionBuilder,
    nfs3_types::{
        nfs3::{
            self, COMMIT3args, CREATE3args, LOOKUP3args, MKDIR3args, Nfs3Result, READ3args,
            READDIRPLUS3args, REMOVE3args, RENAME3args, SETATTR3args, WRITE3args, createhow3,
            diropargs3, nfs_fh3, nfsstat3, sattr3, set_size3,
        },
        rpc::{auth_unix, opaque_auth},
        xdr_codec::Opaque,
    },
    tokio::{TokioConnector, TokioIo},
};
use tokio::net::TcpStream;

type Conn = Nfs3Connection<TokioIo<TcpStream>>;

const UID: u32 = 501;

fn config() -> NetConfig {
    let mut c = NetConfig::new(DeviceKey::generate());
    c.relay = RelaySetting::Disabled;
    c.lan_discovery = false;
    c
}

async fn connect(port: u16, export: &str) -> Conn {
    let auth = auth_unix::new(1, b"test", UID, 20, vec![]).unwrap();
    Nfs3ConnectionBuilder::new(TokioConnector, "127.0.0.1", export)
        .mount_port(port)
        .nfs3_port(port)
        .connect_from_privileged_port(false)
        .credential(opaque_auth::auth_unix(&auth).unwrap())
        .mount()
        .await
        .unwrap()
}

fn name(s: &str) -> nfs3::filename3<'static> {
    nfs3::filename3(Opaque::owned(s.as_bytes().to_vec()))
}

async fn lookup(c: &mut Conn, dir: &nfs_fh3, n: &str) -> Result<nfs_fh3, nfsstat3> {
    match c
        .lookup(&LOOKUP3args {
            what: diropargs3 {
                dir: dir.clone(),
                name: name(n),
            },
        })
        .await
        .unwrap()
    {
        Nfs3Result::Ok(ok) => Ok(ok.object),
        Nfs3Result::Err((e, _)) => Err(e),
    }
}

/// Entries of `dir` with handles and whether each is a folder (what a
/// client's `ls -l` gets from READDIRPLUS).
async fn list(c: &mut Conn, dir: &nfs_fh3) -> Result<Vec<(String, nfs_fh3, bool)>, nfsstat3> {
    let mut out = Vec::new();
    let mut cookie = 0;
    let mut cookieverf = nfs3::cookieverf3::default();
    loop {
        let page = match c
            .readdirplus(&READDIRPLUS3args {
                dir: dir.clone(),
                cookie,
                cookieverf,
                dircount: 64 << 10,
                maxcount: 256 << 10,
            })
            .await
            .unwrap()
        {
            Nfs3Result::Ok(p) => p,
            Nfs3Result::Err((e, _)) => return Err(e),
        };
        for e in page.reply.entries.0 {
            let is_dir = matches!(
                e.name_attributes,
                nfs3::post_op_attr::Some(ref a) if matches!(a.type_, nfs3::ftype3::NF3DIR)
            );
            let nfs3::post_op_fh3::Some(fh) = e.name_handle else {
                panic!("no handle")
            };
            out.push((String::from_utf8(e.name.0.to_vec()).unwrap(), fh, is_dir));
            cookie = e.cookie;
        }
        cookieverf = page.cookieverf;
        if page.reply.eof {
            out.sort_by(|a, b| a.0.cmp(&b.0));
            return Ok(out);
        }
    }
}

fn names(entries: &[(String, nfs_fh3, bool)]) -> Vec<&str> {
    entries.iter().map(|e| e.0.as_str()).collect()
}

/// Reads `size` bytes of `fh` in 1 MiB pieces, `conns.len()` at a time.
async fn read_file(conns: &mut [Conn], fh: &nfs_fh3, size: u64) -> Vec<u8> {
    const PIECE: u64 = 1 << 20;
    let mut out = vec![0u8; usize::try_from(size).unwrap()];
    let pieces = size.div_ceil(PIECE);
    let n = conns.len() as u64;
    let chunks: Vec<_> = conns
        .iter_mut()
        .enumerate()
        .map(|(i, c)| {
            let fh = fh.clone();
            async move {
                let mut got = Vec::new();
                let mut p = i as u64;
                while p < pieces {
                    let r = c
                        .read(&READ3args {
                            file: fh.clone(),
                            offset: p * PIECE,
                            count: PIECE as u32,
                        })
                        .await
                        .unwrap()
                        .unwrap();
                    got.push((p, r.data.to_vec()));
                    p += n;
                }
                got
            }
        })
        .collect();
    for list in futures_util::future::join_all(chunks).await {
        for (p, data) in list {
            let at = usize::try_from(p * PIECE).unwrap();
            out[at..at + data.len()].copy_from_slice(&data);
        }
    }
    out
}

fn rofs<T: std::fmt::Debug, E: std::fmt::Debug>(r: Nfs3Result<T, E>, what: &str) {
    assert!(
        matches!(r, Nfs3Result::Err((nfsstat3::NFS3ERR_ROFS, _))),
        "{what}: {r:?}"
    );
}

/// Where `rel` is in the test's Trash (one folder per deleted item).
fn binned(bin: &Path, rel: &str) -> std::path::PathBuf {
    std::fs::read_dir(bin)
        .unwrap()
        .map(|d| d.unwrap().path().join(rel))
        .find(|p| p.exists())
        .unwrap_or_else(|| panic!("{rel} is not in the Trash"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_nfs_server_shows_and_changes_online_devices() {
    let dir = tempfile::tempdir().unwrap();
    let docs = dir.path().join("docs");
    std::fs::create_dir_all(docs.join("sub")).unwrap();
    std::fs::write(docs.join("hello.txt"), "hello from the owner\n").unwrap();
    let mib = 64u64;
    let block: Vec<u8> = (0..1u32 << 20).map(|i| (i % 251) as u8).collect();
    let mut f = std::fs::File::create(docs.join("sub").join("big.bin")).unwrap();
    for _ in 0..mib {
        f.write_all(&block).unwrap();
    }
    f.write_all(b"tail").unwrap();
    drop(f);
    let big_size = (mib << 20) + 4;
    let tree = dir.path().join("tree");
    for d in 0..100 {
        let sub = tree.join(format!("d{d:03}"));
        std::fs::create_dir_all(&sub).unwrap();
        for f in 0..100 {
            std::fs::write(sub.join(format!("f{f:03}.txt")), b"x").unwrap();
        }
    }

    let (owner_cfg, client_cfg) = (config(), config());
    let (owner_key, client_key) = (owner_cfg.key.public(), client_cfg.key.public());
    let shares = ShareRegistry::from_entries([
        ShareEntry {
            name: "docs".into(),
            path: docs.clone(),
        },
        ShareEntry {
            name: "tree".into(),
            path: tree,
        },
    ])
    .unwrap();
    let bin = dir.path().join("bin");
    let server = Server::with_trash(
        shares,
        NonZeroUsize::new(2).unwrap(),
        TrashBin::Folder(bin.clone()),
    )
    .unwrap();
    server.set_writers([client_key].into());
    let owner_server = server.clone();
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
    let owner_addrs: Vec<SocketAddr> = owner.node().addr().ip_addrs().copied().collect();
    let mut book = DeviceBook::default();
    book.insert(Device {
        name: "owner".into(),
        key: owner_key,
        addrs: owner_addrs,
    })
    .unwrap();
    let client = Instance::with_parts(client_cfg, book, None)
        .await
        .unwrap()
        .keep_connected();
    let deadline = Instant::now() + Duration::from_secs(15);
    let fs = loop {
        if let Ok(fs) = client.remote("owner").await
            && client.device_states().iter().all(|d| d.online)
        {
            break fs;
        }
        assert!(Instant::now() < deadline, "owner never came online");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    let nfs = hopdir_core::mount::serve_nfs(&client, UID, 20)
        .await
        .unwrap();
    let mut c = connect(nfs.port(), nfs.export()).await;
    let root = c.root_nfs_fh3();

    // Browsing.
    // The `._` names carry the computers' icons for Finder (ADR 0112).
    assert_eq!(
        names(&list(&mut c, &root).await.unwrap()),
        ["._owner", "owner"]
    );
    let owner_fh = lookup(&mut c, &root, "owner").await.unwrap();
    assert_eq!(
        names(&list(&mut c, &owner_fh).await.unwrap()),
        ["._Icon\r", "docs", "tree"]
    );
    let docs_fh = lookup(&mut c, &owner_fh, "docs").await.unwrap();
    assert_eq!(
        names(&list(&mut c, &docs_fh).await.unwrap()),
        ["hello.txt", "sub"]
    );
    let hello = lookup(&mut c, &docs_fh, "hello.txt").await.unwrap();
    let r = c
        .read(&READ3args {
            file: hello.clone(),
            offset: 0,
            count: 4096,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&r.data[..], b"hello from the owner\n");
    assert!(r.eof);

    // `ls -R` of 10,000 files: list every folder, and get every entry's
    // attributes (READDIRPLUS carries them).
    let tree_fh = lookup(&mut c, &owner_fh, "tree").await.unwrap();
    for round in ["cold", "warm"] {
        let t = Instant::now();
        let mut n = 0;
        let mut stack = vec![tree_fh.clone()];
        while let Some(d) = stack.pop() {
            for (_, fh, is_dir) in list(&mut c, &d).await.unwrap() {
                n += 1;
                if is_dir {
                    stack.push(fh);
                }
            }
        }
        assert_eq!(n, 10_100);
        println!("ls -R of {n} entries over NFS ({round}): {:?}", t.elapsed());
    }

    // Reads: the whole file, 1 MiB pieces, 1 and 8 at a time, against the
    // milestone-04 copy path.
    let sub = lookup(&mut c, &docs_fh, "sub").await.unwrap();
    let big = lookup(&mut c, &sub, "big.bin").await.unwrap();
    let node = NodePath {
        share: "docs".into(),
        path: vec!["sub".into(), "big.bin".into()],
    };
    let out = dir.path().join("out.bin");
    let reference = hopdir_core::copy_file(&fs, &node, &out, CopyOptions::default(), |_| {})
        .await
        .unwrap()
        .rate()
        / 1e6;
    let expected = std::fs::read(docs.join("sub").join("big.bin")).unwrap();
    for parallel in [1usize, 8] {
        let mut conns = Vec::new();
        for _ in 0..parallel {
            conns.push(connect(nfs.port(), nfs.export()).await);
        }
        let t = Instant::now();
        let data = read_file(&mut conns, &big, big_size).await;
        let took = t.elapsed();
        assert!(data == expected, "content differs");
        let rate = big_size as f64 / took.as_secs_f64() / 1e6;
        println!(
            "read {mib} MiB over NFS, {parallel} at a time: {rate:.0} MB/s ({:.0}% of copy_file at {reference:.0} MB/s)",
            rate / reference * 100.0
        );
    }

    // A file written in 256 KiB pieces, 8 at a time, as macOS does; then it
    // is on the owner's disk.
    let at = |n: &str| diropargs3 {
        dir: docs_fh.clone(),
        name: name(n),
    };
    let new = c
        .create(&CREATE3args {
            where_: at("new.bin"),
            how: createhow3::GUARDED(sattr3::default()),
        })
        .await
        .unwrap()
        .unwrap()
        .obj
        .unwrap();
    let t = Instant::now();
    let mut conns = Vec::new();
    for _ in 0..8 {
        conns.push(connect(nfs.port(), nfs.export()).await);
    }
    const PIECE: usize = 256 << 10;
    let n = conns.len();
    let writes = conns.iter_mut().enumerate().map(|(i, c)| {
        let (new, data) = (new.clone(), &expected);
        async move {
            for (p, piece) in data.chunks(PIECE).enumerate().skip(i).step_by(n) {
                c.write(&WRITE3args {
                    file: new.clone(),
                    offset: (p * PIECE) as u64,
                    count: piece.len() as u32,
                    stable: nfs3::stable_how::UNSTABLE,
                    data: Opaque::borrowed(piece),
                })
                .await
                .unwrap()
                .unwrap();
            }
        }
    });
    futures_util::future::join_all(writes).await;
    c.commit(&COMMIT3args {
        file: new.clone(),
        offset: 0,
        count: 0,
    })
    .await
    .unwrap()
    .unwrap();
    println!(
        "wrote {mib} MiB over NFS: {:.0} MB/s",
        big_size as f64 / t.elapsed().as_secs_f64() / 1e6
    );
    assert!(std::fs::read(docs.join("new.bin")).unwrap() == expected);
    // Renamed and, through the same handle, read again through the cache.
    c.rename(&RENAME3args {
        from: at("new.bin"),
        to: at("renamed.bin"),
    })
    .await
    .unwrap()
    .unwrap();
    assert!(read_file(std::slice::from_mut(&mut c), &new, big_size).await == expected);
    // Deleted: in the owner's Trash, whole.
    c.remove(&REMOVE3args {
        object: at("renamed.bin"),
    })
    .await
    .unwrap()
    .unwrap();
    assert!(!docs.join("renamed.bin").exists());
    assert!(std::fs::read(binned(&bin, "renamed.bin")).unwrap() == expected);

    // The owner lets this device only read: at once, every change fails.
    owner_server.set_writers([].into());
    let t = Instant::now();
    while fs.writable() {
        assert!(t.elapsed() < Duration::from_secs(5), "not told");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    println!("told of the new rights after {:?}", t.elapsed());
    rofs(
        c.create(&CREATE3args {
            where_: diropargs3 {
                dir: docs_fh.clone(),
                name: name("new.txt"),
            },
            how: createhow3::UNCHECKED(sattr3::default()),
        })
        .await
        .unwrap(),
        "create",
    );
    rofs(
        c.mkdir(&MKDIR3args {
            where_: diropargs3 {
                dir: docs_fh.clone(),
                name: name("newdir"),
            },
            attributes: sattr3::default(),
        })
        .await
        .unwrap(),
        "mkdir",
    );
    rofs(
        c.setattr(&SETATTR3args {
            object: hello.clone(),
            new_attributes: sattr3 {
                size: set_size3::Some(0),
                ..sattr3::default()
            },
            guard: nfs3::sattrguard3::None,
        })
        .await
        .unwrap(),
        "truncate",
    );
    assert_eq!(
        std::fs::read_to_string(docs.join("hello.txt")).unwrap(),
        "hello from the owner\n",
        "the owner's file is untouched"
    );

    // The owner goes offline: the root no longer lists it, and its handles
    // are stale.
    let t = Instant::now();
    owner.shutdown().await;
    loop {
        if names(&list(&mut c, &root).await.unwrap()).is_empty() {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "owner still listed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    println!("offline device left the NFS root after {:?}", t.elapsed());
    assert_eq!(
        list(&mut c, &docs_fh).await.err(),
        Some(nfsstat3::NFS3ERR_STALE)
    );
    assert_eq!(
        lookup(&mut c, &root, "owner").await,
        Err(nfsstat3::NFS3ERR_NOENT)
    );

    drop(c);
    nfs.stop();
    client.shutdown().await;
}

/// A device that shares folders sees them in its own mount, under its own
/// name, read through the same request handling and path checks as another
/// device's (ADR 0047).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_nfs_server_shows_this_devices_own_shares() {
    let dir = tempfile::tempdir().unwrap();
    let docs = dir.path().join("docs");
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::write(docs.join("hello.txt"), "hello from this mac\n").unwrap();
    std::fs::write(dir.path().join("secret.txt"), "outside the share\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.path().join("secret.txt"), docs.join("out")).unwrap();

    let shares = ShareRegistry::from_entries([ShareEntry {
        name: "docs".into(),
        path: docs.clone(),
    }])
    .unwrap();
    let server = Server::new(shares, NonZeroUsize::new(2).unwrap()).unwrap();
    let me = Instance::with_parts(config(), DeviceBook::default(), Some(server))
        .await
        .unwrap();
    let nfs = hopdir_core::mount::serve_nfs(&me, UID, 20).await.unwrap();
    let mut c = connect(nfs.port(), nfs.export()).await;
    let root = c.root_nfs_fh3();

    // Without a name it cannot list itself.
    assert!(names(&list(&mut c, &root).await.unwrap()).is_empty());
    me.set_self_name(Some("mac".into()));
    assert_eq!(names(&list(&mut c, &root).await.unwrap()), ["._mac", "mac"]);

    let mac = lookup(&mut c, &root, "mac").await.unwrap();
    assert_eq!(
        names(&list(&mut c, &mac).await.unwrap()),
        ["._Icon\r", "docs"]
    );
    let docs_fh = lookup(&mut c, &mac, "docs").await.unwrap();
    let hello = lookup(&mut c, &docs_fh, "hello.txt").await.unwrap();
    let r = c
        .read(&READ3args {
            file: hello,
            offset: 0,
            count: 4096,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&r.data[..], b"hello from this mac\n");

    // Nothing outside the share is reachable: not by "..", not by a link.
    for n in ["..", "../secret.txt", "secret.txt"] {
        if let Ok(fh) = lookup(&mut c, &docs_fh, n).await {
            let listed = list(&mut c, &fh)
                .await
                .map(|l| l.into_iter().map(|e| e.0).collect::<Vec<_>>());
            assert!(
                !listed.is_ok_and(|l| l.iter().any(|n| n == "secret.txt")),
                "{n} escaped the share"
            );
        }
    }
    #[cfg(unix)]
    if let Ok(fh) = lookup(&mut c, &docs_fh, "out").await {
        let r = c
            .read(&READ3args {
                file: fh,
                offset: 0,
                count: 4096,
            })
            .await
            .unwrap();
        assert!(
            !matches!(r, Nfs3Result::Ok(ref ok) if &ok.data[..] == b"outside the share\n"),
            "a link led out of the share"
        );
    }

    // Its own folders can be changed through it like the others.
    assert!(matches!(
        c.create(&CREATE3args {
            where_: diropargs3 {
                dir: docs_fh.clone(),
                name: name("new.txt"),
            },
            how: createhow3::UNCHECKED(sattr3::default()),
        })
        .await
        .unwrap(),
        Nfs3Result::Ok(_)
    ));
    assert!(docs.join("new.txt").exists());

    drop(c);
    nfs.stop();
    me.shutdown().await;
}
