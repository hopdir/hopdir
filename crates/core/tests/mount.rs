#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::print_stdout)] // Test helpers fail loudly by design.

//! The combined file system through a real FUSE mount (milestone 09): two
//! daemons, one sharing folders and one mounting them. Browsing, reads and
//! changes work, writes fail with EROFS once the owner allows only reading, a 10,000-file tree lists quickly, and a
//! device that goes offline vanishes from the mount and comes back.
//!
//! Needs `/dev/fuse` and the right to mount (root, or `fusermount3`);
//! prints SKIPPED otherwise.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use hopdir_core::{
    Daemon, Home, Settings,
    ipc::{Client, Request, Response},
};
use tokio::sync::oneshot;

struct Running {
    daemon: Arc<Daemon>,
    client: Client,
    stop: Option<oneshot::Sender<()>>,
    done: tokio::task::JoinHandle<()>,
}

impl Running {
    async fn stop(mut self) {
        let _ = self.stop.take().unwrap().send(());
        self.done.await.unwrap();
    }
}

async fn start(home: &Home, port: u16) -> Running {
    Settings {
        lan_discovery: Some(false),
        // Named after its folder, as the tests pair it (ADR 0041).
        name: home
            .dir()
            .file_name()
            .map(|n| n.to_string_lossy().into_owned()),
        cache_key_in_file: true,
        port,
        ..Settings::load(home).unwrap_or_default()
    }
    .save(home)
    .unwrap();
    let daemon = Daemon::start(home.clone(), None).await.unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let done = tokio::spawn({
        let d = Arc::clone(&daemon);
        async move {
            d.run(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
        }
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    let client = loop {
        match Client::connect(home.dir()).await {
            Ok(c) => break c,
            Err(e) if Instant::now() > deadline => panic!("daemon did not come up: {e}"),
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    };
    Running {
        daemon,
        client,
        stop: Some(tx),
        done,
    }
}

fn id(r: Response) -> String {
    match r {
        Response::Status(s) => s.id,
        r => panic!("{r:?}"),
    }
}

fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Runs blocking file system calls off the runtime that serves the mount.
async fn fs<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

fn names(dir: &Path) -> std::io::Result<Vec<String>> {
    let mut v: Vec<String> = std::fs::read_dir(dir)?
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    Ok(v)
}

/// Waits until `cond` holds; returns how long it took.
async fn until(what: &str, limit: Duration, mut cond: impl FnMut() -> bool) -> Duration {
    let start = Instant::now();
    loop {
        if cond() {
            return start.elapsed();
        }
        assert!(start.elapsed() < limit, "{what}: not within {limit:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Files and folders below `dir`, like `ls -R`: every folder listed, every
/// entry stat'ed.
fn walk(dir: &Path) -> usize {
    let mut n = 0;
    let mut stack = vec![dir.to_owned()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            let m = std::fs::symlink_metadata(e.path()).unwrap();
            n += 1;
            if m.is_dir() {
                stack.push(e.path());
            }
        }
    }
    n
}

fn erofs(r: std::io::Result<impl std::fmt::Debug>, what: &str) {
    let e = r.expect_err(what);
    assert_eq!(e.raw_os_error(), Some(libc_erofs()), "{what}: {e}");
}

const fn libc_erofs() -> i32 {
    30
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
async fn the_mount_shows_and_changes_online_devices() {
    if !Path::new("/dev/fuse").exists() {
        println!("SKIPPED: no /dev/fuse");
        return;
    }
    let dirs = tempfile::tempdir().unwrap();
    let docs = dirs.path().join("docs");
    std::fs::create_dir_all(docs.join("sub")).unwrap();
    std::fs::write(docs.join("hello.txt"), "hello from the owner\n").unwrap();
    let big: Vec<u8> = (0..(5 << 20) + 123)
        .map(|i: u32| (i * 7 % 251) as u8)
        .collect();
    std::fs::write(docs.join("sub").join("big.bin"), &big).unwrap();
    let tree = dirs.path().join("tree");
    for d in 0..100 {
        let sub = tree.join(format!("d{d:03}"));
        std::fs::create_dir_all(&sub).unwrap();
        for f in 0..100 {
            std::fs::write(sub.join(format!("f{f:03}.txt")), b"x").unwrap();
        }
    }

    let owner_home = Home::at(dirs.path().join("owner"));
    let me_home = Home::at(dirs.path().join("me"));
    let owner_port = free_udp_port();
    let bin = dirs.path().join("bin");
    Settings {
        trash_dir: Some(bin.clone()),
        ..Settings::default()
    }
    .save(&owner_home)
    .unwrap();
    let owner = start(&owner_home, owner_port).await;
    let me = start(&me_home, 0).await;
    let owner_id = id(owner.client.call(Request::Status).await.unwrap());
    let my_id = id(me.client.call(Request::Status).await.unwrap());
    owner
        .client
        .call(Request::AddDevice {
            name: "me".into(),
            id: my_id,
            addrs: vec![],
        })
        .await
        .unwrap();
    me.client
        .call(Request::AddDevice {
            name: "owner".into(),
            id: owner_id,
            addrs: vec![format!("127.0.0.1:{owner_port}")],
        })
        .await
        .unwrap();
    owner
        .client
        .call(Request::SetAccess {
            device: "me".into(),
            access: hopdir_core::ipc::Access::Full,
        })
        .await
        .unwrap();
    for p in [&docs, &tree] {
        owner
            .client
            .call(Request::Share {
                path: p.display().to_string(),
                name: None,
            })
            .await
            .unwrap();
    }

    let mnt = dirs.path().join("mnt");
    let mounted = me
        .client
        .call(Request::Mount {
            path: Some(mnt.display().to_string()),
        })
        .await;
    let mnt_path = match mounted {
        Ok(Response::Mounted { path }) => PathBuf::from(path),
        Err(e) if e.to_string().contains("ermission") || e.to_string().contains("fusermount") => {
            println!("SKIPPED: cannot mount here: {e}");
            return;
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(mnt_path, mnt);
    let Response::Status(s) = me.client.call(Request::Status).await.unwrap() else {
        panic!()
    };
    assert_eq!(s.mount.as_deref(), Some(mnt.to_str().unwrap()));

    // Browsing: the owner appears once its link is up.
    let m = mnt.clone();
    let shown = until("owner appears", Duration::from_secs(15), || {
        names(&m).is_ok_and(|n| n == ["owner"])
    })
    .await;
    println!("owner listed after {shown:?}");
    let m = mnt.clone();
    let (shares, top, hello, meta) = fs(move || {
        (
            names(&m.join("owner")).unwrap(),
            names(&m.join("owner/docs")).unwrap(),
            std::fs::read_to_string(m.join("owner/docs/hello.txt")).unwrap(),
            std::fs::metadata(m.join("owner/docs/hello.txt")).unwrap(),
        )
    })
    .await;
    assert_eq!(shares, ["docs", "tree"]);
    assert_eq!(top, ["hello.txt", "sub"]);
    assert_eq!(hello, "hello from the owner\n");
    assert_eq!(meta.len(), 21);
    assert!(!meta.permissions().readonly());

    // Reads: whole, at an offset, and again (kernel cache kept).
    let m = mnt.clone();
    let expected = big.clone();
    let (whole, again, slice, took) = fs(move || {
        use std::io::{Read as _, Seek as _, SeekFrom};
        let p = m.join("owner/docs/sub/big.bin");
        let t = Instant::now();
        let whole = std::fs::read(&p).unwrap();
        let took = t.elapsed();
        let again = std::fs::read(&p).unwrap();
        let mut f = std::fs::File::open(&p).unwrap();
        f.seek(SeekFrom::Start(3 << 20)).unwrap();
        let mut slice = vec![0; 1000];
        f.read_exact(&mut slice).unwrap();
        (whole, again, slice, took)
    })
    .await;
    assert!(whole == expected, "content differs");
    assert!(again == expected, "second read differs");
    assert_eq!(slice, expected[3 << 20..(3 << 20) + 1000]);
    println!("read 5 MiB through the mount in {took:?}");

    // Changes: what a shell and an editor do, on the owner's disk at once.
    let (m, d, big2) = (mnt.clone(), docs.clone(), big.clone());
    fs(move || {
        use std::io::{Seek as _, SeekFrom, Write as _};
        let there = m.join("owner/docs");
        std::fs::create_dir(there.join("new")).unwrap();
        std::fs::write(there.join("new/big"), &big2).unwrap();
        assert!(std::fs::read(d.join("new/big")).unwrap() == big2);
        assert!(std::fs::read(there.join("new/big")).unwrap() == big2);
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(there.join("new/big"))
            .unwrap();
        f.write_all(b"more").unwrap();
        f.sync_all().unwrap();
        drop(f);
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(there.join("new/big"))
            .unwrap();
        f.seek(SeekFrom::Start(1)).unwrap();
        f.write_all(b"XY").unwrap();
        f.set_len(4).unwrap();
        drop(f);
        assert_eq!(std::fs::read(there.join("new/big")).unwrap().len(), 4);
        assert_eq!(&std::fs::read(d.join("new/big")).unwrap()[1..3], b"XY");
        // A safe save: a new file over the old one.
        std::fs::write(there.join("new/tmp"), "saved").unwrap();
        std::fs::rename(there.join("new/tmp"), there.join("new/big")).unwrap();
        assert_eq!(
            std::fs::read_to_string(there.join("new/big")).unwrap(),
            "saved"
        );
        assert!(std::fs::remove_dir(there.join("new")).is_err(), "not empty");
        std::fs::remove_dir_all(there.join("new")).unwrap();
        assert!(!d.join("new").exists());
        // Hopdir's own folders.
        assert!(std::fs::create_dir(m.join("newdevice")).is_err());
        assert!(std::fs::create_dir(m.join("owner/newshare")).is_err());
        assert!(std::fs::remove_dir(&there).is_err());
    })
    .await;
    assert_eq!(
        std::fs::read_to_string(binned(&bin, "big")).unwrap(),
        "saved"
    );

    // The owner allows only reading: writes fail with the read-only error.
    owner
        .client
        .call(Request::SetAccess {
            device: "me".into(),
            access: hopdir_core::ipc::Access::Read,
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let m = mnt.clone();
    fs(move || {
        let d = m.join("owner/docs");
        erofs(std::fs::File::create(d.join("new.txt")), "create");
        erofs(std::fs::write(d.join("hello.txt"), "x"), "overwrite");
        erofs(
            std::fs::OpenOptions::new()
                .append(true)
                .open(d.join("hello.txt")),
            "append",
        );
        erofs(std::fs::create_dir(d.join("newdir")), "mkdir");
        erofs(std::fs::remove_file(d.join("hello.txt")), "unlink");
        erofs(std::fs::remove_dir(d.join("sub")), "rmdir");
        erofs(
            std::fs::rename(d.join("hello.txt"), d.join("renamed.txt")),
            "rename",
        );
        let mut p = std::fs::metadata(d.join("hello.txt"))
            .unwrap()
            .permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut p, 0o644);
        erofs(std::fs::set_permissions(d.join("hello.txt"), p), "chmod");
    })
    .await;
    assert_eq!(
        std::fs::read_to_string(docs.join("hello.txt")).unwrap(),
        "hello from the owner\n",
        "the owner's file is untouched"
    );

    // `ls -R` of 10,000 files: cold, then warm.
    let m = mnt.clone();
    let (cold, warm, n) = fs(move || {
        let root = m.join("owner/tree");
        let t = Instant::now();
        let n = walk(&root);
        let cold = t.elapsed();
        let t = Instant::now();
        assert_eq!(walk(&root), n);
        (cold, t.elapsed(), n)
    })
    .await;
    assert_eq!(n, 10_100);
    println!("ls -R of {n} entries: {cold:?} cold, {warm:?} warm");
    assert!(warm < Duration::from_secs(2), "warm ls -R took {warm:?}");

    // The owner goes offline: its folder vanishes, then comes back.
    let m = mnt.clone();
    let open_dir = m.join("owner/docs");
    owner.stop().await;
    // Listings change at once; names the kernel still caches are dropped by
    // the presence watcher.
    let gone = until("owner vanishes", Duration::from_secs(10), || {
        names(&m).is_ok_and(|n| n.is_empty()) && !open_dir.exists()
    })
    .await;
    println!("offline device vanished after {gone:?}");
    let owner = start(&owner_home, owner_port).await;
    let back = until("owner returns", Duration::from_secs(30), || {
        names(&m).is_ok_and(|n| n == ["owner"])
    })
    .await;
    let m2 = mnt.clone();
    let hello = fs(move || std::fs::read_to_string(m2.join("owner/docs/hello.txt")))
        .await
        .unwrap();
    assert_eq!(hello, "hello from the owner\n");
    println!("device back in the mount {back:?} after its daemon restarted");

    // Unmount: the folder is empty again, and stays unmounted.
    assert_eq!(
        me.client.call(Request::Unmount).await.unwrap(),
        Response::Removed { existed: true }
    );
    assert!(names(&mnt).unwrap().is_empty());
    assert_eq!(Settings::load(&me_home).unwrap().mount, None);
    drop(me.daemon.clone());
    owner.stop().await;
    me.stop().await;
}
