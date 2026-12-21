#![allow(clippy::unwrap_used, clippy::print_stdout)] // Test helpers fail loudly by design.

//! Changing files on another computer (ADR 0075) and what each computer
//! lets the others do (ADR 0076), through two daemons as the CLI and the
//! apps use them.

use std::{path::Path, sync::Arc, time::Duration, time::Instant};

use hopdir_core::{
    Daemon, Home, Settings,
    ipc::{Access, DeviceAccess, Request, Response},
};

async fn call(d: &Arc<Daemon>, r: Request) -> Response {
    d.call(r, |_| {}).await.unwrap()
}

async fn fails(d: &Arc<Daemon>, r: Request) -> String {
    d.call(r, |_| {}).await.unwrap_err().message
}

fn settings(home: &Home, bin: &Path) {
    Settings {
        lan_discovery: Some(false),
        // Named after its folder, as the tests pair it (ADR 0041).
        name: home
            .dir()
            .file_name()
            .map(|n| n.to_string_lossy().into_owned()),
        cache_key_in_file: true,
        trash_dir: Some(bin.to_owned()),
        ..Settings::default()
    }
    .save(home)
    .unwrap();
}

async fn id(d: &Arc<Daemon>) -> String {
    let Response::Status(s) = call(d, Request::Status).await else {
        panic!()
    };
    s.id
}

async fn access(d: &Arc<Daemon>) -> Vec<DeviceAccess> {
    let Response::Access { devices } = call(d, Request::Access).await else {
        panic!()
    };
    devices
}

/// What `me` may do on `pc`, as `me` knows it.
async fn writable(me: &Arc<Daemon>) -> bool {
    let Response::Status(s) = call(me, Request::Status).await else {
        panic!()
    };
    s.devices.iter().any(|d| d.name == "pc" && d.writable)
}

fn path(p: &Path) -> String {
    p.display().to_string()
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
async fn files_change_on_another_computer_as_it_allows() {
    let dirs = tempfile::tempdir().unwrap();
    let bin = dirs.path().join("bin");
    let folder = dirs.path().join("Docs");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("old.txt"), "old").unwrap();
    let (hp, hm) = (
        Home::at(dirs.path().join("pc")),
        Home::at(dirs.path().join("me")),
    );
    settings(&hp, &bin);
    settings(&hm, &bin);
    let pc = Daemon::start(hp.clone(), None).await.unwrap();
    let me = Daemon::start(hm, None).await.unwrap();
    call(
        &pc,
        Request::Share {
            path: path(&folder),
            name: None,
        },
    )
    .await;
    let my_id = id(&me).await;
    call(
        &pc,
        Request::AddDevice {
            name: "me".into(),
            id: my_id.clone(),
            addrs: vec![],
        },
    )
    .await;
    let addrs = pc.instance().node().addr();
    call(
        &me,
        Request::AddDevice {
            name: "pc".into(),
            id: id(&pc).await,
            addrs: addrs.ip_addrs().map(ToString::to_string).collect(),
        },
    )
    .await;
    // Only reading, until this computer's user says otherwise.
    let t = Instant::now();
    loop {
        let list = Request::List {
            remote: "pc/Docs".into(),
        };
        if me.call(list, |_| {}).await.is_ok() && !writable(&me).await {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(15), "pc never came");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let refused = Request::MakeDir {
        remote: "pc/Docs/no".into(),
    };
    let e = fails(&me, refused).await;
    assert!(e.contains("only read") && e.contains("Devices"), "{e}");
    assert!(!folder.join("no").exists());
    let list = access(&pc).await;
    assert_eq!(list[0].access, Access::Read);
    call(
        &pc,
        Request::SetAccess {
            device: "me".into(),
            access: Access::Full,
        },
    )
    .await;
    let t = Instant::now();
    while !writable(&me).await {
        assert!(t.elapsed() < Duration::from_secs(15), "pc never came");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // A folder, sent whole.
    let local = dirs.path().join("Trip");
    std::fs::create_dir_all(local.join("day 1")).unwrap();
    let big: Vec<u8> = (0..(5u32 << 20) + 77).map(|i| (i % 251) as u8).collect();
    std::fs::write(local.join("day 1/film.bin"), &big).unwrap();
    std::fs::write(local.join("note.txt"), "hi").unwrap();
    let put = |local: &Path, remote: &str, replace| Request::Put {
        local: path(local),
        remote: remote.into(),
        recursive: true,
        replace,
    };
    call(&me, put(&local, "pc/Docs", false)).await;
    assert!(std::fs::read(folder.join("Trip/day 1/film.bin")).unwrap() == big);
    assert_eq!(std::fs::read(folder.join("Trip/note.txt")).unwrap(), b"hi");

    // A file over another: only when asked, and the old one is kept.
    let new = dirs.path().join("new.txt");
    std::fs::write(&new, "new").unwrap();
    fails(&me, put(&new, "pc/Docs/old.txt", false)).await;
    assert_eq!(std::fs::read(folder.join("old.txt")).unwrap(), b"old");
    call(&me, put(&new, "pc/Docs/old.txt", true)).await;
    assert_eq!(std::fs::read(folder.join("old.txt")).unwrap(), b"new");
    assert_eq!(std::fs::read(binned(&bin, "old.txt")).unwrap(), b"old");

    // Folders, names, the Trash.
    let remote = |p: &str| format!("pc/Docs/{p}");
    call(
        &me,
        Request::MakeDir {
            remote: remote("A"),
        },
    )
    .await;
    call(
        &me,
        Request::Rename {
            from: remote("old.txt"),
            to: remote("A/b.txt"),
        },
    )
    .await;
    assert_eq!(std::fs::read(folder.join("A/b.txt")).unwrap(), b"new");
    call(
        &me,
        Request::Trash {
            remote: remote("Trip"),
        },
    )
    .await;
    assert!(!folder.join("Trip").exists());
    assert!(std::fs::read(binned(&bin, "Trip/day 1/film.bin")).unwrap() == big);
    // Not the share itself, and nothing outside it.
    for bad in ["pc/Docs", "pc", "pc/Docs/../bin", "pc/Docs/none"] {
        fails(&me, Request::Trash { remote: bad.into() }).await;
    }
    assert!(folder.exists());
    let left: Vec<_> = std::fs::read_dir(&folder)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, ["A"], "no part files left");

    // Only reading again: at once. Either choice is kept over a restart.
    let list = access(&pc).await;
    assert_eq!(list.len(), 1);
    assert_eq!(
        (list[0].id.as_str(), &*list[0].name, &*list[0].kind),
        (&*my_id, "me", "computer")
    );
    assert_eq!(list[0].access, Access::Full);
    fails(
        &pc,
        Request::SetAccess {
            device: "nobody".into(),
            access: Access::Read,
        },
    )
    .await;
    call(
        &pc,
        Request::SetAccess {
            device: "me".into(),
            access: Access::Read,
        },
    )
    .await;
    assert_eq!(access(&pc).await[0].access, Access::Read);
    for r in [
        put(&new, "pc/Docs", false),
        Request::MakeDir {
            remote: remote("B"),
        },
        Request::Trash {
            remote: remote("A"),
        },
        Request::Rename {
            from: remote("A"),
            to: remote("C"),
        },
    ] {
        let e = fails(&me, r).await;
        assert!(e.contains("read"), "{e}");
    }
    let t = Instant::now();
    while writable(&me).await {
        assert!(t.elapsed() < Duration::from_secs(5), "not told");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(folder.join("A/b.txt").exists());
    call(
        &me,
        Request::List {
            remote: "pc/Docs".into(),
        },
    )
    .await;
    pc.shutdown().await;
    drop(pc);
    let pc = Daemon::start(hp.clone(), None).await.unwrap();
    assert_eq!(access(&pc).await[0].access, Access::Read);
    call(
        &pc,
        Request::SetAccess {
            device: "me".into(),
            access: Access::Full,
        },
    )
    .await;
    pc.shutdown().await;
    drop(pc);
    let pc = Daemon::start(hp.clone(), None).await.unwrap();
    assert_eq!(access(&pc).await[0].access, Access::Full);
    pc.shutdown().await;
    drop(pc);

    // A damaged file is not taken for an empty one.
    std::fs::write(hp.dir().join("access.toml"), "device = 5").unwrap();
    assert!(Daemon::start(hp, None).await.is_err());
    me.shutdown().await;
}
