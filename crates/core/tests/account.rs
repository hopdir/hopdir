#![allow(clippy::unwrap_used, clippy::print_stdout)]
// Test helpers fail loudly by design.
// The cross-target lint pass cannot build the coordinator (ADR 0025).
#![cfg(not(hopdir_cross_check))]

//! Two daemons sign in to one coordinator (milestone 06) through the local
//! API, find each other without `hopdir devices add`, list each other's
//! shares, see each other go offline, and one is revoked.

use std::{sync::Arc, time::Duration, time::Instant};

use hopdir_coordinator::{App, Config, Coordinator, Store, now, secret};
use hopdir_core::{
    Daemon, Home, Settings,
    ipc::{Client, DeviceInfo, Event, Request, Response},
};

const EMAIL: &str = "owner@example.com";

async fn coordinator(dir: &std::path::Path) -> Coordinator {
    coordinator_with(dir, "").await
}

async fn coordinator_with(dir: &std::path::Path, extra: &str) -> Coordinator {
    let db = format!("sqlite://{}?mode=rwc", dir.join("coord.db").display());
    let config = Config::parse(&format!(
        "public_url = \"http://127.0.0.1\"\nlisten = \"127.0.0.1:0\"\ndatabase = '{db}'\n[sign_in]\nlocal = true\n{extra}"
    ))
    .unwrap();
    let store = Store::open(&config.database).await.unwrap();
    Coordinator::start_app(App::new(config, store).unwrap())
        .await
        .unwrap()
}

struct Running {
    daemon: Arc<Daemon>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
    home: Home,
}

async fn start(home: Home) -> (Running, Client) {
    Settings {
        lan_discovery: Some(false),
        // Named after its folder, as the tests pair it (ADR 0041).
        name: home
            .dir()
            .file_name()
            .map(|n| n.to_string_lossy().into_owned()),
        cache_key_in_file: true,
        ..Settings::default()
    }
    .save(&home)
    .unwrap();
    let daemon = Daemon::start(home.clone(), None).await.unwrap();
    let task = tokio::spawn(Arc::clone(&daemon).run(std::future::pending()));
    let deadline = Instant::now() + Duration::from_secs(10);
    let client = loop {
        match Client::connect(home.dir()).await {
            Ok(c) => break c,
            Err(e) if Instant::now() > deadline => panic!("daemon did not come up: {e}"),
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    };
    (Running { daemon, task, home }, client)
}

/// `hopdir login` on `c`, approved in the "browser" (the store, as the
/// activate page does).
async fn login(coord: &Coordinator, c: &Client, name: &str) -> Duration {
    let account = coord
        .app()
        .store
        .account_for_email(EMAIL, now())
        .await
        .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let started = Instant::now();
    let req = Request::Login {
        server: Some(format!("http://{}", coord.addr())),
        name: Some(name.to_owned()),
    };
    let call = c.call_with_events(req, move |e| {
        if let Event::LoginCode { code, .. } = e {
            tx.send(code).unwrap();
        }
    });
    let approve = async {
        let code = rx.recv().await.unwrap();
        assert_eq!(code.len(), 9, "XXXX-XXXX: {code}");
        let ok = coord
            .app()
            .store
            .decide_login(&secret::normalize_code(&code), &account.id, true, now())
            .await
            .unwrap();
        assert!(ok);
    };
    let (r, ()) = tokio::join!(call, approve);
    match r.unwrap() {
        Response::LoggedIn(a) => {
            assert_eq!(a.email, EMAIL);
            assert_eq!(a.device_name, name);
        }
        r => panic!("{r:?}"),
    }
    started.elapsed()
}

async fn devices(c: &Client) -> Vec<DeviceInfo> {
    match c.call(Request::Devices).await.unwrap() {
        Response::Devices { devices } => devices,
        r => panic!("{r:?}"),
    }
}

async fn until<T>(
    what: &str,
    limit: Duration,
    mut f: impl AsyncFnMut() -> Option<T>,
) -> (T, Duration) {
    let t = Instant::now();
    loop {
        if let Some(v) = f().await {
            return (v, t.elapsed());
        }
        assert!(t.elapsed() < limit, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_find_each_other_through_the_account() {
    let dirs = tempfile::tempdir().unwrap();
    let coord = coordinator(dirs.path()).await;
    let share = dirs.path().join("photos");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::write(share.join("a.jpg"), b"hello").unwrap();

    let (desk, dc) = start(Home::at(dirs.path().join("desk"))).await;
    let (lap, lc) = start(Home::at(dirs.path().join("lap"))).await;
    match dc
        .call(Request::Share {
            path: share.display().to_string(),
            name: None,
        })
        .await
        .unwrap()
    {
        Response::Shared { .. } => {}
        r => panic!("{r:?}"),
    }

    let t1 = login(&coord, &dc, "desk").await;
    let t2 = login(&coord, &lc, "lap").await;
    println!("sign-in (code shown → token), with 2 s polling: {t1:?}, {t2:?}");

    // Already signed in: refused.
    let again = lc
        .call(Request::Login {
            server: Some(format!("http://{}", coord.addr())),
            name: None,
        })
        .await;
    assert!(again.is_err());

    // The laptop learns about the desktop from the account and reaches it.
    let (_, found) = until("desk online at lap", Duration::from_secs(20), async || {
        devices(&lc)
            .await
            .into_iter()
            .find(|d| d.name == "desk" && d.online && d.source == "account")
    })
    .await;
    println!("desk reachable from lap {found:?} after sign-in");
    match lc
        .call(Request::List {
            remote: "desk/photos".into(),
        })
        .await
        .unwrap()
    {
        Response::Entries { entries } => {
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].name, "a.jpg");
        }
        r => panic!("{r:?}"),
    }

    // Status shows the account, connected.
    let (_, _) = until(
        "account connected",
        Duration::from_secs(10),
        async || match lc.call(Request::Status).await.unwrap() {
            Response::Status(s) => s.account.filter(|a| a.connected),
            _ => None,
        },
    )
    .await;
    // An account device cannot be removed locally.
    assert!(
        lc.call(Request::RemoveDevice {
            name: "desk".into()
        })
        .await
        .is_err()
    );

    // The desktop stops: the coordinator marks it offline and the laptop's
    // link drops.
    let desk_id = desk.daemon.instance().id().to_string();
    let lap_key = lap.daemon.instance().id().to_string();
    dc.call(Request::Stop).await.unwrap();
    desk.task.await.unwrap().unwrap();
    let t = Instant::now();
    let (_, offline) = until(
        "desk offline at coordinator",
        Duration::from_secs(20),
        async || {
            let devs = coord.app().store.account_by_email(EMAIL).await.unwrap()?;
            let list = coord
                .app()
                .presence
                .device_list(&devs.id, "", "")
                .await
                .ok()?;
            list.devices
                .iter()
                .find(|d| d.public_key == desk_id && !d.online)
                .map(|_| ())
        },
    )
    .await;
    println!("stopped device shown offline by the coordinator after {offline:?}");
    let (_, lap_saw) = until("desk offline at lap", Duration::from_secs(20), async || {
        devices(&lc)
            .await
            .into_iter()
            .find(|d| d.name == "desk" && !d.online)
    })
    .await;
    println!(
        "stopped device shown offline on the other device after {:?}",
        t.elapsed().max(lap_saw)
    );

    // The desktop is removed while it is off: at its next start it finds
    // its token gone and signs out.
    {
        let store = &coord.app().store;
        let account = store.account_by_email(EMAIL).await.unwrap().unwrap();
        let d = store.device_by_key(&desk_id).await.unwrap().unwrap();
        hopdir_coordinator::api::revoke(coord.app(), &account.id, &d.id)
            .await
            .unwrap();
    }
    // Something in its cache, to see it wiped once it learns. The stopped
    // daemon's object still holds the cache database here, so the new one
    // cannot open it: this also checks that a cache that failed to open is
    // wiped all the same.
    let desk_marker = desk
        .home
        .cache_dir()
        .join("chunks")
        .join("cd")
        .join("left-behind");
    std::fs::create_dir_all(desk_marker.parent().unwrap()).unwrap();
    std::fs::write(&desk_marker, b"x").unwrap();
    let desk_key = std::fs::read(desk.home.cache_key_file()).unwrap();
    let (desk, dc) = start(desk.home.clone()).await;
    let (_, gone) = until(
        "desk signed out at restart",
        Duration::from_secs(10),
        async || match dc.call(Request::Status).await.unwrap() {
            Response::Status(s) if s.account.is_none() => Some(()),
            _ => None,
        },
    )
    .await;
    println!("device removed while off signed out {gone:?} after restart");
    assert!(!desk.home.account_file().exists());
    let (_, wiped) = until("desk cache wiped", Duration::from_secs(5), async || {
        (!desk_marker.exists()).then_some(())
    })
    .await;
    // The new key is written when the cache opens again, a moment later.
    until(
        "desk cache key replaced",
        Duration::from_secs(5),
        async || {
            std::fs::read(desk.home.cache_key_file())
                .ok()
                .filter(|k| *k != desk_key)
        },
    )
    .await;
    println!("its cache wiped {wiped:?} after that");
    dc.call(Request::Stop).await.unwrap();
    desk.task.await.unwrap().unwrap();

    // The laptop is revoked on the web page: it signs out by itself.
    let account = coord
        .app()
        .store
        .account_by_email(EMAIL)
        .await
        .unwrap()
        .unwrap();
    let lap_dev = coord
        .app()
        .store
        .device_by_key(&lap_key)
        .await
        .unwrap()
        .unwrap();
    // Something in the laptop's cache, to see the revocation wipe it.
    let cache_dir = lap.home.cache_dir();
    let old_key = std::fs::read(lap.home.cache_key_file()).unwrap();
    let marker = cache_dir.join("chunks").join("ab").join("left-behind");
    std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
    std::fs::write(&marker, b"x").unwrap();
    let t = Instant::now();
    hopdir_coordinator::api::revoke(coord.app(), &account.id, &lap_dev.id)
        .await
        .unwrap();
    let (_, revoked) = until("lap signed out", Duration::from_secs(10), async || match lc
        .call(Request::Status)
        .await
        .unwrap()
    {
        Response::Status(s) if s.account.is_none() => Some(()),
        _ => None,
    })
    .await;
    println!(
        "revoked device signed itself out after {revoked:?} ({:?} incl. the revoke)",
        t.elapsed()
    );
    assert!(!lap.home.account_file().exists());
    assert!(devices(&lc).await.iter().all(|d| d.name != "desk"));
    // The cache was wiped with its key, and a new empty one opened.
    let (_, wiped) = until("cache wiped", Duration::from_secs(5), async || {
        (!marker.exists()).then_some(())
    })
    .await;
    // The new key is written before the cache opens again, so wait for it.
    let (c, _) = until("cache reopened", Duration::from_secs(5), async || match lc
        .call(Request::Status)
        .await
        .unwrap()
    {
        Response::Status(s) => s.cache,
        other => panic!("{other:?}"),
    })
    .await;
    assert_eq!(c.bytes, 0);
    assert_eq!(c.key, "file");
    let new_key = std::fs::read(lap.home.cache_key_file()).unwrap();
    assert_ne!(old_key, new_key, "the cache key was replaced");
    println!("cache wiped {wiped:?} after sign-out");

    lc.call(Request::Stop).await.unwrap();
    lap.task.await.unwrap().unwrap();
    coord.shutdown().await;
}

/// After a restart with the server gone (no internet), a device still finds
/// the account's other devices from the list it saved, and opens their files.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn account_devices_stay_reachable_without_the_server() {
    let dirs = tempfile::tempdir().unwrap();
    let coord = coordinator(dirs.path()).await;
    let share = dirs.path().join("photos");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::write(share.join("a.jpg"), b"hello").unwrap();

    let (desk, dc) = start(Home::at(dirs.path().join("desk"))).await;
    let (lap, lc) = start(Home::at(dirs.path().join("lap"))).await;
    match dc
        .call(Request::Share {
            path: share.display().to_string(),
            name: None,
        })
        .await
        .unwrap()
    {
        Response::Shared { .. } => {}
        r => panic!("{r:?}"),
    }
    login(&coord, &dc, "desk").await;
    login(&coord, &lc, "lap").await;
    until("desk online at lap", Duration::from_secs(20), async || {
        devices(&lc)
            .await
            .into_iter()
            .find(|d| d.name == "desk" && d.online && d.source == "account")
    })
    .await;
    assert!(lap.home.account_devices_file().exists());

    // The laptop stops, the server goes away, the laptop starts again.
    lc.call(Request::Stop).await.unwrap();
    let lap_home = lap.home.clone();
    lap.task.await.unwrap().unwrap();
    drop(lap.daemon);
    coord.shutdown().await;
    let (lap, lc) = start(lap_home).await;

    let (_, took) = until(
        "desk online at lap without the server",
        Duration::from_secs(20),
        async || {
            devices(&lc)
                .await
                .into_iter()
                .find(|d| d.name == "desk" && d.online && d.source == "account")
        },
    )
    .await;
    println!("desk reachable from the restarted lap with no server after {took:?}");
    match lc
        .call(Request::List {
            remote: "desk/photos".into(),
        })
        .await
        .unwrap()
    {
        Response::Entries { entries } => {
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].name, "a.jpg");
        }
        r => panic!("{r:?}"),
    }

    // Signing out forgets the saved list.
    lc.call(Request::Logout).await.unwrap();
    assert!(!lap.home.account_devices_file().exists());

    lc.call(Request::Stop).await.unwrap();
    lap.task.await.unwrap().unwrap();
    dc.call(Request::Stop).await.unwrap();
    desk.task.await.unwrap().unwrap();
}

/// On a server that charges (ADR 0083), a device whose account's trial has
/// ended says so in its status, and connects again once the account is paid
/// (here: at once, as the next retry would).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ended_trial_shows_in_the_status() {
    let dirs = tempfile::tempdir().unwrap();
    let coord = coordinator_with(
        dirs.path(),
        "[billing]\nenabled = true\ntrial_days = 0\nmanage_url = \"https://hopdir.com/pricing\"\n",
    )
    .await;
    let (lap, lc) = start(Home::at(dirs.path().join("lap"))).await;
    login(&coord, &lc, "lap").await;
    let (why, _) = until(
        "the ended trial in the status",
        Duration::from_secs(10),
        async || match lc.call(Request::Status).await.unwrap() {
            Response::Status(s) => s.account.and_then(|a| a.ended),
            r => panic!("{r:?}"),
        },
    )
    .await;
    assert!(
        why.contains("free trial") && why.contains("hopdir.com/pricing"),
        "{why}"
    );
    let a = match lc.call(Request::Status).await.unwrap() {
        Response::Status(s) => s.account.unwrap(),
        r => panic!("{r:?}"),
    };
    assert!(!a.connected && a.plan.is_none());
    drop(lap);
    coord.shutdown().await;
}

/// A sign-in waiting for its code to be approved holds nothing up: other
/// changes, such as adding a device, go through at once (they waited up to
/// ten minutes before).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_sign_in_blocks_no_change() {
    let dirs = tempfile::tempdir().unwrap();
    let coord = coordinator(dirs.path()).await;
    let (lap, lc) = start(Home::at(dirs.path().join("lap"))).await;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let waiting = lc.call_with_events(
        Request::Login {
            server: Some(format!("http://{}", coord.addr())),
            name: Some("lap".into()),
        },
        move |e| {
            if let Event::LoginCode { code, .. } = e {
                let _ = tx.send(code);
            }
        },
    );
    let check = async {
        rx.recv().await.unwrap();
        let other = Client::connect(lap.home.dir()).await.unwrap();
        // Any valid device id.
        let key = "e36ac0bc42a6d98a8a4a43f3385062814d6afdb9a17144c4ff65ebe17d5ecdd8".to_owned();
        let t = Instant::now();
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            other.call(Request::AddDevice {
                name: "desk".into(),
                id: key,
                addrs: Vec::new(),
            }),
        )
        .await
        .expect("adding a device waited for the sign-in");
        assert!(r.is_ok(), "{r:?}");
        assert!(t.elapsed() < Duration::from_secs(5));
        // A second sign-in at the same time is refused, not queued.
        let second = other
            .call(Request::Login {
                server: Some(format!("http://{}", coord.addr())),
                name: Some("lap".into()),
            })
            .await;
        assert!(
            format!("{second:?}").contains("already waiting"),
            "{second:?}"
        );
    };
    tokio::select! {
        r = waiting => panic!("the sign-in ended first: {r:?}"),
        () = check => {}
    }
    drop(lap);
    coord.shutdown().await;
}
