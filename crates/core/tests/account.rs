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
use hopdir_proto::coord::{TrustAct, TrustStand, TrustState};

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

async fn trust_state(c: &Client) -> TrustState {
    match c.call(Request::Status).await.unwrap() {
        Response::Status(s) => s.account.unwrap().trust.unwrap(),
        r => panic!("{r:?}"),
    }
}

async fn act(c: &Client, act: TrustAct) -> Option<String> {
    match c.call(Request::Trust { act }).await.unwrap() {
        Response::Trust { recovery_code } => recovery_code,
        r => panic!("{r:?}"),
    }
}

async fn stands(c: &Client, stand: TrustStand) {
    until("its place in the account", LIMIT, async || {
        (trust_state(c).await.stand == stand).then_some(())
    })
    .await;
}

const LIMIT: Duration = Duration::from_secs(20);

/// Confirms `new` from `old`: both show the same code (ADR 0107).
async fn confirm(old: &Client, new: &Client) {
    let (w, _) = until("the new device at the old one", LIMIT, async || {
        trust_state(old).await.waiting.pop()
    })
    .await;
    let device = w.id;
    act(
        old,
        TrustAct::Approve {
            device: device.clone(),
        },
    )
    .await;
    let (a, _) = until("a code at the old one", LIMIT, async || {
        trust_state(old).await.waiting.pop()?.code
    })
    .await;
    let (b, _) = until("a code at the new one", LIMIT, async || {
        trust_state(new).await.code
    })
    .await;
    assert_eq!(a, b);
    act(new, TrustAct::Joined { same: true }).await;
    act(old, TrustAct::Answer { device, same: true }).await;
    stands(new, TrustStand::In).await;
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

    // Signing in is not enough (ADR 0107).
    stands(&dc, TrustStand::In).await;
    stands(&lc, TrustStand::New).await;
    assert!(devices(&lc).await.is_empty() && devices(&dc).await.is_empty());
    let t = Instant::now();
    confirm(&dc, &lc).await;
    println!("confirmed in {:?}", t.elapsed());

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
    confirm(&dc, &lc).await;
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

/// Renaming a computer renames it in the account too, where the phones look
/// for it, also when it was renamed without the server (ADR 0114).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_name_reaches_the_account() {
    let dirs = tempfile::tempdir().unwrap();
    let coord = coordinator(dirs.path()).await;
    let (desk, dc) = start(Home::at(dirs.path().join("desk"))).await;
    let (lap, lc) = start(Home::at(dirs.path().join("lap"))).await;
    login(&coord, &dc, "desk").await;
    login(&coord, &lc, "lap").await;
    let names = async || {
        let store = &coord.app().store;
        let account = store.account_for_email(EMAIL, now()).await.unwrap();
        let devices = store.devices(&account.id).await.unwrap();
        devices.into_iter().map(|d| d.name).collect::<Vec<_>>()
    };
    let rename = async |name: &str| {
        let name = name.to_owned();
        dc.call(Request::SetName { name }).await
    };
    let setting = || Settings::load(&desk.home).unwrap().name;

    rename("Studio").await.unwrap();
    assert_eq!(names().await, ["Studio", "lap"]);
    assert_eq!(setting().as_deref(), Some("Studio"));

    // Another device has it: nothing changes.
    assert!(rename("lap").await.is_err());
    assert_eq!(names().await, ["Studio", "lap"]);
    assert_eq!(setting().as_deref(), Some("Studio"));

    // Renamed while it did not tell the server: told at the next start.
    dc.call(Request::Stop).await.unwrap();
    let home = desk.home.clone();
    desk.task.await.unwrap().unwrap();
    drop(desk.daemon);
    let daemon = {
        let mut s = Settings::load(&home).unwrap();
        s.name = Some("Attic".into());
        s.save(&home).unwrap();
        Daemon::start(home.clone(), None).await.unwrap()
    };
    let task = tokio::spawn(Arc::clone(&daemon).run(std::future::pending()));
    until(
        "the new name in the account",
        Duration::from_secs(20),
        async || (names().await == ["Attic", "lap"]).then_some(()),
    )
    .await;
    task.abort();

    lc.call(Request::Stop).await.unwrap();
    lap.task.await.unwrap().unwrap();
}

/// A database that lists a device nobody confirmed, as a compromised server
/// would; the recovery code; and starting over (ADR 0107).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_confirmed_devices_get_in() {
    let dirs = tempfile::tempdir().unwrap();
    let coord = coordinator(dirs.path()).await;
    let (desk, dc) = start(Home::at(dirs.path().join("desk"))).await;
    let (lap, lc) = start(Home::at(dirs.path().join("lap"))).await;
    let (nas, nc) = start(Home::at(dirs.path().join("nas"))).await;
    login(&coord, &dc, "desk").await;
    stands(&dc, TrustStand::In).await;
    login(&coord, &lc, "lap").await;
    stands(&lc, TrustStand::New).await;

    // The server says that it is confirmed.
    let store = &coord.app().store;
    let account = store.account_by_email(EMAIL).await.unwrap().unwrap();
    let lap_key = lap.daemon.instance().id();
    store
        .settle_trust(&account.id, &lap_key.to_string(), false)
        .await
        .unwrap();
    coord.app().presence.broadcast(&account.id).await.unwrap();
    until("the lie at desk", LIMIT, async || {
        let text = std::fs::read_to_string(desk.home.account_devices_file()).ok()?;
        let list: serde_json::Value = serde_json::from_str(&text).ok()?;
        (list["list"]["devices"].as_array()?.len() == 2).then_some(())
    })
    .await;
    assert!(devices(&dc).await.is_empty(), "let in on the server's word");
    let known = desk.daemon.instance().devices();
    assert!(known.by_key(&lap_key).is_none());

    // The recovery code: made on one device, typed on a new one.
    let code = act(&dc, TrustAct::NewRecovery).await.unwrap();
    until("the recovery key at lap", LIMIT, async || {
        trust_state(&lc).await.recovery.then_some(())
    })
    .await;
    let wrong = TrustAct::UseRecovery {
        code: format!(
            "{}{}",
            &code[..code.len() - 1],
            if code.ends_with('0') { '1' } else { '0' }
        ),
    };
    assert!(lc.call(Request::Trust { act: wrong }).await.is_err());
    act(&lc, TrustAct::UseRecovery { code }).await;
    stands(&lc, TrustStand::In).await;
    until("lap at desk", LIMIT, async || {
        devices(&dc).await.into_iter().find(|d| d.name == "lap")
    })
    .await;

    // What each believes is on its disk: the same after a restart.
    lc.call(Request::Stop).await.unwrap();
    let home = lap.home.clone();
    lap.task.await.unwrap().unwrap();
    drop(lap.daemon);
    let (lap, lc) = start(home).await;
    stands(&lc, TrustStand::In).await;

    // Neither another device nor the code: the others are signed out.
    login(&coord, &nc, "nas").await;
    stands(&nc, TrustStand::New).await;
    act(&nc, TrustAct::Reset).await;
    stands(&nc, TrustStand::In).await;
    for (c, home) in [(&dc, &desk.home), (&lc, &lap.home)] {
        until("signed out", LIMIT, async || {
            match c.call(Request::Status).await.unwrap() {
                Response::Status(s) if s.account.is_none() => Some(()),
                _ => None,
            }
        })
        .await;
        assert!(!home.trust_file().exists());
    }
    // And come back like any other.
    login(&coord, &dc, "desk").await;
    confirm(&nc, &dc).await;
    drop((desk, lap, nas));
    coord.shutdown().await;
}

/// The older device says yes first, so the new one is approved by its own
/// yes, with nothing left to send: that is on its disk as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_outlives_a_restart() {
    let dirs = tempfile::tempdir().unwrap();
    let coord = coordinator(dirs.path()).await;
    let (desk, dc) = start(Home::at(dirs.path().join("desk"))).await;
    let (lap, lc) = start(Home::at(dirs.path().join("lap"))).await;
    login(&coord, &dc, "desk").await;
    login(&coord, &lc, "lap").await;
    let (w, _) = until("the new device", LIMIT, async || {
        trust_state(&dc).await.waiting.pop()
    })
    .await;
    let device = w.id;
    let approve = TrustAct::Approve {
        device: device.clone(),
    };
    act(&dc, approve).await;
    until("a code at desk", LIMIT, async || {
        trust_state(&dc).await.waiting.pop()?.code
    })
    .await;
    until("a code at lap", LIMIT, async || trust_state(&lc).await.code).await;
    act(&dc, TrustAct::Answer { device, same: true }).await;
    // The list with the new device in it reaches lap before its own yes.
    tokio::time::sleep(Duration::from_secs(1)).await;
    act(&lc, TrustAct::Joined { same: true }).await;
    stands(&lc, TrustStand::In).await;

    lc.call(Request::Stop).await.unwrap();
    let home = lap.home.clone();
    lap.task.await.unwrap().unwrap();
    drop(lap.daemon);
    let (lap, lc) = start(home).await;
    stands(&lc, TrustStand::In).await;
    drop((desk, lap));
    coord.shutdown().await;
}

/// Devices that were in the account before ADR 0107 stay, without a code.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_from_before_stay_in_the_account() {
    let dirs = tempfile::tempdir().unwrap();
    let coord = coordinator(dirs.path()).await;
    let homes = ["desk", "lap"].map(|n| Home::at(dirs.path().join(n)));
    for h in &homes {
        let (d, c) = start(h.clone()).await;
        login(&coord, &c, h.dir().file_name().unwrap().to_str().unwrap()).await;
        c.call(Request::Stop).await.unwrap();
        d.task.await.unwrap().unwrap();
    }
    // As the version before left it: no signed list anywhere, and each knows
    // the other from the server's last list.
    let store = &coord.app().store;
    let account = store.account_by_email(EMAIL).await.unwrap().unwrap();
    for d in store.devices(&account.id).await.unwrap() {
        store.begin_trust(&d, false).await.unwrap();
    }
    let mut list = coord
        .app()
        .presence
        .device_list(&account.id, EMAIL, "")
        .await
        .unwrap();
    list.trust = None;
    for h in &homes {
        std::fs::remove_file(h.trust_file()).unwrap();
        let a = hopdir_core::Account::load(h).unwrap().unwrap();
        a.save_devices(h, &list).unwrap();
    }
    // Added while they were off, before the update: not known to them.
    let stranger = "e36ac0bc42a6d98a8a4a43f3385062814d6afdb9a17144c4ff65ebe17d5ecdd8";
    store
        .register_device(&account.id, "x", "linux", stranger, "device", now())
        .await
        .unwrap();

    let (desk, dc) = start(homes[0].clone()).await;
    let (lap, lc) = start(homes[1].clone()).await;
    for (c, other) in [(&dc, "lap"), (&lc, "desk")] {
        until("the other device", LIMIT, async || {
            let l = devices(c).await;
            l.into_iter().find(|d| d.name == other && d.online)
        })
        .await;
        stands(c, TrustStand::In).await;
        assert!(devices(c).await.iter().all(|d| d.name != "x"));
    }
    until("one signed list", LIMIT, async || {
        (!store.trust_chain(&account.id).await.unwrap().is_empty()).then_some(())
    })
    .await;
    drop((desk, lap));
    coord.shutdown().await;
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
