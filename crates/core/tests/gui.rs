#![allow(clippy::unwrap_used, clippy::print_stdout)] // Test helpers fail loudly by design.

//! What the desktop GUI relies on (milestone 12, ADR 0033): pausing,
//! the cache size, and a status watcher that survives daemon restarts.

use std::{sync::Arc, time::Duration, time::Instant};

use hopdir_core::{
    Daemon, Home, Settings,
    ipc::{
        Client, Request, Response, Status, summary,
        watch::{State, Watch},
    },
};

struct Running {
    daemon: Arc<Daemon>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

async fn start(home: &Home) -> (Running, Client) {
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
    (Running { daemon, task }, client)
}

fn settings(home: &Home) {
    Settings {
        lan_discovery: Some(false),
        // Named after its folder, as the tests pair it (ADR 0041).
        name: home
            .dir()
            .file_name()
            .map(|n| n.to_string_lossy().into_owned()),
        cache_key_in_file: true,
        cache_mib: Some(64),
        ..Settings::default()
    }
    .save(home)
    .unwrap();
}

async fn status(c: &Client) -> Status {
    match c.call(Request::Status).await.unwrap() {
        Response::Status(s) => s,
        r => panic!("{r:?}"),
    }
}

/// Waits until `f` holds for the device's status, up to 15 s; returns the
/// time it took.
async fn until(c: &Client, what: &str, f: impl Fn(&Status) -> bool) -> Duration {
    let t = Instant::now();
    loop {
        let s = status(c).await;
        if f(&s) {
            return t.elapsed();
        }
        assert!(t.elapsed() < Duration::from_secs(15), "{what}: {s:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn online(s: &Status) -> bool {
    s.devices.iter().any(|d| d.online)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pause_takes_the_device_offline_until_resumed() {
    let dirs = tempfile::tempdir().unwrap();
    let (ha, hb) = (
        Home::at(dirs.path().join("a")),
        Home::at(dirs.path().join("b")),
    );
    settings(&ha);
    settings(&hb);
    let (a, ac) = start(&ha).await;
    let (b, bc) = start(&hb).await;
    let (ida, idb) = (status(&ac).await.id, status(&bc).await.id);
    let addrs = |d: &Daemon| {
        d.instance()
            .node()
            .addr()
            .ip_addrs()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    };
    for (c, name, id, ad) in [
        (&ac, "b", idb, addrs(&b.daemon)),
        (&bc, "a", ida, addrs(&a.daemon)),
    ] {
        c.call(Request::AddDevice {
            name: name.into(),
            id,
            addrs: ad,
        })
        .await
        .unwrap();
    }
    until(&ac, "a sees b", online).await;
    until(&bc, "b sees a", online).await;

    ac.call(Request::SetPaused { on: true }).await.unwrap();
    let s = status(&ac).await;
    assert!(s.paused);
    assert_eq!(summary::headline(&s), "paused");
    assert_eq!(s.devices.len(), 1, "known devices stay listed");
    assert_eq!(summary::device_state(&s.devices[0]), "offline (paused)");
    let gone = until(&bc, "b notices a paused", |s| !online(s)).await;
    // Still paused a while later: b keeps trying and is refused.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!online(&status(&bc).await));
    assert!(!online(&status(&ac).await));

    ac.call(Request::SetPaused { on: false }).await.unwrap();
    let back = until(&ac, "a reconnects", online).await;
    until(&bc, "b sees a again", online).await;
    assert!(!status(&ac).await.paused);
    println!(
        "pause: peer saw it offline after {:.0} ms; resume: online again after {:.0} ms",
        gone.as_secs_f64() * 1e3,
        back.as_secs_f64() * 1e3
    );
    a.task.abort();
    b.task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cache_size_changes_apply_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("h"));
    settings(&home);
    let (d, c) = start(&home).await;
    assert_eq!(status(&c).await.cache.unwrap().limit, 64 << 20);

    c.call(Request::SetCacheSize { mib: 128 }).await.unwrap();
    assert_eq!(status(&c).await.cache.unwrap().limit, 128 << 20);

    c.call(Request::SetCacheSize { mib: 0 }).await.unwrap();
    assert!(status(&c).await.cache.is_none());
    assert_eq!(Settings::load(&home).unwrap().cache_mib, Some(0));

    c.call(Request::SetCacheSize { mib: 32 }).await.unwrap();
    assert_eq!(status(&c).await.cache.unwrap().limit, 32 << 20);
    d.task.abort();
}

async fn next_state(w: &mut tokio::sync::watch::Receiver<State>, connected: bool) -> Duration {
    let t = Instant::now();
    tokio::time::timeout(
        Duration::from_secs(15),
        w.wait_for(|s| s.status().is_some() == connected),
    )
    .await
    .unwrap()
    .unwrap();
    t.elapsed()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_watcher_survives_a_daemon_restart() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("h"));
    settings(&home);
    // The GUI may start before the daemon.
    let watch = Watch::spawn(home.dir().to_owned());
    let mut rx = watch.subscribe();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(watch.state().status().is_none());
    assert!(watch.client().is_err());

    let (first, _c) = start(&home).await;
    next_state(&mut rx, true).await;
    let id = watch.state().status().unwrap().id.clone();

    // A request through the watcher's connection, then an at-once refresh.
    watch
        .client()
        .unwrap()
        .call(Request::SetKeepAwake { on: false })
        .await
        .unwrap();
    watch.refresh();

    // Stop the daemon: the watcher notices and keeps trying.
    watch.client().unwrap().call(Request::Stop).await.unwrap();
    first.task.await.unwrap().unwrap();
    let lost = next_state(&mut rx, false).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(watch.state().status().is_none());

    // A new daemon on the same folder: the watcher reconnects by itself.
    let started = Instant::now();
    let (second, _c2) = start(&home).await;
    let up = started.elapsed();
    let again = next_state(&mut rx, true).await;
    assert_eq!(watch.state().status().unwrap().id, id);
    println!(
        "watcher: saw the daemon stop after {:.0} ms; reconnected {:.0} ms after the new one listened (it took {:.0} ms to start)",
        lost.as_secs_f64() * 1e3,
        again.as_secs_f64() * 1e3,
        up.as_secs_f64() * 1e3
    );
    assert!(again < Duration::from_secs(4), "reconnect took {again:?}");
    second.task.abort();
}
