#![allow(clippy::unwrap_used, clippy::print_stdout)] // Test helpers fail loudly by design.
//! Pairing on the LAN (ADR 0086): two devices with their pairing window
//! open find each other over mDNS, show the same code, and once both
//! accept, each has the other as a device. One test: devices pairing at
//! the same time on one LAN would meet each other.

use std::{sync::Arc, time::Duration, time::Instant};

use hopdir_core::{
    Daemon, Home, Settings,
    ipc::{Client, PairOffer, Request, Response, Status},
};

async fn start(home: Home, name: &str) -> (Arc<Daemon>, Client) {
    Settings {
        lan_discovery: Some(true),
        cache_key_in_file: true,
        update_check: Some(false),
        name: Some(name.into()),
        ..Settings::default()
    }
    .save(&home)
    .unwrap();
    let daemon = Daemon::start(home.clone(), None).await.unwrap();
    tokio::spawn(Arc::clone(&daemon).run(std::future::pending()));
    let deadline = Instant::now() + Duration::from_secs(10);
    let client = loop {
        match Client::connect(home.dir()).await {
            Ok(c) => break c,
            Err(e) if Instant::now() > deadline => panic!("daemon did not come up: {e}"),
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    };
    (daemon, client)
}

async fn status(c: &Client) -> Status {
    match c.call(Request::Status).await.unwrap() {
        Response::Status(s) => s,
        r => panic!("{r:?}"),
    }
}

/// Waits for an offer to pair from the device `from`. Other offers are
/// left alone: a real Hopdir on this LAN may have its window open too.
async fn offer(c: &Client, from: &str) -> PairOffer {
    let t = Instant::now();
    loop {
        if let Some(o) = status(c)
            .await
            .pairing
            .and_then(|p| p.offers.into_iter().find(|o| o.device_id == from))
        {
            return o;
        }
        assert!(t.elapsed() < Duration::from_secs(30), "no pairing offer");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits until `c` lists a device with `id`.
async fn has_device(c: &Client, id: &str) {
    let t = Instant::now();
    while !status(c).await.devices.iter().any(|d| d.id == id) {
        assert!(t.elapsed() < Duration::from_secs(10), "{id} was not added");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_devices_pair_on_the_lan() {
    let dirs = tempfile::tempdir().unwrap();
    let (_a, ac) = start(Home::at(dirs.path().join("a")), "Studio").await;
    let (_b, bc) = start(Home::at(dirs.path().join("b")), "Laptop").await;
    let (a_id, b_id) = (status(&ac).await.id, status(&bc).await.id);

    // Nothing is offered while the windows are closed.
    assert!(status(&ac).await.pairing.is_none());
    for c in [&ac, &bc] {
        assert!(matches!(
            c.call(Request::PairStart).await.unwrap(),
            Response::Done
        ));
    }
    let t = Instant::now();
    let (oa, ob) = tokio::join!(offer(&ac, &b_id), offer(&bc, &a_id));
    println!("offered after {:?}", t.elapsed());
    assert_eq!((oa.name.as_str(), ob.name.as_str()), ("Laptop", "Studio"));
    assert_eq!((&oa.device_id, &ob.device_id), (&b_id, &a_id));
    assert_eq!(oa.code, ob.code, "both show the same code");

    for (c, o) in [(&ac, &oa), (&bc, &ob)] {
        c.call(Request::PairAnswer {
            id: o.id,
            accept: true,
        })
        .await
        .unwrap();
    }
    has_device(&ac, &b_id).await;
    has_device(&bc, &a_id).await;
    // The window closes once paired.
    let t = Instant::now();
    while status(&ac).await.pairing.is_some() {
        assert!(t.elapsed() < Duration::from_secs(5));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        std::fs::read_to_string(dirs.path().join("a/devices.toml"))
            .unwrap()
            .contains(&b_id)
    );

    a_declined_pairing_adds_nothing(dirs.path()).await;
}

/// Run from the test above: tests in one binary run at once, and their
/// pairing devices would see each other on the LAN.
async fn a_declined_pairing_adds_nothing(dirs: &std::path::Path) {
    let (_a, ac) = start(Home::at(dirs.join("c")), "Desk").await;
    let (_b, bc) = start(Home::at(dirs.join("d")), "Tablet").await;
    let (a_id, b_id) = (status(&ac).await.id, status(&bc).await.id);
    for c in [&ac, &bc] {
        c.call(Request::PairStart).await.unwrap();
    }
    let (oa, ob) = tokio::join!(offer(&ac, &b_id), offer(&bc, &a_id));
    ac.call(Request::PairAnswer {
        id: oa.id,
        accept: true,
    })
    .await
    .unwrap();
    bc.call(Request::PairAnswer {
        id: ob.id,
        accept: false,
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(status(&ac).await.devices.is_empty());
    assert!(status(&bc).await.devices.is_empty());
    // Closing the window works, and an old offer cannot be answered.
    ac.call(Request::PairStop).await.unwrap();
    assert!(status(&ac).await.pairing.is_none());
    assert!(
        ac.call(Request::PairAnswer {
            id: oa.id,
            accept: true
        })
        .await
        .is_err()
    );
}
