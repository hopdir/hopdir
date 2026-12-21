#![allow(clippy::unwrap_used, clippy::print_stdout)] // Test helpers fail loudly by design.

//! Devices name themselves (ADR 0041): the name set with `hopdir name` on
//! one device is what the others show, in their device list, in paths and
//! in `devices.toml`, and a rename reaches them while connected.

use std::{sync::Arc, time::Duration, time::Instant};

use hopdir_core::{
    Daemon, Home, Settings,
    ipc::{Client, Request, Response},
};

async fn start(home: Home) -> (Arc<Daemon>, Client) {
    Settings {
        lan_discovery: Some(false),
        cache_key_in_file: true,
        update_check: Some(false),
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

async fn status(c: &Client) -> hopdir_core::ipc::Status {
    match c.call(Request::Status).await.unwrap() {
        Response::Status(s) => s,
        r => panic!("{r:?}"),
    }
}

/// Waits until `c` shows an online device called `name`.
async fn shown_as(c: &Client, name: &str) -> Duration {
    let t = Instant::now();
    loop {
        if status(c)
            .await
            .devices
            .iter()
            .any(|d| d.name == name && d.online)
        {
            return t.elapsed();
        }
        assert!(
            t.elapsed() < Duration::from_secs(15),
            "never shown as {name:?}: {:?}",
            status(c).await.devices
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_is_shown_by_its_own_name() {
    let dirs = tempfile::tempdir().unwrap();
    let share = dirs.path().join("photos");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::write(share.join("a.txt"), b"hi").unwrap();
    let (owner, oc) = start(Home::at(dirs.path().join("owner"))).await;
    let (_client, cc) = start(Home::at(dirs.path().join("client"))).await;

    // The owner names itself; the name is cleaned for paths.
    assert!(matches!(
        oc.call(Request::SetName {
            name: "  Studio/Mac ".into()
        })
        .await
        .unwrap(),
        Response::Done
    ));
    assert_eq!(status(&oc).await.name, "Studio-Mac");
    assert!(
        oc.call(Request::SetName { name: " \t".into() })
            .await
            .is_err()
    );
    oc.call(Request::Share {
        path: share.display().to_string(),
        name: None,
    })
    .await
    .unwrap();

    // Paired by id alone on the client, by a typed name on the owner.
    let (owner_id, client_id) = (status(&oc).await.id, status(&cc).await.id);
    let addrs = owner
        .instance()
        .node()
        .addr()
        .ip_addrs()
        .map(ToString::to_string)
        .collect();
    cc.call(Request::AddDevice {
        name: String::new(),
        id: owner_id.clone(),
        addrs,
    })
    .await
    .unwrap();
    oc.call(Request::AddDevice {
        name: "typed-name".into(),
        id: client_id,
        addrs: vec![],
    })
    .await
    .unwrap();

    let first = shown_as(&cc, "Studio-Mac").await;
    println!("own name shown {first:?} after pairing");
    // Paths use it, and it is saved for when the device is offline.
    let Response::Entries { entries } = cc
        .call(Request::List {
            remote: "Studio-Mac/photos".into(),
        })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(entries[0].name, "a.txt");
    let saved = Instant::now();
    loop {
        let file = std::fs::read_to_string(dirs.path().join("client/devices.toml")).unwrap();
        if file.contains("name = \"Studio-Mac\"") && file.contains(&owner_id) {
            break;
        }
        assert!(saved.elapsed() < Duration::from_secs(5), "{file}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // The client said its own name too (its host name): it wins over the
    // typed one.
    let host = status(&cc).await.name;
    shown_as(&oc, &host).await;

    // A rename reaches the connected device.
    let t = Instant::now();
    oc.call(Request::SetName {
        name: "Renamed".into(),
    })
    .await
    .unwrap();
    shown_as(&cc, "Renamed").await;
    println!("rename shown after {:?}", t.elapsed());
    assert!(
        !status(&cc)
            .await
            .devices
            .iter()
            .any(|d| d.name == "Studio-Mac")
    );
}
