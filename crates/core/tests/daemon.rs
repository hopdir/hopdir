#![allow(clippy::unwrap_used, clippy::print_stdout)] // Test helpers fail loudly by design.

//! Two daemons on this machine, driven only through the local API
//! (milestone 05): devices, shares, listing, copying, unsharing, status
//! latency and stopping.

use std::{sync::Arc, time::Duration, time::Instant};

use hopdir_core::{
    Daemon, Home, Settings,
    ipc::{Client, Event, Request, Response},
};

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
    // The endpoint file appears once the daemon listens.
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

async fn call(c: &Client, r: Request) -> Response {
    c.call(r).await.unwrap()
}

fn addrs(d: &Daemon) -> Vec<String> {
    d.instance()
        .node()
        .addr()
        .ip_addrs()
        .map(ToString::to_string)
        .collect()
}

fn id(r: Response) -> String {
    match r {
        Response::Status(s) => s.id,
        r => panic!("{r:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_daemons_through_the_local_api() {
    let dirs = tempfile::tempdir().unwrap();
    let share = dirs.path().join("photos");
    std::fs::create_dir_all(share.join("2024")).unwrap();
    let body: Vec<u8> = (0..(3u32 << 20)).map(|i| (i % 253) as u8).collect();
    std::fs::write(share.join("2024").join("a.jpg"), &body).unwrap();

    let (owner, oc) = start(Home::at(dirs.path().join("owner"))).await;
    let (client, cc) = start(Home::at(dirs.path().join("client"))).await;

    // A second daemon on the same folder refuses to start.
    let dup = Daemon::start(owner.home.clone(), None).await.unwrap();
    let err = dup.run(std::future::pending()).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);

    let owner_id = id(call(&oc, Request::Status).await);
    let client_id = id(call(&cc, Request::Status).await);
    call(
        &oc,
        Request::AddDevice {
            name: "client".into(),
            id: client_id,
            addrs: vec![],
        },
    )
    .await;
    call(
        &cc,
        Request::AddDevice {
            name: "owner".into(),
            id: owner_id,
            addrs: addrs(&owner.daemon),
        },
    )
    .await;
    let Response::Shared { name } = call(
        &oc,
        Request::Share {
            path: share.display().to_string(),
            name: None,
        },
    )
    .await
    else {
        panic!()
    };
    assert_eq!(name, "photos");

    let Response::Entries { entries } = call(
        &cc,
        Request::List {
            remote: "owner/photos/2024".into(),
        },
    )
    .await
    else {
        panic!()
    };
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "a.jpg");

    let dest = dirs.path().join("out");
    std::fs::create_dir_all(&dest).unwrap();
    let mut events = 0;
    let r = cc
        .call_with_events(
            Request::Copy {
                remote: "owner/photos/2024/a.jpg".into(),
                local: dest.display().to_string(),
                recursive: false,
                resume: true,
                in_flight: None,
                chunk: None,
            },
            |e| {
                if matches!(e, Event::CopyProgress { .. }) {
                    events += 1;
                }
            },
        )
        .await
        .unwrap();
    let Response::Copied(summary) = r else {
        panic!("{r:?}")
    };
    assert_eq!(summary.bytes, body.len() as u64);
    assert!(events > 0);
    assert_eq!(std::fs::read(dest.join("a.jpg")).unwrap(), body);

    // The owner sees the client online.
    let Response::Devices { devices } = call(&oc, Request::Devices).await else {
        panic!()
    };
    assert!(devices[0].online, "{devices:?}");

    // `hopdir status` latency (criterion: under 50 ms).
    let mut times = Vec::new();
    for _ in 0..200 {
        let c = Client::connect(client.home.dir()).await.unwrap();
        let t = Instant::now();
        call(&c, Request::Status).await;
        times.push(t.elapsed());
    }
    times.sort();
    println!(
        "status: median {:?}, p99 {:?}, max {:?}",
        times[100], times[198], times[199]
    );
    assert!(times[198] < Duration::from_millis(50));

    // Unsharing stops access at once.
    let Response::Removed { existed: true } = call(
        &oc,
        Request::Unshare {
            name: "photos".into(),
        },
    )
    .await
    else {
        panic!()
    };
    let err = cc
        .call(Request::List {
            remote: "owner/photos".into(),
        })
        .await;
    assert!(err.is_err(), "{err:?}");

    for (r, c) in [(owner, oc), (client, cc)] {
        call(&c, Request::Stop).await;
        r.task.await.unwrap().unwrap();
        assert!(Client::connect(r.home.dir()).await.is_err());
    }
}
