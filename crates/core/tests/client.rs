#![allow(clippy::unwrap_used, clippy::print_stdout)] // Test helpers fail loudly by design.

//! The read-only client role (milestone 13, ADR 0035), as the server's
//! gateway runs it for a phone: the daemon's logic called in-process, and
//! media streamed over loopback HTTP with byte ranges.

use std::{sync::Arc, time::Duration, time::Instant};

use hopdir_core::{
    Daemon, Home, Role, Settings,
    ipc::{Request, Response},
};

fn settings(home: &Home) {
    Settings {
        lan_discovery: Some(false),
        // Named after its folder, as the tests pair it (ADR 0041).
        name: home
            .dir()
            .file_name()
            .map(|n| n.to_string_lossy().into_owned()),
        cache_key_in_file: true,
        cache_mib: Some(256),
        ..Settings::default()
    }
    .save(home)
    .unwrap();
}

async fn call(d: &Arc<Daemon>, r: Request) -> Response {
    d.call(r, |_| {}).await.unwrap()
}

fn addrs(d: &Daemon) -> Vec<String> {
    d.instance()
        .node()
        .addr()
        .ip_addrs()
        .map(ToString::to_string)
        .collect()
}

async fn id(d: &Arc<Daemon>) -> String {
    match call(d, Request::Status).await {
        Response::Status(s) => s.id,
        r => panic!("{r:?}"),
    }
}

/// Like a player: GET with an optional `Range`.
async fn get(url: &str, range: Option<&str>) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut req = client.get(url);
    if let Some(r) = range {
        req = req.header("range", r);
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let headers = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned()))
        .collect();
    (status, headers, resp.bytes().await.unwrap().to_vec())
}

fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_browses_and_streams() {
    #[allow(deprecated)] // ring, as in iroh; see hopdir_coordinator::tls_provider.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dirs = tempfile::tempdir().unwrap();
    let folder = dirs.path().join("Videos");
    std::fs::create_dir_all(&folder).unwrap();
    let size = 48 << 20;
    let body: Vec<u8> = (0..size as u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(folder.join("Holiday 2024 (1).mp4"), &body).unwrap();

    let (ho, hp) = (
        Home::at(dirs.path().join("pc")),
        Home::at(dirs.path().join("phone")),
    );
    settings(&ho);
    settings(&hp);
    let owner = Daemon::start(ho, None).await.unwrap();
    let phone = Daemon::start_as(hp, None, Role::Client).await.unwrap();
    let Response::Shared { .. } = call(
        &owner,
        Request::Share {
            path: folder.display().to_string(),
            name: None,
        },
    )
    .await
    else {
        panic!()
    };
    let (oid, pid) = (id(&owner).await, id(&phone).await);
    call(
        &owner,
        Request::AddDevice {
            name: "phone".into(),
            id: pid,
            addrs: vec![],
        },
    )
    .await;
    call(
        &phone,
        Request::AddDevice {
            name: "pc".into(),
            id: oid,
            addrs: addrs(&owner),
        },
    )
    .await;

    // The phone serves nothing and runs nothing of a computer's.
    for r in [
        Request::Share {
            path: folder.display().to_string(),
            name: None,
        },
        Request::Mount { path: None },
        Request::Stop,
        Request::Agents,
        Request::Access,
        Request::Logout,
        Request::Copy {
            remote: "pc/Videos".into(),
            local: dirs.path().display().to_string(),
            recursive: true,
            resume: false,
            in_flight: None,
            chunk: None,
        },
    ] {
        let e = phone.call(r, |_| {}).await.unwrap_err();
        assert_eq!(e.message, "not available to a phone's client");
    }
    assert!(phone.instance().server().is_none());

    // Browsing, as the app does.
    let t = Instant::now();
    let entries = loop {
        match phone
            .call(
                Request::List {
                    remote: "pc/Videos".into(),
                },
                |_| {},
            )
            .await
        {
            Ok(Response::Entries { entries }) => break entries,
            _ if t.elapsed() < Duration::from_secs(15) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].size, size);

    // A stream URL, then what a player does: probe, seek, play.
    let Response::StreamUrl { url } = call(
        &phone,
        Request::StreamUrl {
            remote: "pc/Videos/Holiday 2024 (1).mp4".into(),
        },
    )
    .await
    else {
        panic!()
    };
    assert!(url.starts_with("http://127.0.0.1:"));
    assert!(url.ends_with("/pc/Videos/Holiday%202024%20%281%29.mp4"));

    let (st, h, b) = get(&url, Some("bytes=0-1")).await;
    assert_eq!(st, 206);
    assert_eq!(b, body[..2]);
    assert_eq!(
        header(&h, "content-range"),
        Some(&*format!("bytes 0-1/{size}"))
    );
    assert_eq!(header(&h, "accept-ranges"), Some("bytes"));
    assert_eq!(header(&h, "content-type"), Some("video/mp4"));

    let (st, _, b) = get(&url, Some("bytes=30000000-30999999")).await;
    assert_eq!(st, 206);
    assert_eq!(b, body[30_000_000..31_000_000]);
    let (st, _, b) = get(&url, Some("bytes=-1000")).await;
    assert_eq!(st, 206);
    assert_eq!(b, body[body.len() - 1000..]);
    let (st, h, _) = get(&url, Some(&format!("bytes={size}-"))).await;
    assert_eq!(st, 416);
    assert_eq!(
        header(&h, "content-range"),
        Some(&*format!("bytes */{size}"))
    );

    let t = Instant::now();
    let (st, _, b) = get(&url, None).await;
    let took = t.elapsed();
    assert_eq!(st, 200);
    assert!(b == body, "streamed bytes differ");
    println!(
        "streamed {} MiB in {:.0} ms = {:.0} MB/s (first play; through the cache)",
        size >> 20,
        took.as_secs_f64() * 1e3,
        size as f64 / took.as_secs_f64() / 1e6
    );

    // Without the token, or outside a share, nothing is served.
    let base = url.split('/').take(3).collect::<Vec<_>>().join("/");
    let (st, _, _) = get(&format!("{base}/0000/pc/Videos/x.mp4"), None).await;
    assert_eq!(st, 404);
    let token = url.split('/').nth(3).unwrap();
    for bad in [
        "pc",
        "pc/Videos/..%2F..%2Fetc",
        "pc/Videos/missing.mp4",
        "pc/Videos",
    ] {
        let (st, _, _) = get(&format!("{base}/{token}/{bad}"), None).await;
        assert_eq!(st, 404, "{bad}");
    }

    phone.shutdown().await;
    owner.shutdown().await;
}
