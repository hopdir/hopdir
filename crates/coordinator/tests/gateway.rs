#![allow(clippy::unwrap_used, clippy::print_stdout)] // Test helpers fail loudly by design.

//! The phone gateway (milestone 13, ADR 0035) end to end: a computer shares
//! a folder; an HTTP client acting as the phone app signs in, lists the
//! online devices, browses, streams with ranges, sees the computer vanish
//! when it goes offline, and signs out. Nothing is stored on the server.

use std::{
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use base64::Engine as _;
use hopdir_coordinator::{App, Config, Coordinator, Store, now, secret};
use hopdir_core::{
    Account, Daemon, Home, Settings,
    ipc::{Event, Request, Response, app},
};
use serde_json::json;

const EMAIL: &str = "owner@example.com";

async fn coordinator(dir: &Path) -> Coordinator {
    coordinator_with(dir, "").await
}

/// With more sections in its configuration.
async fn coordinator_with(dir: &Path, more: &str) -> Coordinator {
    let db = format!("sqlite://{}?mode=rwc", dir.join("coord.db").display());
    let config = Config::parse(&format!(
        "public_url = \"http://127.0.0.1\"\nlisten = \"127.0.0.1:0\"\ndatabase = '{db}'\n\
         [sign_in]\nlocal = true\n[gateway]\ndir = '{}'\nidle_s = 2\n{more}",
        dir.join("gateway").display()
    ))
    .unwrap();
    let store = Store::open(&config.database).await.unwrap();
    Coordinator::start_app(App::new(config, store).unwrap())
        .await
        .unwrap()
}

async fn approve(coord: &Coordinator, code: &str) {
    let account = coord
        .app()
        .store
        .account_for_email(EMAIL, now())
        .await
        .unwrap();
    assert!(
        coord
            .app()
            .store
            .decide_login(&secret::normalize_code(code), &account.id, true, now())
            .await
            .unwrap()
    );
}

/// A computer that signs in to `coord` and shares `folder`.
async fn computer(coord: &Coordinator, home: Home, folder: &Path) -> Arc<Daemon> {
    Settings {
        lan_discovery: Some(false),
        cache_key_in_file: true,
        phone_port: Some(0),
        trash_dir: Some(home.dir().with_extension("bin")),
        ..Settings::default()
    }
    .save(&home)
    .unwrap();
    let d = Daemon::start(home, None).await.unwrap();
    d.call(
        Request::Share {
            path: folder.display().to_string(),
            name: None,
        },
        |_| {},
    )
    .await
    .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let login = d.call(
        Request::Login {
            server: Some(format!("http://{}", coord.addr())),
            name: Some("pc".into()),
        },
        move |e| {
            if let Event::LoginCode { code, .. } = e {
                tx.send(code).unwrap();
            }
        },
    );
    let ok = async { approve(coord, &rx.recv().await.unwrap()).await };
    let (r, ()) = tokio::join!(login, ok);
    assert!(matches!(r.unwrap(), Response::LoggedIn(_)));
    d
}

struct Phone {
    http: reqwest::Client,
    base: String,
    token: String,
}

struct Got {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: Vec<u8>,
}

impl Phone {
    async fn get(&self, path: &str, range: Option<&str>) -> Got {
        self.get_as(path, range, Some(&self.token)).await
    }

    async fn get_as(&self, path: &str, range: Option<&str>, token: Option<&str>) -> Got {
        let mut r = self.http.get(format!("{}{path}", self.base));
        if let Some(t) = token {
            r = r.bearer_auth(t);
        }
        if let Some(range) = range {
            r = r.header("range", range);
        }
        let resp = r.send().await.unwrap();
        Got {
            status: resp.status().as_u16(),
            headers: resp.headers().clone(),
            body: resp.bytes().await.unwrap().to_vec(),
        }
    }

    async fn devices(&self) -> Vec<String> {
        let g = self.get("/v1/app/devices", None).await;
        assert_eq!(g.status, 200, "{}", String::from_utf8_lossy(&g.body));
        let d: app::Devices = serde_json::from_slice(&g.body).unwrap();
        assert_eq!(d.account, EMAIL);
        d.devices.into_iter().map(|d| d.name).collect()
    }
}

fn q(path: &str) -> String {
    url::form_urlencoded::byte_serialize(path.as_bytes()).collect()
}

/// Every file under `dir`, with its size.
fn files(dir: &Path) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_owned()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let m = e.metadata().unwrap();
            if m.is_dir() {
                stack.push(e.path());
            } else {
                out.push((e.file_name().to_string_lossy().into_owned(), m.len()));
            }
        }
    }
    out
}

async fn until(what: &str, limit: Duration, mut f: impl AsyncFnMut() -> bool) -> Duration {
    let t = Instant::now();
    while !f().await {
        assert!(t.elapsed() < limit, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    t.elapsed()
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
async fn a_phone_browses_and_streams_through_the_gateway() {
    #[allow(deprecated)] // ring, as in iroh; see hopdir_coordinator::tls_provider.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dirs = tempfile::tempdir().unwrap();
    let coord = coordinator(dirs.path()).await;
    let gw_dir = dirs.path().join("gateway");
    let folder = dirs.path().join("Videos");
    std::fs::create_dir_all(&folder).unwrap();
    let size: u64 = 32 << 20;
    let body: Vec<u8> = (0..size as u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(folder.join("Holiday 2024 #1 (é).mp4"), &body).unwrap();
    let pc_home = Home::at(dirs.path().join("pc"));
    let pc = computer(&coord, pc_home.clone(), &folder).await;

    // Sign-in, as the app does it.
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let base = format!("http://{}", coord.addr());
    let started: app::LoginStarted = http
        .post(format!("{base}/v1/app/login/start"))
        .json(&app::LoginStart {
            name: "Pixel".into(),
            os: "android".into(),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        started
            .verification_uri_complete
            .contains(&started.user_code)
    );
    let poll = || async {
        http.post(format!("{base}/v1/app/login/poll"))
            .json(&json!({ "poll_token": started.poll_token }))
            .send()
            .await
            .unwrap()
            .json::<app::LoginPollResult>()
            .await
            .unwrap()
    };
    assert_eq!(poll().await, app::LoginPollResult::Pending);
    // A computer's sign-in cannot be finished through the phone's route.
    let other: serde_json::Value = http
        .post(format!("{base}/v1/app/login/poll"))
        .json(&json!({ "poll_token": "hdp_nope" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(other["status"], "expired");
    approve(&coord, &started.user_code).await;
    let app::LoginPollResult::Approved {
        token,
        device_name,
        account,
    } = poll().await
    else {
        panic!("not approved")
    };
    assert_eq!((device_name.as_str(), account.as_str()), ("Pixel", EMAIL));
    assert_eq!(poll().await, app::LoginPollResult::Expired);
    let phone = Phone { http, base, token };

    // The account lists it as a gateway; the computer does not dial it.
    let acct = coord
        .app()
        .store
        .account_for_email(EMAIL, now())
        .await
        .unwrap();
    let devices = coord.app().store.devices(&acct.id).await.unwrap();
    let gw = devices.iter().find(|d| d.name == "Pixel").unwrap();
    assert!(gw.is_gateway());

    // The first request starts the gateway; the computer is there at once.
    let t = Instant::now();
    assert_eq!(phone.devices().await, ["pc"]);
    println!("cold start to the first device list: {:?}", t.elapsed());
    let Ok(Response::Status(s)) = pc.call(Request::Status, |_| {}).await else {
        panic!()
    };
    assert!(
        s.devices.iter().all(|d| d.name != "Pixel"),
        "a computer must not list the phone's gateway: {:?}",
        s.devices
    );
    let t = Instant::now();
    assert_eq!(phone.devices().await, ["pc"]);
    println!("warm device list: {:?}", t.elapsed());

    // Browsing.
    let g = phone
        .get(&format!("/v1/app/list?path={}", q("pc")), None)
        .await;
    let e: app::Entries = serde_json::from_slice(&g.body).unwrap();
    assert_eq!(e.entries.len(), 1);
    assert_eq!(e.entries[0].name, "Videos");
    let t = Instant::now();
    let g = phone
        .get(&format!("/v1/app/list?path={}", q("pc/Videos")), None)
        .await;
    println!("listing a folder: {:?}", t.elapsed());
    let e: app::Entries = serde_json::from_slice(&g.body).unwrap();
    assert_eq!(e.entries[0].name, "Holiday 2024 #1 (é).mp4");
    assert_eq!(e.entries[0].size, size);

    // Streaming, as a player does it: probe, seek, play.
    let file = format!(
        "/v1/app/file?path={}",
        q("pc/Videos/Holiday 2024 #1 (é).mp4")
    );
    let g = phone.get(&file, Some("bytes=0-1")).await;
    assert_eq!(g.status, 206);
    assert_eq!(g.body, body[..2]);
    assert_eq!(g.headers["content-range"], format!("bytes 0-1/{size}"));
    assert_eq!(g.headers["accept-ranges"], "bytes");
    assert_eq!(g.headers["content-type"], "video/mp4");
    let g = phone.get(&file, Some("bytes=20000000-20999999")).await;
    assert_eq!(g.status, 206);
    assert!(g.body == body[20_000_000..21_000_000]);
    let g = phone.get(&file, Some(&format!("bytes={size}-"))).await;
    assert_eq!(g.status, 416);
    let head = phone
        .http
        .head(format!("{}{file}", phone.base))
        .bearer_auth(&phone.token)
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), 200);
    assert_eq!(head.headers()["content-length"], size.to_string());
    let t = Instant::now();
    let g = phone.get(&file, None).await;
    let took = t.elapsed();
    assert_eq!(g.status, 200);
    assert!(g.body == body, "streamed bytes differ");
    println!(
        "streamed {} MiB through the gateway in {:.0} ms = {:.0} MB/s",
        size >> 20,
        took.as_secs_f64() * 1e3,
        size as f64 / took.as_secs_f64() / 1e6
    );

    // A slow player: a download outlives the idle limit (2 s here) without
    // the gateway being stopped under it.
    let mut resp = phone
        .http
        .get(format!("{}{file}", phone.base))
        .bearer_auth(&phone.token)
        .send()
        .await
        .unwrap();
    let mut got = resp.chunk().await.unwrap().unwrap().to_vec();
    tokio::time::sleep(Duration::from_secs(4)).await;
    while let Some(c) = resp.chunk().await.unwrap() {
        got.extend_from_slice(&c);
    }
    assert!(got == body, "a slow download was cut off");

    // Refusals.
    for bad in [
        "pc/Videos/../../etc/passwd",
        "pc/Videos/missing.mp4",
        "pc/Videos",
        "elsewhere/Videos/a",
    ] {
        let g = phone
            .get(&format!("/v1/app/file?path={}", q(bad)), None)
            .await;
        assert_eq!(g.status, 404, "{bad}");
    }
    assert_eq!(phone.get_as(&file, None, None).await.status, 401);
    assert_eq!(
        phone.get_as(&file, None, Some("hdt_wrong")).await.status,
        401
    );
    let pc_token = Account::load(&pc_home).unwrap().unwrap().token;
    assert_eq!(
        phone.get_as(&file, None, Some(&pc_token)).await.status,
        403,
        "a computer's token does not drive a gateway"
    );

    // Nothing but the key, the token and the settings is on the server.
    let stored = files(&gw_dir);
    let total: u64 = stored.iter().map(|(_, n)| n).sum();
    println!("gateway folder: {stored:?}");
    assert!(total < 4096, "{stored:?}");
    assert!(stored.iter().all(|(n, _)| !n.contains("Holiday")));

    // Idle gateways stop and start again on the next request.
    let gws = coord.app().gateway.clone().unwrap();
    assert_eq!(gws.running().await, 1);
    until(
        "the idle gateway to stop",
        Duration::from_secs(10),
        async || gws.running().await == 0,
    )
    .await;
    assert_eq!(phone.devices().await, ["pc"]);

    // An offline computer disappears from the phone (README §2 rule 2).
    pc.call(Request::SetPaused { on: true }, |_| {})
        .await
        .unwrap();
    let gone = until(
        "the computer to vanish",
        Duration::from_secs(15),
        async || phone.devices().await.is_empty(),
    )
    .await;
    println!("offline computer hidden after {gone:?}");
    let g = phone.get(&file, Some("bytes=0-1")).await;
    assert_eq!(g.status, 404);
    pc.call(Request::SetPaused { on: false }, |_| {})
        .await
        .unwrap();
    let back = until(
        "the computer to come back",
        Duration::from_secs(15),
        async || phone.devices().await == ["pc"],
    )
    .await;
    println!("computer back after {back:?}");

    // Signing out revokes the gateway and deletes its key.
    let r = phone
        .http
        .post(format!("{}/v1/logout", phone.base))
        .bearer_auth(&phone.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    assert_eq!(phone.get("/v1/app/devices", None).await.status, 401);
    assert_eq!(gws.running().await, 0);
    assert!(files(&gw_dir).is_empty(), "{:?}", files(&gw_dir));

    pc.shutdown().await;
    coord.shutdown().await;
}

/// A phone signed in through the gateway, as the app does it.
async fn phone(coord: &Coordinator) -> Phone {
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let base = format!("http://{}", coord.addr());
    let started: app::LoginStarted = http
        .post(format!("{base}/v1/app/login/start"))
        .json(&app::LoginStart {
            name: "iPhone".into(),
            os: "ios".into(),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    approve(coord, &started.user_code).await;
    let r: app::LoginPollResult = http
        .post(format!("{base}/v1/app/login/poll"))
        .json(&json!({ "poll_token": started.poll_token }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let app::LoginPollResult::Approved { token, .. } = r else {
        panic!("not approved: {r:?}")
    };
    Phone { http, base, token }
}

/// Changes through the gateway (ADR 0075, 0076), and the way past it when
/// the phone is on the computer's own network (ADR 0077).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_changes_files_and_finds_the_way_home() {
    #[allow(deprecated)] // ring, as in iroh; see hopdir_coordinator::tls_provider.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dirs = tempfile::tempdir().unwrap();
    let coord = coordinator(dirs.path()).await;
    let folder = dirs.path().join("Docs");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("a.txt"), "a").unwrap();
    let pc = computer(&coord, Home::at(dirs.path().join("pc")), &folder).await;
    let phone = phone(&coord).await;
    let allow = async |access| {
        let device = "iPhone".to_owned();
        pc.call(Request::SetAccess { device, access }, |_| {})
            .await
            .is_ok()
    };
    // The computer hears of the new phone a moment later. Until its user
    // allows more, the phone only reads (ADR 0076).
    until("the phone", Duration::from_secs(15), async || {
        allow(hopdir_core::ipc::Access::Full).await
    })
    .await;
    until("the computer", Duration::from_secs(15), async || {
        let g = phone.get("/v1/app/devices", None).await;
        let d: app::Devices = serde_json::from_slice(&g.body).unwrap();
        d.devices.iter().any(|d| d.name == "pc" && d.writable)
    })
    .await;
    // Sends `body` to `base`, as the app does.
    let post = async |http: &reqwest::Client, base: &str, token: &str, call: &str, body| {
        let body: serde_json::Value = body;
        let r = http
            .post(format!("{base}{call}"))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap();
        (
            r.status().as_u16(),
            r.json::<serde_json::Value>().await.unwrap_or_default(),
        )
    };
    let via =
        async |call: &str, body| post(&phone.http, &phone.base, &phone.token, call, body).await;

    // A file in pieces, through the server.
    let body: Vec<u8> = (0..(3u32 << 20) + 5).map(|i| (i % 249) as u8).collect();
    let path = "pc/Docs/снимка.jpg";
    let (s, v) = via("/v1/app/upload", json!({ "path": path })).await;
    assert_eq!(s, 200, "{v}");
    let id = v["id"].as_str().unwrap().to_owned();
    for (i, piece) in body.chunks(app::UPLOAD_PIECE).enumerate() {
        let r = phone
            .http
            .put(format!(
                "{}/v1/app/upload?path={}&id={id}&offset={}",
                phone.base,
                q(path),
                i * app::UPLOAD_PIECE
            ))
            .bearer_auth(&phone.token)
            .body(piece.to_vec())
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    }
    let (s, v) = via(
        "/v1/app/upload/finish",
        json!({ "path": path, "id": id, "size": body.len() }),
    )
    .await;
    assert!(s < 300, "{s} {v}");
    assert!(std::fs::read(folder.join("снимка.jpg")).unwrap() == body);
    assert!(via("/v1/app/mkdir", json!({ "path": "pc/Docs/N" })).await.0 < 300);
    let mv = json!({ "from": path, "to": "pc/Docs/N/b.jpg" });
    assert!(via("/v1/app/rename", mv).await.0 < 300);
    assert!(via("/v1/app/trash", json!({ "path": "pc/Docs/N" })).await.0 < 300);
    assert!(std::fs::read(binned(&dirs.path().join("pc.bin"), "N/b.jpg")).unwrap() == body);

    // The way home: the computer's own server, trusted by its certificate
    // alone, with a token of its own.
    let g = phone.get("/v1/app/routes", None).await;
    assert_eq!(g.status, 200);
    let routes: app::Routes = serde_json::from_slice(&g.body).unwrap();
    let r = &routes.routes[0];
    println!("way home: {:?} port {}", r.addresses, r.port);
    assert_eq!(r.device, "pc");
    assert!(r.token.starts_with("hdg_"));
    let ca = base64::engine::general_purpose::STANDARD
        .decode(&r.ca)
        .unwrap();
    let home = reqwest::Client::builder()
        .no_proxy()
        .tls_certs_only([reqwest::Certificate::from_der(&ca).unwrap()])
        .build()
        .unwrap();
    let base = format!("https://127.0.0.1:{}", r.port);
    let direct = Phone {
        http: home.clone(),
        base: base.clone(),
        token: r.token.clone(),
    };
    let list = format!("/v1/app/list?path={}", q("pc/Docs"));
    let g = direct.get(&list, None).await;
    assert_eq!(g.status, 200);
    let e: app::Entries = serde_json::from_slice(&g.body).unwrap();
    assert_eq!(e.entries[0].name, "a.txt");
    let file = format!("/v1/app/file?path={}", q("pc/Docs/a.txt"));
    assert_eq!(direct.get(&file, None).await.body, b"a");
    assert_eq!(direct.get_as(&file, None, Some("hdg_no")).await.status, 401);
    assert_eq!(direct.get_as(&file, None, None).await.status, 401);
    let (s, _) = post(
        &home,
        &base,
        &r.token,
        "/v1/app/mkdir",
        json!({ "path": "pc/Docs/H" }),
    )
    .await;
    assert!(s < 300 && folder.join("H").is_dir());

    // The way from anywhere (ADR 0095): the app's own key, told to the
    // computer by the server, opens a QUIC connection to the same server.
    assert!(r.far.is_none(), "no key was given");
    let links = hopdir_phone_link::Links::new();
    let g = phone
        .get(&format!("/v1/app/routes?key={}", links.key()), None)
        .await;
    assert_eq!(g.status, 200);
    let routes: app::Routes = serde_json::from_slice(&g.body).unwrap();
    let far = routes.routes[0].far.clone().unwrap();
    assert_eq!(routes.routes[0].token, r.token);
    let there = || {
        hopdir_phone_link::Computer::new(
            &far.node,
            far.relay.as_deref(),
            far.addresses.iter().map(String::as_str),
        )
        .unwrap()
    };
    let port = links.open(there()).await.unwrap();
    assert_eq!(links.is_direct(port), Some(true));
    let anywhere = Phone {
        http: reqwest::Client::builder().no_proxy().build().unwrap(),
        base: format!("http://127.0.0.1:{port}"),
        token: r.token.clone(),
    };
    let big: Vec<u8> = (0..(8u32 << 20) + 3).map(|i| (i % 247) as u8).collect();
    std::fs::write(folder.join("big.bin"), &big).unwrap();
    let big_file = format!("/v1/app/file?path={}", q("pc/Docs/big.bin"));
    let (whole, part) = tokio::join!(
        anywhere.get(&big_file, None),
        anywhere.get(&big_file, Some("bytes=5-9"))
    );
    assert!(whole.status == 200 && whole.body == big);
    assert!(part.status == 206 && part.body == big[5..10]);
    // The token is still asked for, and pairing is for the home network.
    assert_eq!(
        anywhere
            .get_as(&big_file, None, Some("hdg_no"))
            .await
            .status,
        401
    );
    let pair = json!({ "code": "AAAA-AAAA", "name": "x", "os": "ios" });
    let (s, _) = post(&anywhere.http, &anywhere.base, "", "/v1/app/pair", pair).await;
    assert_eq!(s, 401);
    // A key nobody told the computer about is turned away.
    let stranger = hopdir_phone_link::Links::new();
    if let Ok(port) = stranger.open(there()).await {
        // Refused only after the handshake: nothing gets through.
        let r = anywhere
            .http
            .get(format!("http://127.0.0.1:{port}{big_file}"))
            .bearer_auth(&r.token)
            .send()
            .await;
        assert!(r.is_err(), "{r:?}");
    }
    // Keys in use are not handed to someone else.
    let taken = format!("/v1/app/routes?key={}", far.node);
    assert_eq!(phone.get(&taken, None).await.status, 409);
    assert_eq!(phone.get("/v1/app/routes?key=zz", None).await.status, 400);

    // The computer lets this phone only read: on both ways.
    assert!(allow(hopdir_core::ipc::Access::Read).await);
    let body = json!({ "path": "pc/Docs/no" });
    assert_eq!(via("/v1/app/mkdir", body.clone()).await.0, 403);
    let (s, _) = post(&home, &base, &r.token, "/v1/app/mkdir", body).await;
    assert_eq!(s, 403);
    assert!(!folder.join("no").exists());
    assert_eq!(direct.get(&file, None).await.status, 200);

    // Signing out closes the way home too.
    phone
        .http
        .post(format!("{}/v1/logout", phone.base))
        .bearer_auth(&phone.token)
        .send()
        .await
        .unwrap();
    until(
        "the home token to end",
        Duration::from_secs(15),
        async || direct.get(&file, None).await.status == 401,
    )
    .await;
    // The connection from anywhere is closed, and its port with it.
    until("the far way to end", Duration::from_secs(15), async || {
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err()
    })
    .await;
    pc.shutdown().await;
    coord.shutdown().await;
}

/// A phone on a network that blocks UDP: its files come through the relay,
/// which cannot read them, and not through the server (ADR 0105).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_without_a_direct_path_uses_the_relay() {
    #[allow(deprecated)] // ring, as in iroh; see hopdir_coordinator::tls_provider.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dirs = tempfile::tempdir().unwrap();
    let coord = coordinator_with(dirs.path(), &relay_section()).await;
    let folder = dirs.path().join("Docs");
    std::fs::create_dir_all(&folder).unwrap();
    let big: Vec<u8> = (0..(8u32 << 20) + 3).map(|i| (i % 247) as u8).collect();
    std::fs::write(folder.join("big.bin"), &big).unwrap();
    let pc = computer(&coord, Home::at(dirs.path().join("pc")), &folder).await;
    let phone = phone(&coord).await;

    let links = hopdir_phone_link::Links::new().relay_only();
    let route = far_route(&phone, &links.key()).await;
    let far = route.far.unwrap();
    let there = hopdir_phone_link::Computer::new(
        &far.node,
        far.relay.as_deref(),
        far.addresses.iter().map(String::as_str),
    )
    .unwrap();
    let port = links.open(there).await.unwrap();
    assert_eq!(links.is_direct(port), Some(false));
    let relayed = Phone {
        http: reqwest::Client::builder().no_proxy().build().unwrap(),
        base: format!("http://127.0.0.1:{port}"),
        token: route.token,
    };
    let file = format!("/v1/app/file?path={}", q("pc/Docs/big.bin"));
    let g = relayed.get(&file, None).await;
    assert!(g.status == 200 && g.body == big);
    // Longer than the time a direct path once had to appear.
    tokio::time::sleep(Duration::from_secs(8)).await;
    let g = relayed.get(&file, Some("bytes=5-9")).await;
    assert!(g.status == 206 && g.body == big[5..10]);
    assert_eq!(links.is_direct(port), Some(false));

    links.close(port);
    assert_eq!(links.is_direct(port), None);
    pc.shutdown().await;
    coord.shutdown().await;
}

/// `[relay]` on a free port of this machine.
fn relay_section() -> String {
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = free.local_addr().unwrap();
    format!("[relay]\nenabled = true\nhttp_bind = \"{at}\"\nurl = \"http://{at}\"\n")
}

/// How the phone's app, with `key`, reaches the one computer from anywhere,
/// once the computer has told its relay.
async fn far_route(phone: &Phone, key: &str) -> app::Route {
    let call = format!("/v1/app/routes?key={key}");
    let mut found = None;
    until("the relay's route", Duration::from_secs(20), async || {
        let g = phone.get(&call, None).await;
        let routes: app::Routes = serde_json::from_slice(&g.body).unwrap_or_default();
        found = routes.routes.into_iter().next();
        found
            .as_ref()
            .and_then(|r| r.far.as_ref())
            .is_some_and(|f| f.relay.is_some())
    })
    .await;
    found.unwrap()
}

/// Videos adapted by the computer (milestone 17, ADR 0070): the phone asks
/// what a video contains, opens a session, and a player without the token
/// fetches the HLS files by the session id alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_plays_a_video_the_computer_adapts() {
    #[allow(deprecated)] // ring, as in iroh; see hopdir_coordinator::tls_provider.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let tools = hopdir_core::serve::media::Tools::find(&Default::default())
        .await
        .ok();
    let dirs = tempfile::tempdir().unwrap();
    let coord = coordinator(dirs.path()).await;
    let folder = dirs.path().join("Films");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(
        dirs.path().join("secret.srt"),
        "1\n00:00:01,000 --> 00:00:02,000\nsecret\n",
    )
    .unwrap();
    if let Some(t) = &tools {
        let ok = tokio::process::Command::new(&t.ffmpeg)
            .args(["-hide_banner", "-loglevel", "error", "-nostdin", "-y"])
            .args([
                "-f",
                "lavfi",
                "-i",
                "testsrc2=size=320x240:rate=25",
                "-t",
                "20",
            ])
            .args(["-c:v", "mpeg4", "-g", "50"])
            .arg(folder.join("Old film.avi"))
            .status()
            .await
            .unwrap()
            .success();
        assert!(ok);
    } else {
        std::fs::write(folder.join("Old film.avi"), b"RIFF").unwrap();
    }
    std::fs::write(
        folder.join("Old film.bg.srt"),
        "1\n00:00:01,000 --> 00:00:03,000\nЗдравей\n",
    )
    .unwrap();
    let pc = computer(&coord, Home::at(dirs.path().join("pc")), &folder).await;
    let phone = phone(&coord).await;
    until("the computer online", Duration::from_secs(20), async || {
        phone.devices().await == ["pc"]
    })
    .await;
    let info_url = format!("/v1/app/media/info?path={}", q("pc/Films/Old film.avi"));

    let Some(_) = tools else {
        // Without ffmpeg the app is told what to install.
        until(
            "the computer to look for ffmpeg",
            Duration::from_secs(20),
            async || phone.get(&info_url, None).await.status == 424,
        )
        .await;
        let g = phone.get(&info_url, None).await;
        let e: app::Error = serde_json::from_slice(&g.body).unwrap();
        assert!(e.error.contains("pc has no ffmpeg"), "{}", e.error);
        return;
    };
    until(
        "the computer to find ffmpeg",
        Duration::from_secs(20),
        async || phone.get(&info_url, None).await.status == 200,
    )
    .await;

    // What the video contains, and the subtitle file next to it.
    let t = Instant::now();
    let g = phone.get(&info_url, None).await;
    println!("media info: {:?}", t.elapsed());
    assert_eq!(g.status, 200, "{}", String::from_utf8_lossy(&g.body));
    let info: app::MediaInfo = serde_json::from_slice(&g.body).unwrap();
    assert_eq!(info.container, "avi");
    assert_eq!(info.video[0].codec, "mpeg4");
    assert_eq!(info.sidecars[0].name, "Old film.bg.srt");
    assert_eq!(info.sidecars[0].language, "bg");
    // Only with the phone's token, and only inside a share.
    assert_eq!(phone.get_as(&info_url, None, None).await.status, 401);
    let escape = format!("/v1/app/media/info?path={}", q("pc/Films/../secret.srt"));
    assert_eq!(phone.get(&escape, None).await.status, 400);

    // Opening a session, as the app does after choosing.
    let open = |body: serde_json::Value| {
        let (http, base, token) = (phone.http.clone(), phone.base.clone(), phone.token.clone());
        async move {
            let r = http
                .post(format!("{base}/v1/app/media/open"))
                .bearer_auth(token)
                .json(&body)
                .send()
                .await
                .unwrap();
            (r.status().as_u16(), r.bytes().await.unwrap().to_vec())
        }
    };
    let (status, _) = open(json!({
        "path": "pc/Films/Old film.avi", "video": 0,
        "subtitles": [{ "file": "../secret.srt" }]
    }))
    .await;
    assert_eq!(
        status, 400,
        "a subtitle file must be one found next to the video"
    );
    let t = Instant::now();
    let (status, body) = open(json!({
        "path": "pc/Films/Old film.avi", "video": 0,
        "subtitles": [{ "file": "Old film.bg.srt", "name": "Български", "language": "bg" }]
    }))
    .await;
    println!("media open: {:?}", t.elapsed());
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let opened: app::MediaOpened = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        opened.url,
        format!("/v1/app/media/s/{}/master.m3u8", opened.session)
    );

    // The player: no token.
    let get = |name: &str| {
        let url = format!("/v1/app/media/s/{}/{name}", opened.session);
        let phone = &phone;
        async move { phone.get_as(&url, None, None).await }
    };
    let g = get("master.m3u8").await;
    assert_eq!(g.status, 200);
    assert_eq!(g.headers["content-type"], "application/vnd.apple.mpegurl");
    let master = String::from_utf8(g.body).unwrap();
    assert!(
        master.contains("NAME=\"Български\",LANGUAGE=\"bg\""),
        "{master}"
    );
    assert!(
        String::from_utf8(get("media.m3u8").await.body)
            .unwrap()
            .contains("seg0.m4s")
    );
    let g = get("init.mp4").await;
    assert_eq!(
        (g.status, g.headers["content-type"].to_str().unwrap()),
        (200, "video/mp4")
    );
    let t = Instant::now();
    let g = get("seg0.m4s").await;
    println!("first segment: {:?}, {} bytes", t.elapsed(), g.body.len());
    assert_eq!(g.status, 200);
    let g = get("sub0_0.vtt").await;
    assert!(String::from_utf8(g.body).unwrap().contains("Здравей"));
    assert_eq!(get("../../list").await.status, 404);
    assert_eq!(get("seg9999.m4s").await.status, 404);
    let unknown = format!("/v1/app/media/s/{}/master.m3u8", "0".repeat(32));
    assert_eq!(phone.get_as(&unknown, None, None).await.status, 404);

    // Ending it.
    let r = phone
        .http
        .delete(format!("{}/v1/app/media/s/{}", phone.base, opened.session))
        .bearer_auth(&phone.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 204);
    assert_eq!(get("master.m3u8").await.status, 404);
    drop(pc);
}
