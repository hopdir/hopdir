#![allow(clippy::unwrap_used, clippy::print_stdout)] // Test helpers fail loudly by design.

//! The phone's home-network route (ADR 0037): pairing with a one-time
//! code, HTTPS trusted through the computer's own authority, the
//! computer's own shares read with the usual path checks, and signing out.

use std::{path::Path, sync::Arc, time::Instant};

use hopdir_core::{
    Daemon, Home, Settings,
    ipc::{Access, PhonePairing, Request, Response, app},
};

async fn call(d: &Arc<Daemon>, r: Request) -> Response {
    d.call(r, |_| {}).await.unwrap()
}

struct Phone {
    http: reqwest::Client,
    base: String,
    token: Option<String>,
}

impl Phone {
    fn auth(&self, r: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.token {
            Some(t) => r.bearer_auth(t),
            None => r,
        }
    }

    async fn get(&self, call: &str) -> (u16, serde_json::Value) {
        let r = self
            .auth(self.http.get(format!("{}{call}", self.base)))
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        (status, r.json().await.unwrap_or_default())
    }

    async fn post(&self, call: &str, body: &impl serde::Serialize) -> (u16, serde_json::Value) {
        let r = self
            .auth(self.http.post(format!("{}{call}", self.base)))
            .json(body)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        (status, r.json().await.unwrap_or_default())
    }

    async fn pair(&self, code: &str) -> (u16, serde_json::Value) {
        let r = self
            .http
            .post(format!("{}/v1/app/pair", self.base))
            .json(&app::Pair {
                code: code.into(),
                name: "Pixel 8".into(),
                os: "android".into(),
            })
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        (status, r.json().await.unwrap_or_default())
    }
}

fn q(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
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
async fn a_phone_pairs_and_browses_the_computer_over_https() {
    #[allow(deprecated)] // ring, as in iroh; see hopdir_coordinator::tls_provider.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dirs = tempfile::tempdir().unwrap();
    let folder = dirs.path().join("Music");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(dirs.path().join("secret.txt"), b"not shared").unwrap();
    let size = 32 << 20;
    let body: Vec<u8> = (0..size as u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(folder.join("song.mp3"), &body).unwrap();

    let home = Home::at(dirs.path().join("pc"));
    Settings {
        lan_discovery: Some(false),
        // Named after its folder, as the tests pair it (ADR 0041).
        name: home
            .dir()
            .file_name()
            .map(|n| n.to_string_lossy().into_owned()),
        cache_key_in_file: true,
        phone_port: Some(0),
        trash_dir: Some(dirs.path().join("bin")),
        ..Settings::default()
    }
    .save(&home)
    .unwrap();
    let d = Daemon::start(home, None).await.unwrap();
    call(
        &d,
        Request::Share {
            path: folder.display().to_string(),
            name: None,
        },
    )
    .await;
    assert_eq!(
        call(&d, Request::Phones).await,
        Response::Phones { phones: vec![] }
    );

    let t = Instant::now();
    let Response::PhonePairing(p) = call(&d, Request::PhonePair).await else {
        panic!()
    };
    println!("pairing opened in {:?}: {p:?}", t.elapsed());
    let PhonePairing {
        port,
        ca_port,
        code,
        ca_name,
        ..
    } = p.clone();
    assert!(ca_name.starts_with("Hopdir on "));
    assert!(ca_name.ends_with(&p.fingerprint));
    assert_eq!(code.len(), 9);
    // The QR link carries the same values (ADR 0063).
    assert!(p.link.starts_with("hopdir://pair?v=1&name="), "{}", p.link);
    assert!(p.link.contains(&format!("&port={port}&ca={ca_port}&")));
    assert!(p.link.ends_with(&format!("&code={code}")));
    for a in &p.addresses {
        assert!(p.link.contains(&format!("&a={a}")), "{a} missing");
    }
    assert!(p.qr.len() >= 21 && p.qr.iter().all(|r| r.len() == p.qr.len()));

    // The certificate, over plain HTTP during the window.
    let plain = reqwest::Client::builder().no_proxy().build().unwrap();
    let r = plain
        .get(format!("http://127.0.0.1:{ca_port}/hopdir-ca.crt"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(
        r.headers()["content-type"].to_str().unwrap(),
        "application/x-x509-ca-cert"
    );
    let ca = r.bytes().await.unwrap();

    // Plain HTTP is not the API, and a client that does not trust the
    // authority cannot connect.
    let base = format!("https://127.0.0.1:{port}");
    let untrusting = reqwest::Client::builder().no_proxy().build().unwrap();
    assert!(
        untrusting
            .get(format!("{base}/v1/app/devices"))
            .send()
            .await
            .is_err()
    );
    let http = reqwest::Client::builder()
        .no_proxy()
        .tls_certs_only([reqwest::Certificate::from_der(&ca).unwrap()])
        .build()
        .unwrap();
    let mut phone = Phone {
        http,
        base,
        token: None,
    };

    // No token, then a wrong code, then the right one (once).
    assert_eq!(phone.get("/v1/app/devices").await.0, 401);
    let (s, e) = phone.pair("AAAA-AAAA").await;
    assert_eq!(s, 403);
    assert!(e["error"].as_str().unwrap().contains("Wrong code"));
    let t = Instant::now();
    let (s, ok) = phone.pair(&code.to_lowercase()).await;
    println!("paired in {:?}", t.elapsed());
    assert_eq!(s, 200, "{ok}");
    let paired: app::Paired = serde_json::from_value(ok).unwrap();
    assert_eq!(paired.device_name, "Pixel 8");
    assert_eq!(phone.pair(&code).await.0, 403);
    // The certificate is no longer served.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(
        plain
            .get(format!("http://127.0.0.1:{ca_port}/hopdir-ca.crt"))
            .send()
            .await
            .is_err()
    );
    phone.token = Some(paired.token.clone());

    // This computer first, with its shares.
    let (s, devices) = phone.get("/v1/app/devices").await;
    assert_eq!(s, 200);
    let devices: app::Devices = serde_json::from_value(devices).unwrap();
    let me = devices.devices[0].name.clone();
    assert_eq!(me, paired.computer);
    assert_eq!(devices.devices[0].path, "paired with this phone");
    let t = Instant::now();
    let (s, shares) = phone.get(&format!("/v1/app/list?path={}", q(&me))).await;
    println!("shares listed in {:?}", t.elapsed());
    assert_eq!(s, 200);
    assert_eq!(shares["entries"][0]["name"], "Music");
    let t = Instant::now();
    let (s, songs) = phone
        .get(&format!("/v1/app/list?path={}", q(&format!("{me}/Music"))))
        .await;
    println!("folder listed in {:?}", t.elapsed());
    assert_eq!(s, 200);
    assert_eq!(songs["entries"][0]["name"], "song.mp3");
    assert_eq!(songs["entries"][0]["size"], size);

    // Nothing outside the share.
    for bad in [
        format!("{me}/Music/../secret.txt"),
        format!("{me}/../secret.txt"),
        format!("{me}/Music/%2E%2E/secret.txt"),
    ] {
        let (s, _) = phone.get(&format!("/v1/app/list?path={}", q(&bad))).await;
        assert_eq!(s, 404, "{bad}");
        let r = phone
            .auth(
                phone
                    .http
                    .get(format!("{}/v1/app/file?path={}", phone.base, q(&bad))),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 404, "{bad}");
    }

    // A range, as a player seeks, and the whole file.
    let file = format!(
        "{}/v1/app/file?path={}",
        phone.base,
        q(&format!("{me}/Music/song.mp3"))
    );
    let r = phone
        .auth(phone.http.get(&file).header("range", "bytes=1000-1999"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 206);
    assert_eq!(&r.bytes().await.unwrap()[..], &body[1000..2000]);
    let t = Instant::now();
    let r = phone.auth(phone.http.get(&file)).send().await.unwrap();
    let all = r.bytes().await.unwrap();
    let took = t.elapsed();
    assert_eq!(&all[..], &body[..]);
    println!(
        "32 MiB over HTTPS in {took:?}: {:.0} MB/s",
        size as f64 / took.as_secs_f64() / 1e6
    );

    // Changes (ADR 0075): a photo sent in pieces, a folder, names, deleting.
    // Only once this computer's user allows it (ADR 0076).
    assert!(!devices.devices[0].writable);
    let set = async |access| {
        let r = Request::SetAccess {
            device: "Pixel 8".into(),
            access,
        };
        let Response::Access { devices } = call(&d, r).await else {
            panic!()
        };
        assert_eq!((&*devices[0].kind, devices[0].access), ("phone", access));
    };
    set(Access::Full).await;
    let (_, v) = phone.get("/v1/app/devices").await;
    assert_eq!(v["devices"][0]["writable"], true);
    let music = |p: &str| format!("{me}/Music/{p}");
    let photo: Vec<u8> = (0..(2u32 << 20) + 9).map(|i| (i % 250) as u8).collect();
    let start = app::UploadStart {
        path: music("photo.jpg"),
        replace: false,
    };
    let (s, v) = phone.post("/v1/app/upload", &start).await;
    assert_eq!(s, 200, "{v}");
    let id = v["id"].as_str().unwrap().to_owned();
    for (i, piece) in photo.chunks(app::UPLOAD_PIECE).enumerate().rev() {
        let url = format!(
            "{}/v1/app/upload?path={}&id={id}&offset={}",
            phone.base,
            q(&start.path),
            i * app::UPLOAD_PIECE
        );
        let r = phone
            .auth(phone.http.put(url).body(piece.to_vec()))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    }
    let (_, songs) = phone
        .get(&format!("/v1/app/list?path={}", q(&format!("{me}/Music"))))
        .await;
    assert_eq!(
        songs["entries"].as_array().unwrap().len(),
        1,
        "not shown yet"
    );
    let finish = app::UploadFinish {
        path: start.path.clone(),
        id,
        size: photo.len() as u64,
        replace: false,
        mtime_ms: Some(1_700_000_000_000),
    };
    let (s, v) = phone.post("/v1/app/upload/finish", &finish).await;
    assert!(s < 300, "{s} {v}");
    let there = folder.join("photo.jpg");
    assert!(std::fs::read(&there).unwrap() == photo);
    assert_eq!(
        std::fs::metadata(&there)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        1_700_000_000
    );
    assert_eq!(phone.post("/v1/app/upload", &start).await.0, 409);
    let dir = app::PathBody { path: music("New") };
    assert!(phone.post("/v1/app/mkdir", &dir).await.0 < 300);
    let mv = app::RenameBody {
        from: music("photo.jpg"),
        to: music("New/p.jpg"),
    };
    assert!(phone.post("/v1/app/rename", &mv).await.0 < 300);
    assert!(phone.post("/v1/app/trash", &dir).await.0 < 300);
    assert!(std::fs::read(binned(&dirs.path().join("bin"), "New/p.jpg")).unwrap() == photo);
    let out = app::PathBody {
        path: format!("{me}/Music/../secret.txt"),
    };
    assert!(phone.post("/v1/app/trash", &out).await.0 >= 400);
    assert!(dirs.path().join("secret.txt").exists());

    // The computer lets this phone only read.
    set(Access::Read).await;
    for (call, body) in [
        ("/v1/app/mkdir", serde_json::json!(dir)),
        (
            "/v1/app/trash",
            serde_json::json!({"path": music("song.mp3")}),
        ),
        (
            "/v1/app/rename",
            serde_json::json!({"from": music("song.mp3"), "to": music("x.mp3")}),
        ),
        ("/v1/app/upload", serde_json::json!(start)),
        ("/v1/app/upload/finish", serde_json::json!(finish)),
    ] {
        assert_eq!(phone.post(call, &body).await.0, 403, "{call}");
    }
    let (_, v) = phone.get("/v1/app/devices").await;
    assert_eq!(v["devices"][0]["writable"], false);
    assert!(folder.join("song.mp3").exists());
    set(Access::Full).await;

    // Videos the computer adapts (ADR 0070): ffprobe reads the song (its
    // lenient MP3 reader takes these bytes); without ffmpeg the app is
    // told what to install.
    let info = format!(
        "/v1/app/media/info?path={}",
        q(&format!("{me}/Music/song.mp3"))
    );
    let has_ffmpeg = hopdir_core::serve::media::Tools::find(&Default::default())
        .await
        .is_ok();
    let want = if has_ffmpeg { 200 } else { 424 };
    let t = Instant::now();
    loop {
        let (s, v) = phone.get(&info).await;
        if s == want {
            break;
        }
        assert!(s == 424 && t.elapsed().as_secs() < 20, "{s} {v}");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let (s, _) = phone
        .get(&format!(
            "/v1/app/media/info?path={}",
            q(&format!("{me}/../secret.txt"))
        ))
        .await;
    assert_eq!(s, 400, "`..` is refused before it reaches the computer");
    // A player fetches without the token: unknown sessions are not found.
    let r = phone
        .http
        .get(format!(
            "{}/v1/app/media/s/{}/master.m3u8",
            phone.base,
            "0".repeat(32)
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);

    // Listed on the computer; the file holds only a hash of the token.
    let Response::Phones { phones } = call(&d, Request::Phones).await else {
        panic!()
    };
    assert_eq!(phones.len(), 1);
    let stored =
        std::fs::read_to_string(dirs.path().join("pc").join("phone").join("phones.toml")).unwrap();
    assert!(!stored.contains(&paired.token));

    // Signing out in the app cuts the phone off at once.
    let r = phone
        .auth(phone.http.post(format!("{}/v1/logout", phone.base)))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(phone.get("/v1/app/devices").await.0, 401);

    // Five wrong codes close the window, even for the right code after.
    let Response::PhonePairing(p) = call(&d, Request::PhonePair).await else {
        panic!()
    };
    // Port 0 here: a server that stopped when idle comes back elsewhere.
    phone.base = format!("https://127.0.0.1:{}", p.port);
    phone.token = None;
    for _ in 0..5 {
        assert_eq!(phone.pair("BBBB-BBBB").await.0, 403);
    }
    let (s, e) = phone.pair(&p.code).await;
    assert_eq!(s, 403);
    assert!(e["error"].as_str().unwrap().contains("No pairing"));

    // Removing on the computer.
    let Response::PhonePairing(p) = call(&d, Request::PhonePair).await else {
        panic!()
    };
    // Port 0 here: a server that stopped when idle comes back elsewhere.
    phone.base = format!("https://127.0.0.1:{}", p.port);
    let (s, ok) = phone.pair(&p.code).await;
    assert_eq!(s, 200);
    phone.token = Some(ok["token"].as_str().unwrap().to_owned());
    assert_eq!(phone.get("/v1/app/devices").await.0, 200);
    assert_eq!(
        call(
            &d,
            Request::RemovePhone {
                name: "Pixel 8".into()
            }
        )
        .await,
        Response::Removed { existed: true }
    );
    assert_eq!(phone.get("/v1/app/devices").await.0, 401);

    // Paused: the computer lists nothing.
    let Response::PhonePairing(p) = call(&d, Request::PhonePair).await else {
        panic!()
    };
    // Port 0 here: a server that stopped when idle comes back elsewhere.
    phone.base = format!("https://127.0.0.1:{}", p.port);
    let (_, ok) = phone.pair(&p.code).await;
    phone.token = Some(ok["token"].as_str().unwrap().to_owned());
    call(&d, Request::SetPaused { on: true }).await;
    let (_, devices) = phone.get("/v1/app/devices").await;
    assert_eq!(devices["devices"].as_array().unwrap().len(), 0);
    let (s, _) = phone
        .get(&format!("/v1/app/list?path={}", q(&format!("{me}/Music"))))
        .await;
    assert_eq!(s, 404);
    call(&d, Request::SetPaused { on: false }).await;
    assert_eq!(
        phone
            .get(&format!("/v1/app/list?path={}", q(&format!("{me}/Music"))))
            .await
            .0,
        200
    );
    d.shutdown().await;
}

/// A free port whose next one is free too (the certificate is served
/// there). Taken below the ports the OS hands out by itself (from 32768 on
/// Linux, 49152 on macOS and Windows), which other tests get one after the
/// other: one of those could take the next port meanwhile.
fn two_free_ports() -> u16 {
    use rand::RngExt as _;
    loop {
        let port = rand::rng().random_range(20_000..30_000);
        let free = |p: u16| std::net::TcpListener::bind(("::", p)).is_ok();
        if free(port) && free(port + 1) {
            return port;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairing_again_at_once_reuses_the_certificate_port() {
    #[allow(deprecated)] // ring, as in iroh; see hopdir_coordinator::tls_provider.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dirs = tempfile::tempdir().unwrap();
    let home = Home::at(dirs.path().join("pc"));
    let port = two_free_ports();
    Settings {
        lan_discovery: Some(false),
        cache_key_in_file: true,
        phone_port: Some(port),
        ..Settings::default()
    }
    .save(&home)
    .unwrap();
    let d = Daemon::start(home, None).await.unwrap();
    // As the tray app's "Pair a phone" pressed twice: the second window
    // takes the certificate port back from the first (ADR 0063).
    for _ in 0..3 {
        let Response::PhonePairing(p) = call(&d, Request::PhonePair).await else {
            panic!("pairing failed")
        };
        assert_eq!((p.port, p.ca_port), (port, port + 1));
    }
    d.shutdown().await;
}
