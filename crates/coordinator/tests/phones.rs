#![allow(clippy::unwrap_used, clippy::print_stdout)] // Test helpers fail loudly by design.

//! Phones and TVs of an account (ADR 0106) end to end: a computer shares a
//! folder; a client acting as the app signs in with its own key, learns from
//! the server where the computer is, and reaches it by itself, directly or
//! through the relay. The server has no key and answers no call for files.

use std::{
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use hopdir_coordinator::{App, Config, Coordinator, Store, now, secret};
use hopdir_core::{
    Account, Daemon, Home, Settings,
    ipc::{Event, Request, Response, app},
};
use hopdir_phone_link::{Links, Way};
use hopdir_proto::coord::{LOGIN_PROOF_PREFIX, PHONE_KEY_PROOF_PREFIX, TrustAct, TrustState};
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
         [sign_in]\nlocal = true\n[gateway]\ndir = '{}'\n{more}",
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

/// Something that answers the app API: the server, or a computer on a link.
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

    async fn send(&self, method: &str, call: &str, body: serde_json::Value) -> Got {
        let resp = self
            .http
            .request(method.parse().unwrap(), format!("{}{call}", self.base))
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await
            .unwrap();
        Got {
            status: resp.status().as_u16(),
            headers: resp.headers().clone(),
            body: resp.bytes().await.unwrap().to_vec(),
        }
    }

    async fn computers(&self) -> Vec<app::Computer> {
        let g = self.get("/v1/app/computers", None).await;
        assert_eq!(g.status, 200, "{}", String::from_utf8_lossy(&g.body));
        let c: app::Computers = serde_json::from_slice(&g.body).unwrap();
        assert_eq!(c.account, EMAIL);
        c.computers
    }
}

fn http() -> reqwest::Client {
    #[allow(deprecated)] // ring, as in iroh; see hopdir_coordinator::tls_provider.
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder().no_proxy().build().unwrap()
}

/// The signature the server asks of the key in `links`.
fn proof(links: &Links, prefix: &[u8], text: &str) -> String {
    links.sign(&[prefix, text.as_bytes()].concat())
}

/// Signs a phone in with the key in `links`, as the app does it.
async fn phone(coord: &Coordinator, links: &Links, pc: &Arc<Daemon>) -> Phone {
    let (http, base) = (http(), format!("http://{}", coord.addr()));
    let started: app::LoginStarted = http
        .post(format!("{base}/v1/app/login/start"))
        .json(&app::LoginStart {
            name: "iPhone".into(),
            os: "ios".into(),
            public_key: Some(links.key()),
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
    let poll = async |poll_token: &str, signature: String| {
        let r = http
            .post(format!("{base}/v1/app/login/poll"))
            .json(&json!({ "poll_token": poll_token, "signature": signature, "confirms": true }))
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        (status, r.json::<app::LoginPollResult>().await.ok())
    };
    let signature = || proof(links, LOGIN_PROOF_PREFIX, &started.challenge);
    let token = &started.poll_token;
    let pending = (200, Some(app::LoginPollResult::Pending));
    assert_eq!(poll(token, signature()).await, pending);
    approve(coord, &started.user_code).await;
    // Whoever does not hold the key gets nothing, approved or not.
    let other = proof(&Links::new(), LOGIN_PROOF_PREFIX, &started.challenge);
    assert_eq!(poll(token, other).await.0, 403);
    assert_eq!(poll(token, String::new()).await.0, 403);
    let expired = (200, Some(app::LoginPollResult::Expired));
    assert_eq!(poll("hdp_nope", signature()).await, expired);
    let (_, Some(app::LoginPollResult::Approved { token, account, .. })) =
        poll(token, signature()).await
    else {
        panic!("not approved")
    };
    assert_eq!(account, EMAIL);
    assert_eq!(poll(&started.poll_token, signature()).await, expired);
    let phone = Phone { http, base, token };
    confirm(pc, &phone, links, Trust::new(links, "signed_in")).await;
    phone
}

/// The app's side of ADR 0107, with the library's one call.
struct Trust {
    keeper: String,
    last: serde_json::Value,
}

impl Trust {
    fn new(links: &Links, how: &str) -> Self {
        let mut t = Self {
            keeper: String::new(),
            last: json!(null),
        };
        t.step(links, &json!(how));
        t
    }

    fn step(&mut self, links: &Links, input: &serde_json::Value) {
        let had = (!self.keeper.is_empty()).then_some(self.keeper.as_str());
        self.last = serde_json::from_str(&links.trust(had, &input.to_string())).unwrap();
        assert!(self.last.get("error").is_none(), "{}", self.last);
        self.keeper = self.last["keeper"].to_string();
    }

    /// Sends what the last step asked for, and looks again.
    async fn send(&mut self, phone: &Phone, links: &Links) {
        for p in self.last["posts"].as_array().unwrap().clone() {
            let g = phone.send("POST", "/v1/trust", p).await;
            assert!(matches!(g.status, 200 | 409), "{}", g.status);
        }
        let g = phone.get("/v1/trust", None).await;
        assert_eq!(g.status, 200);
        let view: serde_json::Value = serde_json::from_slice(&g.body).unwrap();
        self.step(links, &json!({ "view": view }));
    }
}

/// What `d` says of itself in its account.
async fn trust_state(d: &Arc<Daemon>) -> TrustState {
    let Ok(Response::Status(s)) = d.call(Request::Status, |_| {}).await else {
        panic!()
    };
    s.account.unwrap().trust.unwrap()
}

/// Confirms `phone` from the computer `pc`, comparing the codes.
async fn confirm(pc: &Arc<Daemon>, phone: &Phone, links: &Links, mut t: Trust) {
    let act = async |act| pc.call(Request::Trust { act }, |_| {}).await.unwrap();
    let limit = Duration::from_secs(20);
    let mut device = String::new();
    until("the phone at the computer", limit, async || {
        t.send(phone, links).await;
        let w = trust_state(pc).await.waiting.pop();
        w.map(|w| device = w.id).is_some()
    })
    .await;
    act(TrustAct::Approve {
        device: device.clone(),
    })
    .await;
    until("the same code", limit, async || {
        t.send(phone, links).await;
        let theirs = trust_state(pc).await.waiting.pop().and_then(|w| w.code);
        theirs.is_some_and(|c| t.last["state"]["code"] == json!(c))
    })
    .await;
    act(TrustAct::Answer { device, same: true }).await;
    t.step(links, &json!({ "act": { "do": "joined", "same": true } }));
    until("the phone confirmed", limit, async || {
        t.send(phone, links).await;
        t.last["state"]["stand"] == "in"
    })
    .await;
    let known = json!([pc.instance().id().to_string()]);
    assert_eq!(t.last["computers"], known);
}

/// Where `c` is, for the link.
fn there(c: &app::Computer) -> hopdir_phone_link::Computer {
    let addresses = c.addresses.iter().map(String::as_str);
    hopdir_phone_link::Computer::new(&c.node, c.relay.as_deref(), addresses).unwrap()
}

/// What the app reaches at the link's `port`.
fn at(links: &Links, port: u16) -> Phone {
    Phone {
        http: http(),
        base: format!("http://127.0.0.1:{port}"),
        token: links.token().to_owned(),
    }
}

/// Links to the one computer, as soon as it knows the phone.
async fn link(phone: &Phone, links: &Links, with_relay: bool) -> (Phone, u16) {
    let mut found = None;
    until("the computer", Duration::from_secs(20), async || {
        let Some(c) = phone.computers().await.pop() else {
            return false;
        };
        if with_relay && c.relay.is_none() {
            return false;
        }
        let Ok(port) = links.open(there(&c)).await else {
            return false;
        };
        let pc = at(links, port);
        let ask = pc.http.get(format!("{}/v1/app/devices", pc.base));
        // A computer that does not know the key yet hangs up.
        let ok = ask.bearer_auth(&pc.token).send().await;
        if !ok.is_ok_and(|r| r.status() == 200) {
            links.close(port);
            return false;
        }
        found = Some((pc, port));
        true
    })
    .await;
    found.unwrap()
}

fn q(path: &str) -> String {
    url::form_urlencoded::byte_serialize(path.as_bytes()).collect()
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
async fn a_phone_reaches_the_computer_with_its_own_key() {
    let dirs = tempfile::tempdir().unwrap();
    // An older server left a phone's key here, next to something else.
    let old = dirs.path().join("gateway/pending/abc");
    std::fs::create_dir_all(&old).unwrap();
    std::fs::write(old.join("device.key"), "k").unwrap();
    std::fs::create_dir_all(dirs.path().join("gateway/other")).unwrap();
    let coord = coordinator(dirs.path()).await;
    assert!(!old.exists() && dirs.path().join("gateway/other").exists());

    let folder = dirs.path().join("Videos");
    std::fs::create_dir_all(&folder).unwrap();
    let size: u64 = 32 << 20;
    let body: Vec<u8> = (0..size as u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(folder.join("Holiday 2024 #1 (é).mp4"), &body).unwrap();
    let pc_home = Home::at(dirs.path().join("pc"));
    let pc = computer(&coord, pc_home.clone(), &folder).await;
    let links = Links::new();
    let phone = phone(&coord, &links, &pc).await;
    let (direct, port) = link(&phone, &links, false).await;
    assert_eq!(links.way(port), Some(Way::SameNetwork));

    // The computer does not list it among the computers.
    let Ok(Response::Status(s)) = pc.call(Request::Status, |_| {}).await else {
        panic!()
    };
    assert!(s.devices.iter().all(|d| d.name != "iPhone"), "{s:?}");

    // Browsing.
    let g = direct
        .get(&format!("/v1/app/list?path={}", q("pc")), None)
        .await;
    let e: app::Entries = serde_json::from_slice(&g.body).unwrap();
    assert_eq!(e.entries[0].name, "Videos");
    let list = format!("/v1/app/list?path={}", q("pc/Videos"));
    let g = direct.get(&list, None).await;
    let e: app::Entries = serde_json::from_slice(&g.body).unwrap();
    assert_eq!(e.entries[0].name, "Holiday 2024 #1 (é).mp4");
    assert_eq!(e.entries[0].size, size);

    // Streaming, as a player does it: probe, seek, play.
    let name = q("pc/Videos/Holiday 2024 #1 (é).mp4");
    let file = format!("/v1/app/file?path={name}");
    let g = direct.get(&file, Some("bytes=0-1")).await;
    assert_eq!((g.status, &g.body[..]), (206, &body[..2]));
    assert_eq!(g.headers["content-range"], format!("bytes 0-1/{size}"));
    assert_eq!(g.headers["accept-ranges"], "bytes");
    assert_eq!(g.headers["content-type"], "video/mp4");
    let past = format!("bytes={size}-");
    assert_eq!(direct.get(&file, Some(&past)).await.status, 416);
    let t = Instant::now();
    let (whole, part) = tokio::join!(
        direct.get(&file, None),
        direct.get(&file, Some("bytes=20000000-20999999"))
    );
    println!("streamed {} MiB in {:?}", size >> 20, t.elapsed());
    assert!(whole.status == 200 && whole.body == body);
    assert!(part.status == 206 && part.body == body[20_000_000..21_000_000]);

    // Refusals.
    for bad in [
        "pc/Videos/../../etc/passwd",
        "pc/Videos/no",
        "else/Videos/a",
    ] {
        let g = direct
            .get(&format!("/v1/app/file?path={}", q(bad)), None)
            .await;
        assert!(matches!(g.status, 400 | 404), "{bad}: {}", g.status);
    }
    // Another app on the phone does not know the token, and the server's
    // token opens nothing here. Pairing is for the home network.
    assert_eq!(direct.get_as(&file, None, None).await.status, 401);
    for wrong in ["x", phone.token.as_str()] {
        assert_eq!(direct.get_as(&file, None, Some(wrong)).await.status, 401);
    }
    let pair = json!({ "code": "AAAA-AAAA", "name": "x", "os": "ios" });
    assert_eq!(direct.send("POST", "/v1/app/pair", pair).await.status, 404);

    // A key that is not of the account gets nothing.
    let stranger = Links::new();
    if let Ok(port) = stranger.open(there(&phone.computers().await[0])).await {
        // Refused only after the handshake: nothing gets through.
        let s = at(&stranger, port);
        let r = s.http.get(format!("{}{file}", s.base));
        let r = r.bearer_auth(&s.token).send().await;
        assert!(r.is_err(), "{r:?}");
    }

    // The server has no way to a file, and tells old apps what to do.
    for call in [&*file, &*list, "/v1/app/devices", "/v1/app/routes"] {
        let g = phone.get(call, None).await;
        assert_eq!(g.status, 410, "{call}");
        let e: app::Error = serde_json::from_slice(&g.body).unwrap();
        assert!(e.error.contains("Update the Hopdir app"), "{}", e.error);
    }
    let without_key = json!({ "name": "old", "os": "ios" });
    let g = phone.send("POST", "/v1/app/login/start", without_key).await;
    assert_eq!(g.status, 410);
    // Its calls are for phones, not for computers.
    let pc_token = Account::load(&pc_home).unwrap().unwrap().token;
    let as_pc = phone.get_as("/v1/app/computers", None, Some(&pc_token));
    assert_eq!(as_pc.await.status, 403);

    // An offline computer disappears from the phone (README §2 rule 2).
    pc.call(Request::SetPaused { on: true }, |_| {})
        .await
        .unwrap();
    until(
        "the computer to vanish",
        Duration::from_secs(15),
        async || phone.computers().await.is_empty(),
    )
    .await;
    pc.call(Request::SetPaused { on: false }, |_| {})
        .await
        .unwrap();
    let (_, port) = link(&phone, &links, false).await;

    // Signing out cuts the phone off, on the computer too.
    assert_eq!(
        phone.send("POST", "/v1/logout", json!({})).await.status,
        204
    );
    assert_eq!(phone.get("/v1/app/computers", None).await.status, 401);
    until("the link to end", Duration::from_secs(15), async || {
        links.way(port).is_none()
    })
    .await;
    pc.shutdown().await;
    coord.shutdown().await;
}

/// Changes (ADR 0075, 0076): a phone only reads until the computer's user
/// allows more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_changes_files_when_allowed() {
    let dirs = tempfile::tempdir().unwrap();
    let coord = coordinator(dirs.path()).await;
    let folder = dirs.path().join("Docs");
    std::fs::create_dir_all(&folder).unwrap();
    let pc = computer(&coord, Home::at(dirs.path().join("pc")), &folder).await;
    let links = Links::new();
    let phone = phone(&coord, &links, &pc).await;
    let (direct, _) = link(&phone, &links, false).await;
    let allow = async |access| {
        let device = "iPhone".to_owned();
        let set = pc.call(Request::SetAccess { device, access }, |_| {});
        assert!(set.await.is_ok());
    };
    let writable = async || {
        let g = direct.get("/v1/app/devices", None).await;
        let d: app::Devices = serde_json::from_slice(&g.body).unwrap();
        d.devices.iter().any(|d| d.name == "pc" && d.writable)
    };
    let mkdir = json!({ "path": "pc/Docs/N" });
    assert!(!writable().await);
    let g = direct.send("POST", "/v1/app/mkdir", mkdir.clone()).await;
    assert_eq!(g.status, 403);
    allow(hopdir_core::ipc::Access::Full).await;
    assert!(writable().await);

    // A file in pieces.
    let body: Vec<u8> = (0..(3u32 << 20) + 5).map(|i| (i % 249) as u8).collect();
    let path = "pc/Docs/снимка.jpg";
    let g = direct
        .send("POST", "/v1/app/upload", json!({ "path": path }))
        .await;
    assert_eq!(g.status, 200);
    let id = serde_json::from_slice::<app::UploadStarted>(&g.body)
        .unwrap()
        .id;
    for (i, piece) in body.chunks(app::UPLOAD_PIECE).enumerate() {
        let call = format!(
            "{}/v1/app/upload?path={}&id={id}&offset={}",
            direct.base,
            q(path),
            i * app::UPLOAD_PIECE
        );
        let r = direct.http.put(call).bearer_auth(&direct.token);
        let r = r.body(piece.to_vec()).send().await.unwrap();
        assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    }
    let ok = async |call: &str, body| {
        let g = direct.send("POST", call, body).await;
        assert!(
            g.status < 300,
            "{call}: {}",
            String::from_utf8_lossy(&g.body)
        );
    };
    let finish = json!({ "path": path, "id": id, "size": body.len() });
    ok("/v1/app/upload/finish", finish).await;
    assert!(std::fs::read(folder.join("снимка.jpg")).unwrap() == body);
    ok("/v1/app/mkdir", mkdir).await;
    let mv = json!({ "from": path, "to": "pc/Docs/N/b.jpg" });
    ok("/v1/app/rename", mv).await;
    ok("/v1/app/trash", json!({ "path": "pc/Docs/N" })).await;
    assert!(std::fs::read(binned(&dirs.path().join("pc.bin"), "N/b.jpg")).unwrap() == body);

    allow(hopdir_core::ipc::Access::Read).await;
    let no = json!({ "path": "pc/Docs/no" });
    assert_eq!(direct.send("POST", "/v1/app/mkdir", no).await.status, 403);
    assert!(!folder.join("no").exists());
    pc.shutdown().await;
    coord.shutdown().await;
}

/// A phone on a network that blocks UDP: its files come through the relay,
/// which cannot read them (ADR 0105).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_without_a_direct_path_uses_the_relay() {
    let dirs = tempfile::tempdir().unwrap();
    let coord = coordinator_with(dirs.path(), &relay_section()).await;
    let folder = dirs.path().join("Docs");
    std::fs::create_dir_all(&folder).unwrap();
    let big: Vec<u8> = (0..(8u32 << 20) + 3).map(|i| (i % 247) as u8).collect();
    std::fs::write(folder.join("big.bin"), &big).unwrap();
    let pc = computer(&coord, Home::at(dirs.path().join("pc")), &folder).await;
    let links = Links::new().relay_only();
    let phone = phone(&coord, &links, &pc).await;
    let (relayed, port) = link(&phone, &links, true).await;
    assert_eq!(links.way(port), Some(Way::Relay));
    let file = format!("/v1/app/file?path={}", q("pc/Docs/big.bin"));
    let g = relayed.get(&file, None).await;
    assert!(g.status == 200 && g.body == big);
    // Longer than the time a direct path once had to appear.
    tokio::time::sleep(Duration::from_secs(8)).await;
    let g = relayed.get(&file, Some("bytes=5-9")).await;
    assert!(g.status == 206 && g.body == big[5..10]);
    assert_eq!(links.way(port), Some(Way::Relay));

    links.close(port);
    assert_eq!(links.way(port), None);
    pc.shutdown().await;
    coord.shutdown().await;
}

/// `[relay]` on a free port of this machine.
fn relay_section() -> String {
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = free.local_addr().unwrap();
    format!("[relay]\nenabled = true\nhttp_bind = \"{at}\"\nurl = \"http://{at}\"\n")
}

/// A phone that signed in before ADR 0106 has a key the server made. The
/// updated app gives its own, and nobody signs in again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_phone_gets_its_own_key() {
    let dirs = tempfile::tempdir().unwrap();
    let coord = coordinator(dirs.path()).await;
    let folder = dirs.path().join("Docs");
    std::fs::create_dir_all(&folder).unwrap();
    let pc = computer(&coord, Home::at(dirs.path().join("pc")), &folder).await;
    let store = &coord.app().store;
    let account = store.account_for_email(EMAIL, now()).await.unwrap();
    let servers = Links::new();
    let old = store
        .register_device(
            &account.id,
            "Old iPhone",
            "ios",
            &servers.key(),
            "gateway",
            now(),
        )
        .await
        .unwrap();
    store
        .add_device_token(&old.id, &secret::hash("hdt_old"))
        .await
        .unwrap();
    let phone = Phone {
        http: http(),
        base: format!("http://{}", coord.addr()),
        token: "hdt_old".into(),
    };

    let links = Links::new();
    let give = async |phone: &Phone, key: &Links, signed: String| {
        let body = json!({ "public_key": key.key(), "signature": signed });
        phone.send("POST", "/v1/app/key", body).await.status
    };
    let signed = |l: &Links| proof(l, PHONE_KEY_PROOF_PREFIX, "hdt_old");
    // Only a key it holds, and not another device's.
    assert_eq!(give(&phone, &links, signed(&servers)).await, 403);
    assert_eq!(give(&phone, &links, signed(&links)).await, 204);
    assert_eq!(give(&phone, &links, signed(&links)).await, 204);
    // The computers have not heard of this key, so it is confirmed like a
    // new device (ADR 0107).
    let mut t = Trust::new(&links, "before");
    t.send(&phone, &links).await;
    assert_eq!(t.last["state"]["stand"], "unsure");
    t.step(&links, &json!({ "act": { "do": "ask_again" } }));
    confirm(&pc, &phone, &links, t).await;
    let (direct, _) = link(&phone, &links, false).await;
    assert_eq!(direct.get("/v1/app/devices", None).await.status, 200);
    let second = self::phone(&coord, &Links::new(), &pc).await;
    let taken = proof(&links, PHONE_KEY_PROOF_PREFIX, &second.token);
    assert_eq!(give(&second, &links, taken).await, 409);
    // The key the server had opens nothing.
    if let Ok(port) = servers.open(there(&phone.computers().await[0])).await {
        let s = at(&servers, port);
        let r = s.http.get(format!("{}/v1/app/devices", s.base));
        assert!(r.bearer_auth(&s.token).send().await.is_err());
    }
    pc.shutdown().await;
    coord.shutdown().await;
}

/// AirPlay: a TV fetches a file from the phone, and nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tv_fetches_the_shared_video_from_the_phone() {
    let dirs = tempfile::tempdir().unwrap();
    let coord = coordinator(dirs.path()).await;
    let folder = dirs.path().join("Films");
    std::fs::create_dir_all(&folder).unwrap();
    let film: Vec<u8> = (0..(8u32 << 20) + 3).map(|i| (i % 247) as u8).collect();
    std::fs::write(folder.join("a.mp4"), &film).unwrap();
    let pc = computer(&coord, Home::at(dirs.path().join("pc")), &folder).await;
    let links = Links::new();
    let phone = phone(&coord, &links, &pc).await;
    let (_, port) = link(&phone, &links, false).await;

    let home = "127.0.0.1".parse().unwrap();
    let path = format!("/v1/app/file?path={}", q("pc/Films/a.mp4"));
    let url = links.share(port, &path, home).await.unwrap();
    let tv = http();
    let get = async |url: String, range: &str| {
        let r = tv.get(url).header("range", range).send().await.unwrap();
        (r.status().as_u16(), r.bytes().await.unwrap().to_vec())
    };
    assert!(get(format!("{url}a.mp4"), "bytes=0-").await == (206, film.clone()));
    assert!(get(format!("{url}a.mp4"), "bytes=5-9").await == (206, film[5..10].to_vec()));
    let r = tv.head(format!("{url}a.mp4")).send().await.unwrap();
    assert_eq!(r.headers()["content-length"], film.len().to_string());
    let r = tv.delete(format!("{url}a.mp4")).send().await.unwrap();
    assert_eq!(r.status(), 404);
    let guess = url.replace(url.split('/').nth(3).unwrap(), &"0".repeat(64));
    assert_eq!(get(format!("{guess}a.mp4"), "bytes=0-").await.0, 404);

    // The next share ends this one, and ending that leaves nothing.
    let next = links.share(port, &path, home).await.unwrap();
    assert!(tv.get(format!("{url}a.mp4")).send().await.is_err());
    assert_eq!(get(format!("{next}a.mp4"), "bytes=0-1").await.0, 206);
    links.unshare();
    until("the share to end", Duration::from_secs(5), async || {
        tv.get(format!("{next}a.mp4")).send().await.is_err()
    })
    .await;
    // Never to the internet, and only while there is a link.
    let public = "203.0.113.1".parse().unwrap();
    assert!(links.share(port, &path, public).await.is_err());
    links.close(port);
    assert!(links.share(port, &path, home).await.is_err());
    pc.shutdown().await;
    coord.shutdown().await;
}

/// Videos adapted by the computer (milestone 17, ADR 0070): the phone asks
/// what a video contains, opens a session, and a player without the token
/// fetches the HLS files by the session id alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_plays_a_video_the_computer_adapts() {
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
    let links = Links::new();
    let server = phone(&coord, &links, &pc).await;
    // The computer itself, as the app reaches it.
    let (phone, port) = link(&server, &links, false).await;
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
    // Outside the session a token is asked for.
    assert_eq!(get("../../list").await.status, 401);
    assert_eq!(get("seg9999.m4s").await.status, 404);
    let unknown = format!("/v1/app/media/s/{}/master.m3u8", "0".repeat(32));
    assert_eq!(phone.get_as(&unknown, None, None).await.status, 404);

    // A TV gets the same files from the phone (AirPlay).
    let shared = format!("/v1/app/media/s/{}/", opened.session);
    let home = "127.0.0.1".parse().unwrap();
    let tv = links.share(port, &shared, home).await.unwrap();
    for (name, status) in [
        ("master.m3u8", 200),
        ("seg0.m4s", 200),
        ("seg9999.m4s", 404),
    ] {
        let r = phone.http.get(format!("{tv}{name}")).send().await.unwrap();
        assert_eq!(r.status(), status, "{name}");
    }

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
