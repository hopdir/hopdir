#![allow(clippy::unwrap_used, clippy::print_stdout)]

//! The coordinator end to end over HTTP, on SQLite and PostgreSQL: a browser
//! signs in and approves devices by code, devices poll for their token, watch
//! each other come and go on the event channel, and one revokes another.

mod support;

use std::time::{Duration, Instant};

use futures_util::{SinkExt as _, StreamExt as _};
use hopdir_coordinator::{App, Config, Coordinator, Store, auth, now};
use hopdir_proto::coord::{
    ClientEvent, DeviceList, LOGIN_PROOF_PREFIX, LoginPoll, LoginPollResult, LoginStart,
    LoginStarted, ServerEvent, WellKnown,
};
use iroh_base::SecretKey;
use tokio_websockets::{ClientBuilder, MaybeTlsStream, Message, WebSocketStream};

type Ws = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

const EMAIL: &str = "owner@example.com";
const PASSWORD: &str = "correct horse battery";

async fn server(db: &str) -> Coordinator {
    server_with(db, "").await
}

async fn server_with(db: &str, extra: &str) -> Coordinator {
    let config = Config::parse(&format!(
        "public_url = \"http://127.0.0.1\"\nlisten = \"127.0.0.1:0\"\ndatabase = '{db}'\n[sign_in]\nlocal = true\n{extra}"
    ))
    .unwrap();
    let store = Store::open(&config.database).await.unwrap();
    let a = store.account_for_email(EMAIL, now()).await.unwrap();
    store
        .set_password(&a.id, &auth::hash_password(PASSWORD).unwrap())
        .await
        .unwrap();
    Coordinator::start_app(App::new(config, store).unwrap())
        .await
        .unwrap()
}

struct Device {
    key: SecretKey,
    token: String,
    id: String,
    name: String,
}

fn base(c: &Coordinator) -> String {
    format!("http://{}", c.addr())
}

fn csrf(html: &str) -> String {
    let i = html.find("name=csrf value='").unwrap() + "name=csrf value='".len();
    html[i..i + 64].to_owned()
}

/// A browser already signed in.
async fn browser(c: &Coordinator) -> reqwest::Client {
    let b = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let r = b
        .post(format!("{}/signin/local", base(c)))
        .form(&[
            ("email", EMAIL),
            ("password", PASSWORD),
            ("return_to", "/devices"),
        ])
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    assert!(r.text().await.unwrap().contains("Your devices"));
    b
}

/// `hopdir login` as a device would do it, approved in `browser`.
async fn sign_in(c: &Coordinator, browser: &reqwest::Client, name: &str) -> Device {
    let http = reqwest::Client::new();
    let key = SecretKey::generate();
    let started: LoginStarted = http
        .post(format!("{}/v1/login/start", base(c)))
        .json(&LoginStart {
            public_key: key.public().to_string(),
            name: name.into(),
            os: "linux".into(),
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
            .ends_with(&started.user_code)
    );
    let mut msg = LOGIN_PROOF_PREFIX.to_vec();
    msg.extend_from_slice(started.challenge.as_bytes());
    let poll = LoginPoll {
        poll_token: started.poll_token.clone(),
        signature: hex::encode(key.sign(&msg).to_bytes()),
        confirms: false,
    };
    let poll_once = || async {
        http.post(format!("{}/v1/login/poll", base(c)))
            .json(&poll)
            .send()
            .await
            .unwrap()
    };
    assert_eq!(
        poll_once().await.json::<LoginPollResult>().await.unwrap(),
        LoginPollResult::Pending
    );

    // A forged proof is refused.
    let forged = LoginPoll {
        poll_token: started.poll_token.clone(),
        signature: hex::encode(SecretKey::generate().sign(&msg).to_bytes()),
        confirms: false,
    };
    let r = http
        .post(format!("{}/v1/login/poll", base(c)))
        .json(&forged)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    // The user types the code (lower case, no dash) and approves.
    let typed = started.user_code.to_lowercase().replace('-', "");
    let page = browser
        .get(format!("{}/activate?code={typed}", base(c)))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(page.contains(name), "{page}");
    assert!(!page.contains("name=back"), "{page}");
    // Opened by the Android app: the form keeps the way back to it.
    let from_app = browser
        .get(format!("{}/activate?code={typed}&back=app", base(c)))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        from_app.contains("<input type=hidden name=back value=app>"),
        "{from_app}"
    );
    // The page shows the code as the device does, to compare.
    assert!(
        page.contains(&format!("<p class=code>{}</p>", started.user_code)),
        "{page}"
    );
    let r = browser
        .post(format!("{}/activate", base(c)))
        .form(&[
            ("code", typed.as_str()),
            ("decision", "approve"),
            ("csrf", &csrf(&page)),
        ])
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    // The button that closes the tab, and leave to run its script.
    let policy = r.headers()["content-security-policy"].to_str().unwrap();
    assert!(policy.contains("script-src 'self';"), "{policy}");
    let page = r.text().await.unwrap();
    assert!(page.contains("Close this tab"), "{page}");
    assert!(!page.contains("hopdir://"), "{page}");
    assert!(page.contains("<script src='/web.js'"), "{page}");
    let script = http
        .get(format!("{}/web.js", base(c)))
        .send()
        .await
        .unwrap();
    assert_eq!(script.status(), 200);
    assert_eq!(
        script.headers()["content-type"],
        "text/javascript; charset=utf-8"
    );

    let LoginPollResult::Approved {
        device_token,
        device_id,
        device_name,
        account,
    } = poll_once().await.json().await.unwrap()
    else {
        panic!("not approved")
    };
    assert_eq!(account, EMAIL);
    // The token is handed out once.
    assert_eq!(
        poll_once().await.json::<LoginPollResult>().await.unwrap(),
        LoginPollResult::Expired
    );
    Device {
        key,
        token: device_token,
        id: device_id,
        name: device_name,
    }
}

async fn events(c: &Coordinator, d: &Device) -> Ws {
    let (mut ws, _) = ClientBuilder::new()
        .uri(&format!("ws://{}/v1/events", c.addr()))
        .unwrap()
        .add_header(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_str(&format!("Bearer {}", d.token)).unwrap(),
        )
        .unwrap()
        .connect()
        .await
        .unwrap();
    let hello = ClientEvent::Presence {
        addrs: vec![format!("10.0.0.{}:7000", d.name.len())],
        relay_url: None,
    };
    ws.send(Message::text(serde_json::to_string(&hello).unwrap()))
        .await
        .unwrap();
    ws
}

/// Next event (answering pings on the way).
async fn next(ws: &mut Ws) -> Option<ServerEvent> {
    loop {
        let m = tokio::time::timeout(Duration::from_secs(15), ws.next())
            .await
            .ok()??
            .ok()?;
        if let Some(t) = m.as_text() {
            return Some(serde_json::from_str(t).unwrap());
        }
        if m.is_close() {
            return None;
        }
    }
}

/// Waits for a device list that satisfies `f`.
async fn until(ws: &mut Ws, f: impl Fn(&DeviceList) -> bool) -> DeviceList {
    loop {
        match next(ws).await {
            Some(ServerEvent::Devices(l)) if f(&l) => return l,
            Some(_) => {}
            None => panic!("channel closed"),
        }
    }
}

fn online(l: &DeviceList, id: &str) -> bool {
    l.devices.iter().any(|d| d.id == id && d.online)
}

async fn run(db: &str) {
    let _ = std::sync::Arc::unwrap_or_clone(hopdir_coordinator::tls_provider()).install_default();
    let c = server(db).await;
    let http = reqwest::Client::new();
    let wk: WellKnown = http
        .get(format!("{}/.well-known/hopdir", base(&c)))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(wk.supports_this_client());
    assert_eq!(wk.sign_in, ["local"]);

    // Without a session, /activate sends the browser to sign in first.
    let anon = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let r = anon
        .get(format!("{}/activate?code=ABCD-EFGH", base(&c)))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 303);
    assert!(
        r.headers()["location"]
            .to_str()
            .unwrap()
            .starts_with("/signin?return_to=%2Factivate")
    );
    let r = anon
        .post(format!("{}/signin/local", base(&c)))
        .form(&[("email", EMAIL), ("password", "wrong password")])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    let b = browser(&c).await;
    let laptop = sign_in(&c, &b, "laptop").await;
    let desktop = sign_in(&c, &b, "laptop").await;
    assert_eq!(desktop.name, "laptop-2", "names stay unique");

    // A forged form (no CSRF token) does nothing.
    let r = b
        .post(format!("{}/devices/{}/revoke", base(&c), laptop.id))
        .form(&[("csrf", "0".repeat(64))])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    // Both come online and see each other, with addresses.
    let mut lw = events(&c, &laptop).await;
    until(&mut lw, |l| online(l, &laptop.id)).await;
    let dw = events(&c, &desktop).await;
    let l = until(&mut lw, |l| online(l, &desktop.id)).await;
    assert_eq!(l.you, laptop.id);
    let d = l.devices.iter().find(|d| d.id == desktop.id).unwrap();
    assert_eq!(d.addrs, ["10.0.0.8:7000"]);
    assert_eq!(d.public_key, desktop.key.public().to_string());

    // The desktop chooses an icon, and the laptop hears of it (ADR 0112).
    let icon = |icon: serde_json::Value| {
        http.post(format!("{}/v1/devices/icon", base(&c)))
            .bearer_auth(&desktop.token)
            .json(&serde_json::json!({ "icon": icon }))
            .send()
    };
    assert_eq!(icon("robot".into()).await.unwrap().status(), 400);
    assert_eq!(icon("server".into()).await.unwrap().status(), 204);
    let shown = |l: &DeviceList| {
        let d = l.devices.iter().find(|d| d.id == desktop.id);
        d.and_then(|d| d.icon.clone())
    };
    until(&mut lw, |l| shown(l).as_deref() == Some("server")).await;
    assert_eq!(icon(serde_json::Value::Null).await.unwrap().status(), 204);
    until(&mut lw, |l| shown(l).is_none()).await;

    // It gets another name, and the laptop hears of it (ADR 0114).
    let name = |name: &str| {
        http.post(format!("{}/v1/devices/name", base(&c)))
            .bearer_auth(&desktop.token)
            .json(&serde_json::json!({ "name": name }))
            .send()
    };
    assert_eq!(name("laptop").await.unwrap().status(), 409, "taken");
    assert_eq!(name("Studio").await.unwrap().status(), 204);
    until(&mut lw, |l| {
        l.devices
            .iter()
            .any(|d| d.id == desktop.id && d.name == "Studio")
    })
    .await;
    assert_eq!(name("Studio").await.unwrap().status(), 204, "its own name");

    // The desktop stops answering (no pongs, socket left open): it is
    // offline for the laptop within 10 s.
    let silent = Instant::now();
    let held = dw; // never read again
    let l = until(&mut lw, |l| !online(l, &desktop.id)).await;
    let offline_after = silent.elapsed();
    println!("[{db}] silent device seen offline after {offline_after:?}");
    assert!(offline_after < Duration::from_secs(10));
    assert!(online(&l, &laptop.id));
    drop(held);

    // Back online; then the laptop revokes it.
    let mut dw = events(&c, &desktop).await;
    until(&mut lw, |l| online(l, &desktop.id)).await;
    let t = Instant::now();
    let r = http
        .post(format!("{}/v1/devices/{}/revoke", base(&c), desktop.id))
        .bearer_auth(&laptop.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    loop {
        match next(&mut dw).await {
            Some(ServerEvent::Revoked) => break,
            Some(_) => {}
            None => panic!("closed without notice"),
        }
    }
    let l = until(&mut lw, |l| l.devices.iter().all(|d| d.id != desktop.id)).await;
    let cut_off = t.elapsed();
    println!("[{db}] revoked device cut off after {cut_off:?}");
    assert!(cut_off < Duration::from_secs(10));
    assert_eq!(l.devices.len(), 1);
    let r = http
        .get(format!("{}/v1/devices", base(&c)))
        .bearer_auth(&desktop.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    // The device list answers for the laptop; then it signs itself out.
    let list: DeviceList = http
        .get(format!("{}/v1/devices", base(&c)))
        .bearer_auth(&laptop.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list.account, EMAIL);
    let r = http
        .post(format!("{}/v1/logout", base(&c)))
        .bearer_auth(&laptop.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    assert_eq!(next(&mut lw).await, Some(ServerEvent::Revoked));

    // Deleting the account on its page signs a connected device out at once.
    let laptop = sign_in(&c, &b, "laptop").await;
    let mut lw = events(&c, &laptop).await;
    until(&mut lw, |l| online(l, &laptop.id)).await;
    let page = b
        .get(format!("{}/account/delete", base(&c)))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let csrf = page.split("name=csrf value='").nth(1).unwrap();
    let csrf = csrf.split('\'').next().unwrap();
    let r = b
        .post(format!("{}/account/delete", base(&c)))
        .form(&[("csrf", csrf), ("how", "plain")])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(next(&mut lw).await, Some(ServerEvent::Revoked));
    let gone = c.app().store.account_by_email(EMAIL).await.unwrap();
    assert!(gone.is_none());
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sign_in_presence_and_revocation() {
    for db in support::all() {
        run(&db.url).await;
    }
}

/// A server that charges (ADR 0083): signing in still works after the
/// trial, but the device list, the event channel and the relay refuse the
/// account with 402 until it is paid, and accept it again once it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ended_trial_needs_a_subscription() {
    let _ = std::sync::Arc::unwrap_or_clone(hopdir_coordinator::tls_provider()).install_default();
    let db = support::sqlite();
    // No trial days: the trial has ended at once.
    let c = server_with(
        &db.url,
        "[billing]\nenabled = true\ntrial_days = 0\nmanage_url = \"https://hopdir.com/pricing\"\n",
    )
    .await;
    let b = browser(&c).await;
    let d = sign_in(&c, &b, "laptop").await;
    let http = reqwest::Client::new();
    let list = || {
        http.get(format!("{}/v1/devices", base(&c)))
            .bearer_auth(&d.token)
            .send()
    };
    let r = list().await.unwrap();
    assert_eq!(r.status(), 402);
    let why: hopdir_proto::coord::ApiError = r.json().await.unwrap();
    assert!(
        why.error.contains("free trial") && why.error.contains("hopdir.com/pricing"),
        "{}",
        why.error
    );
    let refused = ClientBuilder::new()
        .uri(&format!("ws://{}/v1/events", c.addr()))
        .unwrap()
        .add_header(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_str(&format!("Bearer {}", d.token)).unwrap(),
        )
        .unwrap()
        .connect()
        .await;
    assert!(
        matches!(
            refused,
            Err(tokio_websockets::Error::Upgrade(
                tokio_websockets::upgrade::Error::DidNotSwitchProtocols(402)
            ))
        ),
        "{refused:?}"
    );
    let devices_page = b
        .get(format!("{}/devices", base(&c)))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(devices_page.contains("free trial of this account has ended"));

    // Paid: everything works again, and the list says until when.
    let store = Store::open(&db.url).await.unwrap();
    let until = now() + 30 * 86_400;
    assert!(
        store
            .set_paid_until(EMAIL, Some(until), Some("Personal"))
            .await
            .unwrap()
    );
    let r = list().await.unwrap();
    assert_eq!(r.status(), 200);
    let l: DeviceList = r.json().await.unwrap();
    let plan = l.plan.unwrap();
    assert_eq!(plan.state, hopdir_proto::coord::PlanState::Paid);
    assert_eq!(plan.until, Some(until));
    assert_eq!(plan.name.as_deref(), Some("Personal"));
    // Paid for longer: the plan stays.
    let until = until + 1;
    assert!(
        store
            .set_paid_until(EMAIL, Some(until), None)
            .await
            .unwrap()
    );
    let l: DeviceList = list().await.unwrap().json().await.unwrap();
    assert_eq!(l.plan.unwrap().name.as_deref(), Some("Personal"));
    let mut ws = events(&c, &d).await;
    let first = until_list(&mut ws).await;
    assert!(first.plan.is_some());

    // Lapsed: refused again, with the subscription named.
    assert!(
        store
            .set_paid_until(EMAIL, Some(now() - 1), None)
            .await
            .unwrap()
    );
    let r = list().await.unwrap();
    assert_eq!(r.status(), 402);
    let why: hopdir_proto::coord::ApiError = r.json().await.unwrap();
    assert!(why.error.contains("subscription"), "{}", why.error);
    assert!(
        !store
            .set_paid_until("nobody@example.com", None, None)
            .await
            .unwrap()
    );
    c.shutdown().await;
}

/// A server that does not charge sends no plan.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn free_servers_send_no_plan() {
    let _ = std::sync::Arc::unwrap_or_clone(hopdir_coordinator::tls_provider()).install_default();
    let db = support::sqlite();
    let c = server(&db.url).await;
    let b = browser(&c).await;
    let d = sign_in(&c, &b, "laptop").await;
    let l: DeviceList = reqwest::Client::new()
        .get(format!("{}/v1/devices", base(&c)))
        .bearer_auth(&d.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(l.plan.is_none());
    c.shutdown().await;
}

async fn until_list(ws: &mut Ws) -> DeviceList {
    until(ws, |_| true).await
}

/// Counting installations (ADR 0085): pings are checked, one address brings
/// only a few new ids an hour, and only ids seen on two different days
/// count; a server that does not collect answers 404.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn installations_are_counted_and_spam_is_not() {
    let db = support::sqlite();
    let c = server_with(&db.url, "[stats]\ncollect = true\n").await;
    let http = reqwest::Client::new();
    let ping = |id: String, ip: &'static str| {
        http.post(format!("{}/v1/stats", base(&c)))
            .header("x-real-ip", ip)
            .json(&hopdir_proto::coord::StatsPing {
                install: id,
                os: "windows".into(),
                arch: "x86_64".into(),
                version: "0.1.13".into(),
            })
            .send()
    };
    let id = |n: u8| format!("{n:02x}").repeat(16);
    assert_eq!(
        ping("nothex".into(), "1.1.1.1").await.unwrap().status(),
        400
    );
    let limit = hopdir_coordinator::api::NEW_INSTALLS_PER_HOUR;
    for n in 0..limit {
        assert_eq!(ping(id(n as u8), "1.1.1.1").await.unwrap().status(), 204);
    }
    // A made-up id too many from the same address.
    assert_eq!(ping(id(200), "1.1.1.1").await.unwrap().status(), 429);
    // Known ids still count, and other addresses are not affected.
    assert_eq!(ping(id(0), "1.1.1.1").await.unwrap().status(), 204);
    assert_eq!(ping(id(201), "2.2.2.2").await.unwrap().status(), 204);

    let store = Store::open(&db.url).await.unwrap();
    let s = store.install_stats(now()).await.unwrap();
    assert_eq!(s.pinged, i64::from(limit) + 1);
    // Seen on one day only: not counted yet.
    assert_eq!((s.total, s.active_1), (0, 0));
    // The next day it comes back.
    let tomorrow = now() + 86_400;
    store
        .record_install(&id(0), "windows", "x86_64", "0.1.13", tomorrow)
        .await
        .unwrap();
    // The phone and TV apps count too, under their own systems.
    for (n, os) in [(210, "ios"), (211, "tvos"), (212, "beos"), (213, "android")] {
        // The ping comes second, so that the system is the one the endpoint stored.
        store
            .record_install(&id(n), "other", "aarch64", "0.1.16", tomorrow)
            .await
            .unwrap();
        let sent = http
            .post(format!("{}/v1/stats", base(&c)))
            .header("x-real-ip", "3.3.3.3")
            .json(&hopdir_proto::coord::StatsPing {
                install: id(n),
                os: os.into(),
                arch: "aarch64".into(),
                version: "0.1.16".into(),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(sent.status(), 204);
    }
    let accounts = s.accounts;
    store.account_for_email("a@b.c", now()).await.unwrap();
    let s = store.install_stats(tomorrow).await.unwrap();
    assert_eq!(s.accounts, accounts + 1);
    assert_eq!((s.total, s.active_1, s.active_30), (5, 5, 5));
    let by = |os: &str| s.by_os.iter().find(|(o, _)| o == os).map(|(_, n)| *n);
    assert_eq!(by("windows"), Some(1));
    assert_eq!(by("ios"), Some(1));
    assert_eq!(by("tvos"), Some(1));
    assert_eq!(by("android"), Some(1));
    assert_eq!(by("other"), Some(1));
    c.shutdown().await;

    let db = support::sqlite();
    let c = server(&db.url).await;
    let r = reqwest::Client::new()
        .post(format!("{}/v1/stats", base(&c)))
        .json(&hopdir_proto::coord::StatsPing {
            install: id(1),
            os: "macos".into(),
            arch: "aarch64".into(),
            version: "0.1.13".into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    c.shutdown().await;
}

/// The browser tab's icon: every one the page names is served, and the page's
/// own policy lets the browser load it.
#[tokio::test]
async fn the_pages_have_an_icon() {
    let dir = tempfile::tempdir().unwrap();
    let c = server(&format!("sqlite://{}", dir.path().join("c.db").display())).await;
    let http = reqwest::Client::new();
    let page = http
        .get(format!("{}/signin", base(&c)))
        .send()
        .await
        .unwrap();
    let policy = page.headers()["content-security-policy"].to_str().unwrap();
    assert!(policy.contains("img-src 'self'"), "{policy}");
    let html = page.text().await.unwrap();
    for (path, kind) in [
        ("/favicon.ico", "image/x-icon"),
        ("/favicon.svg", "image/svg+xml"),
        ("/apple-touch-icon.png", "image/png"),
    ] {
        assert!(html.contains(&format!("href='{path}'")), "{path}");
        let r = http
            .get(format!("{}{path}", base(&c)))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{path}");
        assert_eq!(r.headers()["content-type"], kind);
        assert!(!r.bytes().await.unwrap().is_empty());
    }
}
