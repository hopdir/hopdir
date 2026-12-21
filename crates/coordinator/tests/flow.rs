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
    let config = Config::parse(&format!(
        "public_url = \"http://127.0.0.1\"\nlisten = \"127.0.0.1:0\"\ndatabase = '{db}'\n[sign_in]\nlocal = true\n"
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
    c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sign_in_presence_and_revocation() {
    for db in support::all() {
        run(&db.url).await;
    }
}
