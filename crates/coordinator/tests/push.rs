#![allow(clippy::unwrap_used)] // A test fails loudly by design.

//! Push notifications (ADR 0108) against stand-ins for Apple and Google: a
//! new device that waits is told to the account's phones that asked for it,
//! without saying which device or account it is.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Form, Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, Version},
    response::IntoResponse,
    routing::post,
};
use hopdir_coordinator::{App, Config, Coordinator, Store, now, secret, store::Device};
use serde_json::{Value, json};

/// Not a secret: made for this test.
const KEY: &str = include_str!("support/push-test-key.pem");

#[derive(Clone, Default)]
struct Services {
    /// Token, headers and body of each message.
    sent: Arc<Mutex<Vec<(String, HeaderMap, Value)>>>,
}

impl Services {
    fn take(&self) -> Vec<(String, HeaderMap, Value)> {
        std::mem::take(&mut *self.sent.lock().unwrap())
    }

    /// Waits for `n` messages, sorted by their token.
    async fn wait(&self, n: usize) -> Vec<(String, HeaderMap, Value)> {
        let t = Instant::now();
        while self.sent.lock().unwrap().len() < n {
            assert!(t.elapsed() < Duration::from_secs(10), "not told");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut got = self.take();
        got.sort_by(|a, b| a.0.cmp(&b.0));
        got
    }
}

async fn apple(
    State(s): State<Services>,
    Path(token): Path<String>,
    version: Version,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    assert_eq!(version, Version::HTTP_2);
    s.sent.lock().unwrap().push((token.clone(), headers, body));
    if token == "gone" {
        return (StatusCode::GONE, Json(json!({ "reason": "Unregistered" })));
    }
    (StatusCode::OK, Json(json!({})))
}

async fn google_token(Form(f): Form<Vec<(String, String)>>) -> Json<Value> {
    assert_eq!(f[0].1, "urn:ietf:params:oauth:grant-type:jwt-bearer");
    assert_eq!(f[1].1.split('.').count(), 3);
    Json(json!({ "access_token": "g-access", "expires_in": 3599 }))
}

async fn google(
    State(s): State<Services>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> StatusCode {
    let token = body["message"]["token"].as_str().unwrap().to_owned();
    s.sent.lock().unwrap().push((token, headers, body));
    StatusCode::OK
}

/// Gives a signed-in device of the account and its token.
async fn device(
    store: &Store,
    account: &str,
    name: &str,
    os: &str,
    kind: &str,
) -> (Device, String) {
    let d = store
        .register_device(account, name, os, &format!("key-{name}"), kind, now())
        .await
        .unwrap();
    let token = secret::token("hdt");
    store
        .add_device_token(&d.id, &secret::hash(&token))
        .await
        .unwrap();
    (d, token)
}

#[tokio::test]
async fn phones_are_told_that_a_device_waits() {
    let _ = Arc::unwrap_or_clone(hopdir_coordinator::tls_provider()).install_default();
    let services = Services::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = format!("http://{}", listener.local_addr().unwrap());
    let router = Router::new()
        .route("/3/device/{token}", post(apple))
        .route("/token", post(google_token))
        .route("/v1/projects/hopdir-test/messages:send", post(google))
        .with_state(services.clone());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str, text: String| {
        let p = dir.path().join(name);
        std::fs::write(&p, text).unwrap();
        p.display().to_string()
    };
    let ec = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let p8 = file("push.p8", ec.serialize_pem());
    let account_file = file(
        "firebase.json",
        json!({
            "project_id": "hopdir-test",
            "client_email": "push@hopdir-test.example",
            "private_key": KEY,
            "token_uri": format!("{at}/token"),
        })
        .to_string(),
    );
    let config = Config::parse(&format!(
        "public_url = \"http://127.0.0.1\"\nlisten = \"127.0.0.1:0\"\n\
         database = 'sqlite://{}?mode=rwc'\n[sign_in]\nlocal = true\n\
         [push.apple]\nteam_id = \"TEAM\"\nkey_id = \"KEY\"\nprivate_key_file = '{p8}'\nurl = \"{at}\"\n\
         [push.google]\nservice_account_file = '{account_file}'\nurl = \"{at}\"\n",
        dir.path().join("c.db").display()
    ))
    .unwrap();
    let store = Store::open(&config.database).await.unwrap();
    let coord = Coordinator::start_app(App::new(config, store.clone()).unwrap())
        .await
        .unwrap();
    let base = format!("http://{}", coord.addr());
    let http = reqwest::Client::builder().no_proxy().build().unwrap();

    let account = store
        .account_for_email("owner@example.com", now())
        .await
        .unwrap();
    let (iphone, iphone_token) = device(&store, &account.id, "iphone", "ios", "phone").await;
    let (_, android_token) = device(&store, &account.id, "android", "android", "phone").await;
    let (old, old_token) = device(&store, &account.id, "old", "ios", "phone").await;
    let (_, pc_token) = device(&store, &account.id, "pc", "macos", "device").await;

    let set = async |bearer: &str, token: &str| {
        http.post(format!("{base}/v1/app/push"))
            .bearer_auth(bearer)
            .json(&json!({ "token": token }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    };
    let can: Value = http
        .get(format!("{base}/v1/app/push"))
        .bearer_auth(&iphone_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(can, json!({ "available": true }));
    // The same phone signed in anew: its older sign-in is not told as well.
    assert_eq!(set(&old_token, "a1").await, 204);
    assert_eq!(set(&iphone_token, "a1").await, 204);
    assert_eq!(set(&android_token, "b:2_x-Y").await, 204);
    assert_eq!(set(&iphone_token, "../../other").await, 400);
    assert_eq!(set(&iphone_token, "").await, 400);
    assert_eq!(set("nope", "c3").await, 401);
    assert_ne!(set(&pc_token, "c3").await, 204);

    // A new phone signs in.
    let links = hopdir_phone_link::Links::new();
    let join = async |links: &hopdir_phone_link::Links| {
        let started: Value = http
            .post(format!("{base}/v1/app/login/start"))
            .json(&json!({ "name": "Secret name", "os": "ios", "public_key": links.key() }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let code = secret::normalize_code(started["user_code"].as_str().unwrap());
        assert!(
            store
                .decide_login(&code, &account.id, true, now())
                .await
                .unwrap()
        );
        let signature = links.sign(
            &[
                hopdir_proto::coord::LOGIN_PROOF_PREFIX,
                started["challenge"].as_str().unwrap().as_bytes(),
            ]
            .concat(),
        );
        let r: Value = http
            .post(format!("{base}/v1/app/login/poll"))
            .json(&json!({ "poll_token": started["poll_token"], "signature": signature, "confirms": true }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r["status"], "approved", "{r}");
        r["token"].as_str().unwrap().to_owned()
    };
    let new_token = join(&links).await;
    let got = services.wait(2).await;
    assert_eq!((got[0].0.as_str(), got[1].0.as_str()), ("a1", "b:2_x-Y"));
    assert_eq!(got[0].1["apns-topic"], "com.hopdir.app");
    assert_eq!(got[0].1["apns-push-type"], "alert");
    assert!(
        got[0].1["authorization"]
            .to_str()
            .unwrap()
            .starts_with("Bearer ey")
    );
    assert_eq!(got[1].1["authorization"], "Bearer g-access");
    for (_, _, body) in &got {
        let text = body.to_string();
        assert!(text.contains("Approve a new device?"), "{text}");
        assert!(
            !text.contains("Secret name") && !text.contains("example.com"),
            "{text}"
        );
    }

    // One that waits itself can approve nobody, so it is not told; and a
    // phone without the app is forgotten.
    assert_eq!(set(&new_token, "w9").await, 204);
    assert_eq!(set(&iphone_token, "gone").await, 204);
    join(&hopdir_phone_link::Links::new()).await;
    let got = services.wait(2).await;
    assert_eq!((got[0].0.as_str(), got[1].0.as_str()), ("b:2_x-Y", "gone"));
    let t = Instant::now();
    while store
        .push_tokens(&account.id)
        .await
        .unwrap()
        .iter()
        .any(|p| p.id == iphone.id)
    {
        assert!(t.elapsed() < Duration::from_secs(10), "not forgotten");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Nor one that was removed.
    assert_eq!(set(&old_token, "d4").await, 204);
    store.revoke_device(&old.id, now()).await.unwrap();
    let left = store.push_tokens(&account.id).await.unwrap();
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(services.take().is_empty());
}
