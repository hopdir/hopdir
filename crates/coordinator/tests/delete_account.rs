#![allow(clippy::unwrap_used)]

//! Deleting an account (ADR 0096) against a stand-in for Apple: from the
//! phone app and from the web page, with and without Apple's confirmation.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    Form, Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hopdir_coordinator::{App, Config, Coordinator, Store, now, secret};
use hopdir_core::ipc::app::{AccountDeleted, AccountInfo};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::json;

/// A stand-in for Apple. A code is `<subject>` for the app, and
/// `<subject>|<nonce>` for the web pages.
#[derive(Clone)]
struct Apple {
    base: String,
    key: Arc<rcgen::KeyPair>,
    revoked: Arc<Mutex<Vec<HashMap<String, String>>>>,
    down: Arc<Mutex<bool>>,
}

/// Who a client secret is for (its signature is not checked here).
fn secret_for(f: &HashMap<String, String>) -> String {
    let claims = f["client_secret"].split('.').nth(1).unwrap();
    let v: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).unwrap()).unwrap();
    v["sub"].as_str().unwrap().to_owned()
}

async fn token(
    State(m): State<Apple>,
    Form(f): Form<HashMap<String, String>>,
) -> Json<serde_json::Value> {
    assert_eq!(secret_for(&f), f["client_id"]);
    if f["code"] == "bad" {
        return Json(json!({ "error": "invalid_grant" }));
    }
    let (sub, nonce) = match f["code"].split_once('|') {
        Some((s, n)) => {
            assert_eq!(f["client_id"], "com.hopdir.signin");
            assert!(f.contains_key("redirect_uri"));
            (s, Some(n))
        }
        None => {
            assert_eq!(f["client_id"], "com.hopdir.app");
            assert!(!f.contains_key("redirect_uri"));
            (f["code"].as_str(), None)
        }
    };
    let mut h = Header::new(Algorithm::ES256);
    h.kid = Some("k1".into());
    let claims = json!({ "iss": m.base, "aud": f["client_id"], "sub": sub, "exp": now() + 300, "nonce": nonce });
    let key = EncodingKey::from_ec_pem(m.key.serialize_pem().as_bytes()).unwrap();
    Json(json!({
        "id_token": jsonwebtoken::encode(&h, &claims, &key).unwrap(),
        "access_token": "a", "refresh_token": format!("refresh-{sub}"),
    }))
}

async fn revoke(State(m): State<Apple>, Form(f): Form<HashMap<String, String>>) -> Response {
    if *m.down.lock().unwrap() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    assert_eq!(secret_for(&f), f["client_id"]);
    m.revoked.lock().unwrap().push(f);
    StatusCode::OK.into_response()
}

async fn apple() -> Apple {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let m = Apple {
        base: format!("http://{}", listener.local_addr().unwrap()),
        key: Arc::new(rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()),
        revoked: Arc::default(),
        down: Arc::default(),
    };
    let discovery = |State(m): State<Apple>| async move {
        Json(json!({
            "issuer": m.base, "authorization_endpoint": format!("{}/authorize", m.base),
            "token_endpoint": format!("{}/token", m.base), "jwks_uri": format!("{}/jwks", m.base),
            "revocation_endpoint": format!("{}/revoke", m.base),
        }))
    };
    let jwks = |State(m): State<Apple>| async move {
        let raw = m.key.public_key_raw();
        Json(json!({ "keys": [{
            "kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig",
            "x": URL_SAFE_NO_PAD.encode(&raw[1..33]), "y": URL_SAFE_NO_PAD.encode(&raw[33..65]),
        }]}))
    };
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(jwks))
        .route("/token", post(token))
        .route("/revoke", post(revoke))
        .with_state(m.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    m
}

struct Server {
    c: Coordinator,
    base: String,
    http: reqwest::Client,
    dir: tempfile::TempDir,
}

impl Server {
    /// With billing on and the trial over: deleting must work even then.
    async fn start(m: &Apple) -> Self {
        let _ =
            std::sync::Arc::unwrap_or_clone(hopdir_coordinator::tls_provider()).install_default();
        let dir = tempfile::tempdir().unwrap();
        let p8 = dir.path().join("apple.p8");
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        std::fs::write(&p8, key.serialize_pem()).unwrap();
        let config = Config::parse(&format!(
            r#"
            public_url = "http://127.0.0.1"
            listen = "127.0.0.1:0"
            database = 'sqlite://{db}?mode=rwc'
            [billing]
            enabled = true
            trial_days = 0
            [gateway]
            dir = '{gw}'
            [sign_in.apple]
            client_id = "com.hopdir.signin"
            team_id = "TEAM123456"
            key_id = "KEY1234567"
            private_key_file = '{p8}'
            "#,
            db = dir.path().join("c.db").display(),
            gw = dir.path().join("gateway").display(),
            p8 = p8.display(),
        ))
        .unwrap();
        let store = Store::open(&config.database).await.unwrap();
        let app = App::new(config, store).unwrap().with_apple_issuer(&m.base);
        let c = Coordinator::start_app(app).await.unwrap();
        Self {
            base: format!("http://{}", c.addr()),
            c,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            dir,
        }
    }

    fn store(&self) -> &Store {
        &self.c.app().store
    }

    /// An account that signs in with Apple as `sub`, or by e-mail only.
    async fn account(&self, sub: Option<&str>, email: &str) -> String {
        let a = match sub {
            Some(s) => {
                self.store()
                    .account_for_identity("apple", s, email, now())
                    .await
            }
            None => self.store().account_for_email(email, now()).await,
        };
        a.unwrap().id
    }

    /// Signs a phone in to the account, as the app does; its token.
    async fn phone(&self, account: &str) -> String {
        let post = |path: &str, body: serde_json::Value| {
            let r = self.http.post(format!("{}{path}", self.base)).json(&body);
            async move {
                r.send()
                    .await
                    .unwrap()
                    .json::<serde_json::Value>()
                    .await
                    .unwrap()
            }
        };
        let s = post(
            "/v1/app/login/start",
            json!({ "name": "iPhone", "os": "ios" }),
        )
        .await;
        let code = secret::normalize_code(s["user_code"].as_str().unwrap());
        assert!(
            self.store()
                .decide_login(&code, account, true, now())
                .await
                .unwrap()
        );
        let r = post(
            "/v1/app/login/poll",
            json!({ "poll_token": s["poll_token"] }),
        )
        .await;
        r["token"].as_str().unwrap().to_owned()
    }

    async fn info(&self, token: &str) -> reqwest::Response {
        self.http
            .get(format!("{}/v1/app/account", self.base))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
    }

    async fn delete(&self, token: &str, body: serde_json::Value) -> reqwest::Response {
        self.http
            .post(format!("{}/v1/app/account/delete", self.base))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    /// The gateways' folders, without the one for sign-ins in progress.
    fn gateways(&self) -> usize {
        std::fs::read_dir(self.dir.path().join("gateway"))
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name() != "pending")
            .count()
    }

    /// Posts the web page's form in a browser session `cookie`.
    async fn form(&self, cookie: &str, csrf: &str, how: &str) -> reqwest::Response {
        self.http
            .post(format!("{}/account/delete", self.base))
            .header("cookie", format!("hopdir_session={cookie}"))
            .form(&[("csrf", csrf), ("how", how)])
            .send()
            .await
            .unwrap()
    }

    async fn page(&self, cookie: &str) -> String {
        self.http
            .get(format!("{}/account/delete", self.base))
            .header("cookie", format!("hopdir_session={cookie}"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn from_the_phone() {
    let m = apple().await;
    let s = Server::start(&m).await;
    let id = s.account(Some("anna"), "anna@example.com").await;
    let other = s.account(Some("ben"), "ben@example.com").await;
    let (phone, second) = (s.phone(&id).await, s.phone(&id).await);
    let bens = s.phone(&other).await;
    assert_eq!(s.gateways(), 3);

    let info: AccountInfo = s.info(&phone).await.json().await.unwrap();
    assert_eq!(
        (info.account.as_str(), info.apple),
        ("anna@example.com", true)
    );

    // Nothing goes without a token, with a code Apple does not know, or
    // with somebody else's Apple Account.
    assert_eq!(s.delete("hdt_nope", json!({})).await.status(), 401);
    let r = s.delete(&phone, json!({ "apple_code": "bad" })).await;
    assert_eq!(r.status(), 502);
    let r = s.delete(&phone, json!({ "apple_code": "ben" })).await;
    assert_eq!(r.status(), 409);
    assert!(s.store().account(&id).await.unwrap().is_some());
    assert!(m.revoked.lock().unwrap().is_empty());

    let r = s.delete(&phone, json!({ "apple_code": "anna" })).await;
    assert_eq!(r.status(), 200);
    assert!(!r.json::<AccountDeleted>().await.unwrap().apple_left);
    {
        let revoked = m.revoked.lock().unwrap();
        assert_eq!(revoked.len(), 1);
        assert_eq!(revoked[0]["token"], "refresh-anna");
        assert_eq!(revoked[0]["token_type_hint"], "refresh_token");
        assert_eq!(revoked[0]["client_id"], "com.hopdir.app");
    }
    assert!(s.store().account(&id).await.unwrap().is_none());
    assert_eq!(s.info(&phone).await.status(), 401);
    assert_eq!(s.info(&second).await.status(), 401);
    // Ben keeps his account and his phone.
    assert_eq!(s.info(&bens).await.status(), 200);
    assert_eq!(s.gateways(), 1, "the phones' keys are gone");

    // Apple out of reach, or not asked: deleted all the same, and said so.
    *m.down.lock().unwrap() = true;
    let r = s.delete(&bens, json!({ "apple_code": "ben" })).await;
    assert!(r.json::<AccountDeleted>().await.unwrap().apple_left);
    assert!(s.store().account(&other).await.unwrap().is_none());
    let id = s.account(Some("anna"), "anna@example.com").await;
    let r = s.delete(&s.phone(&id).await, json!({})).await;
    assert!(r.json::<AccountDeleted>().await.unwrap().apple_left);

    // An account without Apple has nothing left there.
    let id = s.account(None, "mail@example.com").await;
    let phone = s.phone(&id).await;
    assert!(
        !s.info(&phone)
            .await
            .json::<AccountInfo>()
            .await
            .unwrap()
            .apple
    );
    let r = s.delete(&phone, json!({})).await;
    assert!(!r.json::<AccountDeleted>().await.unwrap().apple_left);

    // A computer's token cannot do it.
    let id = s.account(None, "pc@example.com").await;
    let d = s
        .store()
        .register_device(&id, "pc", "linux", "k", "device", now())
        .await
        .unwrap();
    s.store()
        .add_device_token(&d.id, &secret::hash("hdt_pc"))
        .await
        .unwrap();
    assert_eq!(s.delete("hdt_pc", json!({})).await.status(), 403);
    assert!(s.store().account(&id).await.unwrap().is_some());
    s.c.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn from_the_web_page() {
    let m = apple().await;
    let s = Server::start(&m).await;
    let id = s.account(Some("anna"), "anna@example.com").await;
    let session = |id: String, token: &'static str| {
        let store = s.store().clone();
        async move {
            store
                .add_session(&secret::hash(token), &id, now() + 600)
                .await
                .unwrap();
            secret::hash(&format!("csrf:{token}"))
        }
    };
    let csrf = session(id.clone(), "c1").await;

    // Signed out: to the sign-in page, and back here after it.
    let r = s
        .http
        .get(format!("{}/account/delete", s.base))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.headers()["location"],
        "/signin?return_to=%2Faccount%2Fdelete"
    );
    let page = s.page("c1").await;
    assert!(page.contains("anna@example.com") && page.contains("Confirm with Apple"));
    // A forged form does nothing.
    assert_eq!(s.form("c1", "wrong", "plain").await.status(), 403);
    assert!(s.store().account(&id).await.unwrap().is_some());

    // To Apple; it posts its answer back, without our cookie.
    let ask = || async {
        let r = s.form("c1", &csrf, "apple").await;
        assert_eq!(r.status(), 303);
        let to = url::Url::parse(r.headers()["location"].to_str().unwrap()).unwrap();
        let q: HashMap<_, _> = to.query_pairs().into_owned().collect();
        (q["state"].clone(), q["nonce"].clone())
    };
    let answer = |state: String, more: (&'static str, String)| {
        let r = s
            .http
            .post(format!("{}/auth/apple/callback", s.base))
            .form(&[("state", state), (more.0, more.1)]);
        async move { r.send().await.unwrap() }
    };
    let (state, _) = ask().await;
    let r = answer(state, ("error", "user_cancelled_authorize".into())).await;
    assert_eq!(r.status(), 401);
    let (state, nonce) = ask().await;
    let r = answer(state, ("code", format!("ben|{nonce}"))).await;
    assert_eq!(r.status(), 409);
    let (state, _) = ask().await;
    let r = answer(state, ("code", "anna|other-nonce".into())).await;
    assert_eq!(r.status(), 401);
    assert!(s.store().account(&id).await.unwrap().is_some());
    assert!(m.revoked.lock().unwrap().is_empty());

    let (state, nonce) = ask().await;
    let r = answer(state, ("code", format!("anna|{nonce}"))).await;
    assert_eq!(r.status(), 200);
    assert!(
        r.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    let page = r.text().await.unwrap();
    assert!(page.contains("Account deleted") && !page.contains("still lists"));
    assert_eq!(
        m.revoked.lock().unwrap()[0]["client_id"],
        "com.hopdir.signin"
    );
    assert!(s.store().account(&id).await.unwrap().is_none());
    assert_eq!(
        s.form("c1", &csrf, "plain").await.status(),
        303,
        "signed out"
    );

    // Without Apple: deleted, and told what is left there.
    let id = s.account(Some("anna"), "anna@example.com").await;
    let csrf = session(id.clone(), "c2").await;
    let page = s.form("c2", &csrf, "plain").await.text().await.unwrap();
    assert!(page.contains("Account deleted") && page.contains("still lists Hopdir"));
    assert!(s.store().account(&id).await.unwrap().is_none());

    let id = s.account(None, "mail@example.com").await;
    session(id, "c3").await;
    let page = s.page("c3").await;
    assert!(page.contains("Delete my account") && !page.contains("Apple"));
    s.c.shutdown().await;
}
