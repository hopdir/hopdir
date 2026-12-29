#![allow(clippy::unwrap_used)]

//! OpenID Connect and GitHub sign-in against a mock provider: discovery,
//! PKCE, state, nonce, ID-token signature, and refusal of unverified e-mail.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    Form, Json, Router,
    extract::{Query, State},
    response::{IntoResponse, Redirect},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hopdir_coordinator::{App, Config, Coordinator, Store};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::json;
use sha2::{Digest as _, Sha256};

#[derive(Clone)]
struct Mock {
    base: String,
    key: Arc<rcgen::KeyPair>,
    /// code → (nonce, PKCE challenge)
    codes: Arc<Mutex<HashMap<String, (String, String)>>>,
    email_verified: Arc<Mutex<bool>>,
}

async fn discovery(State(m): State<Mock>) -> Json<serde_json::Value> {
    Json(json!({
        "issuer": m.base,
        "authorization_endpoint": format!("{}/authorize", m.base),
        "token_endpoint": format!("{}/token", m.base),
        "jwks_uri": format!("{}/jwks", m.base),
    }))
}

async fn authorize(State(m): State<Mock>, Query(q): Query<HashMap<String, String>>) -> Redirect {
    assert_eq!(q["code_challenge_method"], "S256");
    let code = format!("code{}", m.codes.lock().unwrap().len());
    m.codes.lock().unwrap().insert(
        code.clone(),
        (
            q.get("nonce").cloned().unwrap_or_default(),
            q["code_challenge"].clone(),
        ),
    );
    Redirect::to(&format!(
        "{}?code={code}&state={}",
        q["redirect_uri"], q["state"]
    ))
}

fn check_pkce(m: &Mock, f: &HashMap<String, String>) -> String {
    let (nonce, challenge) = m.codes.lock().unwrap().remove(&f["code"]).unwrap();
    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(f["code_verifier"].as_bytes()));
    assert_eq!(computed, challenge, "PKCE verifier does not match");
    nonce
}

async fn token(
    State(m): State<Mock>,
    Form(f): Form<HashMap<String, String>>,
) -> Json<serde_json::Value> {
    assert_eq!(f["client_secret"], "s3cret");
    let nonce = check_pkce(&m, &f);
    let now = hopdir_coordinator::now();
    let mut h = Header::new(Algorithm::ES256);
    h.kid = Some("k1".into());
    let claims = json!({
        "iss": m.base, "aud": "client-1", "sub": "user-7", "iat": now, "exp": now + 300,
        "nonce": nonce, "email": "oidc@example.com",
        "email_verified": *m.email_verified.lock().unwrap(),
    });
    let key = EncodingKey::from_ec_pem(m.key.serialize_pem().as_bytes()).unwrap();
    Json(
        json!({ "id_token": jsonwebtoken::encode(&h, &claims, &key).unwrap(), "access_token": "a" }),
    )
}

async fn jwks(State(m): State<Mock>) -> Json<serde_json::Value> {
    let raw = m.key.public_key_raw();
    assert_eq!(raw[0], 4);
    Json(json!({ "keys": [{
        "kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig",
        "x": URL_SAFE_NO_PAD.encode(&raw[1..33]), "y": URL_SAFE_NO_PAD.encode(&raw[33..65]),
    }]}))
}

async fn gh_authorize(State(m): State<Mock>, Query(q): Query<HashMap<String, String>>) -> Redirect {
    authorize(State(m), Query(q)).await
}

async fn gh_token(
    State(m): State<Mock>,
    Form(f): Form<HashMap<String, String>>,
) -> Json<serde_json::Value> {
    check_pkce(&m, &f);
    Json(json!({ "access_token": "gh-token", "token_type": "bearer" }))
}

async fn gh_user() -> Json<serde_json::Value> {
    Json(json!({ "id": 4242, "login": "octo" }))
}

async fn gh_emails(State(m): State<Mock>) -> impl IntoResponse {
    let verified = *m.email_verified.lock().unwrap();
    Json(json!([
        { "email": "old@example.com", "primary": false, "verified": true },
        { "email": "gh@example.com", "primary": true, "verified": verified },
    ]))
}

async fn mock() -> Mock {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let m = Mock {
        base: format!("http://{}", listener.local_addr().unwrap()),
        key: Arc::new(rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()),
        codes: Arc::default(),
        email_verified: Arc::new(Mutex::new(true)),
    };
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .route("/jwks", get(jwks))
        .route("/login/oauth/authorize", get(gh_authorize))
        .route("/login/oauth/access_token", post(gh_token))
        .route("/user", get(gh_user))
        .route("/user/emails", get(gh_emails))
        .with_state(m.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    m
}

#[tokio::test]
async fn oidc_and_github_sign_in() {
    let _ = std::sync::Arc::unwrap_or_clone(hopdir_coordinator::tls_provider()).install_default();
    let m = mock().await;
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dir = tempfile::tempdir().unwrap();
    let config = Config::parse(&format!(
        r#"
        public_url = "http://127.0.0.1:{port}"
        listen = "127.0.0.1:{port}"
        database = 'sqlite://{db}'
        [sign_in]
        local = true
        [sign_in.github]
        client_id = "gh-client"
        client_secret = "gh-secret"
        [[sign_in.oidc]]
        id = "google"
        label = "Google"
        issuer = "{issuer}"
        client_id = "client-1"
        client_secret = "s3cret"
        "#,
        db = dir.path().join("c.db").display(),
        issuer = m.base,
    ))
    .unwrap();
    let store = Store::open(&config.database).await.unwrap();
    let app = App::new(config, store.clone())
        .unwrap()
        .with_github_endpoints(&m.base, &m.base);
    let c = Coordinator::start_app(app).await.unwrap();
    let base = format!("http://127.0.0.1:{port}");

    let signin = |provider: &'static str| {
        let base = base.clone();
        async move {
            let b = reqwest::Client::builder()
                .cookie_store(true)
                .build()
                .unwrap();
            let r = b
                .get(format!("{base}/auth/{provider}/start?return_to=/devices"))
                .send()
                .await
                .unwrap();
            (r.status(), r.text().await.unwrap())
        }
    };

    let page = signin("google").await;
    assert!(
        page.0.is_success()
            && page
                .1
                .contains("Signed in as <!--email_off-->oidc@example.com<!--/email_off-->"),
        "{page:?}"
    );
    let page = signin("github").await;
    assert!(
        page.0.is_success()
            && page
                .1
                .contains("Signed in as <!--email_off-->gh@example.com<!--/email_off-->"),
        "{page:?}"
    );
    // The same identity again finds the same account.
    let page = signin("github").await;
    assert!(page.1.contains("gh@example.com"));

    // The apps' Google button (ADR 0097): the approval page goes straight to
    // Google and comes back signed in, still asking for approval.
    let browser = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let r = browser
        .get(format!("{base}/activate?code=ABCD-EFGH&via=google"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.url().path(), "/activate");
    assert_eq!(r.url().query(), Some("code=ABCD-EFGH"));
    let text = r.text().await.unwrap();
    assert!(
        text.contains("Signed in as <!--email_off-->oidc@example.com<!--/email_off-->"),
        "{text}"
    );
    // The apps' GitHub button (ADR 0100) does the same at GitHub.
    let browser = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let r = browser
        .get(format!("{base}/activate?code=ABCD-EFGH&via=github"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.url().path(), "/activate");
    assert_eq!(r.url().query(), Some("code=ABCD-EFGH"));
    let text = r.text().await.unwrap();
    assert!(
        text.contains("Signed in as <!--email_off-->gh@example.com<!--/email_off-->"),
        "{text}"
    );
    // A method this server does not offer: its own sign-in page, which has
    // the Google button and then GitHub's.
    for via in ["apple", "unknown", "//evil.example"] {
        let r = reqwest::get(format!("{base}/activate?code=ABCD-EFGH&via={via}"))
            .await
            .unwrap();
        assert_eq!(r.url().path(), "/signin", "{via}");
        let text = r.text().await.unwrap();
        assert!(
            text.contains("href='/auth/google/start?") && text.contains("Sign in with Google"),
            "{text}"
        );
        let google = text.find("href='/auth/google/start?").unwrap();
        let github = text.find("href='/auth/github/start?").unwrap();
        assert!(
            google < github && text.contains("Sign in with GitHub"),
            "{text}"
        );
        // A line divides the buttons from the e-mail form.
        assert!(text.contains("or sign in with e-mail"), "{text}");
    }

    // Unverified e-mail addresses are refused by both.
    *m.email_verified.lock().unwrap() = false;
    let page = signin("google").await;
    assert_eq!(page.0, 401, "{page:?}");
    let page = signin("github").await;
    assert_eq!(page.0, 401, "{page:?}");

    // A callback with an unknown state is refused.
    let r = reqwest::get(format!("{base}/auth/google/callback?code=x&state=forged"))
        .await
        .unwrap();
    assert_eq!(r.status(), 400);

    assert!(
        store
            .account_by_email("oidc@example.com")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .account_by_email("gh@example.com")
            .await
            .unwrap()
            .is_some()
    );
    c.shutdown().await;
}

/// An identity token as Apple gives an app natively (ADR 0064).
fn app_token(m: &Mock, aud: &str, nonce: &str, verified: bool) -> String {
    let now = hopdir_coordinator::now();
    let mut h = Header::new(Algorithm::ES256);
    h.kid = Some("k1".into());
    let claims = json!({
        "iss": m.base, "aud": aud, "sub": "apple-001", "iat": now, "exp": now + 300,
        "nonce": nonce, "email": "apple@example.com", "email_verified": if verified { "true" } else { "false" },
    });
    let key = EncodingKey::from_ec_pem(m.key.serialize_pem().as_bytes()).unwrap();
    jsonwebtoken::encode(&h, &claims, &key).unwrap()
}

#[tokio::test]
async fn phone_signs_in_with_apple_natively() {
    let _ = std::sync::Arc::unwrap_or_clone(hopdir_coordinator::tls_provider()).install_default();
    let m = mock().await;
    let dir = tempfile::tempdir().unwrap();
    // The server's own Sign in with Apple key (for the web flow).
    let p8 = dir.path().join("apple.p8");
    let server_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    std::fs::write(&p8, server_key.serialize_pem()).unwrap();
    let config = Config::parse(&format!(
        r#"
        public_url = "http://127.0.0.1"
        listen = "127.0.0.1:0"
        database = 'sqlite://{db}?mode=rwc'
        [sign_in.apple]
        client_id = "com.hopdir.signin"
        team_id = "TEAM123456"
        key_id = "KEY1234567"
        private_key_file = '{p8}'
        [[sign_in.oidc]]
        id = "google"
        label = "Google"
        issuer = "{idp}"
        client_id = "g"
        client_secret = "s"
        "#,
        idp = m.base,
        db = dir.path().join("c.db").display(),
        p8 = p8.display(),
    ))
    .unwrap();
    let store = Store::open(&config.database).await.unwrap();
    let app = App::new(config, store.clone())
        .unwrap()
        .with_apple_issuer(&m.base);
    let c = Coordinator::start_app(app).await.unwrap();
    let base = format!("http://{}", c.addr());
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let key = hopdir_phone_link::Links::new();
    let start = || async {
        let v: serde_json::Value = http
            .post(format!("{base}/v1/app/login/start"))
            .json(&json!({ "name": "iPhone", "os": "ios", "public_key": key.key() }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        (
            v["poll_token"].as_str().unwrap().to_owned(),
            v["nonce"].as_str().unwrap().to_owned(),
            v["user_code"].as_str().unwrap().to_owned(),
            key.sign(format!("hopdir-login-v1:{}", v["challenge"].as_str().unwrap()).as_bytes()),
        )
    };
    let apple = |poll: String, token: String| {
        let (http, base) = (http.clone(), base.clone());
        async move {
            http.post(format!("{base}/v1/app/login/apple"))
                .json(&json!({ "poll_token": poll, "identity_token": token }))
                .send()
                .await
                .unwrap()
                .status()
        }
    };
    let poll = |poll: String, signature: String| {
        let (http, base) = (http.clone(), base.clone());
        async move {
            http.post(format!("{base}/v1/app/login/poll"))
                .json(&json!({ "poll_token": poll, "signature": signature }))
                .send()
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()
        }
    };

    let (p, nonce, _, proof) = start().await;
    assert_eq!(nonce.len(), 64, "a SHA-256 nonce comes with the code");
    // Refused: a token for another app, for another sign-in, without a
    // verified e-mail, or not signed by Apple's key.
    assert_eq!(
        apple(p.clone(), app_token(&m, "com.other.app", &nonce, true)).await,
        401
    );
    assert_eq!(
        apple(
            p.clone(),
            app_token(&m, "com.hopdir.app", "other-nonce", true)
        )
        .await,
        401
    );
    assert_eq!(
        apple(p.clone(), app_token(&m, "com.hopdir.app", &nonce, false)).await,
        401
    );
    let forged = {
        let mut h = Header::new(Algorithm::ES256);
        h.kid = Some("k1".into());
        let k = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let claims = json!({ "iss": m.base, "aud": "com.hopdir.app", "sub": "x", "exp": hopdir_coordinator::now() + 300,
            "nonce": nonce, "email": "evil@example.com", "email_verified": "true" });
        jsonwebtoken::encode(
            &h,
            &claims,
            &EncodingKey::from_ec_pem(k.serialize_pem().as_bytes()).unwrap(),
        )
        .unwrap()
    };
    assert_eq!(apple(p.clone(), forged).await, 401);
    assert_eq!(poll(p.clone(), proof.clone()).await["status"], "pending");

    // The right token approves it; the next poll signs the phone in.
    assert_eq!(
        apple(p.clone(), app_token(&m, "com.hopdir.app", &nonce, true)).await,
        204
    );
    let r = poll(p.clone(), proof.clone()).await;
    assert_eq!(r["status"], "approved", "{r}");
    assert_eq!(r["account"], "apple@example.com");
    // A sign-in is approved once; unknown ones are gone.
    assert_eq!(
        apple(p.clone(), app_token(&m, "com.hopdir.app", &nonce, true)).await,
        410
    );
    assert_eq!(
        apple(
            "hdp_unknown".into(),
            app_token(&m, "com.hopdir.app", &nonce, true)
        )
        .await,
        410
    );

    // Desktop and Android: the approval page goes straight to Apple.
    let (_, _, code, _) = start().await;
    let r = http
        .get(format!("{base}/activate?code={code}&via=apple"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 303);
    let to = r.headers()["location"].to_str().unwrap();
    assert!(
        to.starts_with("/auth/apple/start?return_to=%2Factivate%3Fcode%3D"),
        "{to}"
    );
    // The way back to the Android app survives the sign-in; another value
    // does not.
    for (back, kept) in [("app", true), ("evil", false)] {
        let r = http
            .get(format!("{base}/activate?code={code}&via=apple&back={back}"))
            .send()
            .await
            .unwrap();
        let to = r.headers()["location"].to_str().unwrap();
        assert_eq!(to.ends_with("%26back%3Dapp"), kept, "{to}");
        assert!(!to.contains("evil"), "{to}");
    }
    // The server's own sign-in page: Apple's button, then Google's, with the
    // apps' words.
    let text = http.get(format!("{base}/signin")).send().await.unwrap();
    let text = text.text().await.unwrap();
    let apple_at = text.find("Sign in with Apple").expect("Apple's button");
    let google_at = text.find("Sign in with Google").expect("Google's button");
    assert!(apple_at < google_at, "{text}");
    // No e-mail sign-in on this server: nothing to divide them from.
    assert!(!text.contains("or sign in with e-mail"), "{text}");
    // Without `via`, the server's own sign-in page as before.
    let r = http
        .get(format!("{base}/activate?code={code}"))
        .send()
        .await
        .unwrap();
    assert!(
        r.headers()["location"]
            .to_str()
            .unwrap()
            .starts_with("/signin")
    );
    c.shutdown().await;
}
