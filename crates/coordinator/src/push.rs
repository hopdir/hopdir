//! Tells an account's phones that a new device waits to be approved
//! (ADR 0108), through Apple's and Google's push services: a closed app hears
//! of nothing else. They learn that something waits, and not whose or what.

use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

use axum::{Json, extract::State, http::HeaderMap, http::StatusCode};
use hopdir_ipc::app;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    App,
    api::{ApiResult, Fail},
    config::{ApplePush, ConfigError, GooglePush, PushConfig},
    phones,
    store::Device,
};

const TITLE: &str = "Approve a new device?";
const BODY: &str = "A device signed in to your account. Open Hopdir to approve it.";
/// Apple refuses keys' tokens older than an hour, and new ones more often
/// than every 20 minutes.
const APPLE_TOKEN_FOR: Duration = Duration::from_secs(40 * 60);
/// How long Apple and Google keep trying a phone that is off.
const KEEP_S: i64 = 24 * 3600;
/// Longer than any token they give.
const LONGEST_TOKEN: usize = 4096;

/// Why a phone was not told.
#[derive(Debug, thiserror::Error)]
enum PushError {
    /// The app was removed, or its token replaced.
    #[error("the phone no longer has this token")]
    Gone,
    #[error("{0}")]
    Refused(String),
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    #[error("the key: {0}")]
    Key(#[from] jsonwebtoken::errors::Error),
}

/// The push services this server can use.
#[derive(Debug, Default)]
pub struct Push {
    apple: Option<Apple>,
    google: Option<Google>,
}

impl Push {
    pub(crate) fn new(c: &PushConfig) -> Result<Self, ConfigError> {
        Ok(Self {
            apple: c.apple.as_ref().map(Apple::new).transpose()?,
            google: c.google.as_ref().map(Google::new).transpose()?,
        })
    }

    fn reaches(&self, os: &str) -> bool {
        match os {
            "ios" => self.apple.is_some(),
            "android" => self.google.is_some(),
            _ => false,
        }
    }

    async fn send(
        &self,
        http: &reqwest::Client,
        os: &str,
        token: &str,
        about: &str,
    ) -> Result<(), PushError> {
        match (os, &self.apple, &self.google) {
            ("ios", Some(a), _) => a.send(token, about).await,
            ("android", _, Some(g)) => g.send(http, token, about).await,
            _ => Ok(()),
        }
    }
}

fn read(path: &std::path::Path) -> Result<Vec<u8>, ConfigError> {
    std::fs::read(path).map_err(|e| ConfigError::Read(path.to_owned(), e))
}

/// Apple Push Notification service.
#[derive(Debug)]
struct Apple {
    url: String,
    team_id: String,
    topic: String,
    header: Header,
    key: EncodingKey,
    /// It speaks HTTP/2 only.
    http: reqwest::Client,
    token: Mutex<Option<(Instant, String)>>,
}

impl Apple {
    fn new(c: &ApplePush) -> Result<Self, ConfigError> {
        let key = EncodingKey::from_ec_pem(&read(&c.private_key_file)?)
            .map_err(|e| ConfigError::Invalid(format!("[push.apple] private_key_file: {e}")))?;
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(c.key_id.clone());
        Ok(Self {
            url: c.url.trim_end_matches('/').to_owned(),
            team_id: c.team_id.clone(),
            topic: c.app_id.clone(),
            header,
            key,
            http: crate::auth::http2_client(),
            token: Mutex::default(),
        })
    }

    fn token(&self) -> Result<String, PushError> {
        let mut held = self
            .token
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((made, t)) = &*held
            && made.elapsed() < APPLE_TOKEN_FOR
        {
            return Ok(t.clone());
        }
        let claims = json!({ "iss": self.team_id, "iat": crate::now() });
        let t = jsonwebtoken::encode(&self.header, &claims, &self.key)?;
        *held = Some((Instant::now(), t.clone()));
        Ok(t)
    }

    async fn send(&self, token: &str, about: &str) -> Result<(), PushError> {
        #[derive(Deserialize)]
        struct Why {
            reason: String,
        }
        let r = self
            .http
            .post(format!("{}/3/device/{token}", self.url))
            .bearer_auth(self.token()?)
            .header("apns-topic", &self.topic)
            .header("apns-push-type", "alert")
            .header("apns-priority", "10")
            .header("apns-expiration", crate::now() + KEEP_S)
            .header("apns-collapse-id", about)
            .json(&json!({
                "aps": { "alert": { "title": TITLE, "body": BODY }, "sound": "default" },
            }))
            .send()
            .await?;
        if r.status().is_success() {
            return Ok(());
        }
        let status = r.status();
        let why = r.json::<Why>().await.map(|w| w.reason).unwrap_or_default();
        let gone = [
            "BadDeviceToken",
            "Unregistered",
            "ExpiredToken",
            "DeviceTokenNotForTopic",
        ];
        if status == StatusCode::GONE || gone.contains(&why.as_str()) {
            return Err(PushError::Gone);
        }
        Err(PushError::Refused(format!("{status} {why}")))
    }
}

/// The parts used of a Firebase service account's file.
#[derive(Deserialize)]
struct ServiceAccount {
    project_id: String,
    client_email: String,
    private_key: String,
    token_uri: String,
}

/// Firebase Cloud Messaging.
#[derive(Debug)]
struct Google {
    url: String,
    client_email: String,
    token_uri: String,
    key: EncodingKey,
}

impl Google {
    fn new(c: &GooglePush) -> Result<Self, ConfigError> {
        let bad =
            |e: String| ConfigError::Invalid(format!("[push.google] service_account_file: {e}"));
        let a: ServiceAccount = serde_json::from_slice(&read(&c.service_account_file)?)
            .map_err(|e| bad(e.to_string()))?;
        Ok(Self {
            url: format!(
                "{}/v1/projects/{}/messages:send",
                c.url.trim_end_matches('/'),
                a.project_id
            ),
            key: EncodingKey::from_rsa_pem(a.private_key.as_bytes())
                .map_err(|e| bad(e.to_string()))?,
            client_email: a.client_email,
            token_uri: a.token_uri,
        })
    }

    async fn token(&self, http: &reqwest::Client) -> Result<String, PushError> {
        #[derive(Serialize)]
        struct Claims<'a> {
            iss: &'a str,
            scope: &'a str,
            aud: &'a str,
            iat: i64,
            exp: i64,
        }
        #[derive(Deserialize)]
        struct Answer {
            access_token: String,
        }
        let now = crate::now();
        let assertion = jsonwebtoken::encode(
            &Header::new(Algorithm::RS256),
            &Claims {
                iss: &self.client_email,
                scope: "https://www.googleapis.com/auth/firebase.messaging",
                aud: &self.token_uri,
                iat: now,
                exp: now + 300,
            },
            &self.key,
        )?;
        let a: Answer = http
            .post(&self.token_uri)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", &assertion),
            ])
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(a.access_token)
    }

    async fn send(
        &self,
        http: &reqwest::Client,
        token: &str,
        about: &str,
    ) -> Result<(), PushError> {
        let r = http
            .post(&self.url)
            .bearer_auth(self.token(http).await?)
            .json(&json!({ "message": {
                "token": token,
                "notification": { "title": TITLE, "body": BODY },
                "android": {
                    "priority": "HIGH",
                    "ttl": format!("{KEEP_S}s"),
                    "notification": { "channel_id": app::PUSH_CHANNEL, "tag": about },
                },
            }}))
            .send()
            .await?;
        match r.status() {
            s if s.is_success() => Ok(()),
            // Its code is UNREGISTERED.
            StatusCode::NOT_FOUND => Err(PushError::Gone),
            s => Err(PushError::Refused(format!(
                "{s} {}",
                r.text().await.unwrap_or_default()
            ))),
        }
    }
}

/// `new` waits to be approved: tells the account's phones, in the background.
pub(crate) fn waiting(app: &App, new: &Device) {
    let (app, account, about) = (app.clone(), new.account_id.clone(), new.id.clone());
    tokio::spawn(async move {
        let phones = match app.store.push_tokens(&account).await {
            Ok(p) => p,
            Err(e) => {
                tracing::error!(error = %e, "cannot read the phones to tell");
                return;
            }
        };
        for p in phones {
            match app.push.send(&app.http, &p.os, &p.push_token, &about).await {
                Ok(()) => {}
                Err(PushError::Gone) => {
                    if let Err(e) = app.store.set_push_token(&p.id, None).await {
                        tracing::error!(error = %e, "cannot forget a push token");
                    }
                }
                Err(e) => tracing::warn!(device = %p.id, error = %e, "a phone was not told"),
            }
        }
    });
}

/// `GET /v1/app/push`.
pub async fn available(
    State(app): State<App>,
    headers: HeaderMap,
) -> ApiResult<Json<app::PushInfo>> {
    let d = phones::any_phone_from(&app, &headers).await?;
    Ok(Json(app::PushInfo {
        available: app.push.reaches(&d.os),
    }))
}

/// `POST /v1/app/push`.
pub async fn set(
    State(app): State<App>,
    headers: HeaderMap,
    Json(req): Json<app::PushTo>,
) -> ApiResult<StatusCode> {
    let d = phones::any_phone_from(&app, &headers).await?;
    // It becomes a part of an address at Apple.
    let fits = !req.token.is_empty()
        && req.token.len() <= LONGEST_TOKEN
        && req
            .token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_:".contains(&b));
    if !fits {
        return Err(Fail::new(StatusCode::BAD_REQUEST, "not a push token"));
    }
    app.store.set_push_token(&d.id, Some(&req.token)).await?;
    Ok(StatusCode::NO_CONTENT)
}
