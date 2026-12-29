//! Talking to the coordinator (README §5.6, ADR 0025): sign-in with a code,
//! sign-out, and the event channel that keeps this device's list of the
//! account's devices current and tells the coordinator where this device can
//! be reached.

use std::{sync::Arc, time::Duration};

use futures_util::{SinkExt as _, StreamExt as _};
use hopdir_net::{DeviceKey, Node};
use hopdir_proto::coord::{
    ApiError, ClientEvent, DeviceList, LOGIN_PROOF_PREFIX, LoginPoll, LoginPollResult, LoginStart,
    LoginStarted, ServerEvent, SetIcon, SetName, TrustPost, TrustView, WELL_KNOWN_PATH, WellKnown,
};
use tokio::sync::{mpsc, watch};
use tokio_websockets::{ClientBuilder, Message};

use crate::account::Account;

/// A coordinator request failed.
#[derive(Debug, thiserror::Error)]
pub enum CoordError {
    /// Network trouble or an unexpected answer.
    #[error("cannot reach {0}: {1}")]
    Unreachable(String, String),
    /// The coordinator answered with an error.
    #[error("the server refused: {0}")]
    Refused(String),
    /// The coordinator's list changed meanwhile; look at it again.
    #[error("{0}")]
    Changed(String),
    /// The versions do not match.
    #[error("{0}")]
    Version(String),
    /// The user refused this device on the web page.
    #[error("sign-in was refused on the web page")]
    Denied,
    /// The code expired before anyone approved it.
    #[error("the code expired; run `hopdir login` again")]
    Expired,
}

/// HTTPS client for the coordinator: rustls with ring and the Mozilla roots
/// (no OS trust store, so behavior is the same on every OS).
pub(crate) fn http_client() -> reqwest::Client {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    #[allow(deprecated)] // ring, as in iroh; see hopdir_coordinator::tls_provider.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map(|b| b.with_root_certificates(roots).with_no_client_auth());
    let mut b = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent(concat!("hopdir/", env!("CARGO_PKG_VERSION")));
    if let Ok(tls) = tls {
        b = b.tls_backend_preconfigured(tls);
    }
    b.build().unwrap_or_default()
}

/// The coordinator at one URL.
#[derive(Clone, Debug)]
pub struct Coordinator {
    server: String,
    http: reqwest::Client,
}

impl Coordinator {
    /// `server` is the base URL, e.g. `https://api.hopdir.com`.
    pub fn new(server: &str) -> Self {
        Self {
            server: server.trim_end_matches('/').to_owned(),
            http: http_client(),
        }
    }

    /// The base URL.
    pub fn server(&self) -> &str {
        &self.server
    }

    fn unreachable(&self, e: impl std::fmt::Display) -> CoordError {
        CoordError::Unreachable(self.server.clone(), e.to_string())
    }

    async fn json<T: serde::de::DeserializeOwned>(
        &self,
        r: Result<reqwest::Response, reqwest::Error>,
    ) -> Result<T, CoordError> {
        let r = r.map_err(|e| self.unreachable(e))?;
        if r.status().is_success() {
            r.json().await.map_err(|e| self.unreachable(e))
        } else {
            let status = r.status();
            Err(match r.json::<ApiError>().await {
                Ok(e) if status == reqwest::StatusCode::CONFLICT => CoordError::Changed(e.error),
                Ok(e) => CoordError::Refused(e.error),
                Err(_) => self.unreachable(format!("HTTP {status}")),
            })
        }
    }

    /// `/.well-known/hopdir`, checked for a compatible API version.
    pub async fn well_known(&self) -> Result<WellKnown, CoordError> {
        let w: WellKnown = self
            .json(
                self.http
                    .get(format!("{}{WELL_KNOWN_PATH}", self.server))
                    .send()
                    .await,
            )
            .await?;
        if !w.supports_this_client() {
            return Err(CoordError::Version(format!(
                "{} speaks API versions {}–{}, this hopdir speaks {}; update {}",
                self.server,
                w.api_min,
                w.api_max,
                hopdir_proto::coord::API_VERSION,
                if w.api_min > hopdir_proto::coord::API_VERSION {
                    "hopdir"
                } else {
                    "the server"
                }
            )));
        }
        Ok(w)
    }

    /// Signs this device in: asks for a code, hands it to `on_code` (to show
    /// the user), then waits until the user approves it on the web page.
    pub async fn login(
        &self,
        key: &DeviceKey,
        name: &str,
        on_code: impl FnOnce(&LoginStarted),
    ) -> Result<Account, CoordError> {
        self.well_known().await?;
        let started: LoginStarted = self
            .json(
                self.http
                    .post(format!("{}/v1/login/start", self.server))
                    .json(&LoginStart {
                        public_key: key.public().to_string(),
                        name: name.to_owned(),
                        os: os_name().to_owned(),
                    })
                    .send()
                    .await,
            )
            .await?;
        // A server that only says it is old would have this device believe
        // whatever list it is given (ADR 0107).
        if !started.confirms {
            return Err(CoordError::Version(format!(
                "{} is too old for this hopdir; update the server",
                self.server
            )));
        }
        on_code(&started);
        let mut msg = LOGIN_PROOF_PREFIX.to_vec();
        msg.extend_from_slice(started.challenge.as_bytes());
        let poll = LoginPoll {
            poll_token: started.poll_token.clone(),
            signature: hex::encode(key.sign(&msg)),
            confirms: true,
        };
        let interval = Duration::from_secs(started.interval_s.clamp(1, 30));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(started.expires_in_s + 5);
        loop {
            tokio::time::sleep(interval).await;
            let r: Result<LoginPollResult, _> = self
                .json(
                    self.http
                        .post(format!("{}/v1/login/poll", self.server))
                        .json(&poll)
                        .send()
                        .await,
                )
                .await;
            match r {
                Ok(LoginPollResult::Pending) => {}
                Ok(LoginPollResult::Approved {
                    device_token,
                    device_id,
                    device_name,
                    account,
                }) => {
                    return Ok(Account {
                        server: self.server.clone(),
                        email: account,
                        device_id,
                        device_name,
                        token: device_token,
                    });
                }
                Ok(LoginPollResult::Denied) => return Err(CoordError::Denied),
                Ok(LoginPollResult::Expired) => return Err(CoordError::Expired),
                // Network blips while waiting are retried until the deadline.
                Err(e @ CoordError::Unreachable(..)) => tracing::debug!(error = %e, "poll failed"),
                Err(e) => return Err(e),
            }
            if tokio::time::Instant::now() > deadline {
                return Err(CoordError::Expired);
            }
        }
    }

    /// Signs this device out (revokes it at the coordinator).
    pub async fn logout(&self, token: &str) -> Result<(), CoordError> {
        let r = self
            .http
            .post(format!("{}/v1/logout", self.server))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| self.unreachable(e))?;
        // Already revoked counts as signed out.
        if r.status().is_success() || r.status() == reqwest::StatusCode::UNAUTHORIZED {
            Ok(())
        } else {
            Err(self.unreachable(format!("HTTP {}", r.status())))
        }
    }

    /// The account's devices.
    pub async fn devices(&self, token: &str) -> Result<DeviceList, CoordError> {
        self.json(
            self.http
                .get(format!("{}/v1/devices", self.server))
                .bearer_auth(token)
                .send()
                .await,
        )
        .await
    }

    /// The account's signed list of devices (ADR 0107).
    pub async fn trust(&self, token: &str) -> Result<TrustView, CoordError> {
        let r = self.http.get(format!("{}/v1/trust", self.server));
        self.json(r.bearer_auth(token).send().await).await
    }

    /// Changes it, or goes on confirming a device.
    pub async fn trust_post(&self, token: &str, p: &TrustPost) -> Result<TrustView, CoordError> {
        let r = self.http.post(format!("{}/v1/trust", self.server));
        self.json(r.bearer_auth(token).json(p).send().await).await
    }

    /// Sets the icon the account's devices show for this one (ADR 0112).
    pub async fn set_icon(&self, token: &str, icon: Option<String>) -> Result<(), CoordError> {
        let r = self
            .http
            .post(format!("{}/v1/devices/icon", self.server))
            .bearer_auth(token)
            .json(&SetIcon { icon })
            .send()
            .await
            .map_err(|e| self.unreachable(e))?;
        if r.status().is_success() {
            Ok(())
        } else if r.status() == reqwest::StatusCode::NOT_FOUND {
            Err(self.unreachable("the server has to be updated first"))
        } else {
            Err(self.unreachable(format!("HTTP {}", r.status())))
        }
    }

    /// Sets this device's name in the account (ADR 0114).
    /// [`CoordError::Refused`]: another device has it.
    /// [`CoordError::Version`]: the server is too old to rename one.
    pub async fn set_name(&self, token: &str, name: &str) -> Result<(), CoordError> {
        let r = self
            .http
            .post(format!("{}/v1/devices/name", self.server))
            .bearer_auth(token)
            .json(&SetName {
                name: name.to_owned(),
            })
            .send()
            .await
            .map_err(|e| self.unreachable(e))?;
        match r.status() {
            s if s.is_success() => Ok(()),
            reqwest::StatusCode::CONFLICT => Err(CoordError::Refused(format!(
                "another device of your account is called {name:?}"
            ))),
            reqwest::StatusCode::NOT_FOUND => Err(CoordError::Version(
                "the server has to be updated before a computer can be renamed".into(),
            )),
            s => Err(self.unreachable(format!("HTTP {s}"))),
        }
    }

    fn events_url(&self) -> String {
        let s = &self.server;
        let ws = s
            .strip_prefix("https://")
            .map(|r| format!("wss://{r}"))
            .or_else(|| s.strip_prefix("http://").map(|r| format!("ws://{r}")))
            .unwrap_or_else(|| s.clone());
        format!("{ws}/v1/events")
    }
}

/// `linux`, `macos`, `windows`, `ios`, `android`.
pub fn os_name() -> &'static str {
    match std::env::consts::OS {
        "linux" => "linux",
        "macos" => "macos",
        "windows" => "windows",
        "ios" => "ios",
        "android" => "android",
        _ => "other",
    }
}

/// What the event channel reports to the daemon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncEvent {
    /// The channel is up or down.
    Connected(bool),
    /// The account's devices.
    Devices(Box<DeviceList>),
    /// This device was revoked: it is signed out.
    Revoked,
    /// The account's trial or subscription on this server has ended (ADR
    /// 0083): the server's reason. The channel is retried now and then, so
    /// it comes back once the account is paid.
    Ended(String),
}

/// How long without any message (the server pings every 2 s) before the
/// channel counts as dead and is reopened.
const SILENCE: Duration = Duration::from_secs(10);
/// How often this device's addresses are compared and re-sent if changed.
const PRESENCE_EVERY: Duration = Duration::from_secs(5);

/// Where this device is; nowhere while it is paused, so that the server does
/// not send phones to it (they are told of computers by the server alone).
fn presence_of(node: &Node, paused: bool) -> ClientEvent {
    if paused {
        return ClientEvent::Presence {
            addrs: Vec::new(),
            relay_url: None,
        };
    }
    let addr = node.addr();
    ClientEvent::Presence {
        addrs: addr.ip_addrs().map(ToString::to_string).collect(),
        relay_url: addr.relay_urls().next().map(ToString::to_string),
    }
}

/// Keeps the event channel open, reconnecting with backoff, until the device
/// is revoked or `events` is dropped. `paused` follows the user's pause.
pub async fn sync(
    coord: Coordinator,
    token: String,
    node: Node,
    mut paused: watch::Receiver<bool>,
    events: mpsc::UnboundedSender<SyncEvent>,
) {
    let mut failures = 0u32;
    loop {
        match sync_once(&coord, &token, &node, &mut paused, &events).await {
            Ok(Done::Revoked) => {
                let _ = events.send(SyncEvent::Revoked);
                return;
            }
            Ok(Done::Closed) => return,
            Ok(Done::Ended(why)) => {
                if events.send(SyncEvent::Ended(why)).is_err() {
                    return;
                }
                failures = 0;
                tokio::time::sleep(RETRY_ENDED).await;
                continue;
            }
            Err(e) => {
                if events.send(SyncEvent::Connected(false)).is_err() {
                    return;
                }
                failures = failures.saturating_add(1);
                let wait = Duration::from_millis(500 * 2u64.pow(failures.min(6)))
                    .min(Duration::from_secs(30));
                tracing::debug!(error = %e, ?wait, "coordinator channel down");
                tokio::time::sleep(wait).await;
            }
        }
        // A channel that worked resets the backoff.
        if events.is_closed() {
            return;
        }
        if failures == 0 {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
}

const GONE: &str = "revoked";
const UNPAID: &str = "payment required";
/// How often a device whose account's plan has ended asks again.
const RETRY_ENDED: Duration = Duration::from_secs(600);

enum Done {
    Revoked,
    Closed,
    Ended(String),
}

async fn sync_once(
    coord: &Coordinator,
    token: &str,
    node: &Node,
    paused: &mut watch::Receiver<bool>,
    events: &mpsc::UnboundedSender<SyncEvent>,
) -> Result<Done, String> {
    let auth =
        http::HeaderValue::from_str(&format!("Bearer {token}")).map_err(|e| e.to_string())?;
    let ws = ClientBuilder::new()
        .uri(&coord.events_url())
        .map_err(|e| e.to_string())?
        .add_header(http::header::AUTHORIZATION, auth)
        .map_err(|e| e.to_string())?
        .connect()
        .await
        .map_err(|e| match e {
            // The token is gone: this device was removed while away.
            tokio_websockets::Error::Upgrade(
                tokio_websockets::upgrade::Error::DidNotSwitchProtocols(401),
            ) => GONE.to_owned(),
            // The account's trial or subscription has ended (ADR 0083).
            tokio_websockets::Error::Upgrade(
                tokio_websockets::upgrade::Error::DidNotSwitchProtocols(402),
            ) => UNPAID.to_owned(),
            e => e.to_string(),
        });
    let mut ws = match ws {
        Ok((ws, _)) => ws,
        Err(e) if e == GONE => return Ok(Done::Revoked),
        Err(e) if e == UNPAID => {
            // The upgrade answer has no body; the list call says why.
            return match coord.devices(token).await {
                Err(CoordError::Refused(why)) => Ok(Done::Ended(why)),
                Err(e) => Err(e.to_string()),
                Ok(_) => Err("the server refused the event channel".into()),
            };
        }
        Err(e) => return Err(e),
    };
    let mut sent = presence_of(node, *paused.borrow_and_update());
    let text = serde_json::to_string(&sent).map_err(|e| e.to_string())?;
    ws.send(Message::text(text))
        .await
        .map_err(|e| e.to_string())?;
    if events.send(SyncEvent::Connected(true)).is_err() {
        return Ok(Done::Closed);
    }
    let mut ticker = tokio::time::interval(PRESENCE_EVERY);
    loop {
        tokio::select! {
            m = tokio::time::timeout(SILENCE, ws.next()) => {
                let m = match m {
                    Err(_) => return Err("coordinator went silent".into()),
                    Ok(None) => return Err("closed by the coordinator".into()),
                    Ok(Some(Err(e))) => return Err(e.to_string()),
                    Ok(Some(Ok(m))) => m,
                };
                let Some(t) = m.as_text() else { continue };
                match serde_json::from_str::<ServerEvent>(t) {
                    Ok(ServerEvent::Revoked) => return Ok(Done::Revoked),
                    Ok(ServerEvent::Devices(list)) => {
                        if events.send(SyncEvent::Devices(Box::new(list))).is_err() {
                            return Ok(Done::Closed);
                        }
                    }
                    Err(e) => tracing::debug!(error = %e, "unknown coordinator event"),
                }
            }
            // The sender lives as long as the daemon.
            _ = async {
                tokio::select! {
                    _ = ticker.tick() => {}
                    Ok(()) = paused.changed() => {}
                }
            } => {
                let now = presence_of(node, *paused.borrow());
                if now != sent {
                    let text = serde_json::to_string(&now).map_err(|e| e.to_string())?;
                    ws.send(Message::text(text)).await.map_err(|e| e.to_string())?;
                    sent = now;
                }
                if events.is_closed() {
                    let _ = ws.close().await;
                    return Ok(Done::Closed);
                }
            }
        }
    }
}
