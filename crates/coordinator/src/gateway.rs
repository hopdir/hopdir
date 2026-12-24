//! The phone gateway (ADR 0035). A plain React Native app cannot speak
//! Hopdir's peer-to-peer protocol, so for each signed-in phone the server
//! runs `hopdir-core` in its client role, with a device key of its
//! own, and answers the app's HTTPS API (`hopdir_ipc::app`) through it.
//!
//! - The phone signs in with the device flow; the server makes the key and
//!   registers a device of kind `gateway`. The account's computers accept it
//!   and never dial or list it. Revoking it cuts the phone off.
//! - A phone's gateway starts on its first request and stops after
//!   `idle_s` without one.
//! - Its cache is off and it may not copy: no file contents or names are
//!   written on the server. Uploads pass through it piece by piece.
//! - What the phone may change, each computer decides by the gateway's key
//!   (ADR 0076). `routes` tells the phone how to reach a computer without
//!   this server when both are on one network (ADR 0077). The folder holds only the key, the token and the
//!   settings.

use std::{
    collections::HashMap,
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant, SystemTime},
};

use axum::{
    Json,
    extract::{Query, Request, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use hopdir_core::{
    Account, Daemon, Home, Role, Settings,
    ipc::{self, app},
    net::{DeviceKey, PublicKey},
};
use serde::Deserialize;

use crate::{
    App,
    api::{self, ApiResult, Fail, LOGIN_TTL_S, POLL_INTERVAL_S},
    config::GatewayConfig,
    secret,
};

/// How long a cold start waits for the user's devices to connect before
/// answering anyway.
const READY_WAIT: Duration = Duration::from_secs(4);

struct Running {
    daemon: Arc<Daemon>,
    activity: Arc<Activity>,
    /// Its UDP port from `[gateway] udp_ports`, if it got one.
    port: Option<u16>,
}

/// When a gateway was last used. Every request in progress holds a [`Busy`]
/// copy, a download until its last byte, so a long stream is never taken
/// for idleness.
#[derive(Debug)]
struct Activity {
    last: Mutex<Instant>,
}

impl Activity {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            last: Mutex::new(Instant::now()),
        })
    }

    fn last(&self) -> Instant {
        *self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn touch(&self) {
        *self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
    }
}

/// Keeps a gateway from being stopped while a request (or its streamed
/// body) is in progress; idle time counts from when the last one ends.
#[derive(Debug)]
pub(crate) struct Busy(Arc<Activity>);

impl Busy {
    fn new(a: &Arc<Activity>) -> Self {
        a.touch();
        Self(Arc::clone(a))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.touch();
    }
}

/// The gateways of every signed-in phone on this server.
pub struct Gateways {
    dir: PathBuf,
    idle: Duration,
    /// UDP ports to give gateways, first and last (ADR 0069).
    udp_ports: Option<(u16, u16)>,
    /// How gateways reach this coordinator (loopback, set when listening).
    server: OnceLock<String>,
    running: tokio::sync::Mutex<HashMap<String, Running>>,
    /// Start and stop of one phone's gateway at a time.
    starting: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// The phone (gateway device id) of each media session (ADR 0070):
    /// players fetch HLS without the phone's token.
    media: Mutex<HashMap<String, String>>,
    /// The key each phone's app connects with itself, by gateway device id
    /// (ADR 0095). The relay lets it in as that device.
    phones: Mutex<HashMap<String, PublicKey>>,
}

impl std::fmt::Debug for Gateways {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gateways")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

fn private_dir(dir: &Path) -> io::Result<()> {
    Home::at(dir).ensure()
}

impl Gateways {
    /// Prepares the folder (mode 0700).
    pub fn new(config: &GatewayConfig) -> io::Result<Self> {
        private_dir(&config.dir)?;
        private_dir(&config.dir.join("pending"))?;
        Ok(Self {
            dir: config.dir.clone(),
            idle: Duration::from_secs(config.idle_s.max(1)),
            udp_ports: config.udp_ports,
            server: OnceLock::new(),
            running: tokio::sync::Mutex::new(HashMap::new()),
            starting: Mutex::new(HashMap::new()),
            media: Mutex::new(HashMap::new()),
            phones: Mutex::default(),
        })
    }

    fn phones(&self) -> std::sync::MutexGuard<'_, HashMap<String, PublicKey>> {
        self.phones
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The gateway device whose phone connects with `key`.
    pub fn device_of_phone(&self, key: &PublicKey) -> Option<String> {
        self.phones()
            .iter()
            .find(|(_, k)| *k == key)
            .map(|(id, _)| id.clone())
    }

    /// Sets how gateways reach this coordinator; called once it listens.
    pub fn set_server(&self, url: String) {
        let _ = self.server.set(url);
    }

    /// How often [`Self::reap`] should run.
    pub fn reap_every(&self) -> Duration {
        (self.idle / 2).clamp(Duration::from_secs(1), Duration::from_secs(60))
    }

    fn pending(&self, poll_hash: &str) -> Home {
        Home::at(self.dir.join("pending").join(poll_hash))
    }

    fn home(&self, device_id: &str) -> Home {
        Home::at(self.dir.join(device_id))
    }

    /// Makes the key of a phone's gateway for a sign-in that polls with
    /// `poll_hash`.
    fn prepare(&self, poll_hash: &str) -> io::Result<DeviceKey> {
        let home = self.pending(poll_hash);
        home.ensure()?;
        Settings {
            lan_discovery: Some(false),
            cache_mib: Some(0),
            cache_key_in_file: true,
            ..Settings::default()
        }
        .save(&home)
        .map_err(|e| io::Error::other(e.to_string()))?;
        DeviceKey::load_or_create(&home.key_file()).map_err(|e| io::Error::other(e.to_string()))
    }

    fn is_pending(&self, poll_hash: &str) -> bool {
        self.pending(poll_hash).key_file().exists()
    }

    fn drop_pending(&self, poll_hash: &str) {
        let _ = std::fs::remove_dir_all(self.pending(poll_hash).dir());
    }

    /// Signed in: the pending folder becomes the gateway's.
    fn activate(&self, poll_hash: &str, account: &Account) -> io::Result<()> {
        let pending = self.pending(poll_hash);
        account.save(&pending)?;
        std::fs::rename(pending.dir(), self.home(&account.device_id).dir())
    }

    fn slot(&self, device_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut m = self
            .starting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(m.entry(device_id.to_owned()).or_default())
    }

    /// The running gateway of a phone, started if needed.
    async fn daemon(&self, device_id: &str) -> Result<(Arc<Daemon>, Busy), Fail> {
        if let Some(r) = self.running.lock().await.get(device_id) {
            return Ok((Arc::clone(&r.daemon), Busy::new(&r.activity)));
        }
        let slot = self.slot(device_id);
        let _one = slot.lock().await;
        if let Some(r) = self.running.lock().await.get(device_id) {
            return Ok((Arc::clone(&r.daemon), Busy::new(&r.activity)));
        }
        let home = self.home(device_id);
        if !home.account_file().exists() {
            return Err(Fail::new(
                StatusCode::UNAUTHORIZED,
                "this phone is signed out; sign in again",
            ));
        }
        let (daemon, port) = self.start_daemon(device_id, home).await.map_err(|e| {
            tracing::error!(device = device_id, error = %e, "gateway did not start");
            Fail::new(StatusCode::SERVICE_UNAVAILABLE, "the gateway did not start")
        })?;
        tracing::info!(device = device_id, udp_port = ?port, "gateway started");
        wait_ready(&daemon).await;
        let activity = Activity::new();
        let busy = Busy::new(&activity);
        self.running.lock().await.insert(
            device_id.to_owned(),
            Running {
                daemon: Arc::clone(&daemon),
                activity,
                port,
            },
        );
        Ok((daemon, busy))
    }

    /// Starts a gateway on a free port of `[gateway] udp_ports`, trying the
    /// next one when a port is taken. With no range, or when every port is
    /// taken, the OS picks one (the gateway then works through the relay).
    async fn start_daemon(
        &self,
        device_id: &str,
        home: Home,
    ) -> Result<(Arc<Daemon>, Option<u16>), hopdir_core::StartError> {
        if let Some((first, last)) = self.udp_ports {
            let used: Vec<u16> = self
                .running
                .lock()
                .await
                .values()
                .filter_map(|r| r.port)
                .collect();
            for port in (first..=last).filter(|p| !used.contains(p)) {
                match Daemon::start_on(home.clone(), None, Role::Client, Some(port)).await {
                    Ok(d) => return Ok((d, Some(port))),
                    Err(e) => {
                        tracing::debug!(device = device_id, port, error = %e, "gateway port not usable");
                    }
                }
            }
            tracing::warn!(
                device = device_id,
                "no free gateway UDP port in [gateway] udp_ports; using any port"
            );
        }
        Daemon::start_on(home, None, Role::Client, None)
            .await
            .map(|d| (d, None))
    }

    /// Stops a phone's gateway and deletes its key (revoked or signed out).
    pub async fn forget(&self, device_id: &str) {
        self.phones().remove(device_id);
        let slot = self.slot(device_id);
        let _one = slot.lock().await;
        if let Some(r) = self.running.lock().await.remove(device_id) {
            r.daemon.shutdown().await;
        }
        if let Err(e) = std::fs::remove_dir_all(self.home(device_id).dir())
            && e.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!(device = device_id, error = %e, "cannot delete the gateway's folder");
        }
        tracing::info!(device = device_id, "gateway removed");
    }

    /// Stops gateways idle for too long and deletes expired sign-ins.
    pub async fn reap(&self) {
        let idle: Vec<(String, Arc<Daemon>)> = {
            let mut running = self.running.lock().await;
            let old: Vec<String> = running
                .iter()
                .filter(|(_, r)| {
                    Arc::strong_count(&r.activity) == 1 && r.activity.last().elapsed() >= self.idle
                })
                .map(|(k, _)| k.clone())
                .collect();
            old.into_iter()
                .filter_map(|k| running.remove(&k).map(|r| (k, r.daemon)))
                .collect()
        };
        for (id, d) in idle {
            d.shutdown().await;
            tracing::info!(device = %id, "gateway stopped (idle)");
        }
        let ttl = Duration::from_secs(u64::try_from(LOGIN_TTL_S).unwrap_or(600) + 60);
        if let Ok(dir) = std::fs::read_dir(self.dir.join("pending")) {
            for e in dir.flatten() {
                let old = e
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| SystemTime::now().duration_since(t).ok())
                    .is_some_and(|age| age > ttl);
                if old {
                    let _ = std::fs::remove_dir_all(e.path());
                }
            }
        }
    }

    /// How many phones' gateways run now.
    pub async fn running(&self) -> usize {
        self.running.lock().await.len()
    }

    /// Stops every gateway (server shutdown).
    pub async fn stop_all(&self) {
        let all: Vec<Arc<Daemon>> = self
            .running
            .lock()
            .await
            .drain()
            .map(|(_, r)| r.daemon)
            .collect();
        for d in all {
            d.shutdown().await;
        }
    }
}

/// Waits until the account's device list has arrived and the online
/// devices are connected, at most [`READY_WAIT`], so a phone's first view
/// is not empty.
async fn wait_ready(d: &Arc<Daemon>) {
    let deadline = Instant::now() + READY_WAIT;
    while Instant::now() < deadline {
        if let Ok(ipc::Response::Status(s)) = d.call(ipc::Request::Status, |_| {}).await {
            let connected = s.account.as_ref().is_some_and(|a| a.connected);
            if connected && s.devices.iter().any(|d| d.online) {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn gateways(app: &App) -> ApiResult<&Arc<Gateways>> {
    app.gateway
        .as_ref()
        .ok_or_else(|| Fail::new(StatusCode::NOT_FOUND, "this server has no phone gateway"))
}

/// The phone's gateway, for its bearer token.
async fn gateway_for(app: &App, headers: &HeaderMap) -> ApiResult<(Arc<Daemon>, Busy)> {
    let g = gateways(app)?;
    let device = phone_from(app, headers).await?;
    g.daemon(&device.id).await
}

/// The phone's gateway device, for its bearer token.
async fn phone_from(app: &App, headers: &HeaderMap) -> ApiResult<crate::store::Device> {
    let device = api::paid_device_from(app, headers).await?;
    if !device.is_gateway() {
        return Err(not_a_phone());
    }
    Ok(device)
}

fn not_a_phone() -> Fail {
    Fail::new(
        StatusCode::FORBIDDEN,
        "this token does not belong to a phone",
    )
}

/// `POST /v1/app/login/start`.
pub async fn login_start(
    State(app): State<App>,
    Json(req): Json<app::LoginStart>,
) -> ApiResult<Json<app::LoginStarted>> {
    let g = gateways(&app)?;
    let poll_token = secret::token("hdp_");
    let hash = secret::hash(&poll_token);
    let key = g.prepare(&hash).map_err(|e| {
        tracing::error!(error = %e, "cannot make a gateway key");
        Fail::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "cannot prepare the gateway",
        )
    })?;
    let code =
        match api::create_login(&app, &poll_token, &key.public(), &req.name, &req.os, "").await {
            Ok(c) => c,
            Err(e) => {
                g.drop_pending(&hash);
                return Err(e);
            }
        };
    let uri = app.config.activate_url();
    let nonce = apple_nonce(&poll_token);
    Ok(Json(app::LoginStarted {
        nonce,
        verification_uri_complete: format!("{uri}?code={code}"),
        verification_uri: uri,
        user_code: code,
        poll_token,
        interval_s: POLL_INTERVAL_S,
        expires_in_s: u64::try_from(LOGIN_TTL_S).unwrap_or(600),
    }))
}

/// The nonce a native Sign in with Apple token must carry for the sign-in
/// polled with `poll_token` (ADR 0064): only that phone knows the token, and
/// it ties each Apple token to one sign-in.
fn apple_nonce(poll_token: &str) -> String {
    secret::hash(&format!("apple-nonce:{poll_token}"))
}

/// `POST /v1/app/login/apple`: approves a phone's pending sign-in with a
/// native Sign in with Apple identity token (ADR 0064). The phone's next
/// poll then completes it.
pub async fn login_apple(
    State(app): State<App>,
    Json(req): Json<app::LoginApple>,
) -> ApiResult<StatusCode> {
    let g = gateways(&app)?;
    let apple = app.oidc.iter().find(|p| p.id == "apple").ok_or_else(|| {
        Fail::new(
            StatusCode::NOT_FOUND,
            "this server does not offer Sign in with Apple",
        )
    })?;
    let hash = secret::hash(&req.poll_token);
    let expired = || Fail::new(StatusCode::GONE, "this sign-in expired; start again");
    // Only sign-ins started by a phone, as for polling.
    if !g.is_pending(&hash) {
        return Err(expired());
    }
    let l = app
        .store
        .login_by_poll(&hash)
        .await?
        .filter(|l| l.status == "pending" && l.expires_at > crate::now())
        .ok_or_else(expired)?;
    let identity = apple
        .app_token(
            &app.http,
            &req.identity_token,
            &apple_nonce(&req.poll_token),
        )
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "app sign-in with Apple refused");
            Fail::new(StatusCode::UNAUTHORIZED, e.to_string())
        })?;
    let account = app
        .store
        .account_for_identity(
            &identity.provider,
            &identity.subject,
            &identity.email,
            crate::now(),
        )
        .await?;
    if !app
        .store
        .decide_login(&l.code, &account.id, true, crate::now())
        .await?
    {
        return Err(expired());
    }
    tracing::info!(account = %account.id, "phone signed in with Apple");
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/app/login/poll`.
pub async fn login_poll(
    State(app): State<App>,
    Json(req): Json<app::LoginPoll>,
) -> ApiResult<Json<app::LoginPollResult>> {
    let g = gateways(&app)?;
    let hash = secret::hash(&req.poll_token);
    // Only sign-ins started here: a computer's sign-in needs its own proof.
    if !g.is_pending(&hash) {
        return Ok(Json(app::LoginPollResult::Expired));
    }
    let Some(l) = app.store.login_by_poll(&hash).await? else {
        g.drop_pending(&hash);
        return Ok(Json(app::LoginPollResult::Expired));
    };
    let r = match l.status.as_str() {
        "pending" if l.expires_at > crate::now() => app::LoginPollResult::Pending,
        "approved" => match api::approve(&app, &l, "gateway").await? {
            Some(a) => {
                let server = g.server.get().cloned().unwrap_or_default();
                let account = Account {
                    server,
                    email: a.account.clone(),
                    device_id: a.device.id.clone(),
                    device_name: a.device.name.clone(),
                    token: a.token,
                };
                if let Err(e) = g.activate(&hash, &account) {
                    tracing::error!(error = %e, "cannot keep the gateway's key");
                    api::revoke(&app, &a.device.account_id, &a.device.id).await?;
                    return Err(Fail::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "cannot prepare the gateway",
                    ));
                }
                // The phone gets a token of its own; the gateway keeps the
                // first one.
                let token = secret::token("hdt_");
                app.store
                    .add_device_token(&a.device.id, &secret::hash(&token))
                    .await?;
                app::LoginPollResult::Approved {
                    token,
                    device_name: a.device.name,
                    account: a.account,
                }
            }
            None => app::LoginPollResult::Expired,
        },
        "denied" => app::LoginPollResult::Denied,
        _ => app::LoginPollResult::Expired,
    };
    if !matches!(r, app::LoginPollResult::Pending) {
        g.drop_pending(&hash);
    }
    Ok(Json(r))
}

/// The calling phone, also when its account's trial or subscription has
/// ended: deleting the account must stay possible.
async fn any_phone_from(app: &App, headers: &HeaderMap) -> ApiResult<crate::store::Device> {
    gateways(app)?;
    let device = api::device_from(app, headers).await?;
    if !device.is_gateway() {
        return Err(not_a_phone());
    }
    Ok(device)
}

/// `GET /v1/app/account` (ADR 0096).
pub async fn account(
    State(app): State<App>,
    headers: HeaderMap,
) -> ApiResult<Json<app::AccountInfo>> {
    let device = any_phone_from(&app, &headers).await?;
    let account = app.store.account(&device.account_id).await?;
    Ok(Json(app::AccountInfo {
        account: account.map(|a| a.email).unwrap_or_default(),
        apple: api::apple_of(&app, &device.account_id).await?.is_some(),
    }))
}

/// `POST /v1/app/account/delete` (ADR 0096). A code from Apple is checked
/// before anything is deleted, so the user can try again or go on without.
pub async fn account_delete(
    State(app): State<App>,
    headers: HeaderMap,
    Json(req): Json<app::AccountDelete>,
) -> ApiResult<Json<app::AccountDeleted>> {
    let device = any_phone_from(&app, &headers).await?;
    let id = &device.account_id;
    let grant = match (req.apple_code, api::apple_of(&app, id).await?) {
        (Some(code), Some(apple)) => {
            let grant = apple.app_grant(&app.http, &code).await.map_err(|e| {
                tracing::warn!(error = %e, "Apple's code for deleting an account refused");
                // Not 401: that would tell the app that it is signed out.
                Fail::new(StatusCode::BAD_GATEWAY, e.to_string())
            })?;
            if !api::is_own_grant(&app, id, &grant).await? {
                return Err(Fail::new(
                    StatusCode::CONFLICT,
                    "this is not the Apple Account that signs in to Hopdir",
                ));
            }
            Some(grant)
        }
        _ => None,
    };
    let apple_left = api::delete_account(&app, id, grant).await?;
    Ok(Json(app::AccountDeleted { apple_left }))
}

/// `GET /v1/app/devices`: online devices only (README §2 rule 2).
pub async fn devices(State(app): State<App>, headers: HeaderMap) -> ApiResult<Json<app::Devices>> {
    let (d, _busy) = gateway_for(&app, &headers).await?;
    let s = match d.call(ipc::Request::Status, |_| {}).await {
        Ok(ipc::Response::Status(s)) => s,
        Ok(_) | Err(_) => {
            return Err(Fail::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the gateway did not answer",
            ));
        }
    };
    Ok(Json(app::Devices {
        account: s.account.map(|a| a.email).unwrap_or_default(),
        devices: s
            .devices
            .into_iter()
            .filter(|d| d.online)
            .map(|d| app::Device {
                name: d.name,
                path: d.path,
                rtt_ms: d.rtt_ms,
                writable: d.writable,
            })
            .collect(),
    }))
}

/// `?path=device/share/…`.
#[derive(Debug, Deserialize)]
pub struct PathQuery {
    path: String,
}

fn clean_path(p: &str) -> ApiResult<String> {
    let p = p.trim_matches('/');
    if p.is_empty() {
        return Err(Fail::new(StatusCode::BAD_REQUEST, "give a path"));
    }
    Ok(p.to_owned())
}

/// `GET /v1/app/list?path=…`.
pub async fn list(
    State(app): State<App>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> ApiResult<Json<app::Entries>> {
    let path = clean_path(&q.path)?;
    let (d, _busy) = gateway_for(&app, &headers).await?;
    match d.call(ipc::Request::List { remote: path }, |_| {}).await {
        Ok(ipc::Response::Entries { entries }) => Ok(Json(app::Entries { entries })),
        Ok(_) => Err(Fail::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "unexpected answer",
        )),
        Err(e) => Err(Fail::new(StatusCode::NOT_FOUND, e.message)),
    }
}

/// `GET|HEAD /v1/app/file?path=…`, with an optional `Range`.
pub async fn file(
    State(app): State<App>,
    Query(q): Query<PathQuery>,
    req: Request,
) -> ApiResult<Response> {
    let path = clean_path(&q.path)?;
    let (d, busy) = gateway_for(&app, req.headers()).await?;
    let range = req
        .headers()
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok());
    let r = d.stream(req.method(), &path, range).await;
    // The body carries `busy` until its last byte is sent.
    Ok(r.map(|b| {
        use futures_util::StreamExt as _;
        let s = axum::body::Body::new(b)
            .into_data_stream()
            .map(move |chunk| {
                let _keep = &busy;
                chunk
            });
        axum::body::Body::from_stream(s)
    })
    .into_response())
}

// ---- changing files (ADR 0075) ----------------------------------------------

fn refused(e: hopdir_core::ops::Refused) -> Fail {
    Fail::new(
        StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_GATEWAY),
        e.message,
    )
}

/// `POST /v1/app/mkdir`.
pub async fn mkdir(
    State(app): State<App>,
    headers: HeaderMap,
    Json(b): Json<app::PathBody>,
) -> ApiResult<StatusCode> {
    let (d, _busy) = gateway_for(&app, &headers).await?;
    d.app_mkdir(&clean_path(&b.path)?).await.map_err(refused)?;
    Ok(StatusCode::CREATED)
}

/// `POST /v1/app/rename`.
pub async fn rename(
    State(app): State<App>,
    headers: HeaderMap,
    Json(b): Json<app::RenameBody>,
) -> ApiResult<StatusCode> {
    let (d, _busy) = gateway_for(&app, &headers).await?;
    d.app_rename(&clean_path(&b.from)?, &clean_path(&b.to)?)
        .await
        .map_err(refused)?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/app/trash`.
pub async fn trash(
    State(app): State<App>,
    headers: HeaderMap,
    Json(b): Json<app::PathBody>,
) -> ApiResult<StatusCode> {
    let (d, _busy) = gateway_for(&app, &headers).await?;
    d.app_trash(&clean_path(&b.path)?).await.map_err(refused)?;
    Ok(StatusCode::NO_CONTENT)
}

/// `?path=…&id=…&offset=…`.
#[derive(Debug, Deserialize)]
pub struct PieceQuery {
    path: String,
    id: String,
    #[serde(default)]
    offset: u64,
}

/// `POST /v1/app/upload`.
pub async fn upload_start(
    State(app): State<App>,
    headers: HeaderMap,
    Json(b): Json<app::UploadStart>,
) -> ApiResult<Json<app::UploadStarted>> {
    let (d, _busy) = gateway_for(&app, &headers).await?;
    let id = d
        .app_upload(&clean_path(&b.path)?, b.replace)
        .await
        .map_err(refused)?;
    Ok(Json(app::UploadStarted { id }))
}

/// `PUT /v1/app/upload`: the piece goes on to the computer; nothing is
/// written on the server.
pub async fn upload_piece(
    State(app): State<App>,
    headers: HeaderMap,
    Query(q): Query<PieceQuery>,
    data: axum::body::Bytes,
) -> ApiResult<StatusCode> {
    let (d, _busy) = gateway_for(&app, &headers).await?;
    d.app_upload_piece(&clean_path(&q.path)?, &q.id, q.offset, data)
        .await
        .map_err(refused)?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/app/upload/finish`.
pub async fn upload_finish(
    State(app): State<App>,
    headers: HeaderMap,
    Json(mut b): Json<app::UploadFinish>,
) -> ApiResult<StatusCode> {
    b.path = clean_path(&b.path)?;
    let (d, _busy) = gateway_for(&app, &headers).await?;
    d.app_upload_finish(&b).await.map_err(refused)?;
    Ok(StatusCode::CREATED)
}

/// `DELETE /v1/app/upload`.
pub async fn upload_cancel(
    State(app): State<App>,
    headers: HeaderMap,
    Query(q): Query<PieceQuery>,
) -> ApiResult<StatusCode> {
    let (d, _busy) = gateway_for(&app, &headers).await?;
    d.app_upload_cancel(&clean_path(&q.path)?, &q.id)
        .await
        .map_err(refused)?;
    Ok(StatusCode::NO_CONTENT)
}

/// `?key=…`: the app's own public key (hex).
#[derive(Debug, Deserialize)]
pub struct RoutesQuery {
    key: Option<String>,
}

/// `GET /v1/app/routes[?key=…]` (ADR 0077, ADR 0095).
pub async fn routes(
    State(app): State<App>,
    headers: HeaderMap,
    Query(q): Query<RoutesQuery>,
) -> ApiResult<Json<app::Routes>> {
    let g = gateways(&app)?;
    let device = phone_from(&app, &headers).await?;
    let key = match q.key {
        None => None,
        Some(k) => Some(
            k.parse::<PublicKey>()
                .map_err(|_| Fail::new(StatusCode::BAD_REQUEST, "not a key"))?,
        ),
    };
    if let Some(key) = key {
        // Keys are public: another phone's or a device's own is not taken.
        if g.device_of_phone(&key).is_some_and(|id| id != device.id)
            || app.store.device_by_key(&key.to_string()).await?.is_some()
        {
            return Err(Fail::new(StatusCode::CONFLICT, "this key is in use"));
        }
        g.phones().insert(device.id.clone(), key);
    }
    let (d, _busy) = g.daemon(&device.id).await?;
    Ok(Json(d.app_routes(key).await))
}

// ---- videos adapted while they play (ADR 0070) -----------------------------

/// Most media sessions remembered for the whole server.
const MAX_MEDIA_SESSIONS: usize = 4096;

fn media_fail(e: hopdir_core::media_relay::MediaFail) -> Fail {
    Fail::new(
        StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_GATEWAY),
        e.message,
    )
}

impl Gateways {
    fn media(&self) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
        self.media
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The running gateway that opened media session `id`. Never starts
    /// one: the request carries no token.
    async fn media_daemon(&self, id: &str) -> Option<(Arc<Daemon>, Busy)> {
        let device = self.media().get(id).cloned()?;
        self.media_daemon_of(&device).await
    }

    async fn media_daemon_of(&self, device: &str) -> Option<(Arc<Daemon>, Busy)> {
        let running = self.running.lock().await;
        let r = running.get(device)?;
        Some((Arc::clone(&r.daemon), Busy::new(&r.activity)))
    }
}

/// `GET /v1/app/media/info?path=…`.
pub async fn media_info(
    State(app): State<App>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> ApiResult<Json<app::MediaInfo>> {
    let path = clean_path(&q.path)?;
    let (d, _busy) = gateway_for(&app, &headers).await?;
    d.media_info(&path).await.map(Json).map_err(media_fail)
}

/// `POST /v1/app/media/open`.
pub async fn media_open(
    State(app): State<App>,
    headers: HeaderMap,
    Json(req): Json<app::MediaOpen>,
) -> ApiResult<Json<app::MediaOpened>> {
    let g = gateways(&app)?;
    let device = api::paid_device_from(&app, &headers).await?;
    if !device.is_gateway() {
        return Err(Fail::new(
            StatusCode::FORBIDDEN,
            "this token does not belong to a phone",
        ));
    }
    let (d, _busy) = g.daemon(&device.id).await?;
    let opened = d.media_open(req).await.map_err(media_fail)?;
    {
        let mut media = g.media();
        if media.len() >= MAX_MEDIA_SESSIONS {
            // Forget the ones their gateways no longer keep.
            media.clear();
        }
        media.insert(opened.session.clone(), device.id.clone());
    }
    Ok(Json(opened))
}

/// `GET /v1/app/media/s/{id}/{name}`: no token; the session id is the key.
pub async fn media_fetch(
    State(app): State<App>,
    axum::extract::Path((id, name)): axum::extract::Path<(String, String)>,
) -> ApiResult<Response> {
    let g = gateways(&app)?;
    let Some((d, _busy)) = g.media_daemon(&id).await.filter(|(d, _)| d.media_has(&id)) else {
        return Err(Fail::new(StatusCode::NOT_FOUND, "no such video session"));
    };
    let (kind, data) = d.media_fetch(&id, &name).await.map_err(media_fail)?;
    Ok((
        [
            (header::CONTENT_TYPE, kind),
            (header::CACHE_CONTROL, "no-store"),
        ],
        data,
    )
        .into_response())
}

/// `DELETE /v1/app/media/s/{id}`.
pub async fn media_close(
    State(app): State<App>,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> ApiResult<StatusCode> {
    let g = gateways(&app)?;
    let device = api::paid_device_from(&app, &headers).await?;
    let owner = g.media().get(&id).cloned();
    if owner.as_deref() == Some(device.id.as_str()) {
        g.media().remove(&id);
        if let Some((d, _busy)) = g.media_daemon_of(&device.id).await {
            d.media_close(&id).await;
        }
    }
    Ok(StatusCode::NO_CONTENT)
}
