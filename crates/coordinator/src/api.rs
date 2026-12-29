//! The device API (ADR 0025): discovery, the sign-in flow, the device list,
//! revocation and the event WebSocket with presence.

use std::time::{Duration, Instant};

use axum::{
    Json,
    extract::{
        Path, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use hopdir_proto::coord::{
    self, ApiError, COMPUTER_ICONS, ClientEvent, DeviceList, LOGIN_PROOF_PREFIX, LoginPoll,
    LoginPollResult, LoginStart, LoginStarted, OFFLINE_AFTER_S, PING_INTERVAL_S, ServerEvent,
    SetIcon, SetName, WellKnown,
};
use iroh_base::{PublicKey, Signature};
use tokio::sync::mpsc;

use crate::{
    App, auth, billing, now,
    presence::Reach,
    secret,
    store::{Device, StoreError},
};

/// How long a sign-in code lives.
pub const LOGIN_TTL_S: i64 = 600;
/// How often an open event channel checks that its account may still use
/// this server (ADR 0083).
const PLAN_CHECK_EVERY: Duration = Duration::from_secs(600);
/// Seconds between polls the device is asked to keep.
pub const POLL_INTERVAL_S: u64 = 2;

/// An API failure, answered as JSON.
#[derive(Debug)]
pub struct Fail(StatusCode, String);

impl Fail {
    pub(crate) fn new(status: StatusCode, msg: impl Into<String>) -> Self {
        Self(status, msg.into())
    }
}

impl From<StoreError> for Fail {
    fn from(e: StoreError) -> Self {
        tracing::error!(error = %e, "storage failure");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "storage failure".into())
    }
}

impl IntoResponse for Fail {
    fn into_response(self) -> Response {
        (self.0, Json(ApiError { error: self.1 })).into_response()
    }
}

pub(crate) type ApiResult<T> = Result<T, Fail>;

/// `GET /.well-known/hopdir`.
pub async fn well_known(State(app): State<App>) -> Json<WellKnown> {
    Json(WellKnown {
        server: "hopdir-server".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        api_min: coord::API_VERSION,
        api_max: coord::API_VERSION,
        relay: app.config.relay.url.clone(),
        sign_in: app.sign_in_methods(),
    })
}

/// `POST /v1/stats`: an installation counting itself (ADR 0085). Stores the
/// random id, the system, the version and the day; never the address.
pub async fn stats(
    State(app): State<App>,
    headers: HeaderMap,
    Json(p): Json<coord::StatsPing>,
) -> ApiResult<StatusCode> {
    if !app.config.stats.collect {
        return Err(Fail::new(
            StatusCode::NOT_FOUND,
            "this server does not count installations",
        ));
    }
    let id = p.install.trim().to_ascii_lowercase();
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Fail::new(
            StatusCode::BAD_REQUEST,
            "invalid installation id",
        ));
    }
    let arch = match p.arch.as_str() {
        "x86_64" | "aarch64" => p.arch.as_str(),
        _ => "other",
    };
    let version = p.version.trim();
    let version = if !version.is_empty()
        && version.len() <= 32
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
    {
        version
    } else {
        "other"
    };
    let os = match clean_os(&p.os).as_str() {
        "windows" | "macos" | "linux" | "ios" | "tvos" | "android" => clean_os(&p.os),
        _ => "other".to_owned(),
    };
    // One address may bring only a few new ids an hour, so a script that
    // makes up ids gets nowhere; the address is kept in memory for that
    // hour only, never stored. Behind the proxy it is `X-Real-IP`.
    if !app.store.install_known(&id).await? {
        let from = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("direct");
        if !app.new_installs.allow(from) {
            return Err(Fail::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too many new installations",
            ));
        }
    }
    app.store
        .record_install(&id, &os, arch, version, now())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// New installation ids an address may bring in an hour.
pub const NEW_INSTALLS_PER_HOUR: u32 = 5;
/// Addresses remembered at once; past this, unknown ones are refused until
/// the hour turns, so the table cannot grow without bound.
const NEW_INSTALL_ADDRESSES: usize = 100_000;

/// New installation ids per address in the current hour, in memory only.
#[derive(Debug, Default)]
pub struct NewInstalls(std::sync::Mutex<std::collections::HashMap<String, (u32, Instant)>>);

impl NewInstalls {
    /// Counts one new id from `from`; false past the limit.
    pub(crate) fn allow(&self, from: &str) -> bool {
        let mut m = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        m.retain(|_, (_, t)| t.elapsed() < Duration::from_secs(3600));
        if !m.contains_key(from) && m.len() >= NEW_INSTALL_ADDRESSES {
            return false;
        }
        let e = m.entry(from.to_owned()).or_insert((0, Instant::now()));
        if e.0 >= NEW_INSTALLS_PER_HOUR {
            return false;
        }
        e.0 += 1;
        true
    }
}

/// Makes a device name safe for paths and `devices.toml`.
pub fn clean_name(name: &str) -> String {
    let s: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\' | ':') {
                '-'
            } else {
                c
            }
        })
        .take(64)
        .collect();
    let s = s.trim().to_owned();
    if s.is_empty() { "device".into() } else { s }
}

pub(crate) fn clean_os(os: &str) -> String {
    match os {
        "linux" | "macos" | "windows" | "ios" | "android" | "tvos" => os.into(),
        _ => "other".into(),
    }
}

/// `POST /v1/login/start`.
pub async fn login_start(
    State(app): State<App>,
    Json(req): Json<LoginStart>,
) -> ApiResult<Json<LoginStarted>> {
    let key: PublicKey = req
        .public_key
        .parse()
        .map_err(|_| Fail::new(StatusCode::BAD_REQUEST, "invalid public key"))?;
    let poll_token = secret::token("hdp_");
    let challenge = secret::token("");
    let code = create_login(&app, &poll_token, &key, &req.name, &req.os, &challenge).await?;
    let uri = app.config.activate_url();
    Ok(Json(LoginStarted {
        verification_uri_complete: format!("{uri}?code={code}"),
        verification_uri: uri,
        user_code: code,
        poll_token,
        challenge,
        interval_s: POLL_INTERVAL_S,
        expires_in_s: LOGIN_TTL_S as u64,
        confirms: true,
    }))
}

/// Stores a pending sign-in for `key`; returns the code to approve.
pub(crate) async fn create_login(
    app: &App,
    poll_token: &str,
    key: &PublicKey,
    name: &str,
    os: &str,
    challenge: &str,
) -> ApiResult<String> {
    let expires = now() + LOGIN_TTL_S;
    let mut tries = 0;
    loop {
        let code = secret::user_code();
        match app
            .store
            .create_login(
                &code,
                &secret::hash(poll_token),
                &key.to_string(),
                &clean_name(name),
                &clean_os(os),
                challenge,
                expires,
            )
            .await
        {
            Ok(()) => return Ok(code),
            Err(e) if tries < 3 => {
                tracing::debug!(error = %e, "code collision, retrying");
                tries += 1;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// An approved sign-in, completed.
pub(crate) struct Approved {
    pub device: Device,
    pub token: String,
    pub account: String,
}

/// Completes an approved sign-in: registers the device as `kind` and gives
/// it a token. `None` if the sign-in was already used. `confirms`: it can be
/// confirmed from another device (ADR 0107), and waits for that if there are
/// others.
pub(crate) async fn approve(
    app: &App,
    l: &crate::store::LoginRequest,
    kind: &str,
    confirms: bool,
) -> ApiResult<Option<Approved>> {
    let Some(account_id) = l.account_id.clone() else {
        return Ok(None);
    };
    let others = app
        .store
        .devices(&account_id)
        .await?
        .iter()
        .any(|d| d.public_key != l.device_public_key);
    if others && !confirms && !app.store.trust_chain(&account_id).await?.is_empty() {
        return Err(Fail::new(
            StatusCode::GONE,
            "Update Hopdir on this device: new devices are now approved from one you already have.",
        ));
    }
    if !app.store.finish_login(&l.code).await? {
        return Ok(None);
    }
    let device = app
        .store
        .register_device(
            &account_id,
            &l.name,
            &l.os,
            &l.device_public_key,
            kind,
            now(),
        )
        .await?;
    if confirms {
        app.store.begin_trust(&device, others).await?;
        if others {
            crate::push::waiting(app, &device);
        }
    }
    let token = secret::token("hdt_");
    app.store
        .add_device_token(&device.id, &secret::hash(&token))
        .await?;
    let account = app
        .store
        .account(&account_id)
        .await?
        .map(|a| a.email)
        .unwrap_or_default();
    tracing::info!(device = %device.id, name = %device.name, kind, "device signed in");
    app.presence.broadcast(&account_id).await?;
    Ok(Some(Approved {
        device,
        token,
        account,
    }))
}

/// Whether the device with `public_key` signed `challenge` to sign in.
pub(crate) fn verify_proof(public_key: &str, challenge: &str, signature: &str) -> bool {
    verify(public_key, LOGIN_PROOF_PREFIX, challenge, signature)
}

/// Whether `signature` (hex) is `public_key`'s over `prefix || text`.
pub(crate) fn verify(public_key: &str, prefix: &[u8], text: &str, signature: &str) -> bool {
    let Ok(key) = public_key.parse::<PublicKey>() else {
        return false;
    };
    let Ok(bytes) = hex::decode(signature) else {
        return false;
    };
    let Ok(bytes) = <[u8; 64]>::try_from(bytes.as_slice()) else {
        return false;
    };
    let mut msg = prefix.to_vec();
    msg.extend_from_slice(text.as_bytes());
    key.verify(&msg, &Signature::from_bytes(&bytes)).is_ok()
}

/// `POST /v1/login/poll`.
pub async fn login_poll(
    State(app): State<App>,
    Json(req): Json<LoginPoll>,
) -> ApiResult<Json<LoginPollResult>> {
    let Some(l) = app
        .store
        .login_by_poll(&secret::hash(&req.poll_token))
        .await?
    else {
        return Ok(Json(LoginPollResult::Expired));
    };
    if !verify_proof(&l.device_public_key, &l.challenge, &req.signature) {
        return Err(Fail::new(
            StatusCode::FORBIDDEN,
            "the device key proof is invalid",
        ));
    }
    let t = now();
    let r = match l.status.as_str() {
        "pending" if l.expires_at > t => LoginPollResult::Pending,
        "denied" => LoginPollResult::Denied,
        "approved" => match approve(&app, &l, "device", req.confirms).await? {
            Some(a) => LoginPollResult::Approved {
                device_token: a.token,
                device_id: a.device.id,
                device_name: a.device.name,
                account: a.account,
            },
            None => LoginPollResult::Expired,
        },
        _ => LoginPollResult::Expired,
    };
    Ok(Json(r))
}

/// The bearer token of a request.
pub(crate) fn bearer(headers: &HeaderMap) -> ApiResult<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or_else(|| Fail::new(StatusCode::UNAUTHORIZED, "missing device token"))
}

/// The device a bearer token belongs to.
pub async fn device_from(app: &App, headers: &HeaderMap) -> ApiResult<Device> {
    let token = bearer(headers)?;
    app.store
        .device_for_token(&secret::hash(token), now())
        .await?
        .ok_or_else(|| {
            Fail::new(
                StatusCode::UNAUTHORIZED,
                "this device is signed out or revoked",
            )
        })
}

/// The device a bearer token belongs to, if its account may use this
/// server now (ADR 0083): `402 Payment Required` after the trial or the
/// subscription has ended.
pub async fn paid_device_from(app: &App, headers: &HeaderMap) -> ApiResult<Device> {
    let d = device_from(app, headers).await?;
    billing::access(&app.store, &app.config.billing, &d.account_id, now())
        .await?
        .check()?;
    Ok(d)
}

pub(crate) async fn list_for(app: &App, d: &Device) -> ApiResult<DeviceList> {
    let email = app
        .store
        .account(&d.account_id)
        .await?
        .map(|a| a.email)
        .unwrap_or_default();
    Ok(app
        .presence
        .device_list(&d.account_id, &email, &d.id)
        .await?)
}

/// `GET /v1/devices`.
pub async fn devices(State(app): State<App>, headers: HeaderMap) -> ApiResult<Json<DeviceList>> {
    let d = paid_device_from(&app, &headers).await?;
    Ok(Json(list_for(&app, &d).await?))
}

/// Revokes a device of `account_id` and cuts it off.
pub async fn revoke(app: &App, account_id: &str, device_id: &str) -> ApiResult<()> {
    let target = app
        .store
        .device(device_id)
        .await?
        .filter(|d| d.account_id == account_id && d.revoked_at.is_none())
        .ok_or_else(|| Fail::new(StatusCode::NOT_FOUND, "no such device"))?;
    app.store.revoke_device(&target.id, now()).await?;
    tracing::info!(device = %target.id, name = %target.name, "device revoked");
    app.presence.revoke(account_id, &target.id).await?;
    Ok(())
}

/// `POST /v1/devices/{id}/revoke`: by any device of the same account.
pub async fn revoke_device(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let d = device_from(&app, &headers).await?;
    revoke(&app, &d.account_id, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/devices/icon`: the calling computer's icon (ADR 0112).
pub async fn set_icon(
    State(app): State<App>,
    headers: HeaderMap,
    Json(req): Json<SetIcon>,
) -> ApiResult<StatusCode> {
    let d = device_from(&app, &headers).await?;
    if !d.is_computer() {
        return Err(Fail::new(
            StatusCode::BAD_REQUEST,
            "only a computer has an icon",
        ));
    }
    if req
        .icon
        .as_deref()
        .is_some_and(|i| !COMPUTER_ICONS.contains(&i))
    {
        return Err(Fail::new(StatusCode::BAD_REQUEST, "no such icon"));
    }
    app.store.set_icon(&d.id, req.icon.as_deref()).await?;
    app.presence.broadcast(&d.account_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/devices/name`: the calling computer's name (ADR 0114).
pub async fn set_name(
    State(app): State<App>,
    headers: HeaderMap,
    Json(req): Json<SetName>,
) -> ApiResult<StatusCode> {
    let d = device_from(&app, &headers).await?;
    if !d.is_computer() {
        return Err(Fail::new(
            StatusCode::BAD_REQUEST,
            "only a computer can be renamed",
        ));
    }
    if !app.store.rename_device(&d, &clean_name(&req.name)).await? {
        return Err(Fail::new(
            StatusCode::CONFLICT,
            "another device of the account has this name",
        ));
    }
    app.presence.broadcast(&d.account_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/logout`: the calling device signs itself out (revokes itself).
pub async fn logout(State(app): State<App>, headers: HeaderMap) -> ApiResult<StatusCode> {
    let d = device_from(&app, &headers).await?;
    revoke(&app, &d.account_id, &d.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Sign in with Apple, if this server offers it and the account uses it.
pub(crate) async fn apple_of<'a>(
    app: &'a App,
    account_id: &str,
) -> Result<Option<&'a auth::Oidc>, StoreError> {
    let Some(apple) = app.oidc.iter().find(|p| p.id == "apple") else {
        return Ok(None);
    };
    let linked = !app.store.identities(account_id, "apple").await?.is_empty();
    Ok(linked.then_some(apple))
}

/// Whether `grant` is for an Apple Account that signs in to this account.
pub(crate) async fn is_own_grant(
    app: &App,
    account_id: &str,
    grant: &auth::Grant,
) -> Result<bool, StoreError> {
    let own = app.store.identities(account_id, "apple").await?;
    Ok(own.contains(&grant.subject))
}

/// Deletes an account with all it has on this server, cuts its devices off,
/// and then ends Hopdir's access to the Apple Account with `grant`
/// (ADR 0096). Returns whether Apple still lists Hopdir. Apple being out of
/// reach does not keep the account.
pub(crate) async fn delete_account(
    app: &App,
    account_id: &str,
    grant: Option<auth::Grant>,
) -> ApiResult<bool> {
    let apple = apple_of(app, account_id).await?;
    if !app.store.delete_account(account_id).await? {
        return Err(Fail::new(StatusCode::NOT_FOUND, "no such account"));
    }
    tracing::info!(account = account_id, "account deleted");
    app.presence.revoke_account(account_id);
    let Some(apple) = apple else {
        return Ok(false);
    };
    let Some(grant) = grant else {
        return Ok(true);
    };
    let mut r = apple.revoke(&app.http, &grant).await;
    if r.is_err() {
        r = apple.revoke(&app.http, &grant).await;
    }
    if let Err(e) = &r {
        tracing::warn!(error = %e, "Apple did not revoke a deleted account's access");
    }
    Ok(r.is_err())
}

/// `GET /v1/events`: the event WebSocket.
pub async fn events(
    State(app): State<App>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    let device = paid_device_from(&app, &headers).await?;
    Ok(ws.on_upgrade(move |socket| async move {
        if let Err(e) = run_events(app, device, socket).await {
            tracing::debug!(error = %e, "event channel ended");
        }
    }))
}

fn reach_of(e: ClientEvent) -> Reach {
    match e {
        ClientEvent::Presence { addrs, relay_url } => Reach {
            addrs: addrs.into_iter().take(16).collect(),
            relay_url,
        },
    }
}

async fn run_events(app: App, device: Device, mut socket: WebSocket) -> Result<(), String> {
    let ping = Duration::from_secs(PING_INTERVAL_S);
    let offline_after = Duration::from_secs(OFFLINE_AFTER_S);
    // The device says where it is first.
    let first = tokio::time::timeout(offline_after, socket.recv())
        .await
        .map_err(|_| "no presence message")?
        .ok_or("closed")?
        .map_err(|e| e.to_string())?;
    let reach = match first {
        Message::Text(t) => serde_json::from_str(&t).map(reach_of).unwrap_or_default(),
        _ => Reach::default(),
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    let online = app
        .presence
        .connect(&device, reach, tx)
        .await
        .map_err(|e| e.to_string())?;
    app.store
        .touch_device(&device.id, now())
        .await
        .map_err(|e| e.to_string())?;
    let mut last_heard = Instant::now();
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    let mut last_ping = Instant::now();
    // A trial or subscription can end while the channel is open.
    let mut last_plan_check = Instant::now();
    let result = loop {
        tokio::select! {
            ev = rx.recv() => {
                let Some(ev) = ev else { break Ok(()) };
                let revoked = ev == ServerEvent::Revoked;
                let text = serde_json::to_string(&ev).map_err(|e| e.to_string())?;
                if socket.send(Message::Text(text.into())).await.is_err() {
                    break Ok(());
                }
                if revoked {
                    let _ = socket.send(Message::Close(None)).await;
                    break Ok(());
                }
            }
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Text(t))) => {
                        last_heard = Instant::now();
                        if let Ok(e) = serde_json::from_str::<ClientEvent>(&t) {
                            app.presence.update(&online, reach_of(e)).await.map_err(|e| e.to_string())?;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break Ok(()),
                    Some(Ok(_)) => last_heard = Instant::now(),
                }
            }
            _ = ticker.tick() => {
                if last_heard.elapsed() > offline_after {
                    break Err("no answer from the device".to_owned());
                }
                if last_plan_check.elapsed() >= PLAN_CHECK_EVERY {
                    last_plan_check = Instant::now();
                    let access = billing::access(&app.store, &app.config.billing, &device.account_id, now())
                        .await
                        .map_err(|e| e.to_string())?;
                    if !access.allowed() {
                        let _ = socket.send(Message::Close(None)).await;
                        break Ok(());
                    }
                }
                if last_ping.elapsed() >= ping {
                    last_ping = Instant::now();
                    if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break Ok(());
                    }
                }
            }
        }
    };
    let id = online.device_id().to_owned();
    online.disconnect().await;
    let _ = app.store.touch_device(&id, now()).await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_cleaned() {
        assert_eq!(clean_name(" My/Mac:Book \n"), "My-Mac-Book");
        assert_eq!(clean_name("  "), "device");
        assert_eq!(clean_name(&"x".repeat(100)).len(), 64);
        assert_eq!(clean_os("plan9"), "other");
        assert_eq!(clean_os("tvos"), "tvos");
    }

    #[test]
    fn proofs_are_checked() {
        let k = iroh_base::SecretKey::from_bytes(&[7; 32]);
        let mut msg = LOGIN_PROOF_PREFIX.to_vec();
        msg.extend_from_slice(b"abc");
        let sig = hex::encode(k.sign(&msg).to_bytes());
        let pk = k.public().to_string();
        assert!(verify_proof(&pk, "abc", &sig));
        assert!(!verify_proof(&pk, "abd", &sig));
        assert!(!verify_proof(&pk, "abc", "00"));
        assert!(!verify_proof("nope", "abc", &sig));
    }
}
