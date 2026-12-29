//! The phone and TV apps' part of the API (ADR 0106): signing in, the
//! account, and where its computers are.
//!
//! An app makes its own key and keeps it. The server lists the public half
//! as a phone of the account, the computers let that key in, and the app
//! connects to them itself, directly or through the relay. No key that opens
//! files is ever on this server, and it has no call for files or their names.

use std::path::Path;

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use hopdir_ipc::app;
use hopdir_proto::coord::PHONE_KEY_PROOF_PREFIX;
use iroh_base::PublicKey;

use crate::{
    App,
    api::{self, ApiResult, Fail, LOGIN_TTL_S, POLL_INTERVAL_S},
    billing, secret,
    store::{Device, LoginRequest},
};

/// Start of the text a phone signs to sign in; computers get none.
const CHALLENGE: &str = "phone-";

/// Whether a phone or TV app started this sign-in.
pub(crate) fn is_phone_login(l: &LoginRequest) -> bool {
    l.challenge.starts_with(CHALLENGE)
}

fn phones_on(app: &App) -> ApiResult<()> {
    if app.config.phones.enabled {
        return Ok(());
    }
    Err(Fail::new(
        StatusCode::NOT_FOUND,
        "this server does not take phones",
    ))
}

fn not_a_phone() -> Fail {
    Fail::new(
        StatusCode::FORBIDDEN,
        "this token does not belong to a phone",
    )
}

fn too_old() -> Fail {
    Fail::new(
        StatusCode::GONE,
        "Update the Hopdir app: this version sent files through the server, which no longer happens.",
    )
}

/// Every call that apps before ADR 0106 made for files.
pub async fn gone() -> Fail {
    too_old()
}

/// `POST /v1/app/login/start`.
pub async fn login_start(
    State(app): State<App>,
    Json(req): Json<app::LoginStart>,
) -> ApiResult<Json<app::LoginStarted>> {
    phones_on(&app)?;
    let key: PublicKey = req
        .public_key
        .ok_or_else(too_old)?
        .parse()
        .map_err(|_| Fail::new(StatusCode::BAD_REQUEST, "invalid public key"))?;
    let poll_token = secret::token("hdp_");
    let challenge = secret::token(CHALLENGE);
    let code = api::create_login(&app, &poll_token, &key, &req.name, &req.os, &challenge).await?;
    let uri = app.config.activate_url();
    let nonce = apple_nonce(&poll_token);
    Ok(Json(app::LoginStarted {
        nonce,
        challenge,
        confirms: true,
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
    phones_on(&app)?;
    let apple = app.oidc.iter().find(|p| p.id == "apple").ok_or_else(|| {
        Fail::new(
            StatusCode::NOT_FOUND,
            "this server does not offer Sign in with Apple",
        )
    })?;
    let hash = secret::hash(&req.poll_token);
    let expired = || Fail::new(StatusCode::GONE, "this sign-in expired; start again");
    let l = app
        .store
        .login_by_poll(&hash)
        .await?
        .filter(|l| is_phone_login(l) && l.status == "pending" && l.expires_at > crate::now())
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
    phones_on(&app)?;
    let Some(l) = app
        .store
        .login_by_poll(&secret::hash(&req.poll_token))
        .await?
        .filter(is_phone_login)
    else {
        return Ok(Json(app::LoginPollResult::Expired));
    };
    if !api::verify_proof(&l.device_public_key, &l.challenge, &req.signature) {
        return Err(Fail::new(
            StatusCode::FORBIDDEN,
            "the phone's key proof is invalid",
        ));
    }
    Ok(Json(match l.status.as_str() {
        "pending" if l.expires_at > crate::now() => app::LoginPollResult::Pending,
        "denied" => app::LoginPollResult::Denied,
        "approved" => match api::approve(&app, &l, "phone", req.confirms).await? {
            Some(a) => app::LoginPollResult::Approved {
                token: a.token,
                device_name: a.device.name,
                account: a.account,
            },
            None => app::LoginPollResult::Expired,
        },
        _ => app::LoginPollResult::Expired,
    }))
}

/// The calling phone, also when its account's trial or subscription has
/// ended: deleting the account must stay possible.
pub(crate) async fn any_phone_from(app: &App, headers: &HeaderMap) -> ApiResult<Device> {
    phones_on(app)?;
    let device = api::device_from(app, headers).await?;
    if device.is_computer() {
        return Err(not_a_phone());
    }
    Ok(device)
}

/// `POST /v1/app/key`: gives a phone that signed in before ADR 0106 its own
/// key, so that nobody has to sign in again. Also when the app lost its key.
pub async fn set_key(
    State(app): State<App>,
    headers: HeaderMap,
    Json(req): Json<app::PhoneKey>,
) -> ApiResult<StatusCode> {
    let device = any_phone_from(&app, &headers).await?;
    let token = api::bearer(&headers)?;
    if !api::verify(
        &req.public_key,
        PHONE_KEY_PROOF_PREFIX,
        token,
        &req.signature,
    ) {
        return Err(Fail::new(
            StatusCode::FORBIDDEN,
            "the phone's key proof is invalid",
        ));
    }
    match app.store.device_by_key(&req.public_key).await? {
        Some(d) if d.id != device.id => {
            return Err(Fail::new(StatusCode::CONFLICT, "this key is in use"));
        }
        Some(d) if d.kind == "phone" => return Ok(StatusCode::NO_CONTENT),
        _ => {}
    }
    app.store.set_phone_key(&device.id, &req.public_key).await?;
    tracing::info!(device = %device.id, "phone has its own key");
    app.presence.broadcast(&device.account_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/app/computers`: the account's online computers (README §2 rule
/// 2) that are not paused, and where to reach them.
pub async fn computers(
    State(app): State<App>,
    headers: HeaderMap,
) -> ApiResult<Json<app::Computers>> {
    phones_on(&app)?;
    let device = api::paid_device_from(&app, &headers).await?;
    if device.is_computer() {
        return Err(not_a_phone());
    }
    let list = api::list_for(&app, &device).await?;
    let relay = list.relay;
    Ok(Json(app::Computers {
        account: list.account,
        computers: list
            .devices
            .into_iter()
            // A paused one gives no way to it.
            .filter(|d| d.online && (d.relay_url.is_some() || !d.addrs.is_empty()))
            .map(|d| app::Computer {
                name: d.name,
                node: d.public_key,
                relay: d.relay_url.or_else(|| relay.clone()),
                addresses: d.addrs,
                os: Some(d.os),
                icon: d.icon,
            })
            .collect(),
    }))
}

/// `GET /v1/app/account` (ADR 0096).
pub async fn account(
    State(app): State<App>,
    headers: HeaderMap,
) -> ApiResult<Json<app::AccountInfo>> {
    let device = any_phone_from(&app, &headers).await?;
    let account = app.store.account(&device.account_id).await?;
    let access = billing::access(
        &app.store,
        &app.config.billing,
        &device.account_id,
        crate::now(),
    )
    .await?;
    Ok(Json(app::AccountInfo {
        plan: Some(access.words(crate::now())),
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

/// Deletes what servers before ADR 0106 kept in `[gateway] dir`: a key and a
/// token for each phone, which could open files on the computers. The
/// computers no longer accept them; they go all the same.
pub(crate) fn forget_old_keys(dir: &Path) {
    let folders = |dir: &Path| {
        std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect::<Vec<_>>()
    };
    let mut old = folders(dir);
    old.extend(folders(&dir.join("pending")));
    // Only folders that hold such a key: the setting may point anywhere.
    old.retain(|p| p.join(OLD_KEY).is_file());
    for p in &old {
        if let Err(e) = std::fs::remove_dir_all(p) {
            tracing::error!(folder = %p.display(), error = %e, "cannot delete a phone's old key");
        }
    }
    if !old.is_empty() {
        tracing::info!(count = old.len(), "deleted the phones' old keys");
    }
}

/// The key's file in such a folder (`Home::key_file`).
const OLD_KEY: &str = "device.key";
