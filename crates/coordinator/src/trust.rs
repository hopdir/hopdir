//! The account's signed list of devices (ADR 0107). The server keeps it and
//! carries messages between a new device and the one that confirms it. It
//! checks what it gets only so that nobody can spoil the list for the others:
//! the devices check everything themselves and do not rely on this.

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use hopdir_proto::coord::{TrustOffer, TrustPost, TrustView};
use hopdir_trust::Chain;

use crate::{
    App,
    api::{self, ApiResult, Fail},
    store::Device,
};

fn changed() -> Fail {
    Fail::new(
        StatusCode::CONFLICT,
        "something changed meanwhile; try again",
    )
}

/// The random parts and hashes are 32 bytes in hex.
fn hex32(s: &str) -> ApiResult<()> {
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(());
    }
    Err(Fail::new(StatusCode::BAD_REQUEST, "not 32 bytes in hex"))
}

/// The caller: any device of the account, also a waiting one, and also when
/// the trial or the subscription has ended.
async fn caller(app: &App, headers: &HeaderMap) -> ApiResult<Device> {
    let d = api::device_from(app, headers).await?;
    if d.kind == "gateway" {
        return Err(Fail::new(StatusCode::FORBIDDEN, "update the Hopdir app"));
    }
    Ok(d)
}

/// `GET /v1/trust`.
pub async fn view(State(app): State<App>, headers: HeaderMap) -> ApiResult<Json<TrustView>> {
    let d = caller(&app, &headers).await?;
    Ok(Json(app.store.trust_view(&d.account_id).await?))
}

/// `POST /v1/trust`.
pub async fn post(
    State(app): State<App>,
    headers: HeaderMap,
    Json(req): Json<TrustPost>,
) -> ApiResult<Json<TrustView>> {
    let me = caller(&app, &headers).await?;
    let store = &app.store;
    // A waiting device may speak for itself only.
    let confirmed = || {
        if me.waiting {
            return Err(Fail::new(
                StatusCode::FORBIDDEN,
                "this device is not approved yet",
            ));
        }
        Ok(())
    };
    match req {
        TrustPost::Append { entry } => {
            let entries = store.trust_chain(&me.account_id).await?;
            let mut list = Chain::check(&entries).map_err(|e| {
                tracing::error!(account = %me.account_id, error = %e, "a stored list is damaged");
                Fail::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
            })?;
            // The recovery key's entry comes from the waiting device itself.
            let by_recovery = list.recovery() == Some(entry.signer.as_str());
            if !by_recovery {
                confirmed()?;
            }
            list.push(&entry).map_err(|_| changed())?;
            if !store
                .add_trust_entry(&me.account_id, entries.len(), &entry)
                .await?
            {
                return Err(changed());
            }
            for d in store.devices(&me.account_id).await? {
                if d.waiting && list.kind(&d.public_key).is_some() {
                    store
                        .settle_trust(&me.account_id, &d.public_key, false)
                        .await?;
                }
            }
        }
        TrustPost::Ask { commit } => {
            hex32(&commit)?;
            store.ask_trust(&me.id, &commit).await?;
        }
        TrustPost::Offer {
            device,
            commit,
            nonce,
            head,
        } => {
            confirmed()?;
            hex32(&nonce)?;
            hex32(&head)?;
            let offer = TrustOffer {
                by: me.public_key.clone(),
                nonce,
                head,
            };
            if !store
                .offer_trust(&me.account_id, &device, &commit, &offer)
                .await?
            {
                return Err(changed());
            }
        }
        TrustPost::Reveal { nonce } => {
            hex32(&nonce)?;
            if !store.reveal_trust(&me.id, &nonce).await? {
                return Err(changed());
            }
        }
        TrustPost::Settle => {
            let list = store.trust_chain(&me.account_id).await?;
            let on_it = Chain::check(&list).is_ok_and(|c| c.kind(&me.public_key).is_some());
            if !on_it {
                return Err(changed());
            }
            store
                .settle_trust(&me.account_id, &me.public_key, true)
                .await?;
        }
        TrustPost::Refuse { device } => {
            confirmed()?;
            // Only one that waits: a confirmed one is removed on the page.
            let waits = store
                .device(&device)
                .await?
                .is_some_and(|d| d.waiting && d.account_id == me.account_id);
            if waits {
                api::revoke(&app, &me.account_id, &device).await?;
            } else {
                store.ask_none(&me.account_id, &device).await?;
            }
        }
        TrustPost::Reset => {
            if !me.waiting {
                return Err(Fail::new(
                    StatusCode::FORBIDDEN,
                    "only a new device can start the account over",
                ));
            }
            for d in store.devices(&me.account_id).await? {
                if d.id != me.id {
                    store.revoke_device(&d.id, crate::now()).await?;
                    app.presence.cut(&me.account_id, &d.id);
                }
            }
            store.begin_trust(&me, false).await?;
            tracing::info!(account = %me.account_id, "account started over");
        }
    }
    app.presence.broadcast(&me.account_id).await?;
    Ok(Json(store.trust_view(&me.account_id).await?))
}
