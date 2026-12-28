//! The daemon's side of confirming devices (ADR 0107). What to believe and
//! what to send is decided by [`hopdir_trust::Keeper`]; this keeps its record
//! on disk and talks to the server.

use std::{collections::VecDeque, io, sync::Arc};

use hopdir_ipc::Response;
use hopdir_proto::coord::{DeviceList, TrustAct, TrustKind, TrustPost, TrustState, TrustView};
use hopdir_trust::{Allows, Keeper, Kept, Member, Start};
use serde::{Deserialize, Serialize};

use super::{Daemon, lock};
use crate::{
    Home,
    account::Account,
    coord::{CoordError, Coordinator},
};

/// `trust.json`, with the account it belongs to.
#[derive(Serialize, Deserialize)]
struct Saved {
    server: String,
    email: String,
    kept: Kept,
}

fn save(home: &Home, a: &Account, kept: &Kept) -> io::Result<()> {
    home.ensure()?;
    let text = serde_json::to_vec(&Saved {
        server: a.server.clone(),
        email: a.email.clone(),
        kept: kept.clone(),
    })
    .map_err(io::Error::other)?;
    crate::devices::write_atomic(&home.trust_file(), &text)
}

/// What this device believed when it was last running. Without a record it is
/// from before there was one, and keeps the devices it knew.
fn load(home: &Home, a: &Account) -> Keeper {
    match std::fs::read(home.trust_file()) {
        Ok(text) => match serde_json::from_slice::<Saved>(&text) {
            Ok(s) if s.server == a.server && s.email == a.email => Keeper::from(s.kept),
            _ => {
                tracing::error!("trust.json is damaged: this device has to be approved again");
                Keeper::new(Start::SignedIn)
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            Keeper::new(match a.saved_devices(home) {
                Some(l) => Start::Knew(known(&l)),
                // From a version that did not write the list down either.
                None => Start::KnewNone,
            })
        }
        Err(e) => {
            tracing::error!(error = %e, "cannot read trust.json: this device has to be approved again");
            Keeper::new(Start::SignedIn)
        }
    }
}

fn known(l: &DeviceList) -> Vec<Member> {
    let member = |key: &String, kind| Member {
        key: key.clone(),
        kind,
    };
    l.devices
        .iter()
        .filter(|d| d.kind.is_device())
        .map(|d| member(&d.public_key, TrustKind::Computer))
        .chain(
            l.phones
                .iter()
                .map(|p| member(&p.public_key, TrustKind::Phone)),
        )
        .collect()
}

/// Most messages sent in a row; an honest exchange needs a few.
const MOST_POSTS: usize = 16;

impl Daemon {
    /// Reads the record of the account, or begins one for a new sign-in.
    pub(super) fn trust_begin(&self, a: &Account, signed_in: bool) {
        let keeper = if signed_in {
            Keeper::new(Start::SignedIn)
        } else {
            load(&self.home, a)
        };
        if let Err(e) = save(&self.home, a, &keeper.kept) {
            tracing::error!(error = %e, "cannot write trust.json");
        }
        *lock(&self.trust) = Some(keeper);
    }

    pub(super) fn trust_forget(&self) {
        *lock(&self.trust) = None;
        match std::fs::remove_file(self.home.trust_file()) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                tracing::warn!(error = %e, "cannot delete trust.json");
            }
            _ => {}
        }
    }

    /// The devices the server's list may name.
    pub(super) fn trust_allows(&self) -> Allows {
        lock(&self.trust)
            .as_ref()
            .map_or(Allows::Only(Vec::new()), Keeper::allows)
    }

    pub(super) fn trust_state(&self) -> Option<TrustState> {
        let me = self.key.public().to_string();
        lock(&self.trust).as_ref().map(|k| k.state(&me))
    }

    /// Takes what the server says; answers with what to send. The record is
    /// written before anything is sent.
    fn trust_see(&self, view: TrustView) -> Vec<TrustPost> {
        let account = lock(&self.cloud).account.clone();
        let mut slot = lock(&self.trust);
        let (Some(a), Some(k)) = (account, slot.as_mut()) else {
            return Vec::new();
        };
        let before = k.kept.clone();
        let out = k.see(&self.key.secret_key(), TrustKind::Computer, view);
        if k.kept != before
            && let Err(e) = save(&self.home, &a, &k.kept)
        {
            tracing::error!(error = %e, "cannot write trust.json");
        }
        out.posts
    }

    /// The same, from the event channel.
    pub(super) fn trust_heard(self: &Arc<Self>, view: TrustView) {
        let posts = self.trust_see(view);
        if posts.is_empty() {
            return;
        }
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let _turn = me.trust_turn.lock().await;
            if let Err(e) = me.trust_send(posts).await {
                tracing::info!(error = %e, "the list of devices was not updated");
            }
        });
    }

    /// Sends `posts` and whatever follows from the answers. Only with
    /// `trust_turn` held.
    async fn trust_send(&self, posts: Vec<TrustPost>) -> Result<(), String> {
        let Some(a) = lock(&self.cloud).account.clone() else {
            return Err("not signed in".into());
        };
        let c = Coordinator::new(&a.server);
        let mut queue = VecDeque::from(posts);
        let mut result = Ok(());
        for _ in 0..MOST_POSTS {
            let Some(p) = queue.pop_front() else { break };
            let view = match c.trust_post(&a.token, &p).await {
                Ok(v) => v,
                Err(CoordError::Changed(e)) => {
                    // What is still to do comes out of the new view.
                    result = Err(e);
                    queue.clear();
                    c.trust(&a.token).await.map_err(|e| e.to_string())?
                }
                Err(e) => return Err(e.to_string()),
            };
            // A list goes out entry by entry; the rest is worked out anew.
            let next = self.trust_see(view);
            if queue.is_empty() {
                queue = next.into();
            }
        }
        self.apply_last_list();
        result
    }

    /// What the user does.
    pub(super) async fn trust_act(&self, act: TrustAct) -> Result<Response, String> {
        let _turn = self.trust_turn.lock().await;
        // First what the server says now: the event channel may not have
        // brought it yet, or be closed because a trial has ended.
        let a = lock(&self.cloud).account.clone().ok_or("not signed in")?;
        let view = Coordinator::new(&a.server).trust(&a.token).await;
        let posts = self.trust_see(view.map_err(|e| e.to_string())?);
        if !posts.is_empty()
            && let Err(e) = self.trust_send(posts).await
        {
            tracing::info!(error = %e, "the list of devices was not updated");
        }
        let out = {
            let mut slot = lock(&self.trust);
            let k = slot.as_mut().ok_or("not signed in")?;
            let before = k.kept.clone();
            let out = k.act(&self.key.secret_key(), TrustKind::Computer, act)?;
            // Being approved may send nothing, so nothing later writes it.
            if k.kept != before
                && let Err(e) = save(&self.home, &a, &k.kept)
            {
                tracing::error!(error = %e, "cannot write trust.json");
            }
            out
        };
        self.trust_send(out.posts).await?;
        Ok(Response::Trust {
            recovery_code: out.recovery_code,
        })
    }
}
