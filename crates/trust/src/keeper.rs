//! One device's side: what it believes, and the steps to confirm a device.

use hopdir_proto::coord::{
    TrustAct, TrustAsk, TrustDevice, TrustEntry, TrustKind, TrustOffer, TrustPost, TrustStand,
    TrustState, TrustView, TrustWaiting,
};
use iroh_base::SecretKey;
use serde::{Deserialize, Serialize};

use crate::{
    chain::{self, Act, Chain, Member},
    code,
};

/// How this device came to this version of Hopdir.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Start {
    /// It has just signed in.
    SignedIn,
    /// It was in the account before there was a signed list, and knew these
    /// devices.
    Knew(Vec<Member>),
    /// The same, but it has no record of the others: it takes the first list
    /// it gets. Only for phones, which kept none.
    KnewNone,
}

/// What a device believes, to be kept on it. Only [`Self::chain`] once it is
/// confirmed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kept {
    stand: Stand,
    /// The signed list it last believed.
    #[serde(default)]
    chain: Vec<TrustEntry>,
    /// The first entry of a list this device started, until it sees it.
    #[serde(default)]
    made: Option<TrustEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Stand {
    /// Signed in, not confirmed.
    New,
    /// From before the signed list; `None`: see [`Start::KnewNone`].
    Knew(Option<Vec<Member>>),
    /// Confirmed: believes `chain` and what continues it.
    In,
}

/// This device being confirmed. In memory only: after a restart the user
/// compares a new code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Join {
    nonce: String,
    /// The one offer this nonce was shown to. Never another: whoever knows
    /// the nonce could choose an offer that gives the code they want.
    offer: Option<TrustOffer>,
    same: bool,
}

/// This device confirming another.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Confirm {
    device: String,
    member: Member,
    /// The commitment that was there before this device chose its nonce.
    commit: String,
    offer: TrustOffer,
    code: Option<String>,
    same: bool,
}

impl Confirm {
    fn post(&self) -> TrustPost {
        TrustPost::Offer {
            device: self.device.clone(),
            commit: self.commit.clone(),
            nonce: self.offer.nonce.clone(),
            head: self.offer.head.clone(),
        }
    }
}

fn is_ask(p: &TrustPost) -> bool {
    matches!(p, TrustPost::Ask { .. })
}

/// See the crate's documentation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keeper {
    /// To be saved whenever it changes.
    pub kept: Kept,
    #[serde(default)]
    now: Now,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Now {
    #[serde(default)]
    view: Option<TrustView>,
    #[serde(default)]
    join: Option<Join>,
    #[serde(default)]
    confirm: Option<Confirm>,
    /// The list's head when the recovery code was used.
    #[serde(default)]
    recovering: Option<String>,
    #[serde(default)]
    unsure: bool,
    #[serde(default)]
    problem: Option<String>,
}

/// What to do after a step.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Out {
    /// To send to the server, in order. Stop at the first that fails; after
    /// `409` fetch the view and step again.
    pub posts: Vec<TrustPost>,
    /// The new recovery code, to show once the posts have succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_code: Option<String>,
}

const STARTED_AGAIN: &str =
    "The new device started again. Press Approve again, then compare the new code.";
const OTHER_OFFER: &str =
    "Another device began to approve this one. Ask for a new code and compare it there.";

impl Keeper {
    /// The first time.
    pub fn new(start: Start) -> Self {
        let stand = match start {
            Start::SignedIn => Stand::New,
            Start::Knew(l) => Stand::Knew(Some(l)),
            Start::KnewNone => Stand::Knew(None),
        };
        Self::from(Kept {
            stand,
            chain: Vec::new(),
            made: None,
        })
    }

    fn is_new(&self) -> bool {
        self.kept.stand == Stand::New
    }

    fn believed(&self) -> Chain {
        // Checked before it was kept; a damaged file believes nobody.
        Chain::check(&self.kept.chain).unwrap_or_default()
    }

    /// The devices this one may let in and connect to. The server's list
    /// decides which of them are signed in; it cannot add any.
    pub fn allows(&self) -> Allows {
        match &self.kept.stand {
            Stand::New => Allows::Only(Vec::new()),
            Stand::Knew(None) => Allows::Any,
            Stand::Knew(Some(l)) => Allows::Only(l.clone()),
            Stand::In => Allows::Only(
                self.believed()
                    .members()
                    .map(|(key, kind)| Member {
                        key: key.to_owned(),
                        kind,
                    })
                    .collect(),
            ),
        }
    }

    /// Takes what the server says now.
    pub fn see(&mut self, with: &SecretKey, kind: TrustKind, view: TrustView) -> Out {
        let me = with.public().to_string();
        let mut out = Out::default();
        let theirs = Chain::check(&view.chain);
        self.now.unsure = false;
        match &theirs {
            Ok(c) => self.follow(with, kind, &me, c, &view, &mut out),
            Err(_) => self.now.unsure = !self.is_new(),
        }
        self.join_on(&me, kind, theirs.as_ref().ok(), &view, &mut out);
        self.confirm_on(with, theirs.as_ref().ok(), &view, &mut out);
        self.now.view = Some(view);
        out
    }

    fn believe(&mut self, view: &TrustView) {
        self.kept = Kept {
            stand: Stand::In,
            chain: view.chain.clone(),
            made: None,
        };
        self.now.unsure = false;
        self.now.recovering = None;
    }

    /// Starts a list with `devices` and this one.
    fn start(&mut self, with: &SecretKey, me: Member, mut devices: Vec<Member>, out: &mut Out) {
        // The same one if asked again: the first may have arrived.
        let entry = self.kept.made.clone().unwrap_or_else(|| {
            devices.retain(|d| d.key != me.key);
            devices.insert(0, me);
            let id = code::random();
            chain::sign(with, "", Act::Start { id, devices }, None)
        });
        self.kept.made = Some(entry.clone());
        out.posts.push(TrustPost::Append { entry });
    }

    /// Compares the server's list with what this device believes.
    fn follow(
        &mut self,
        with: &SecretKey,
        kind: TrustKind,
        me: &str,
        theirs: &Chain,
        view: &TrustView,
        out: &mut Out,
    ) {
        let myself = Member {
            key: me.to_owned(),
            kind,
        };
        // A list this device has just started itself.
        if let (Some(made), Some(first)) = (&self.kept.made, theirs.start()) {
            if chain::hash(made) == first {
                return self.believe(view);
            }
            // Another device was first.
            self.kept.made = None;
        }
        let others = || {
            view.devices.iter().filter(|d| d.public_key != me).map(|d| {
                let member = Member {
                    key: d.public_key.clone(),
                    kind: d.kind,
                };
                (member, d.ask.is_some())
            })
        };
        if self.kept.stand == Stand::Knew(None) {
            if theirs.kind(me) == Some(kind) {
                return self.believe(view);
            }
            // The server's word counts this once and never again.
            let now = others().filter(|(_, asks)| !asks).map(|(d, _)| d);
            self.kept.stand = Stand::Knew(Some(now.collect()));
        }
        match self.kept.stand.clone() {
            // The account's first device. If the server says so falsely, this
            // device is alone in a list of its own, where nobody else gets in.
            Stand::New
                if theirs.is_empty() && (self.kept.made.is_some() || others().next().is_none()) =>
            {
                self.start(with, myself, Vec::new(), out);
            }
            Stand::New => {}
            Stand::Knew(knew) if theirs.is_empty() => {
                let devices = others()
                    .map(|(d, _)| d)
                    .filter(|d| knew.as_ref().is_some_and(|l| l.contains(d)))
                    .collect();
                self.start(with, myself, devices, out);
            }
            Stand::Knew(knew) => {
                let known =
                    |d: &Member| d.key == me || knew.as_ref().is_some_and(|l| l.contains(d));
                if theirs.kind(me) == Some(kind) && theirs.started_with().iter().all(known) {
                    self.believe(view);
                } else {
                    self.now.unsure = true;
                }
            }
            Stand::In => self.go_on(with, kind, me, theirs, view, out),
        }
    }

    /// The same for a confirmed device: only what continues its list counts.
    fn go_on(
        &mut self,
        with: &SecretKey,
        kind: TrustKind,
        me: &str,
        theirs: &Chain,
        view: &TrustView,
        out: &mut Out,
    ) {
        let ours = &self.kept.chain;
        if view.chain.starts_with(ours) {
            if theirs.kind(me) != Some(kind) {
                self.now.unsure = true;
                return;
            }
            self.kept.chain.clone_from(&view.chain);
            // Whoever is signed out is taken off the list as well, so that
            // the server cannot bring them back. The phones leave it to the
            // computers, which are there all the time.
            let gone = theirs
                .members()
                .find(|(k, _)| *k != me && view.devices.iter().all(|d| d.public_key != **k));
            if kind == TrustKind::Computer
                && let Some((key, _)) = gone
            {
                let act = Act::Remove {
                    key: key.to_owned(),
                };
                let entry = chain::sign(with, theirs.head(), act, None);
                out.posts.push(TrustPost::Append { entry });
            }
        } else if let Some(rest) = ours.strip_prefix(view.chain.as_slice()) {
            // The server went back to an older copy of its data.
            out.posts
                .extend(rest.iter().map(|e| TrustPost::Append { entry: e.clone() }));
        } else {
            self.now.unsure = true;
        }
    }

    fn ask(&mut self, me: &str, kind: TrustKind, out: &mut Out) {
        let nonce = code::random();
        out.posts.push(TrustPost::Ask {
            commit: code::commit(me, kind, &nonce),
        });
        self.now.join = Some(Join {
            nonce,
            offer: None,
            same: false,
        });
        self.now.problem = None;
    }

    /// This device being confirmed.
    fn join_on(
        &mut self,
        me: &str,
        kind: TrustKind,
        theirs: Option<&Chain>,
        view: &TrustView,
        out: &mut Out,
    ) {
        if self.now.join.is_none() {
            // Asked for once, by itself; again only when the user says so. A
            // server that could make this device start over would get as many
            // codes as it likes until one fits.
            if self.is_new() && self.kept.made.is_none() && self.now.problem.is_none() {
                self.ask(me, kind, out);
            }
        }
        if let (Some(from), Some(c)) = (&self.now.recovering, theirs)
            && c.has(from)
            && c.kind(me) == Some(kind)
        {
            self.now.join = None;
            self.believe(view);
            out.posts.push(TrustPost::Settle);
            return;
        }
        let mine = view
            .devices
            .iter()
            .find(|d| d.public_key == me)
            .and_then(|d| d.ask.as_ref());
        let Some(join) = &mut self.now.join else {
            if mine.is_some() && self.kept.stand == Stand::In && !self.now.unsure {
                out.posts.push(TrustPost::Settle);
            }
            return;
        };
        let commit = code::commit(me, kind, &join.nonce);
        let asked = mine.filter(|a| a.commit == commit);
        // What the server does not have may not have arrived. The nonce is
        // still nobody else's, so the same ask is as good as a new one.
        if asked.is_none() && join.offer.is_none() && !out.posts.iter().any(is_ask) {
            out.posts.push(TrustPost::Ask {
                commit: commit.clone(),
            });
        }
        let offered = asked.and_then(|a| a.offer.as_ref());
        match (&join.offer, offered) {
            (None, Some(o)) if o.by != me => {
                join.offer = Some(o.clone());
                out.posts.push(TrustPost::Reveal {
                    nonce: join.nonce.clone(),
                });
            }
            (Some(had), Some(o)) if had != o => {
                self.now.problem = Some(OTHER_OFFER.into());
            }
            (Some(_), Some(_)) if asked.is_some_and(|a| a.nonce.is_none()) => {
                out.posts.push(TrustPost::Reveal {
                    nonce: join.nonce.clone(),
                });
            }
            _ => {}
        }
        let (Some(o), Some(c)) = (&join.offer, theirs) else {
            return;
        };
        // The user compared the code, so `head` is the list of the device in
        // their hands; everything after it is signed.
        if join.same && c.has(&o.head) && c.kind(&o.by).is_some() && c.kind(me) == Some(kind) {
            self.now.join = None;
            self.now.problem = None;
            self.believe(view);
            out.posts.push(TrustPost::Settle);
        }
    }

    /// This device confirming another.
    fn confirm_on(
        &mut self,
        with: &SecretKey,
        theirs: Option<&Chain>,
        view: &TrustView,
        out: &mut Out,
    ) {
        let Some(c) = &mut self.now.confirm else {
            return;
        };
        let device = view.devices.iter().find(|d| d.id == c.device);
        if c.same {
            let on_it = theirs.is_some_and(|t| t.kind(&c.member.key).is_some());
            if device.is_none() || on_it || self.now.unsure {
                self.now.confirm = None;
            } else if let Some(t) = theirs {
                let act = Act::Add(c.member.clone());
                let entry = chain::sign(with, t.head(), act, None);
                // One change at a time: what else there was follows after it.
                out.posts.retain(|p| !matches!(p, TrustPost::Append { .. }));
                out.posts.push(TrustPost::Append { entry });
            }
            return;
        }
        let ask = device
            .filter(|d| d.public_key == c.member.key && d.kind == c.member.kind)
            .and_then(|d| d.ask.as_ref())
            .filter(|a| a.commit == c.commit);
        let Some(TrustAsk { offer, nonce, .. }) = ask else {
            self.now.problem = device.map(|_| STARTED_AGAIN.into());
            self.now.confirm = None;
            return;
        };
        if offer.as_ref().is_some_and(|o| *o != c.offer) {
            self.now.problem = Some(STARTED_AGAIN.into());
            self.now.confirm = None;
        } else if offer.is_none() {
            out.posts.push(c.post());
        } else if let (Some(n), None) = (nonce, &c.code) {
            if code::commit(&c.member.key, c.member.kind, n) == c.commit {
                c.code = Some(code::short(&c.member.key, c.member.kind, n, &c.offer));
            } else {
                self.now.problem = Some(STARTED_AGAIN.into());
                self.now.confirm = None;
            }
        }
    }

    /// Does what the user asks.
    pub fn act(&mut self, with: &SecretKey, kind: TrustKind, act: TrustAct) -> Result<Out, String> {
        let me = with.public().to_string();
        let mut out = Out::default();
        let view = self
            .now
            .view
            .clone()
            .ok_or("Hopdir's server has not answered yet. Try again in a moment.")?;
        let confirmed = self.kept.stand == Stand::In && !self.now.unsure;
        let not_confirmed = "This device is not approved itself yet.";
        match act {
            TrustAct::Approve { device } => {
                if !confirmed {
                    return Err(not_confirmed.into());
                }
                let gone = "That device no longer asks to be approved.";
                let d = view.devices.iter().find(|d| d.id == device).ok_or(gone)?;
                let ask = d.ask.as_ref().ok_or(gone)?;
                if ask.nonce.is_some() {
                    return Err("On the new device, ask for a new code first.".into());
                }
                let offer = TrustOffer {
                    by: me,
                    nonce: code::random(),
                    head: self.believed().head().to_owned(),
                };
                self.now.problem = None;
                let c = self.now.confirm.insert(Confirm {
                    device,
                    member: Member {
                        key: d.public_key.clone(),
                        kind: d.kind,
                    },
                    commit: ask.commit.clone(),
                    offer,
                    code: None,
                    same: false,
                });
                out.posts.push(c.post());
            }
            TrustAct::Answer {
                device,
                same: false,
            } => {
                self.now.confirm = None;
                out.posts.push(TrustPost::Refuse { device });
            }
            TrustAct::Answer { device, same: true } => {
                if !confirmed {
                    return Err(not_confirmed.into());
                }
                let c = self
                    .now
                    .confirm
                    .as_mut()
                    .filter(|c| c.device == device && c.code.is_some())
                    .ok_or("There is no code to compare yet.")?;
                c.same = true;
                return Ok(self.see(with, kind, view));
            }
            TrustAct::Joined { same } => {
                let j = self
                    .now
                    .join
                    .as_mut()
                    .filter(|j| j.offer.is_some())
                    .ok_or("There is no code to compare yet.")?;
                if same {
                    j.same = true;
                    return Ok(self.see(with, kind, view));
                }
                self.now.join = None;
                self.now.problem = Some(
                    "The codes were different, so this device was not added. Ask for a new code to try again."
                        .into(),
                );
            }
            TrustAct::AskAgain => {
                if confirmed {
                    return Err("This device is approved already.".into());
                }
                self.ask(&me, kind, &mut out);
            }
            TrustAct::NewRecovery => {
                if !confirmed {
                    return Err(not_confirmed.into());
                }
                let words = code::new_recovery();
                let key = code::recovery_key(&words).ok_or("cannot make a code")?;
                let act = Act::Recovery {
                    key: key.public().to_string(),
                };
                let entry = chain::sign(with, self.believed().head(), act, Some(&key));
                out.posts.push(TrustPost::Append { entry });
                out.recovery_code = Some(words);
            }
            TrustAct::UseRecovery { code } => {
                if confirmed {
                    return Err("This device is approved already.".into());
                }
                let key = code::recovery_key(&code)
                    .ok_or("This is not a whole recovery code. Check it for typing mistakes.")?;
                let list = Chain::check(&view.chain).map_err(|e| e.to_string())?;
                if list.recovery() != Some(key.public().to_string().as_str()) {
                    return Err("This is not this account's latest recovery code.".into());
                }
                self.now.recovering = Some(list.head().to_owned());
                if list.kind(&me) == Some(kind) {
                    return Ok(self.see(with, kind, view));
                }
                let act = Act::Add(Member { key: me, kind });
                let entry = chain::sign(&key, list.head(), act, None);
                out.posts.push(TrustPost::Append { entry });
            }
            TrustAct::Reset => {
                if !self.is_new() {
                    return Err("Only a new device can start the account over.".into());
                }
                self.now.join = None;
                self.now.problem = None;
                out.posts.push(TrustPost::Reset);
            }
        }
        Ok(out)
    }

    /// What to show the user.
    pub fn state(&self, me: &str) -> TrustState {
        let stand = match self.kept.stand {
            Stand::New => TrustStand::New,
            _ if self.now.unsure => TrustStand::Unsure,
            _ => TrustStand::In,
        };
        let kind = |d: &&TrustDevice| d.public_key == me;
        let view = self.now.view.as_ref();
        let list = view.and_then(|v| Chain::check(&v.chain).ok());
        let my_kind = view
            .and_then(|v| v.devices.iter().find(kind))
            .map(|d| d.kind);
        let join = self.now.join.as_ref();
        let waiting = |d: &TrustDevice| {
            let ask = d.ask.as_ref()?;
            let mine = self.now.confirm.as_ref().filter(|c| c.device == d.id);
            // Approved here or elsewhere; only its own user has to answer.
            let on_it = list
                .as_ref()
                .is_some_and(|l| l.kind(&d.public_key).is_some());
            if d.public_key == me || (on_it && ask.nonce.is_some() && mine.is_none()) {
                return None;
            }
            Some(TrustWaiting {
                id: d.id.clone(),
                name: d.name.clone(),
                os: d.os.clone(),
                begun: mine.is_some(),
                code: mine.filter(|c| !c.same).and_then(|c| c.code.clone()),
            })
        };
        TrustState {
            code: join.and_then(|j| Some(code::short(me, my_kind?, &j.nonce, j.offer.as_ref()?))),
            asked: join.is_some(),
            same: join.is_some_and(|j| j.same),
            recovery: list.as_ref().is_some_and(|l| l.recovery().is_some()),
            others_old: stand == TrustStand::New
                && list.as_ref().is_some_and(Chain::is_empty)
                && view.is_some_and(|v| v.devices.iter().any(|d| d.public_key != me)),
            waiting: match (stand, view) {
                (TrustStand::In, Some(v)) => v.devices.iter().filter_map(waiting).collect(),
                _ => Vec::new(),
            },
            problem: self.now.problem.clone(),
            stand,
        }
    }
}

impl From<Kept> for Keeper {
    fn from(mut kept: Kept) -> Self {
        // What is damaged is not believed, and must not be taken for an empty
        // list that anything continues.
        if kept.stand == Stand::In && Chain::check(&kept.chain).is_ok_and(|c| !c.is_empty()) {
            kept.made = None;
        } else if kept.stand == Stand::In {
            kept.stand = Stand::New;
            kept.chain.clear();
        }
        Self {
            kept,
            now: Now::default(),
        }
    }
}

/// See [`Keeper::allows`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Allows {
    /// A phone from before the signed list that has not seen one yet.
    Any,
    /// These.
    Only(Vec<Member>),
}

impl Allows {
    /// Whether `key` may be used as a `kind`.
    pub fn has(&self, key: &str, kind: TrustKind) -> bool {
        match self {
            Self::Any => true,
            Self::Only(l) => l.iter().any(|m| m.key == key && m.kind == kind),
        }
    }
}
