//! Devices of one account around a server that only passes things on, and what
//! happens when that server lies (ADR 0107).
#![allow(clippy::unwrap_used)]

use hopdir_proto::coord::{
    TrustAct, TrustAsk, TrustDevice, TrustKind, TrustOffer, TrustPost, TrustStand, TrustView,
};
use hopdir_trust::{
    Allows, Chain, Keeper, Kept, Member, Start,
    chain::{self, Act},
    code,
};
use iroh_base::SecretKey;

struct Dev {
    key: SecretKey,
    kind: TrustKind,
    k: Keeper,
}

impl Dev {
    fn new(kind: TrustKind, start: Start) -> Self {
        Self {
            key: SecretKey::generate(),
            kind,
            k: Keeper::new(start),
        }
    }
    fn id(&self) -> String {
        self.key.public().to_string()
    }
    fn member(&self) -> Member {
        Member {
            key: self.id(),
            kind: self.kind,
        }
    }
    fn lets_in(&self, d: &Dev) -> bool {
        self.k.allows().has(&d.id(), d.kind)
    }
    fn stand(&self) -> TrustStand {
        self.k.state(&self.id()).stand
    }
    fn code(&self) -> Option<String> {
        self.k.state(&self.id()).code
    }
    /// The code this device shows for `d`.
    fn code_for(&self, d: &Dev) -> Option<String> {
        let s = self.k.state(&self.id());
        s.waiting.into_iter().find(|w| w.id == d.id())?.code
    }
}

/// The honest server; a device's id is its key here.
#[derive(Default, Clone)]
struct Server(TrustView);

impl Server {
    fn sign_in(&mut self, d: &Dev) {
        self.0.devices.push(TrustDevice {
            id: d.id(),
            name: "x".into(),
            os: "linux".into(),
            public_key: d.id(),
            kind: d.kind,
            ask: None,
        });
    }
    fn ask(&mut self, id: &str) -> &mut Option<TrustAsk> {
        let d = self.0.devices.iter_mut().find(|d| d.id == id);
        &mut d.unwrap().ask
    }
    fn post(&mut self, from: &Dev, p: TrustPost) -> bool {
        match p {
            TrustPost::Append { entry } => {
                let mut c = Chain::check(&self.0.chain).unwrap();
                if c.push(&entry).is_err() {
                    return false;
                }
                self.0.chain.push(entry);
            }
            TrustPost::Ask { commit } => {
                *self.ask(&from.id()) = Some(TrustAsk {
                    commit,
                    offer: None,
                    nonce: None,
                });
            }
            TrustPost::Offer {
                device,
                nonce,
                head,
                ..
            } => {
                self.ask(&device).as_mut().unwrap().offer = Some(TrustOffer {
                    by: from.id(),
                    nonce,
                    head,
                });
            }
            TrustPost::Reveal { nonce } => {
                self.ask(&from.id()).as_mut().unwrap().nonce = Some(nonce);
            }
            TrustPost::Settle => *self.ask(&from.id()) = None,
            TrustPost::Refuse { device } => self.0.devices.retain(|d| d.id != device),
            TrustPost::Reset => {
                self.0.devices.retain(|d| d.id == from.id());
                self.0.chain.clear();
                *self.ask(&from.id()) = None;
            }
        }
        true
    }
    /// Everyone looks and sends until nothing changes.
    fn settle(&mut self, devs: &mut [&mut Dev]) {
        for _ in 0..12 {
            for d in devs.iter_mut() {
                let out = d.k.see(&d.key, d.kind, self.0.clone());
                for p in out.posts {
                    if !self.post(d, p) {
                        break;
                    }
                }
            }
        }
    }
    fn act(&mut self, d: &mut Dev, a: TrustAct) -> Option<String> {
        let out = d.k.act(&d.key, d.kind, a).unwrap();
        for p in out.posts {
            assert!(self.post(d, p));
        }
        out.recovery_code
    }
}

use TrustKind::{Computer, Phone};

/// An account with one confirmed computer.
fn first() -> (Server, Dev) {
    let mut s = Server::default();
    let mut a = Dev::new(Computer, Start::SignedIn);
    s.sign_in(&a);
    s.settle(&mut [&mut a]);
    assert_eq!(a.stand(), TrustStand::In);
    (s, a)
}

fn confirm(s: &mut Server, a: &mut Dev, n: &mut Dev) {
    s.settle(&mut [a, n]);
    s.act(a, TrustAct::Approve { device: n.id() });
    s.settle(&mut [a, n]);
    assert!(a.code_for(n).is_some());
    assert_eq!(a.code_for(n), n.code());
    s.act(
        a,
        TrustAct::Answer {
            device: n.id(),
            same: true,
        },
    );
    s.settle(&mut [a, n]);
    // Not before its own user has looked.
    assert_eq!(n.stand(), TrustStand::New);
    s.act(n, TrustAct::Joined { same: true });
    s.settle(&mut [a, n]);
}

#[test]
fn a_new_device_is_confirmed_from_an_old_one() {
    let (mut s, mut a) = first();
    let mut n = Dev::new(Phone, Start::SignedIn);
    s.sign_in(&n);
    s.settle(&mut [&mut a, &mut n]);
    assert!(!a.lets_in(&n) && !n.lets_in(&a));
    assert_eq!(a.k.state(&a.id()).waiting.len(), 1);
    confirm(&mut s, &mut a, &mut n);
    assert!(a.lets_in(&n) && n.lets_in(&a));
    assert_eq!(n.stand(), TrustStand::In);
    assert!(a.k.state(&a.id()).waiting.is_empty());
    // As a phone, not as a computer.
    assert!(!a.k.allows().has(&n.id(), Computer));
    // It confirms the next one.
    let mut m = Dev::new(Computer, Start::SignedIn);
    s.sign_in(&m);
    confirm(&mut s, &mut n, &mut m);
    s.settle(&mut [&mut a, &mut n, &mut m]);
    assert!(a.lets_in(&m) && m.lets_in(&a) && m.lets_in(&n));
    // What is kept is enough after a restart.
    let kept: Kept = serde_json::from_str(&serde_json::to_string(&m.k.kept).unwrap()).unwrap();
    m.k = Keeper::from(kept);
    assert!(m.lets_in(&a));
}

#[test]
fn different_codes_add_nobody() {
    let (mut s, mut a) = first();
    let mut n = Dev::new(Computer, Start::SignedIn);
    s.sign_in(&n);
    s.settle(&mut [&mut a, &mut n]);
    s.act(&mut a, TrustAct::Approve { device: n.id() });
    s.settle(&mut [&mut a, &mut n]);
    s.act(&mut n, TrustAct::Joined { same: false });
    s.act(
        &mut a,
        TrustAct::Answer {
            device: n.id(),
            same: false,
        },
    );
    s.settle(&mut [&mut a]);
    assert!(!a.lets_in(&n) && !n.lets_in(&a));
}

#[test]
fn a_server_cannot_add_a_device() {
    let (s, mut a) = first();
    let evil = Dev::new(Computer, Start::SignedIn);
    // Just listed.
    let mut lie = s.clone();
    lie.sign_in(&evil);
    a.k.see(&a.key, Computer, lie.0.clone());
    assert!(!a.lets_in(&evil));
    // Signed by itself.
    let c = Chain::check(&s.0.chain).unwrap();
    let e = chain::sign(&evil.key, c.head(), Act::Add(evil.member()), None);
    assert!(Chain::check(&[s.0.chain[0].clone(), e.clone()]).is_err());
    lie.0.chain.push(e);
    a.k.see(&a.key, Computer, lie.0.clone());
    assert!(!a.lets_in(&evil));
    // Another list, which has both.
    lie.0.chain = vec![chain::sign(
        &evil.key,
        "",
        Act::Start {
            id: "1".into(),
            devices: vec![evil.member(), a.member()],
        },
        None,
    )];
    a.k.see(&a.key, Computer, lie.0.clone());
    assert!(!a.lets_in(&evil));
    assert_eq!(a.stand(), TrustStand::Unsure);
    // No list.
    lie.0.chain.clear();
    a.k.see(&a.key, Computer, lie.0);
    assert!(!a.lets_in(&evil));
    // The true list, and all is well.
    a.k.see(&a.key, Computer, s.0);
    assert_eq!(a.stand(), TrustStand::In);
}

/// The server stands between the two with keys and lists of its own.
#[test]
fn a_server_in_the_middle_gives_different_codes() {
    let (mut s, mut a) = first();
    let mut n = Dev::new(Computer, Start::SignedIn);
    // To the new device it is another account, with its own old device.
    let mut fake = Server::default();
    let mut fa = Dev::new(Computer, Start::SignedIn);
    fake.sign_in(&fa);
    fake.settle(&mut [&mut fa]);
    fake.sign_in(&n);
    // To the old device it is the new one, with its own key.
    let mut fnew = Dev::new(Computer, Start::SignedIn);
    s.sign_in(&fnew);
    s.settle(&mut [&mut a, &mut fnew]);
    fake.settle(&mut [&mut fa, &mut n]);
    s.act(&mut a, TrustAct::Approve { device: fnew.id() });
    fake.act(&mut fa, TrustAct::Approve { device: n.id() });
    s.settle(&mut [&mut a, &mut fnew]);
    fake.settle(&mut [&mut fa, &mut n]);
    // One time in a million they agree.
    assert_ne!(a.code_for(&fnew).unwrap(), n.code().unwrap());
    // The new device shows its random part to one offer only.
    let before = n.code();
    let mut view = fake.0.clone();
    let ask = view.devices.iter_mut().find(|d| d.id == n.id()).unwrap();
    ask.ask.as_mut().unwrap().offer.as_mut().unwrap().nonce = "00".into();
    assert!(n.k.see(&n.key, Computer, view).posts.is_empty());
    assert_eq!(n.code(), before);
    // Whatever it says of being added, the user has not agreed.
    fake.act(
        &mut fa,
        TrustAct::Answer {
            device: n.id(),
            same: true,
        },
    );
    fake.settle(&mut [&mut fa, &mut n]);
    assert!(!n.lets_in(&fa));
}

#[test]
fn a_random_part_that_does_not_fit_its_commitment_shows_no_code() {
    let (mut s, mut a) = first();
    let mut n = Dev::new(Computer, Start::SignedIn);
    s.sign_in(&n);
    s.settle(&mut [&mut a, &mut n]);
    s.act(&mut a, TrustAct::Approve { device: n.id() });
    s.ask(&n.id()).as_mut().unwrap().nonce = Some("00".into());
    s.settle(&mut [&mut a]);
    assert_eq!(a.code_for(&n), None);
    assert!(a.k.state(&a.id()).problem.is_some());
}

#[test]
fn the_recovery_code_adds_a_device_when_all_are_lost() {
    let (mut s, mut a) = first();
    let old = s.act(&mut a, TrustAct::NewRecovery).unwrap();
    s.settle(&mut [&mut a]);
    let words = s.act(&mut a, TrustAct::NewRecovery).unwrap();
    s.settle(&mut [&mut a]);
    assert!(a.k.state(&a.id()).recovery);

    let mut n = Dev::new(Phone, Start::SignedIn);
    s.sign_in(&n);
    s.settle(&mut [&mut n]);
    let use_code = |n: &mut Dev, code: &str| {
        let act = TrustAct::UseRecovery { code: code.into() };
        n.k.act(&n.key, n.kind, act).map(|o| o.posts)
    };
    assert!(use_code(&mut n, "ABCD").is_err());
    assert!(use_code(&mut n, &old).is_err());
    let typed = words.to_lowercase().replace('-', " ").replace('0', "o");
    for p in use_code(&mut n, &typed).unwrap() {
        assert!(s.post(&n, p));
    }
    s.settle(&mut [&mut a, &mut n]);
    assert_eq!(n.stand(), TrustStand::In);
    assert!(n.lets_in(&a) && a.lets_in(&n));

    // A list the server made up names the right key, but that key never
    // signed it.
    let evil = Dev::new(Computer, Start::SignedIn);
    let public = code::recovery_key(&words).unwrap().public().to_string();
    let start = Act::Start {
        id: "1".into(),
        devices: vec![evil.member()],
    };
    let first = chain::sign(&evil.key, "", start, None);
    let act = Act::Recovery { key: public };
    let second = chain::sign(&evil.key, &chain::hash(&first), act, Some(&evil.key));
    assert!(Chain::check(&[first, second]).is_err());
}

#[test]
fn starting_over_leaves_the_others_out() {
    let (mut s, a) = first();
    let mut n = Dev::new(Computer, Start::SignedIn);
    s.sign_in(&n);
    s.settle(&mut [&mut n]);
    s.act(&mut n, TrustAct::Reset);
    s.settle(&mut [&mut n]);
    assert_eq!(n.stand(), TrustStand::In);
    assert!(!n.lets_in(&a));
}

#[test]
fn devices_from_before_the_list_stay_without_codes() {
    let mut s = Server::default();
    let old = Dev::new(Computer, Start::KnewNone); // Never updated.
    let phone_key = Dev::new(Phone, Start::KnewNone);
    let mut a = Dev::new(Computer, Start::KnewNone);
    let mut b = Dev::new(Computer, Start::KnewNone);
    let all = vec![a.member(), b.member(), old.member(), phone_key.member()];
    a.k = Keeper::new(Start::Knew(all.clone()));
    b.k = Keeper::new(Start::Knew(all));
    let mut p = phone_key;
    for d in [&a, &b, &old, &p] {
        s.sign_in(d);
    }
    // Added by the server before anyone started the list.
    let evil = Dev::new(Computer, Start::SignedIn);
    s.sign_in(&evil);
    s.settle(&mut [&mut a, &mut b, &mut p]);
    for d in [&a, &b, &p] {
        assert_eq!(d.stand(), TrustStand::In);
        assert!(d.lets_in(&old) && !d.lets_in(&evil));
    }
    assert!(a.lets_in(&p) && p.lets_in(&b));

    // One that missed much keeps to what it knew, and can be confirmed.
    let mut late = Dev::new(Computer, Start::Knew(vec![a.member()]));
    s.sign_in(&late);
    s.settle(&mut [&mut a, &mut b, &mut late]);
    assert_eq!(late.stand(), TrustStand::Unsure);
    assert!(late.lets_in(&a) && !late.lets_in(&b));
    s.act(&mut late, TrustAct::AskAgain);
    s.settle(&mut [&mut a, &mut b, &mut late]);
    s.act(&mut a, TrustAct::Approve { device: late.id() });
    s.settle(&mut [&mut a, &mut b, &mut late]);
    let same = true;
    let device = late.id();
    s.act(&mut a, TrustAct::Answer { device, same });
    s.act(&mut late, TrustAct::Joined { same });
    s.settle(&mut [&mut a, &mut b, &mut late]);
    assert_eq!(late.stand(), TrustStand::In);
    assert!(late.lets_in(&b) && b.lets_in(&late));
}

#[test]
fn a_phone_takes_the_servers_word_only_once() {
    let mut p = Dev::new(Phone, Start::KnewNone);
    let pc = Dev::new(Computer, Start::SignedIn);
    let evil = Dev::new(Computer, Start::SignedIn);
    assert!(p.lets_in(&pc));
    let mut s = Server::default();
    s.sign_in(&p);
    s.sign_in(&pc);
    // Its new list never arrives, or so the server says.
    p.k.see(&p.key, Phone, s.0.clone());
    s.sign_in(&evil);
    p.k.see(&p.key, Phone, s.0);
    assert!(p.lets_in(&pc) && !p.lets_in(&evil));
}

#[test]
fn a_removed_device_does_not_come_back() {
    let (mut s, mut a) = first();
    let mut n = Dev::new(Computer, Start::SignedIn);
    s.sign_in(&n);
    confirm(&mut s, &mut a, &mut n);
    let before = s.clone();
    s.0.devices.retain(|d| d.id != n.id());
    s.settle(&mut [&mut a]);
    assert!(!a.lets_in(&n));
    // The server brings it back, and an older list with it.
    a.k.see(&a.key, Computer, before.0);
    assert!(!a.lets_in(&n));
}

#[test]
fn a_server_back_from_an_older_copy_gets_the_rest() {
    let (mut s, mut a) = first();
    let backup = s.0.chain.clone();
    s.act(&mut a, TrustAct::NewRecovery);
    s.settle(&mut [&mut a]);
    let whole = s.0.chain.clone();
    s.0.chain = backup;
    s.settle(&mut [&mut a]);
    assert_eq!(s.0.chain, whole);
}

#[test]
fn a_damaged_record_believes_nobody() {
    let (s, a) = first();
    let mut json = serde_json::to_value(&a.k.kept).unwrap();
    json["chain"][0]["signature"] = "00".into();
    let mut k = Keeper::from(serde_json::from_value::<Kept>(json).unwrap());
    k.see(&a.key, Computer, s.0);
    assert_eq!(k.allows(), Allows::Only(Vec::new()));
}

#[test]
fn recovery_codes_catch_mistakes() {
    let c = code::new_recovery();
    assert_eq!(c.len(), 34, "{c}");
    assert!(code::recovery_key(&c).is_some());
    // One wrong character passes the check one time in 1024.
    let missed = (0..200)
        .filter(|_| {
            let c = code::new_recovery();
            let wrong = if c.starts_with('7') { "8" } else { "7" };
            code::recovery_key(&format!("{wrong}{}", &c[1..])).is_some()
        })
        .count();
    assert!(missed < 5, "{missed}");
}
