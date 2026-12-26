//! Confirming devices (ADR 0107) for the apps: [`hopdir_trust::Keeper`]
//! behind one call with JSON in and out. The app holds the text between the
//! calls, saves the part that must outlive it, and talks to the server.

use hopdir_proto::coord::{TrustAct, TrustKind, TrustState, TrustView};
use hopdir_trust::{Allows, Keeper, Kept, Out, Start};
use iroh::SecretKey;
use serde::{Deserialize, Serialize};

/// What happened.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Input {
    /// Just signed in.
    SignedIn,
    /// Signed in with a version that knew nothing of this.
    Before,
    /// Started again, with what was saved.
    Kept(Kept),
    /// What the server says.
    View(TrustView),
    /// What the user does.
    Act(TrustAct),
}

#[derive(Serialize)]
struct Answer<'a> {
    /// To give back with the next call.
    keeper: &'a Keeper,
    /// To save on the device before anything is sent.
    kept: &'a Kept,
    #[serde(flatten)]
    out: Out,
    state: TrustState,
    /// The computers this device may connect to; absent when it takes the
    /// server's word, once, after the update that brought this.
    #[serde(skip_serializing_if = "Option::is_none")]
    computers: Option<Vec<String>>,
}

fn run(key: &SecretKey, keeper: Option<&str>, input: &str) -> Result<String, String> {
    let bad = |e: serde_json::Error| e.to_string();
    let held = || -> Result<Keeper, String> {
        serde_json::from_str(keeper.ok_or("not begun")?).map_err(bad)
    };
    let kind = TrustKind::Phone;
    let (k, out) = match serde_json::from_str(input).map_err(bad)? {
        Input::SignedIn => (Keeper::new(Start::SignedIn), Out::default()),
        Input::Before => (Keeper::new(Start::KnewNone), Out::default()),
        Input::Kept(kept) => (Keeper::from(kept), Out::default()),
        Input::View(view) => {
            let mut k = held()?;
            let out = k.see(key, kind, view);
            (k, out)
        }
        Input::Act(act) => {
            let mut k = held()?;
            let out = k.act(key, kind, act)?;
            (k, out)
        }
    };
    let computers = match k.allows() {
        Allows::Any => None,
        Allows::Only(l) => Some(
            l.into_iter()
                .filter(|m| m.kind == TrustKind::Computer)
                .map(|m| m.key)
                .collect(),
        ),
    };
    serde_json::to_string(&Answer {
        kept: &k.kept,
        out,
        state: k.state(&key.public().to_string()),
        computers,
        keeper: &k,
    })
    .map_err(bad)
}

/// See the module. A failure is `{"error": "…"}`, and changes nothing.
pub(crate) fn step(key: &SecretKey, keeper: Option<&str>, input: &str) -> String {
    run(key, keeper, input).unwrap_or_else(|e| serde_json::json!({ "error": e }).to_string())
}
