//! Plans on a server that charges for its use (ADR 0083). Off by default:
//! a self-hosted server never checks anything. When on, an account may use
//! the server during its free trial (from its creation) and while its
//! subscription is paid; after that the device API, the relay and the phone
//! API refuse it with `402 Payment Required`. The home network keeps
//! working without the server, so nothing local is taken away.

use axum::http::StatusCode;
use hopdir_proto::coord::{Plan, PlanState};

use crate::{api::Fail, config::BillingConfig, store::Billing, store::Store, store::StoreError};

const DAY_S: i64 = 24 * 60 * 60;

/// The plans that can be bought (ADR 0115), as people read them.
pub const PLANS: [&str; 3] = ["Personal", "Family", "Team"];

/// What an account may do on this server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Access {
    /// The server does not charge.
    Free,
    /// In its trial or paid.
    Plan(Plan),
    /// The trial or the subscription has ended: the reason, for people.
    Ended(String),
}

impl Access {
    /// The plan to show, if any.
    pub fn plan(&self) -> Option<Plan> {
        match self {
            Self::Plan(p) => Some(p.clone()),
            _ => None,
        }
    }

    /// The plan in a few words, for the phone app. No address to subscribe
    /// at: Apple does not allow one in an app outside the United States.
    pub fn words(&self, now: i64) -> String {
        match self {
            Self::Free => "Free".into(),
            Self::Ended(_) => "Ended".into(),
            Self::Plan(p) => match (p.state, p.until) {
                (PlanState::Paid, _) => p.name.clone().unwrap_or_else(|| "Paid".into()),
                (PlanState::Trial, None) => "Free trial".into(),
                (PlanState::Trial, Some(until)) => {
                    match ((until - now).max(0) + DAY_S - 1) / DAY_S {
                        1 => "Free trial, 1 day left".into(),
                        d => format!("Free trial, {d} days left"),
                    }
                }
            },
        }
    }

    /// Whether the account may use the server.
    pub fn allowed(&self) -> bool {
        !matches!(self, Self::Ended(_))
    }

    /// `Err(402)` when the account may not use the server.
    pub fn check(self) -> Result<Option<Plan>, Fail> {
        match self {
            Self::Ended(why) => Err(Fail::new(StatusCode::PAYMENT_REQUIRED, why)),
            a => Ok(a.plan()),
        }
    }
}

/// The access of an account from what the store has about it.
pub fn access_of(c: &BillingConfig, b: &Billing, now: i64) -> Access {
    let &Billing {
        created_at,
        paid_until,
        ref plan,
    } = b;
    if !c.enabled {
        return Access::Free;
    }
    let trial_end = created_at.saturating_add(i64::from(c.trial_days).saturating_mul(DAY_S));
    let manage_url = c.manage_url.clone();
    if let Some(p) = paid_until
        && now < p
    {
        return Access::Plan(Plan {
            state: PlanState::Paid,
            name: plan.clone(),
            until: Some(p),
            manage_url,
        });
    }
    if now < trial_end {
        return Access::Plan(Plan {
            state: PlanState::Trial,
            name: None,
            until: Some(trial_end),
            manage_url,
        });
    }
    let what = if paid_until.is_some() {
        "the Hopdir subscription of this account has ended"
    } else {
        "the free trial of this account has ended"
    };
    Access::Ended(match &c.manage_url {
        Some(u) => format!(
            "{what}; subscribe at {u} to connect from anywhere again (the home network still works)"
        ),
        None => format!("{what} (the home network still works)"),
    })
}

/// The access of an account; an unknown account is treated as ended.
pub async fn access(
    store: &Store,
    c: &BillingConfig,
    account_id: &str,
    now: i64,
) -> Result<Access, StoreError> {
    if !c.enabled {
        return Ok(Access::Free);
    }
    Ok(match store.account_billing(account_id).await? {
        Some(b) => access_of(c, &b, now),
        None => Access::Ended("no such account".into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on() -> BillingConfig {
        BillingConfig {
            enabled: true,
            trial_days: 14,
            manage_url: Some("https://hopdir.com/pricing".into()),
        }
    }

    /// Created at `t0`, paid until then for a plan.
    fn paid(t0: i64, until: Option<i64>) -> Billing {
        Billing {
            created_at: t0,
            paid_until: until,
            plan: until.map(|_| "Family".into()),
        }
    }

    #[test]
    fn off_means_free() {
        let c = BillingConfig::default();
        assert_eq!(access_of(&c, &paid(0, None), i64::MAX), Access::Free);
        assert_eq!(Access::Free.words(0), "Free");
    }

    #[test]
    fn trial_then_ended_then_paid() {
        let c = on();
        let t0 = 1_000_000;
        let a = access_of(&c, &paid(t0, None), t0 + 13 * DAY_S);
        assert_eq!(a.plan().unwrap().state, PlanState::Trial);
        assert_eq!(a.plan().unwrap().until, Some(t0 + 14 * DAY_S));
        let ended = access_of(&c, &paid(t0, None), t0 + 14 * DAY_S);
        assert!(!ended.allowed());
        assert!(
            matches!(&ended, Access::Ended(w) if w.contains("free trial") && w.contains("pricing"))
        );
        let bought = access_of(&c, &paid(t0, Some(t0 + 100 * DAY_S)), t0 + 50 * DAY_S);
        assert_eq!(bought.plan().unwrap().state, PlanState::Paid);
        assert_eq!(bought.words(t0), "Family");
        assert_eq!(ended.words(t0), "Ended");
        assert_eq!(a.words(t0 + 13 * DAY_S), "Free trial, 1 day left");
        assert_eq!(a.words(t0), "Free trial, 14 days left");
        let lapsed = access_of(&c, &paid(t0, Some(t0 + 100 * DAY_S)), t0 + 100 * DAY_S);
        assert!(matches!(&lapsed, Access::Ended(w) if w.contains("subscription")));
        // Paid during the trial: the subscription is what shows.
        let early = access_of(&c, &paid(t0, Some(t0 + 400 * DAY_S)), t0 + DAY_S);
        assert_eq!(early.plan().unwrap().state, PlanState::Paid);
    }
}
