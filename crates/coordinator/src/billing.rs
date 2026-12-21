//! Plans on a server that charges for its use (ADR 0083). Off by default:
//! a self-hosted server never checks anything. When on, an account may use
//! the server during its free trial (from its creation) and while its
//! subscription is paid; after that the device API, the relay and the phone
//! gateway refuse it with `402 Payment Required`. The home network keeps
//! working without the server, so nothing local is taken away.

use axum::http::StatusCode;
use hopdir_proto::coord::{Plan, PlanState};

use crate::{api::Fail, config::BillingConfig, store::Store, store::StoreError};

const DAY_S: i64 = 24 * 60 * 60;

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

/// The access of an account from its creation time and paid-until time.
pub fn access_of(c: &BillingConfig, created_at: i64, paid_until: Option<i64>, now: i64) -> Access {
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
            until: Some(p),
            manage_url,
        });
    }
    if now < trial_end {
        return Access::Plan(Plan {
            state: PlanState::Trial,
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
        Some((created, paid)) => access_of(c, created, paid, now),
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

    #[test]
    fn off_means_free() {
        let c = BillingConfig::default();
        assert_eq!(access_of(&c, 0, None, i64::MAX), Access::Free);
    }

    #[test]
    fn trial_then_ended_then_paid() {
        let c = on();
        let t0 = 1_000_000;
        let a = access_of(&c, t0, None, t0 + 13 * DAY_S);
        assert_eq!(a.plan().unwrap().state, PlanState::Trial);
        assert_eq!(a.plan().unwrap().until, Some(t0 + 14 * DAY_S));
        let ended = access_of(&c, t0, None, t0 + 14 * DAY_S);
        assert!(!ended.allowed());
        assert!(
            matches!(&ended, Access::Ended(w) if w.contains("free trial") && w.contains("pricing"))
        );
        let paid = access_of(&c, t0, Some(t0 + 100 * DAY_S), t0 + 50 * DAY_S);
        assert_eq!(paid.plan().unwrap().state, PlanState::Paid);
        let lapsed = access_of(&c, t0, Some(t0 + 100 * DAY_S), t0 + 100 * DAY_S);
        assert!(matches!(&lapsed, Access::Ended(w) if w.contains("subscription")));
        // Paid during the trial: the subscription is what shows.
        let early = access_of(&c, t0, Some(t0 + 400 * DAY_S), t0 + DAY_S);
        assert_eq!(early.plan().unwrap().state, PlanState::Paid);
    }
}
