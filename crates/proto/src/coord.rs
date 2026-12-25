//! Coordinator API types (README §5.6, ADR 0025), shared by `hopdir-server`
//! and the daemon. JSON over HTTPS; the event channel is a WebSocket.
//!
//! Device keys and signatures travel as lowercase hex. The coordinator never
//! sees file contents or file names: nothing here may carry them.

use serde::{Deserialize, Serialize};

/// Version of this API. A server answers `/.well-known/hopdir` with the
/// range it supports; clients refuse a server whose range does not include
/// theirs.
pub const API_VERSION: u32 = 1;

/// Path of the discovery document.
pub const WELL_KNOWN_PATH: &str = "/.well-known/hopdir";

/// Prefix of the message a device signs to prove it holds its key during
/// sign-in: `LOGIN_PROOF_PREFIX || challenge`.
pub const LOGIN_PROOF_PREFIX: &[u8] = b"hopdir-login-v1:";

/// Prefix of the message a phone signs to give a sign-in from before ADR 0106
/// its own key: `PHONE_KEY_PROOF_PREFIX || token`.
pub const PHONE_KEY_PROOF_PREFIX: &[u8] = b"hopdir-phone-key-v1:";

/// `GET /.well-known/hopdir`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WellKnown {
    /// Always `"hopdir-server"`.
    pub server: String,
    /// The server's software version.
    pub version: String,
    /// Oldest API version supported.
    pub api_min: u32,
    /// Newest API version supported.
    pub api_max: u32,
    /// The relay devices of this server should use, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// Sign-in methods offered on the web pages (`local`, `email`, `github`,
    /// `apple`, or an OIDC provider's id).
    #[serde(default)]
    pub sign_in: Vec<String>,
}

impl WellKnown {
    /// Whether this server speaks [`API_VERSION`].
    pub fn supports_this_client(&self) -> bool {
        (self.api_min..=self.api_max).contains(&API_VERSION)
    }
}

/// `POST /v1/login/start`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginStart {
    /// The device's public key (its iroh identity).
    pub public_key: String,
    /// Suggested device name (the host name); the server may adjust it.
    pub name: String,
    /// `linux`, `macos`, `windows`, `ios`, `android` or `tvos`.
    pub os: String,
}

/// Answer to [`LoginStart`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginStarted {
    /// The code the user types on the web page, `XXXX-XXXX`.
    pub user_code: String,
    /// The page to open.
    pub verification_uri: String,
    /// The page with the code filled in.
    pub verification_uri_complete: String,
    /// Secret for polling; only the device knows it.
    pub poll_token: String,
    /// Random text the device signs when polling.
    pub challenge: String,
    /// Seconds between polls.
    pub interval_s: u64,
    /// Seconds until the code expires.
    pub expires_in_s: u64,
}

/// `POST /v1/login/poll`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginPoll {
    /// From [`LoginStarted`].
    pub poll_token: String,
    /// Signature by the device key over `LOGIN_PROOF_PREFIX || challenge`.
    pub signature: String,
}

/// Answer to [`LoginPoll`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LoginPollResult {
    /// The user has not decided yet.
    Pending,
    /// Approved: the device is registered. Shown once.
    Approved {
        /// Bearer token for the device API.
        device_token: String,
        /// The device's id at the coordinator.
        device_id: String,
        /// Its name (unique in the account).
        device_name: String,
        /// The account's e-mail address.
        account: String,
    },
    /// The user refused this device.
    Denied,
    /// The code expired or was already used.
    Expired,
}

/// One device of the account, as other devices see it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDevice {
    /// Id at the coordinator.
    pub id: String,
    /// Name, unique in the account; used in paths (`laptop/Photos`).
    pub name: String,
    /// Operating system.
    pub os: String,
    /// Public key (iroh identity).
    pub public_key: String,
    /// Connected to the coordinator now.
    pub online: bool,
    /// Direct addresses it reported (`ip:port`), while online.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<String>,
    /// Its home relay, while online.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    /// Unix seconds of its last contact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<i64>,
    /// What it is (absent: a device).
    #[serde(default, skip_serializing_if = "DeviceKind::is_device")]
    pub kind: DeviceKind,
}

/// A phone or a TV of the account. It connects to the computers with a key
/// that only it has; they let it in to their phone server and nothing else.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPhone {
    /// Id at the coordinator.
    pub id: String,
    /// Name, unique in the account.
    pub name: String,
    /// Operating system.
    pub os: String,
    /// Public key (iroh identity).
    pub public_key: String,
}

/// What an account device is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    /// A computer running `hopdird`.
    #[default]
    Device,
    /// A gateway of an older server for a phone (ADR 0035). It could read
    /// what the phone opened, so devices no longer let it in (ADR 0106).
    Gateway,
}

impl DeviceKind {
    /// Not a gateway.
    pub fn is_device(&self) -> bool {
        *self == Self::Device
    }

    /// The name stored by the coordinator.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::Gateway => "gateway",
        }
    }

    /// From the stored name; anything unknown is a device.
    pub fn parse(s: &str) -> Self {
        if s == "gateway" {
            Self::Gateway
        } else {
            Self::Device
        }
    }
}

/// `GET /v1/devices`, and the payload of [`ServerEvent::Devices`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceList {
    /// The account's e-mail address.
    pub account: String,
    /// The calling device's id.
    pub you: String,
    /// Every device of the account that is not revoked, the caller included.
    pub devices: Vec<AccountDevice>,
    /// The account's phones and TVs (ADR 0106). Apart from `devices`, because
    /// older computers would take them for computers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub phones: Vec<AccountPhone>,
    /// The relay to use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// The account's plan, on a server that charges for its use (ADR 0083);
    /// none on servers that do not, such as self-hosted ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<Plan>,
}

/// An account's access to a server that charges for its use (ADR 0083).
/// When the trial or the subscription has ended, the server answers
/// `402 Payment Required` instead, with the reason in [`ApiError`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// `trial` or `paid`.
    pub state: PlanState,
    /// When it ends (Unix seconds); none for a subscription with no end set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
    /// Where to subscribe or manage the subscription.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manage_url: Option<String>,
}

/// See [`Plan`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanState {
    /// The free trial after the account was created.
    Trial,
    /// A subscription.
    Paid,
}

/// Messages from a device on the event WebSocket (`GET /v1/events`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientEvent {
    /// Where this device can be reached now; sent first and on changes.
    Presence {
        /// Direct addresses (`ip:port`).
        addrs: Vec<String>,
        /// Home relay URL.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay_url: Option<String>,
    },
}

/// Messages from the coordinator on the event WebSocket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerEvent {
    /// The account's devices changed (added, revoked, renamed, online,
    /// offline, moved). Always the full list.
    Devices(DeviceList),
    /// This device was revoked; the connection closes and the token no longer
    /// works.
    Revoked,
}

/// Error body of every non-2xx answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    /// Human-readable reason.
    pub error: String,
}

/// How often the coordinator pings a device on the event channel.
pub const PING_INTERVAL_S: u64 = 2;
/// A device that sent nothing (pongs included) for this long is offline;
/// checked every second, so others see it within `OFFLINE_AFTER_S + 1` s.
pub const OFFLINE_AFTER_S: u64 = 6;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn events_have_a_stable_json_shape() {
        let e = ServerEvent::Revoked;
        assert_eq!(serde_json::to_string(&e).unwrap(), r#"{"type":"revoked"}"#);
        let p = LoginPollResult::Pending;
        assert_eq!(
            serde_json::to_string(&p).unwrap(),
            r#"{"status":"pending"}"#
        );
        let c: ClientEvent =
            serde_json::from_str(r#"{"type":"presence","addrs":["1.2.3.4:5"]}"#).unwrap();
        assert_eq!(
            c,
            ClientEvent::Presence {
                addrs: vec!["1.2.3.4:5".into()],
                relay_url: None
            }
        );
    }

    #[test]
    fn version_range_check() {
        let mut w = WellKnown {
            server: "hopdir-server".into(),
            version: "0".into(),
            api_min: 1,
            api_max: 1,
            relay: None,
            sign_in: vec![],
        };
        assert!(w.supports_this_client());
        w.api_min = 2;
        w.api_max = 3;
        assert!(!w.supports_this_client());
    }
}

/// `POST /v1/stats`: an installation counting itself, once at its first
/// start and then once a day (ADR 0085). Nothing else is sent: no account,
/// no device id, no names. Turned off with `hopdir stats off`, the switch
/// in the app, or `HOPDIR_NO_STATS=1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatsPing {
    /// Random id made at the first start, 32 hex characters; unrelated to
    /// the device key and the account.
    pub install: String,
    /// `windows`, `macos`, `linux`, `ios`, `tvos` or `other`.
    pub os: String,
    /// `x86_64`, `aarch64` or `other`.
    pub arch: String,
    /// Hopdir's version, such as `0.1.12`.
    pub version: String,
}

/// Where official releases send [`StatsPing`]s.
pub const STATS_URL: &str = "https://api.hopdir.com/v1/stats";
