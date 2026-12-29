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
    /// The server keeps the account's signed list of devices (ADR 0107).
    #[serde(default)]
    pub confirms: bool,
}

/// `POST /v1/login/poll`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginPoll {
    /// From [`LoginStarted`].
    pub poll_token: String,
    /// Signature by the device key over `LOGIN_PROOF_PREFIX || challenge`.
    pub signature: String,
    /// This device can be confirmed from another one (ADR 0107); older ones
    /// cannot join an account that asks for it.
    #[serde(default)]
    pub confirms: bool,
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
    /// The icon its user chose, one of [`COMPUTER_ICONS`]; none for the one
    /// of its system (ADR 0112).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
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

/// The icons a computer can have (ADR 0112): a monitor, a laptop, a small
/// box, a server rack and a penguin.
pub const COMPUTER_ICONS: [&str; 5] = ["pc", "laptop", "mini", "server", "penguin"];

/// `POST /v1/devices/icon`: how the calling computer is shown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetIcon {
    /// One of [`COMPUTER_ICONS`]; none for the one of its system.
    #[serde(default)]
    pub icon: Option<String>,
}

/// `POST /v1/devices/name`: the calling computer's name in the account.
/// Answered with 409 if another device of the account has it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetName {
    /// The new name.
    pub name: String,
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
    /// The account's signed list of devices (ADR 0107); none from an older
    /// server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<TrustView>,
}

/// An account's access to a server that charges for its use (ADR 0083).
/// When the trial or the subscription has ended, the server answers
/// `402 Payment Required` instead, with the reason in [`ApiError`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// `trial` or `paid`.
    pub state: PlanState,
    /// What was bought, as people read it (`Personal`); none in a trial, and
    /// from a server that does not know (ADR 0115).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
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
// One is held at a time, so its size does not matter.
#[allow(clippy::large_enum_variant)]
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

/// `GET /v1/trust`, the answer to [`TrustPost`], and part of [`DeviceList`]:
/// what the server says of the account's devices (ADR 0107). The devices
/// check `chain` themselves and believe nothing else here.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustView {
    /// The signed list, oldest entry first; empty before the first device
    /// that can sign one.
    #[serde(default)]
    pub chain: Vec<TrustEntry>,
    /// Every signed-in device of the account, confirmed or not.
    #[serde(default)]
    pub devices: Vec<TrustDevice>,
}

/// One entry of the signed list. `hopdir-trust` makes and checks them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustEntry {
    /// What changes, as JSON; signed as it is.
    pub body: String,
    /// The public key that signed it.
    pub signer: String,
    /// Its signature (hex).
    pub signature: String,
    /// A new recovery key's own signature of the same (hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
}

/// A signed-in device, as the server describes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustDevice {
    /// Id at the coordinator.
    pub id: String,
    /// Name, unique in the account.
    pub name: String,
    /// Operating system.
    pub os: String,
    /// Public key.
    pub public_key: String,
    /// What it signed in as.
    pub kind: TrustKind,
    /// It asks to be confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask: Option<TrustAsk>,
}

/// What a key may do in the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustKind {
    /// Serve files and open those of other computers.
    Computer,
    /// Open files of the computers (a phone or a TV).
    Phone,
}

/// A device asking to be confirmed, and how far that is. Both sides then
/// show the same short code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAsk {
    /// Fixes `nonce` before the other device has chosen its own.
    pub commit: String,
    /// From the device that confirms it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offer: Option<TrustOffer>,
    /// Told only after the offer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

/// The confirming device's side.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustOffer {
    /// Its public key.
    pub by: String,
    /// Its random part of the code.
    pub nonce: String,
    /// The last entry of the list it knows.
    pub head: String,
}

/// `POST /v1/trust`; answered with a [`TrustView`]. `409` means that the
/// list or the ask has changed meanwhile: look again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum TrustPost {
    /// Adds an entry to the signed list.
    Append {
        /// It must follow the last one.
        entry: TrustEntry,
    },
    /// The caller asks to be confirmed, from the beginning.
    Ask {
        /// See [`TrustAsk::commit`].
        commit: String,
    },
    /// The caller begins to confirm another device.
    Offer {
        /// Its id.
        device: String,
        /// The ask it answers.
        commit: String,
        /// See [`TrustOffer::nonce`].
        nonce: String,
        /// See [`TrustOffer::head`].
        head: String,
    },
    /// The caller, being confirmed, shows its random part.
    Reveal {
        /// See [`TrustAsk::nonce`].
        nonce: String,
    },
    /// The caller is confirmed and knows it.
    Settle,
    /// The codes differ: signs that device out.
    Refuse {
        /// Its id.
        device: String,
    },
    /// The caller has neither another device nor the recovery code: removes
    /// every other device and the list, and starts a new one.
    Reset,
}

/// What the user does about the account's devices (ADR 0107); in the local
/// API and in the phone and TV apps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum TrustAct {
    /// Begins to confirm the device with this id.
    Approve {
        /// Its id.
        device: String,
    },
    /// Whether the device being confirmed shows the same code.
    Answer {
        /// The device's id.
        device: String,
        /// The codes are the same.
        same: bool,
    },
    /// On the new device: whether the other one shows the same code.
    Joined {
        /// The codes are the same.
        same: bool,
    },
    /// On the new device: asks again, with a new code.
    AskAgain,
    /// Makes a new recovery code; an older one stops working.
    NewRecovery,
    /// On the new device: confirms it with the recovery code.
    UseRecovery {
        /// As the user typed it.
        code: String,
    },
    /// On the new device: starts over without the others.
    Reset,
}

/// Where this device stands in its account, for the user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustState {
    /// See [`TrustStand`].
    pub stand: TrustStand,
    /// This device has asked to be confirmed.
    #[serde(default)]
    pub asked: bool,
    /// While this device is being confirmed: the code to compare.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// The user said here that the codes are the same.
    #[serde(default)]
    pub same: bool,
    /// The recovery code can confirm this device, or a next one.
    #[serde(default)]
    pub recovery: bool,
    /// No other device can confirm this one before its Hopdir is updated.
    #[serde(default)]
    pub others_old: bool,
    /// Devices that ask to be confirmed.
    #[serde(default)]
    pub waiting: Vec<TrustWaiting>,
    /// What went wrong, if the user has to do something again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// This device in its account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustStand {
    /// Not confirmed yet: it opens nothing and lets nobody in.
    New,
    /// Confirmed.
    In,
    /// The server's list does not continue the one this device knows. It
    /// keeps to the devices it knew until it is confirmed again.
    Unsure,
}

/// A device that asks to be confirmed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustWaiting {
    /// Its id.
    pub id: String,
    /// Its name, as it gave it.
    pub name: String,
    /// Its system.
    pub os: String,
    /// This device is confirming it.
    pub begun: bool,
    /// The code to compare, once both have done their part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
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
    /// `windows`, `macos`, `linux`, `ios`, `tvos`, `android` or
    /// `other`.
    pub os: String,
    /// `x86_64`, `aarch64` or `other`.
    pub arch: String,
    /// Hopdir's version, such as `0.1.12`.
    pub version: String,
}

/// Where official releases send [`StatsPing`]s.
pub const STATS_URL: &str = "https://api.hopdir.com/v1/stats";
