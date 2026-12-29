//! The phone app's API (ADR 0035): JSON over HTTP. The server answers the
//! calls about the account; a computer's phone server answers those about
//! its files, over a connection only the two can read (ADR 0106).
//!
//! The server:
//!
//! - `POST /v1/app/login/start` [`LoginStart`] → [`LoginStarted`]
//! - `POST /v1/app/login/poll` [`LoginPoll`] → [`LoginPollResult`]
//! - `POST /v1/app/key` [`PhoneKey`] → 204
//! - `GET /v1/app/push` → [`PushInfo`] and `POST /v1/app/push` [`PushTo`] →
//!   204: telling the phone that a new device waits (ADR 0108)
//! - `GET /v1/app/computers` → [`Computers`] (online ones only, README §2)
//! - `POST /v1/logout` → 204: signs the phone out
//! - `GET /v1/app/account` → [`AccountInfo`] and
//!   `POST /v1/app/account/delete` [`AccountDelete`] → [`AccountDeleted`]:
//!   deletes the whole account (ADR 0096).
//!
//! A computer:
//!
//! - `GET /v1/app/devices` → [`Devices`]: itself, and for a phone paired at
//!   home the other online devices
//! - `GET /v1/app/list?path=device[/share/…]` → [`Entries`]
//! - `GET|HEAD /v1/app/file?path=device/share/…`, with an optional `Range`
//!   header → the bytes (200, 206 or 416)
//! - Sending a file (ADR 0075), in pieces of at most [`UPLOAD_PIECE`] bytes,
//!   because proxies limit the size of a request; several may be sent at
//!   once:
//!   `POST /v1/app/upload` [`UploadStart`] → [`UploadStarted`] (409 if
//!   something is there and `replace` is not set; what it replaces goes to
//!   the computer's Trash), then
//!   `PUT /v1/app/upload?path=…&id=…&offset=…` with the bytes → 204 each,
//!   then `POST /v1/app/upload/finish` [`UploadFinish`] → 201.
//!   `DELETE /v1/app/upload?path=…&id=…` → 204 gives up.
//! - `POST /v1/app/mkdir` [`PathBody`] → 201
//! - `POST /v1/app/rename` [`RenameBody`] → 204 (409 if the name is taken)
//! - `POST /v1/app/trash` [`PathBody`] → 204: to the computer's Trash
//! - `POST /v1/logout`: signs out a phone paired at home
//!
//! The calls that change files answer 403 when the computer lets this phone
//! only read (ADR 0076).
//!
//! Videos the player cannot play are adapted by the computer while they
//! play (ADR 0070):
//!
//! - `GET /v1/app/media/info?path=device/share/…` → [`MediaInfo`]
//! - `POST /v1/app/media/open` [`MediaOpen`] → [`MediaOpened`]
//! - `GET /v1/app/media/s/<session>/<file>` → a playlist, segment or
//!   subtitle file. **No `Authorization`**: players do not send it with
//!   every HLS request, so the unguessable session id is the key.
//! - `DELETE /v1/app/media/s/<session>` → 204: ends the session.
//!
//! Every other call but the sign-in ones carries
//! `Authorization: Bearer <token>`. Errors are `{"error": "…"}` with a 4xx
//! or 5xx status. The media calls also answer 501 when the computer's
//! Hopdir is too old to adapt videos, 424 when it has no ffmpeg, 422
//! when it cannot convert this video, and 415 when ffmpeg cannot read the
//! file; the app then plays the file as it is, or says why it cannot.

use serde::{Deserialize, Serialize};

pub use hopdir_proto::media::{MediaInfo, SubtitleChoice};

use crate::msg::EntryInfo;

/// Starts signing a phone in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginStart {
    /// The phone's name, e.g. "Anna's iPhone".
    pub name: String,
    /// `ios`, `tvos` or `android`.
    pub os: String,
    /// The app's public key (hex), which it made and keeps (ADR 0106).
    /// Absent from apps before it, which are asked to update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
}

/// The code to approve in a browser.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginStarted {
    /// The code the user confirms.
    pub user_code: String,
    /// Where to approve it.
    pub verification_uri: String,
    /// The same, with the code filled in.
    pub verification_uri_complete: String,
    /// Secret to poll with.
    pub poll_token: String,
    /// What the app signs to poll.
    pub challenge: String,
    /// Seconds between polls.
    pub interval_s: u64,
    /// Seconds until the code expires.
    pub expires_in_s: u64,
    /// The `nonce` for a native Sign in with Apple token for this sign-in
    /// (ADR 0064). Empty from servers before it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nonce: String,
    /// The server keeps the account's signed list of devices (ADR 0107).
    #[serde(default)]
    pub confirms: bool,
}

/// Approves a sign-in with a native Sign in with Apple identity token
/// (`POST /v1/app/login/apple`, ADR 0064).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginApple {
    /// From [`LoginStarted`].
    pub poll_token: String,
    /// The identity token (a JWT) from Apple, made with [`LoginStarted::nonce`].
    pub identity_token: String,
}

/// The account (`GET /v1/app/account`): for its screen, and what deleting it
/// needs (ADR 0096).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountInfo {
    /// The account's e-mail address.
    pub account: String,
    /// It signs in with Apple: Apple should be asked to forget it too.
    pub apple: bool,
    /// Its plan in a few words, to show as they are: `Free`, `Free trial,
    /// 9 days left`, `Personal`, `Ended` (ADR 0115). None from an older server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
}

/// Deletes the account (`POST /v1/app/account/delete`, ADR 0096).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDelete {
    /// A fresh authorization code from Apple's own sheet, to end Hopdir's
    /// access to the Apple Account. Without one the account is deleted all
    /// the same.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apple_code: Option<String>,
}

/// The account is gone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDeleted {
    /// Apple still lists Hopdir: the user can remove it in the Apple
    /// Account's settings.
    pub apple_left: bool,
}

/// Asks whether the code was approved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginPoll {
    /// From [`LoginStarted`].
    pub poll_token: String,
    /// The app's key over `LOGIN_PROOF_PREFIX || challenge` (hex).
    #[serde(default)]
    pub signature: String,
    /// This app can be confirmed from another device (ADR 0107); older ones
    /// cannot join an account that asks for it.
    #[serde(default)]
    pub confirms: bool,
}

/// The Android notification channel the server names (ADR 0108). The app
/// makes it.
pub const PUSH_CHANNEL: &str = "devices";

/// `GET /v1/app/push`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushInfo {
    /// This server can send notifications to this phone.
    pub available: bool,
}

/// `POST /v1/app/push`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushTo {
    /// What Apple (APNs, hex) or Google (FCM) gave the app.
    pub token: String,
}

/// `POST /v1/app/key`: the key of an app that signed in before ADR 0106.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhoneKey {
    /// The app's public key (hex).
    pub public_key: String,
    /// Its signature over `PHONE_KEY_PROOF_PREFIX || token` (hex), with the
    /// bearer token of this request.
    pub signature: String,
}

/// The answer to a poll.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LoginPollResult {
    /// Not yet approved.
    Pending,
    /// Refused in the browser.
    Denied,
    /// The code expired or was used.
    Expired,
    /// Signed in.
    Approved {
        /// Bearer token for the app API.
        token: String,
        /// The phone's name in the account.
        device_name: String,
        /// The account's e-mail address.
        account: String,
    },
}

/// The user's online devices.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Devices {
    /// The account's e-mail address.
    pub account: String,
    /// Online devices, by name. Offline ones are not listed.
    pub devices: Vec<Device>,
}

/// An online device.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Device {
    /// Name, the first part of every path.
    pub name: String,
    /// `direct` or `relay`.
    pub path: String,
    /// Round trip in milliseconds, if known.
    pub rtt_ms: Option<f64>,
    /// It lets this phone change files.
    #[serde(default)]
    pub writable: bool,
    /// Its operating system (`windows`, `macos`, `linux`), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// The icon its user chose (`hopdir_proto::coord::COMPUTER_ICONS`);
    /// none for the one of its system (ADR 0112).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
}

/// Most bytes in one piece of an upload.
pub const UPLOAD_PIECE: usize = 1 << 20;

/// `POST /v1/app/upload`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadStart {
    /// `device/share/…`: the new file.
    pub path: String,
    /// Replace a file that is there.
    #[serde(default)]
    pub replace: bool,
}

/// The answer to [`UploadStart`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadStarted {
    /// For the pieces and [`UploadFinish`].
    pub id: String,
}

/// `POST /v1/app/upload/finish`: every piece was sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadFinish {
    /// As in [`UploadStart`].
    pub path: String,
    /// From [`UploadStarted`].
    pub id: String,
    /// Size of the whole file.
    pub size: u64,
    /// As in [`UploadStart`].
    #[serde(default)]
    pub replace: bool,
    /// The file's own modification time (Unix milliseconds), to keep it.
    #[serde(default)]
    pub mtime_ms: Option<i64>,
}

/// What to make or delete.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathBody {
    /// `device/share/…`.
    pub path: String,
}

/// What to rename or move, within one device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameBody {
    /// `device/share/…`.
    pub from: String,
    /// `device/share/…`.
    pub to: String,
}

/// The account's online computers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Computers {
    /// The account's e-mail address.
    pub account: String,
    /// Each with where to reach it.
    pub computers: Vec<Computer>,
}

/// Where the app dials a computer, with [`hopdir_proto::PHONE_ALPN`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Computer {
    /// Its name in the account.
    pub name: String,
    /// Its public key (hex): the app accepts no other.
    pub node: String,
    /// The relay both meet at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// Its known addresses, with ports.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Its operating system (`windows`, `macos`, `linux`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// The icon its user chose (`hopdir_proto::coord::COMPUTER_ICONS`);
    /// none for the one of its system (ADR 0112).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
}

/// A folder's entries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entries {
    /// Files and folders (shares, for a device).
    pub entries: Vec<EntryInfo>,
}

/// `POST /v1/app/pair` on a computer's phone server (home network, ADR
/// 0037): the code `hopdir phone pair` shows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pair {
    /// The pairing code; case, spaces and dashes do not matter.
    pub code: String,
    /// The phone's name, e.g. "Ana's iPhone".
    pub name: String,
    /// `ios` or `android`.
    pub os: String,
}

/// The answer to [`Pair`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Paired {
    /// Bearer token for the other calls.
    pub token: String,
    /// The phone's name on the computer (made unique).
    pub device_name: String,
    /// The computer's name.
    pub computer: String,
}

/// An error answer of the app API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Error {
    /// What went wrong, for the user.
    pub error: String,
}

/// `POST /v1/app/media/open`: start adapting a video. The app chose the
/// streams and what to convert from the [`MediaInfo`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaOpen {
    /// `device/share/…`.
    pub path: String,
    /// The video stream (file index); none for music.
    #[serde(default)]
    pub video: Option<u32>,
    /// The audio stream (file index).
    #[serde(default)]
    pub audio: Option<u32>,
    /// Convert the video (else copy it).
    #[serde(default)]
    pub convert_video: bool,
    /// Convert the audio to AAC (else copy it).
    #[serde(default)]
    pub convert_audio: bool,
    /// Channels of the converted audio (2 or 6).
    #[serde(default)]
    pub audio_channels: u8,
    /// Tallest converted picture; 0 keeps the size.
    #[serde(default)]
    pub max_height: u32,
    /// Bit rate of the converted video in kbit/s; 0 for the computer's
    /// choice.
    #[serde(default)]
    pub video_kbps: u32,
    /// Subtitle tracks for the player's menu.
    #[serde(default)]
    pub subtitles: Vec<SubtitleChoice>,
}

/// The answer to [`MediaOpen`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaOpened {
    /// The session id, for `DELETE /v1/app/media/s/<session>`.
    pub session: String,
    /// The master playlist to give the player, relative to the API's base
    /// address: `/v1/app/media/s/<session>/master.m3u8`.
    pub url: String,
    /// Length of the video in milliseconds.
    pub duration_ms: u64,
}
