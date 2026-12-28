//! Messages of the local API (ADR 0023).
//!
//! JSON, so the format is easy to inspect and extend: new optional fields
//! and new variants are compatible; renames are not. [`API_VERSION`] is
//! checked in [`Request::Hello`].

use serde::{Deserialize, Serialize};

/// Version of these messages. The CLI and GUI ship with the daemon (README
/// §5.8), so a mismatch means a partial update; the client says so.
pub const API_VERSION: u32 = 1;

/// A message from a client.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClientMsg {
    /// Chosen by the client; the reply and any events carry it.
    pub id: u64,
    /// What to do.
    pub request: Request,
}

/// A message from the daemon.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    /// The answer to request `id`. Ends the request.
    Reply {
        /// The request's id.
        id: u64,
        /// The answer.
        result: Result<Response, ApiError>,
    },
    /// Something that happened while request `id` runs (copy progress, or
    /// device changes after [`Request::Subscribe`]).
    Event {
        /// The request's id.
        id: u64,
        /// What happened.
        event: Event,
    },
}

/// Requests.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// Must come first: proves the client runs as this user.
    Hello {
        /// The client's [`API_VERSION`].
        api: u32,
        /// The token from the endpoint file.
        token: String,
    },
    /// Daemon and device state.
    Status,
    /// Known devices and their state.
    Devices,
    /// Adds a device.
    AddDevice {
        /// Name used in paths until the device says its own (ADR 0041);
        /// empty for the start of its id.
        #[serde(default)]
        name: String,
        /// Its id (`hopdir id` on that device).
        id: String,
        /// Known `ip:port` addresses.
        #[serde(default)]
        addrs: Vec<String>,
    },
    /// Removes a device; it is disconnected at once.
    RemoveDevice {
        /// Its name.
        name: String,
    },
    /// Folders this device shares.
    Shares,
    /// Shares a folder.
    Share {
        /// Absolute path of the folder.
        path: String,
        /// Name other devices see; default the folder's name.
        #[serde(default)]
        name: Option<String>,
    },
    /// Stops sharing a folder; access ends at once.
    Unshare {
        /// The share's name.
        name: String,
    },
    /// Lists `device[/share[/path]]`.
    List {
        /// The remote path.
        remote: String,
    },
    /// Copies a remote file or folder to a local path. Sends
    /// [`Event::CopyProgress`] while it runs.
    Copy {
        /// `device/share/path`.
        remote: String,
        /// Absolute local destination (an existing folder receives the file).
        local: String,
        /// Copy folders recursively.
        #[serde(default)]
        recursive: bool,
        /// Continue an interrupted copy.
        #[serde(default = "yes")]
        resume: bool,
        /// Reads in flight; default 32.
        #[serde(default)]
        in_flight: Option<u32>,
        /// Bytes per read; default 1 MiB.
        #[serde(default)]
        chunk: Option<u32>,
    },
    /// Sends a local file or folder to another device (ADR 0075); answers
    /// [`Response::Copied`]. Sends [`Event::CopyProgress`] while it runs.
    Put {
        /// Absolute local path.
        local: String,
        /// `device/share/path`; an existing folder receives it under its
        /// own name.
        remote: String,
        /// Send folders recursively.
        #[serde(default)]
        recursive: bool,
        /// Replace files that are there; they go to that device's Trash.
        #[serde(default)]
        replace: bool,
    },
    /// Makes a folder on a device.
    MakeDir {
        /// `device/share/path`; its parent must exist.
        remote: String,
    },
    /// Renames or moves a file or folder within one device.
    Rename {
        /// `device/share/path`.
        from: String,
        /// `device/share/path`, on the same device. Nothing may be there.
        to: String,
    },
    /// Moves a file or folder to the Trash of the device it is on.
    Trash {
        /// `device/share/path`.
        remote: String,
    },
    /// What every other device and phone may do here (ADR 0076); answers
    /// [`Response::Access`].
    Access,
    /// Sets what a device may do here, at once and for good; answers
    /// [`Response::Access`].
    SetAccess {
        /// Its id, or its name.
        device: String,
        /// What it may do.
        access: Access,
    },
    /// Sets the name other devices show for this one and tells the
    /// connected ones (ADR 0041).
    SetName {
        /// The new name; cleaned before it is saved.
        name: String,
    },
    /// Sets the icon the account's other devices show for this one
    /// (ADR 0112).
    SetIcon {
        /// One of `hopdir_proto::coord::COMPUTER_ICONS`; none for the one of
        /// its system.
        #[serde(default)]
        icon: Option<String>,
    },
    /// Keeps the computer awake while the daemon runs (default off).
    SetKeepAwake {
        /// On or off.
        on: bool,
    },
    /// Counting this installation (ADR 0085), on by default.
    SetStats {
        /// On or off.
        on: bool,
    },
    /// Opens the pairing window for ten minutes (ADR 0086): devices on the
    /// LAN with theirs open are offered, see [`Status::pairing`].
    PairStart,
    /// Closes the pairing window; waiting offers are declined.
    PairStop,
    /// The user's answer to a pairing offer.
    PairAnswer {
        /// The offer's number.
        id: u64,
        /// Pair with that device.
        accept: bool,
    },
    /// Pauses or resumes Hopdir on this device (ADR 0033): while paused,
    /// every connection to other devices is closed and none is accepted,
    /// so its shares are unreachable and the mount shows no devices. Not
    /// saved: the daemon starts unpaused.
    SetPaused {
        /// Paused or not.
        on: bool,
    },
    /// Sets the local cache size in MiB and saves it; 0 turns the cache off
    /// and deletes it.
    SetCacheSize {
        /// The new size in MiB.
        mib: u64,
    },
    /// A loopback URL that streams a remote file with byte ranges, for a
    /// media player (ADR 0035). Valid while the daemon runs.
    StreamUrl {
        /// `device/share/path` of a file.
        remote: String,
    },
    /// Sends [`Event::DeviceChanged`] until the connection closes. The
    /// reply comes only when the daemon stops.
    Subscribe,
    /// Stops the daemon (the service manager may start it again).
    Stop,
    /// Signs this device in to a coordinator (ADR 0025). Sends
    /// [`Event::LoginCode`], then answers [`Response::LoggedIn`] once the
    /// user approves the device on the web page.
    Login {
        /// Coordinator URL; default `https://api.hopdir.com`.
        #[serde(default)]
        server: Option<String>,
        /// Device name to suggest; default the host name.
        #[serde(default)]
        name: Option<String>,
    },
    /// Signs this device out: revokes it at the coordinator and forgets the
    /// account's devices.
    Logout,
    /// Confirms a device of the account, or this one (ADR 0107); how it stands
    /// is in [`AccountInfo::trust`]. Answers [`Response::Trust`].
    Trust {
        /// What the user does.
        act: hopdir_proto::coord::TrustAct,
    },
    /// Mounts the combined file system (README §9, ADR 0028) and mounts it
    /// again whenever the daemon starts, until [`Request::Unmount`].
    /// Answers [`Response::Mounted`].
    Mount {
        /// Absolute path of an empty folder; default `~/Hopdir`.
        #[serde(default)]
        path: Option<String>,
    },
    /// Unmounts; answers [`Response::Removed`].
    Unmount,
    /// What AI agents may see (README §11a, ADR 0027).
    Agents,
    /// Replaces the agent settings; answers [`Response::Agents`].
    SetAgents {
        /// The new settings.
        settings: AgentAccess,
    },
    /// A call from an AI agent (`hopdir mcp`). The daemon checks it
    /// against [`AgentAccess`] and logs it, whatever the outcome.
    Agent {
        /// The call.
        call: AgentCall,
    },
    /// Opens a 10-minute window to pair a phone on the home network (ADR
    /// 0037); answers [`Response::PhonePairing`].
    PhonePair,
    /// The paired phones; answers [`Response::Phones`].
    Phones,
    /// Cuts a phone off; answers [`Response::Removed`].
    RemovePhone {
        /// Its name.
        name: String,
    },
    /// Where the desktop app checks for its own updates, and the key they
    /// are signed with (ADR 0053); answers [`Response::UpdateSource`].
    UpdateSource,
}

/// What the user needs to pair a phone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhonePairing {
    /// The computer's name, as the phone lists it.
    pub computer: String,
    /// Addresses the phone can type, private ones only (`192.168.1.20`,
    /// `laptop.local`).
    pub addresses: Vec<String>,
    /// HTTPS port of the phone server.
    pub port: u16,
    /// Plain HTTP port that serves the certificate during the window.
    pub ca_port: u16,
    /// The certificate's name as the phone shows it, with its fingerprint.
    pub ca_name: String,
    /// The fingerprint alone, e.g. `3F9A 21C7`.
    pub fingerprint: String,
    /// The one-time code, e.g. `K7QM-4XPA`.
    pub code: String,
    /// Seconds until the window closes.
    pub expires_in_s: u64,
    /// The `hopdir://pair` link the phone app opens, all of the above in one
    /// (ADR 0063).
    #[serde(default)]
    pub link: String,
    /// The link as a QR code: one string of `1` (dark) and `0` (light) per
    /// row, without the quiet zone, for hosts to draw.
    #[serde(default)]
    pub qr: Vec<String>,
}

/// What a device may do on this computer (ADR 0076).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    /// Read, create, change, move and delete (to the Trash).
    Full,
    /// Only read: what a device may do until the user says otherwise.
    #[default]
    Read,
}

/// A device and what it may do here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAccess {
    /// Its id, for [`Request::SetAccess`].
    pub id: String,
    /// Its name.
    pub name: String,
    /// `computer` or `phone` (phones and TVs).
    pub kind: String,
    /// What it may do.
    pub access: Access,
}

/// A paired phone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhoneInfo {
    /// Its name.
    pub name: String,
    /// `ios` or `android`.
    pub os: String,
    /// When it was paired (Unix seconds).
    pub created: u64,
}

/// What AI agents may see. Off and empty by default.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAccess {
    /// Agent access at all.
    #[serde(default)]
    pub enabled: bool,
    /// Shares agents may see, as `device/share`. Everything else is
    /// invisible to them.
    #[serde(default)]
    pub shares: Vec<String>,
    /// Most bytes one `read_file` returns (default [`AGENT_READ_DEFAULT`],
    /// at most [`AGENT_READ_MAX`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_max: Option<u64>,
    /// Local folders `copy_to_local` may write into. Empty: copying is off.
    #[serde(default)]
    pub copy_dirs: Vec<String>,
}

/// Default cap of one agent read.
pub const AGENT_READ_DEFAULT: u64 = 256 * 1024;
/// Largest cap a user can set for one agent read.
pub const AGENT_READ_MAX: u64 = 4 * 1024 * 1024;

impl AgentAccess {
    /// The cap of one read.
    pub fn read_cap(&self) -> u64 {
        self.read_max
            .unwrap_or(AGENT_READ_DEFAULT)
            .clamp(1, AGENT_READ_MAX)
    }
}

/// What an agent asks for. Paths are `device/share/path`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tool", rename_all = "snake_case")]
pub enum AgentCall {
    /// Devices that have a share agents may see.
    ListDevices,
    /// The shares agents may see, on all devices or one.
    ListShares {
        /// Only this device.
        #[serde(default)]
        device: Option<String>,
    },
    /// A folder's entries.
    ListDir {
        /// `device/share[/path]`.
        path: String,
    },
    /// One entry's metadata.
    Stat {
        /// `device/share/path`.
        path: String,
    },
    /// Text content, capped.
    ReadFile {
        /// `device/share/path`.
        path: String,
        /// Where to start (default 0).
        #[serde(default)]
        offset: u64,
        /// Most bytes wanted (default and maximum: the cap).
        #[serde(default)]
        length: Option<u64>,
    },
    /// Files and folders whose name matches a glob (`*`, `?`), case
    /// insensitive.
    Search {
        /// The pattern, e.g. `*.pdf` or `report*`.
        pattern: String,
        /// Search only below this `device/share[/path]`.
        #[serde(default)]
        under: Option<String>,
        /// Most matches (default 100, at most 1000).
        #[serde(default)]
        max_results: Option<u32>,
    },
    /// Copies one file into a folder the user allowed.
    CopyToLocal {
        /// `device/share/path` of a file.
        path: String,
        /// Absolute local path inside one of [`AgentAccess::copy_dirs`].
        dest: String,
    },
}

impl AgentCall {
    /// The tool's name, as MCP clients see it.
    pub fn tool(&self) -> &'static str {
        match self {
            Self::ListDevices => "list_devices",
            Self::ListShares { .. } => "list_shares",
            Self::ListDir { .. } => "list_dir",
            Self::Stat { .. } => "stat",
            Self::ReadFile { .. } => "read_file",
            Self::Search { .. } => "search",
            Self::CopyToLocal { .. } => "copy_to_local",
        }
    }
}

/// The answer to an [`AgentCall`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentReply {
    /// To `ListDevices`.
    Devices {
        /// Devices with a visible share.
        devices: Vec<AgentDevice>,
    },
    /// To `ListShares`.
    Shares {
        /// Visible shares.
        shares: Vec<AgentShare>,
    },
    /// To `ListDir` and `Stat` (one entry).
    Entries {
        /// The path asked for.
        path: String,
        /// In name order.
        entries: Vec<EntryInfo>,
    },
    /// To `ReadFile` for text.
    Text {
        /// The file.
        path: String,
        /// File size.
        size: u64,
        /// First byte returned.
        offset: u64,
        /// The text (valid UTF-8; cut at a character boundary).
        text: String,
        /// More follows; read again from `next_offset`.
        truncated: bool,
        /// Where the next read starts.
        next_offset: u64,
    },
    /// To `ReadFile` for anything that is not text: metadata only.
    Binary {
        /// The file.
        path: String,
        /// Its metadata.
        entry: EntryInfo,
        /// Why no content is returned.
        reason: String,
    },
    /// To `Search`.
    Found {
        /// `device/share/path` of each match, with its metadata.
        matches: Vec<AgentMatch>,
        /// False when a limit (results, folders or time) stopped the search.
        complete: bool,
    },
    /// To `CopyToLocal`.
    Copied {
        /// Where the file is now.
        dest: String,
        /// Its size.
        bytes: u64,
    },
}

/// A device an agent may see.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDevice {
    /// Its name.
    pub name: String,
    /// Connected now.
    pub online: bool,
}

/// A share an agent may see.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentShare {
    /// `device/share`.
    pub path: String,
    /// Its device is connected now.
    pub online: bool,
}

/// One search match.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMatch {
    /// `device/share/path`.
    pub path: String,
    /// `file`, `dir` or `other`.
    pub kind: String,
    /// Bytes.
    pub size: u64,
}

fn yes() -> bool {
    true
}

/// Answers.
// One answer per request, sent and dropped at once: its size does not
// matter, and boxing `Status` would only make every use of it clumsier.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    /// To [`Request::Hello`].
    Hello {
        /// The daemon's version (`hopdir x.y.z`).
        daemon: String,
        /// Its [`API_VERSION`].
        api: u32,
    },
    /// Done; nothing to report.
    Done,
    /// To [`Request::Status`].
    Status(Status),
    /// To [`Request::Devices`].
    Devices {
        /// One per known device.
        devices: Vec<DeviceInfo>,
    },
    /// To [`Request::Shares`].
    Shares {
        /// One per share.
        shares: Vec<ShareInfo>,
    },
    /// To [`Request::Share`].
    Shared {
        /// The name it is shared under.
        name: String,
    },
    /// To removals: whether it existed.
    Removed {
        /// It existed and is gone.
        existed: bool,
    },
    /// To [`Request::List`].
    Entries {
        /// In name order.
        entries: Vec<EntryInfo>,
    },
    /// To [`Request::Copy`] and [`Request::Put`].
    Copied(CopySummary),
    /// To [`Request::Login`].
    LoggedIn(AccountInfo),
    /// To [`Request::Logout`].
    LoggedOut {
        /// Whether the coordinator was told (it was unreachable otherwise;
        /// remove the device on the web page then).
        server_notified: bool,
    },
    /// To [`Request::Trust`].
    Trust {
        /// The new recovery code. Shown to the user once and kept nowhere.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recovery_code: Option<String>,
    },
    /// To [`Request::Mount`].
    Mounted {
        /// Where it is mounted.
        path: String,
    },
    /// To [`Request::Agents`] and [`Request::SetAgents`].
    Agents {
        /// The settings.
        settings: AgentAccess,
        /// The access log file.
        log: String,
    },
    /// To [`Request::StreamUrl`].
    StreamUrl {
        /// `http://127.0.0.1:port/<token>/…`.
        url: String,
    },
    /// To [`Request::Agent`].
    Agent {
        /// The answer.
        reply: AgentReply,
    },
    /// To [`Request::PhonePair`].
    PhonePairing(PhonePairing),
    /// To [`Request::Phones`].
    Phones {
        /// By name.
        phones: Vec<PhoneInfo>,
    },
    /// To [`Request::Access`] and [`Request::SetAccess`].
    Access {
        /// Computers first, each kind by name.
        devices: Vec<DeviceAccess>,
    },
    /// To [`Request::UpdateSource`].
    UpdateSource {
        /// The channel's manifest, `<releases>/<channel>.json`.
        url: String,
        /// The release key as Tauri's updater wants it: the base64 of a
        /// minisign public key file.
        tauri_pubkey: String,
    },
}

/// Something that happened.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// Progress of one file of a copy.
    CopyProgress {
        /// The remote file.
        file: String,
        /// Bytes on disk so far.
        done: u64,
        /// File size.
        total: u64,
    },
    /// A device came online, went offline or changed path.
    DeviceChanged(DeviceInfo),
    /// Show this to the user during [`Request::Login`].
    LoginCode {
        /// The code to type.
        code: String,
        /// The page to open.
        url: String,
        /// The page with the code filled in.
        url_complete: String,
    },
}

/// A request that failed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{message}")]
pub struct ApiError {
    /// For people.
    pub message: String,
}

impl ApiError {
    /// An error with this message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Daemon state.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Status {
    /// `hopdir x.y.z`.
    pub version: String,
    /// This device's id.
    pub id: String,
    /// The name other devices show for this one (ADR 0041).
    #[serde(default)]
    pub name: String,
    /// This computer's operating system (`windows`, `macos`, `linux`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// The icon the user chose (`hopdir_proto::coord::COMPUTER_ICONS`);
    /// none for the one of its system (ADR 0112).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// Daemon process id.
    pub pid: u32,
    /// Seconds since the daemon started.
    pub uptime_s: u64,
    /// Shares served.
    pub shares: usize,
    /// Known devices and their state.
    pub devices: Vec<DeviceInfo>,
    /// Keep-awake setting.
    pub keep_awake: bool,
    /// Counting this installation is off (ADR 0085): by the setting or by
    /// `HOPDIR_NO_STATS`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stats_off: bool,
    /// The pairing window, while open (ADR 0086).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing: Option<PairingStatus>,
    /// Where the daemon logs.
    pub log_file: Option<String>,
    /// The coordinator account, if signed in (boxed: it keeps the API's
    /// messages small).
    #[serde(default)]
    pub account: Option<Box<AccountInfo>>,
    /// The local block cache, if on.
    #[serde(default)]
    pub cache: Option<CacheInfo>,
    /// Where the combined file system is mounted, if it is.
    #[serde(default)]
    pub mount: Option<String>,
    /// Paused with [`Request::SetPaused`].
    #[serde(default)]
    pub paused: bool,
    /// A newer version found by the daily check (ADR 0038).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<String>,
    /// When this release was built, `YYYY-MM-DD HH:MM UTC` (ISO 8601), set
    /// by the release script; none in development builds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_date: Option<String>,
    /// ffmpeg for playing any video on the phone and the TV (ADR 0070);
    /// none until the daemon has looked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<Box<MediaInfo>>,
}

/// ffmpeg on this computer (ADR 0070).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaInfo {
    /// The `ffmpeg` program, if found and working.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ffmpeg: Option<String>,
    /// Its version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Working hardware encoders, best first, such as
    /// `VideoToolbox (hevc_videotoolbox)`; empty means software only.
    #[serde(default)]
    pub hardware: Vec<String>,
    /// Why it cannot be used, for people: `ffmpeg is not installed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// The local block cache (milestone 07).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheInfo {
    /// Folder.
    pub dir: String,
    /// Bytes used.
    pub bytes: u64,
    /// Size limit.
    pub limit: u64,
    /// Where its key is kept: `keychain` or `file`.
    pub key: String,
}

/// The open pairing window (ADR 0086).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingStatus {
    /// Seconds until it closes.
    pub seconds_left: u64,
    /// Devices offering to pair, waiting for an answer.
    pub offers: Vec<PairOffer>,
}

/// A device offering to pair.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairOffer {
    /// Its number, for [`Request::PairAnswer`].
    pub id: u64,
    /// The device's name.
    pub name: String,
    /// Its id.
    pub device_id: String,
    /// The code both devices show; it must match.
    pub code: String,
}

/// The coordinator account this device is signed in to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountInfo {
    /// E-mail address.
    pub email: String,
    /// Coordinator URL.
    pub server: String,
    /// This device's name in the account.
    pub device_name: String,
    /// The event channel to the coordinator is up.
    pub connected: bool,
    /// The account's plan, on a server that charges for its use (ADR 0083).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<hopdir_proto::coord::Plan>,
    /// Whether this device is confirmed in the account, and the devices that
    /// ask to be (ADR 0107).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<hopdir_proto::coord::TrustState>,
    /// Why that server refuses the account now: its trial or subscription
    /// has ended. The home network still works.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<String>,
}

/// A known device.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// Name.
    pub name: String,
    /// Id (public key, hex).
    pub id: String,
    /// Configured addresses.
    pub addrs: Vec<String>,
    /// Connected now.
    pub online: bool,
    /// `direct`, `relay` or `none`.
    pub path: String,
    /// The direct path stays on a network both devices are on. Absent from
    /// older daemons.
    #[serde(default)]
    pub same_network: bool,
    /// Round trip in milliseconds, if online.
    pub rtt_ms: Option<f64>,
    /// Why it could not be reached, if known.
    pub last_error: Option<String>,
    /// `account` (from the coordinator) or `manual` (`devices.toml`).
    #[serde(default = "manual")]
    pub source: String,
    /// It lets this device change files on it, as far as is known.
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

fn manual() -> String {
    "manual".to_owned()
}

/// A shared folder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareInfo {
    /// Name other devices see.
    pub name: String,
    /// Local folder.
    pub path: String,
    /// Why the folder cannot be served (it was deleted, renamed or is on
    /// a drive that is not plugged in); the share is kept until unshared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing: Option<String>,
    /// It is a whole drive, not a folder on one (ADR 0079).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub drive: bool,
}

/// A listed entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryInfo {
    /// Name.
    pub name: String,
    /// `file`, `dir` or `other`.
    pub kind: String,
    /// Bytes.
    pub size: u64,
    /// Modification time, ns since the Unix epoch.
    pub mtime_ns: i64,
    /// Version (changes when the file does), hex.
    pub version: String,
    /// A share that is a whole drive of its device (ADR 0079).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub drive: bool,
}

/// What a copy did.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CopySummary {
    /// Files copied.
    pub files: usize,
    /// Bytes in those files.
    pub bytes: u64,
    /// Bytes that came from interrupted earlier copies.
    pub resumed_bytes: u64,
    /// Seconds.
    pub seconds: f64,
    /// Where it went.
    pub dest: String,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Every agent reply survives the trip inside a daemon message (two
    /// internally tagged enums must not share a tag field).
    #[test]
    fn agent_messages_round_trip() {
        let entry = EntryInfo {
            name: "a".into(),
            kind: "file".into(),
            size: 1,
            mtime_ns: 2,
            version: "00".into(),
            drive: false,
        };
        let replies = vec![
            AgentReply::Devices {
                devices: vec![AgentDevice {
                    name: "d".into(),
                    online: true,
                }],
            },
            AgentReply::Shares {
                shares: vec![AgentShare {
                    path: "d/s".into(),
                    online: false,
                }],
            },
            AgentReply::Entries {
                path: "d/s".into(),
                entries: vec![entry.clone()],
            },
            AgentReply::Text {
                path: "d/s/a".into(),
                size: 3,
                offset: 0,
                text: "abc".into(),
                truncated: false,
                next_offset: 3,
            },
            AgentReply::Binary {
                path: "d/s/a".into(),
                entry,
                reason: "binary".into(),
            },
            AgentReply::Found {
                matches: vec![],
                complete: true,
            },
            AgentReply::Copied {
                dest: "/x".into(),
                bytes: 1,
            },
        ];
        for reply in replies {
            let msg = ServerMsg::Reply {
                id: 1,
                result: Ok(Response::Agent { reply }),
            };
            let json = serde_json::to_string(&msg).unwrap();
            assert_eq!(serde_json::from_str::<ServerMsg>(&json).unwrap(), msg);
        }
        let req = ClientMsg {
            id: 2,
            request: Request::Agent {
                call: AgentCall::ReadFile {
                    path: "d/s/a".into(),
                    offset: 5,
                    length: None,
                },
            },
        };
        let json = serde_json::to_string(&req).unwrap();
        assert_eq!(serde_json::from_str::<ClientMsg>(&json).unwrap(), req);
    }
}
