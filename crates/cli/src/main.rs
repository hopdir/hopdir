//! `hopdir`, the command-line client (README §5.3).
//!
//! A thin client of the daemon's local API (ADR 0023): every command is one
//! request to the daemon, which owns the connections and the shares. The
//! daemon is `hopdird` (a per-user service, ADR 0024, run by `hopdir
//! service`), or the Hopdir app itself (Windows: ADR 0059, where `hopdir
//! start` opens the app; macOS: ADR 0066). `hopdir stop` then quits the app.

// Printing is this binary's job.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::{
    io::{IsTerminal as _, Write as _},
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, Instant},
};

mod qr;

use clap::{Args, Parser, Subcommand};
use hopdir_ipc::{
    Access, Client, CopySummary, DeviceInfo, EntryInfo, Event, Request, Response, paths, summary,
};
use hopdir_proto::coord::{TrustAct, TrustStand, TrustState, TrustWaiting};
use serde::Serialize;

#[derive(Parser)]
#[command(name = "hopdir", version, about = "Your files, on all your devices.")]
struct Cli {
    /// Configuration folder of the daemon to talk to (default: per-user
    /// folder; or set HOPDIR_HOME).
    #[arg(long, global = true, value_name = "DIR")]
    home: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Hopdir's state, this device and the other devices.
    Status {
        #[command(flatten)]
        out: Output,
    },
    /// Print this device's id (give it to `hopdir devices add` on other devices).
    Id,
    /// List, add or remove the devices this device talks to.
    Devices {
        #[command(subcommand)]
        action: Option<DevicesAction>,
        #[command(flatten)]
        out: Output,
    },
    /// Share a folder from this device. Your other devices may read it, and
    /// change it where you allow that; see `hopdir access`.
    Share {
        /// The folder.
        path: PathBuf,
        /// Name other devices see (default: the folder's name).
        #[arg(long)]
        name: Option<String>,
    },
    /// Stop sharing a folder.
    Unshare {
        /// The share's name.
        name: String,
    },
    /// Show every online device's shares as one folder
    /// (default ~/Hopdir; on Windows the first free drive from H:); mounted
    /// again whenever Hopdir starts.
    Mount {
        /// An empty folder (created if missing), or on Windows a drive
        /// letter such as `H:`.
        path: Option<PathBuf>,
    },
    /// Remove the mount.
    Unmount,
    /// List the folders this device shares.
    Shares {
        #[command(flatten)]
        out: Output,
    },
    /// List a remote folder: `hopdir ls laptop/Photos/2024`.
    Ls {
        /// device[/share[/path]]
        remote: String,
        /// Print the time the request took on stderr (benchmarks).
        #[arg(long)]
        timing: bool,
        #[command(flatten)]
        out: Output,
    },
    /// Copy from another device: `hopdir cp laptop/Photos/a.jpg ./a.jpg`.
    Cp {
        /// device/share/path
        remote: String,
        /// Local destination (a folder puts the file inside it).
        local: PathBuf,
        /// Copy folders recursively.
        #[arg(short, long)]
        recursive: bool,
        /// Start over instead of resuming an interrupted copy.
        #[arg(long)]
        no_resume: bool,
        /// Reads kept in flight.
        #[arg(long, default_value_t = 32)]
        in_flight: u32,
        /// Size of each read, in KiB.
        #[arg(long, default_value_t = 1024)]
        chunk_kib: u32,
        #[command(flatten)]
        out: Output,
    },
    /// Send a file or folder to another device:
    /// `hopdir put ./a.jpg laptop/Photos`.
    Put {
        /// The local file or folder.
        local: PathBuf,
        /// device/share/path (an existing folder puts the file inside it).
        remote: String,
        /// Send folders recursively.
        #[arg(short, long)]
        recursive: bool,
        /// Replace files that are there; the old ones go to that device's
        /// Trash.
        #[arg(short, long)]
        force: bool,
        #[command(flatten)]
        out: Output,
    },
    /// Move files or folders to the Trash (Recycle Bin) of the device they
    /// are on. Never deletes for good.
    Rm {
        /// device/share/path
        #[arg(required = true)]
        remotes: Vec<String>,
    },
    /// Make a folder on a device.
    Mkdir {
        /// device/share/path
        remote: String,
    },
    /// Rename or move a file or folder within one device.
    Mv {
        /// device/share/path
        from: String,
        /// device/share/path on the same device.
        to: String,
    },
    /// What each other device may do with this computer's folders: `read`
    /// (the default) or `full` (read, change and delete).
    Access {
        /// The device's name or id.
        #[arg(requires = "access")]
        device: Option<String>,
        /// `full` or `read`.
        #[arg(value_parser = ["full", "read"])]
        access: Option<String>,
        #[command(flatten)]
        out: Output,
    },
    /// Show or set this device's name: what your other devices show for it
    /// in `~/Hopdir`, `hopdir devices` and paths.
    Name {
        /// The new name, e.g. "Pavel's MacBook".
        name: Option<String>,
    },
    /// Show or choose this computer's icon on your other devices, in
    /// `~/Hopdir` and in the phone and TV apps.
    Icon {
        /// The icon; `default` is the one of its system.
        #[arg(value_parser = ["default", "pc", "laptop", "mini", "server", "penguin"])]
        icon: Option<String>,
    },
    /// Keep this computer awake while Hopdir runs (off by default).
    KeepAwake {
        /// `on` or `off`.
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
    /// Count this installation (on by default): a random id, the system and
    /// the version are sent to Hopdir's server once a day, nothing else.
    Stats {
        /// `on` or `off`.
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
    /// Pair with another computer on this network: run `hopdir pair` (or
    /// press Pair in the app) on both within ten minutes, check that both
    /// show the same code, and accept on both.
    Pair,
    /// Pause Hopdir on this device: close every connection to other devices
    /// and accept none, until `hopdir resume` or Hopdir restarts.
    Pause,
    /// Resume after `hopdir pause`.
    Resume,
    /// Set the local cache size in MiB (0 turns it off and deletes it).
    CacheSize {
        /// Size in MiB; the default is 10240.
        mib: u64,
    },
    /// Install, remove or check the background service (runs `hopdird`;
    /// macOS, Linux and servers: on Windows the Hopdir app runs it).
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Sign this device in to your account (devices then find each other
    /// without `hopdir devices add`).
    Login {
        /// Coordinator URL (default: https://api.hopdir.com; give yours if
        /// you self-host).
        #[arg(long)]
        server: Option<String>,
        /// This device's name in the account (default: the computer's name).
        #[arg(long)]
        name: Option<String>,
    },
    /// Approve a new device of your account: both show the same code. On a
    /// device that is new itself, goes on with its own approval.
    Approve {
        /// On the new device: type the recovery code instead.
        #[arg(long, conflicts_with = "start_over")]
        recovery_code: bool,
        /// On the new device, with neither another device nor the recovery
        /// code: sign out every other device and start the account over.
        #[arg(long)]
        start_over: bool,
    },
    /// Make a new recovery code, which approves a new device when all others
    /// are lost. The one before stops working.
    RecoveryCode,
    /// Sign this device out and remove it from the account.
    Logout,
    /// Start Hopdir if it is not running: the app (in the tray) on
    /// Windows, else `hopdird`.
    Start,
    /// Stop Hopdir: quits the app when the app runs Hopdir (Windows,
    /// macOS); else stops `hopdird` (the service manager may start it again).
    Stop,
    /// What AI agents may see through `hopdir mcp` (off by default).
    Agents {
        #[command(subcommand)]
        action: Option<AgentsAction>,
        #[command(flatten)]
        out: Output,
    },
    /// Run the MCP server for AI agents on stdin/stdout. Add this command
    /// to your MCP client; see docs/mcp.md.
    Mcp,
    /// Install the newest version of Hopdir (runs `hopdird update`; the
    /// Windows app updates itself).
    Update {
        /// Only say whether a newer version exists.
        #[arg(long)]
        check: bool,
    },
    /// Phones that browse this computer on the home network (ADR 0037).
    Phone {
        #[command(subcommand)]
        action: PhoneAction,
        #[command(flatten)]
        out: Output,
    },
}

#[derive(Subcommand)]
enum PhoneAction {
    /// Pair a phone: shows the address, the certificate to install and a
    /// one-time code, valid for 10 minutes.
    Pair,
    /// The paired phones.
    List,
    /// Cut a phone off at once.
    Remove {
        /// Its name, as `hopdir phone list` shows it.
        name: String,
    },
}

#[derive(Subcommand)]
enum AgentsAction {
    /// Turn agent access on (only the allowed shares are visible).
    On,
    /// Turn agent access off.
    Off,
    /// Let agents see a share: `hopdir agents allow laptop/Documents`.
    Allow {
        /// device/share
        share: String,
    },
    /// Hide a share from agents again.
    Deny {
        /// device/share
        share: String,
    },
    /// Let agents copy files into this local folder (`copy_to_local`).
    AllowCopy {
        /// An existing folder.
        folder: PathBuf,
    },
    /// Stop agents copying into this folder.
    DenyCopy {
        /// The folder.
        folder: PathBuf,
    },
    /// Most text one `read_file` returns, in KiB (default 256, at most 4096).
    ReadLimit {
        /// KiB.
        kib: u64,
    },
    /// Show the last calls agents made.
    Log {
        /// How many.
        #[arg(short = 'n', long, default_value_t = 20)]
        lines: usize,
    },
}

#[derive(Subcommand)]
enum DevicesAction {
    /// Add a device: `hopdir devices add [name] <id> [--addr 192.168.1.20:7843]`.
    /// Once connected, it is shown by the name it gives itself
    /// (`hopdir name` on that device); the name given here is used until then.
    Add {
        /// `[NAME] ID`: an optional name, then the id printed by `hopdir id`
        /// on that device.
        #[arg(num_args = 1..=2, value_names = ["NAME", "ID"], required = true)]
        args: Vec<String>,
        /// Known address(es) ip:port; without one, LAN discovery finds it.
        #[arg(long = "addr")]
        addrs: Vec<std::net::SocketAddr>,
    },
    /// Remove a device; it is disconnected at once.
    Remove {
        /// Its name.
        name: String,
    },
}

#[derive(Subcommand)]
enum ServiceAction {
    /// Install and start `hopdird` as a per-user service.
    Install,
    /// Stop and remove the service.
    Uninstall,
    /// What the service manager reports.
    Status,
}

#[derive(Args, Clone, Copy)]
struct Output {
    /// Machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

type Result<T> = std::result::Result<T, String>;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let notice_home = match &cli.command {
        Command::Mcp | Command::Update { .. } => None,
        _ => match cli.home.clone() {
            Some(h) => Some(h),
            None => paths::config_dir().ok(),
        },
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("hopdir: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cli)) {
        Ok(()) => {
            if let Some(h) = notice_home {
                update_notice(&h);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("hopdir: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `1.2.3-beta.1` → (1, 2, 3, false): enough to compare releases.
fn version_key(v: &str) -> Option<(u64, u64, u64, bool)> {
    let (core, pre) = match v.split_once('-') {
        Some((c, _)) => (c, true),
        None => (v, false),
    };
    let mut it = core.split('.').map(|p| p.parse::<u64>().ok());
    Some((it.next()??, it.next()??, it.next()??, !pre))
}

/// One line on stderr when the daemon's daily check found a newer version:
/// at most once a day, only on a terminal, never with `--json` (README §5.8).
fn update_notice(home: &Path) {
    use std::io::IsTerminal as _;
    if !std::io::stderr().is_terminal() || std::env::args().any(|a| a == "--json") {
        return;
    }
    let Ok(bytes) = std::fs::read(home.join("update-check.json")) else {
        return;
    };
    let Some(latest) = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|v| v["latest"].as_str().map(str::to_owned))
    else {
        return;
    };
    let newer = match (version_key(&latest), version_key(env!("CARGO_PKG_VERSION"))) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    };
    let stamp = home.join("update-notice");
    let recent = std::fs::metadata(&stamp)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|d| d < Duration::from_secs(24 * 3600));
    if newer && !recent {
        if app_copy() {
            eprintln!("hopdir: version {latest} is available; update from the Hopdir app.");
        } else {
            eprintln!("hopdir: version {latest} is available; run `hopdir update`.");
        }
        let _ = std::fs::write(&stamp, latest.as_bytes());
    }
}

async fn connect(home: Option<&Path>) -> Result<Client> {
    let dir = config_dir(home)?;
    Client::connect(&dir).await.map_err(|e| match e {
        hopdir_ipc::ClientError::NotRunning(_) if app_copy() => {
            "Hopdir is not running: open the Hopdir app, or run `hopdir start`".to_owned()
        }
        e => e.to_string(),
    })
}

fn config_dir(home: Option<&Path>) -> Result<PathBuf> {
    match home {
        Some(d) => Ok(d.to_owned()),
        None => paths::config_dir().map_err(|e| e.to_string()),
    }
}

/// What `hopdir service` says where the Hopdir app runs Hopdir.
const NO_SERVICE: &str = "the Hopdir app runs Hopdir: there is no separate service. \
     It starts at sign-in with the app's \"Open Hopdir at login\" setting; `hopdir start` \
     opens it now";

/// This program, links followed.
fn own_exe() -> Option<PathBuf> {
    std::fs::canonicalize(std::env::current_exe().ok()?).ok()
}

/// Whether this copy belongs to the Hopdir app, which is then the daemon
/// (ADR 0059, 0066): on Windows its installer writes `install-source` =
/// `app` next to it (ADR 0038); on a Mac it lies inside `Hopdir.app`, next
/// to the app's own program, and is reached by a link (ADR 0087).
fn app_copy() -> bool {
    let Some(exe) = own_exe() else {
        return false;
    };
    if cfg!(windows) {
        return std::fs::read_to_string(exe.with_file_name("install-source"))
            .is_ok_and(|s| s.trim() == "app");
    }
    cfg!(target_os = "macos") && exe.with_file_name("hopdir-desktop").is_file()
}

/// The `Hopdir.app` this copy lies in, on a Mac.
fn mac_app_bundle() -> Option<PathBuf> {
    // Hopdir.app/Contents/MacOS/hopdir
    let exe = own_exe()?;
    let bundle = exe.parent()?.parent()?.parent()?;
    (cfg!(target_os = "macos") && bundle.extension().is_some_and(|e| e == "app"))
        .then(|| bundle.to_owned())
}

/// `hopdir start`: opens the Windows app in the tray, or starts `hopdird`
/// with no window, then waits until it answers.
async fn start(home: Option<&Path>) -> Result<()> {
    let dir = config_dir(home)?;
    if Client::connect(&dir).await.is_ok() {
        println!("Hopdir is running");
        return Ok(());
    }
    let mac_app = mac_app_bundle().filter(|_| app_copy());
    let (exe, args): (PathBuf, Vec<std::ffi::OsString>) = if let Some(bundle) = mac_app {
        // In the background, with no window.
        (
            PathBuf::from("/usr/bin/open"),
            vec![
                "-g".into(),
                "-a".into(),
                bundle.into(),
                "--args".into(),
                "--hidden".into(),
            ],
        )
    } else if app_copy() {
        let app = std::env::current_exe()
            .map_err(|e| e.to_string())?
            .with_file_name("hopdir-desktop.exe");
        (app, vec!["--hidden".into()])
    } else {
        let mut args: Vec<std::ffi::OsString> = vec!["run".into()];
        if let Some(h) = home {
            args.push("--home".into());
            args.push(std::path::absolute(h).map_err(|e| e.to_string())?.into());
        }
        (daemon_exe(), args)
    };
    let mut cmd = std::process::Command::new(&exe);
    cmd.args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        /// `CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW` (winbase.h).
        const FLAGS: u32 = 0x0000_0200 | 0x0800_0000;
        cmd.creation_flags(FLAGS);
    }
    cmd.spawn()
        .map_err(|e| format!("cannot start {}: {e}", exe.display()))?;
    for _ in 0..150 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if Client::connect(&dir).await.is_ok() {
            println!("Hopdir started");
            return Ok(());
        }
    }
    Err(format!(
        "started {}, but it does not answer yet; see `hopdir status` in a moment",
        exe.display()
    ))
}

async fn call(c: &Client, req: Request) -> Result<Response> {
    c.call(req).await.map_err(|e| e.to_string())
}

async fn phone(c: &Client, action: PhoneAction, out: Output) -> Result<()> {
    match action {
        PhoneAction::Pair => match call(c, Request::PhonePair).await? {
            Response::PhonePairing(p) => print_out(out, &p, || {
                println!("Pair a phone with {} (open for 10 minutes)", p.computer);
                println!();
                use std::io::IsTerminal as _;
                if !p.qr.is_empty() && std::io::stdout().is_terminal() && qr::enable_colors() {
                    println!("Scan this with the phone's camera to open the Hopdir app:");
                    println!();
                    for line in qr::draw(&p.qr) {
                        println!("  {line}");
                    }
                    println!();
                    println!("Or pair by hand:");
                    println!();
                }
                println!("1. In the Hopdir app, choose \"Home network only\" and type this");
                println!("   computer's address:");
                for a in &p.addresses {
                    println!("     {a}");
                }
                println!("2. Install the certificate the app opens. Its name must be:");
                println!("     {}", p.ca_name);
                println!("3. Type this code in the app:");
                println!("     {}", p.code);
                println!();
                println!(
                    "The phone reaches this computer on TCP port {} (and {} while pairing).",
                    p.port, p.ca_port
                );
            }),
            r => Err(unexpected(&r)),
        },
        PhoneAction::List => match call(c, Request::Phones).await? {
            Response::Phones { phones } => print_out(out, &phones, || {
                if phones.is_empty() {
                    eprintln!("no phone paired; pair one with `hopdir phone pair`");
                }
                for p in &phones {
                    println!("{}\t{}", p.name, p.os);
                }
            }),
            r => Err(unexpected(&r)),
        },
        PhoneAction::Remove { name } => {
            match call(c, Request::RemovePhone { name: name.clone() }).await? {
                Response::Removed { existed: true } => {
                    println!("removed {name:?}; it can no longer reach this computer");
                    Ok(())
                }
                Response::Removed { existed: false } => Err(format!("no phone named {name:?}")),
                r => Err(unexpected(&r)),
            }
        }
    }
}

async fn agents(c: &Client, action: Option<AgentsAction>, out: Output) -> Result<()> {
    let (mut settings, log) = match call(c, Request::Agents).await? {
        Response::Agents { settings, log } => (settings, log),
        r => return Err(unexpected(&r)),
    };
    let change = match action {
        None => false,
        Some(AgentsAction::Log { lines }) => {
            let text = match std::fs::read_to_string(&log) {
                Ok(t) => t,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                Err(e) => return Err(format!("{log}: {e}")),
            };
            let all: Vec<&str> = text.lines().collect();
            for l in &all[all.len().saturating_sub(lines)..] {
                println!("{l}");
            }
            if all.is_empty() {
                eprintln!("no agent calls yet ({log})");
            }
            return Ok(());
        }
        Some(AgentsAction::On) => {
            settings.enabled = true;
            true
        }
        Some(AgentsAction::Off) => {
            settings.enabled = false;
            true
        }
        Some(AgentsAction::Allow { share }) => {
            settings.shares.push(share);
            true
        }
        Some(AgentsAction::Deny { share }) => {
            settings.shares.retain(|s| *s != share);
            true
        }
        Some(AgentsAction::AllowCopy { folder }) => {
            let full =
                std::fs::canonicalize(&folder).map_err(|e| format!("{}: {e}", folder.display()))?;
            settings.copy_dirs.push(full.display().to_string());
            true
        }
        Some(AgentsAction::DenyCopy { folder }) => {
            let full = std::fs::canonicalize(&folder)
                .unwrap_or(folder)
                .display()
                .to_string();
            settings.copy_dirs.retain(|d| *d != full);
            true
        }
        Some(AgentsAction::ReadLimit { kib }) => {
            settings.read_max = Some(kib.saturating_mul(1024));
            true
        }
    };
    if change {
        match call(c, Request::SetAgents { settings }).await? {
            Response::Agents { settings: s, .. } => settings = s,
            r => return Err(unexpected(&r)),
        }
    }
    let value = serde_json::json!({ "settings": settings, "log": log });
    print_out(out, &value, || {
        println!(
            "agent access: {}",
            if settings.enabled { "on" } else { "off" }
        );
        if settings.shares.is_empty() {
            println!("shares agents see: none (`hopdir agents allow device/share`)");
        } else {
            println!("shares agents see:");
            for s in &settings.shares {
                println!("  {s}");
            }
        }
        println!("read limit: {}", human_size(settings.read_cap()));
        if settings.copy_dirs.is_empty() {
            println!("copy_to_local: off (`hopdir agents allow-copy <folder>`)");
        } else {
            println!("copy_to_local into:");
            for d in &settings.copy_dirs {
                println!("  {d}");
            }
        }
        println!("log: {log}");
    })
}

fn unexpected(r: &Response) -> String {
    format!("unexpected answer from the daemon: {r:?}")
}

async fn run(cli: Cli) -> Result<()> {
    if let Command::Service { action } = &cli.command {
        if app_copy() {
            return Err(NO_SERVICE.to_owned());
        }
        return service(action, cli.home.as_deref());
    }
    if let Command::Start = &cli.command {
        return start(cli.home.as_deref()).await;
    }
    if let Command::Update { .. } = &cli.command
        && app_copy()
    {
        println!(
            "Hopdir updates itself: open it and use Updates › Check for updates (or the tray menu)."
        );
        return Ok(());
    }
    if let Command::Update { check } = &cli.command {
        let mut args = vec!["update".to_owned()];
        if *check {
            args.push("--check".into());
        }
        if let Some(h) = cli.home.as_deref() {
            args.push("--home".into());
            args.push(
                std::path::absolute(h)
                    .map_err(|e| e.to_string())?
                    .display()
                    .to_string(),
            );
        }
        return run_daemon_tool(&args);
    }
    if let Command::Mcp = &cli.command {
        // stdout belongs to the MCP protocol from here on.
        let dir = match cli.home.as_deref() {
            Some(d) => d.to_owned(),
            None => paths::config_dir().map_err(|e| e.to_string())?,
        };
        return hopdir_mcp::serve_stdio(&dir).await;
    }
    let c = connect(cli.home.as_deref()).await?;
    match cli.command {
        Command::Service { .. } | Command::Start | Command::Mcp | Command::Update { .. } => Ok(()),
        Command::Agents { action, out } => agents(&c, action, out).await,
        Command::Phone { action, out } => phone(&c, action, out).await,
        Command::Status { out } => status(&c, out).await,
        Command::Id => match call(&c, Request::Status).await? {
            Response::Status(s) => {
                println!("{}", s.id);
                Ok(())
            }
            r => Err(unexpected(&r)),
        },
        Command::Devices { action, out } => devices(&c, action, out).await,
        Command::Share { path, name } => {
            let path = std::path::absolute(&path).map_err(|e| e.to_string())?;
            match call(
                &c,
                Request::Share {
                    path: path.display().to_string(),
                    name,
                },
            )
            .await?
            {
                Response::Shared { name } => {
                    println!("sharing {} as {name:?}", path.display());
                    Ok(())
                }
                r => Err(unexpected(&r)),
            }
        }
        Command::Unshare { name } => match call(&c, Request::Unshare { name: name.clone() }).await?
        {
            Response::Removed { existed: true } => {
                println!("stopped sharing {name:?}");
                Ok(())
            }
            Response::Removed { existed: false } => Err(format!("no share named {name:?}")),
            r => Err(unexpected(&r)),
        },
        Command::Mount { path } => {
            // A drive letter (`H:`) is passed as it is (Windows).
            let is_drive = |p: &std::path::Path| {
                let s = p.to_string_lossy();
                cfg!(windows) && s.len() == 2 && s.ends_with(':')
            };
            let path = path
                .map(|p| {
                    if is_drive(&p) {
                        Ok(p)
                    } else {
                        std::path::absolute(&p).map_err(|e| e.to_string())
                    }
                })
                .transpose()?
                .map(|p| p.display().to_string());
            match call(&c, Request::Mount { path }).await? {
                Response::Mounted { path } => {
                    println!("mounted on {path}");
                    Ok(())
                }
                r => Err(unexpected(&r)),
            }
        }
        Command::Unmount => match call(&c, Request::Unmount).await? {
            Response::Removed { existed: true } => {
                println!("unmounted");
                Ok(())
            }
            Response::Removed { existed: false } => Err("not mounted".into()),
            r => Err(unexpected(&r)),
        },
        Command::Shares { out } => match call(&c, Request::Shares).await? {
            Response::Shares { shares } => print_out(out, &shares, || {
                if shares.is_empty() {
                    eprintln!("nothing shared yet; share a folder with `hopdir share <folder>`");
                }
                for s in &shares {
                    match &s.missing {
                        None => println!("{}\t{}", s.name, s.path),
                        Some(_) => println!("{}\t{}\t(folder missing)", s.name, s.path),
                    }
                }
            }),
            r => Err(unexpected(&r)),
        },
        Command::Ls {
            remote,
            timing,
            out,
        } => ls(&c, remote, timing, out).await,
        Command::Cp {
            remote,
            local,
            recursive,
            no_resume,
            in_flight,
            chunk_kib,
            out,
        } => {
            let local = std::path::absolute(&local).map_err(|e| e.to_string())?;
            let req = Request::Copy {
                remote,
                local: local.display().to_string(),
                recursive,
                resume: !no_resume,
                in_flight: Some(in_flight.clamp(1, 256)),
                chunk: Some(chunk_kib.clamp(4, 64 * 1024) * 1024),
            };
            cp(&c, req, "copied", out).await
        }
        Command::Put {
            local,
            remote,
            recursive,
            force,
            out,
        } => {
            let local = std::path::absolute(&local).map_err(|e| e.to_string())?;
            let req = Request::Put {
                local: local.display().to_string(),
                remote,
                recursive,
                replace: force,
            };
            cp(&c, req, "sent", out).await
        }
        Command::Rm { remotes } => {
            for remote in remotes {
                call(
                    &c,
                    Request::Trash {
                        remote: remote.clone(),
                    },
                )
                .await
                .map_err(|e| format!("{remote}: {e}"))?;
                println!("moved {remote} to its computer's Trash");
            }
            Ok(())
        }
        Command::Mkdir { remote } => call(&c, Request::MakeDir { remote }).await.map(drop),
        Command::Mv { from, to } => call(&c, Request::Rename { from, to }).await.map(drop),
        Command::Access {
            device,
            access,
            out,
        } => {
            let req = match (device, access) {
                (Some(device), Some(a)) => Request::SetAccess {
                    device,
                    access: if a == "read" {
                        Access::Read
                    } else {
                        Access::Full
                    },
                },
                _ => Request::Access,
            };
            let r = call(&c, req).await?;
            let Response::Access { devices } = r else {
                return Err(unexpected(&r));
            };
            print_out(out, &devices, || {
                if devices.is_empty() {
                    eprintln!("no other devices yet");
                }
                for d in &devices {
                    let may = match d.access {
                        Access::Full => "full",
                        Access::Read => "read only",
                    };
                    println!("{}\t{}\t{may}\t{}", d.name, d.kind, d.id);
                }
            })
        }
        Command::Name { name: Some(name) } => {
            call(&c, Request::SetName { name }).await?;
            let Response::Status(s) = call(&c, Request::Status).await? else {
                return Err("unexpected reply".into());
            };
            println!(
                "this device is now {:?}; connected devices show the new name now",
                s.name
            );
            Ok(())
        }
        Command::Name { name: None } => {
            let Response::Status(s) = call(&c, Request::Status).await? else {
                return Err("unexpected reply".into());
            };
            println!("{}", s.name);
            Ok(())
        }
        Command::Icon { icon: Some(icon) } => {
            let chosen = Some(icon.clone()).filter(|i| i != "default");
            call(&c, Request::SetIcon { icon: chosen }).await?;
            println!("icon: {icon}");
            Ok(())
        }
        Command::Icon { icon: None } => {
            let Response::Status(s) = call(&c, Request::Status).await? else {
                return Err("unexpected reply".into());
            };
            println!("{}", s.icon.as_deref().unwrap_or("default"));
            Ok(())
        }
        Command::KeepAwake { state } => {
            let on = state == "on";
            call(&c, Request::SetKeepAwake { on }).await?;
            println!("keep awake: {state}");
            Ok(())
        }
        Command::Stats { state } => {
            let on = state == "on";
            call(&c, Request::SetStats { on }).await?;
            println!("counting this installation: {state}");
            Ok(())
        }
        Command::Pair => pair(&c).await,
        Command::Pause | Command::Resume => {
            let on = matches!(cli.command, Command::Pause);
            call(&c, Request::SetPaused { on }).await?;
            println!("{}", if on { "paused" } else { "resumed" });
            Ok(())
        }
        Command::CacheSize { mib } => {
            call(&c, Request::SetCacheSize { mib }).await?;
            match mib {
                0 => println!("cache off and deleted"),
                _ => println!("cache size: {}", human_size(mib << 20)),
            }
            Ok(())
        }
        Command::Login { server, name } => login(&c, server, name).await,
        Command::Approve {
            recovery_code,
            start_over,
        } => approve(&c, recovery_code, start_over).await,
        Command::RecoveryCode => recovery_code(&c).await,
        Command::Logout => match call(&c, Request::Logout).await? {
            Response::LoggedOut { server_notified } => {
                println!("signed out");
                if !server_notified {
                    eprintln!(
                        "note: the server could not be reached; remove this device on its web page"
                    );
                }
                Ok(())
            }
            r => Err(unexpected(&r)),
        },
        Command::Stop => {
            call(&c, Request::Stop).await?;
            println!(
                "{}",
                if app_copy() {
                    "Hopdir is quitting"
                } else {
                    "daemon stopping"
                }
            );
            Ok(())
        }
    }
}

async fn login(c: &Client, server: Option<String>, name: Option<String>) -> Result<()> {
    let r = c
        .call_with_events(Request::Login { server, name }, |e| {
            if let Event::LoginCode {
                code,
                url,
                url_complete,
            } = e
            {
                println!("To sign in, open {url} and enter the code {code}");
                println!("or open {url_complete}");
                println!("waiting…");
            }
        })
        .await
        .map_err(|e| e.to_string())?;
    let Response::LoggedIn(a) = r else {
        return Err(unexpected(&r));
    };
    println!(
        "signed in as {} on {}; this device is {:?}",
        a.email, a.server, a.device_name
    );
    // Its place in the account is known a moment later.
    for _ in 0..50 {
        let t = trust(c).await?;
        if t.stand == TrustStand::In {
            if !t.recovery {
                println!();
                recovery_code(c).await?;
            }
            return Ok(());
        }
        if t.asked {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if !std::io::stdin().is_terminal() {
        println!(
            "Now approve this device from one you already have: run `hopdir approve` on both."
        );
        return Ok(());
    }
    join(c).await
}

async fn trust(c: &Client) -> Result<TrustState> {
    let Response::Status(s) = call(c, Request::Status).await? else {
        return Err("unexpected answer".into());
    };
    s.account
        .and_then(|a| a.trust)
        .ok_or_else(|| "not signed in (`hopdir login`)".into())
}

async fn trust_act(c: &Client, act: TrustAct) -> Result<Option<String>> {
    match call(c, Request::Trust { act }).await? {
        Response::Trust { recovery_code } => Ok(recovery_code),
        r => Err(unexpected(&r)),
    }
}

/// Asks on the terminal and reads a line.
async fn ask(question: &str) -> Result<String> {
    print!("{question} ");
    let _ = std::io::stdout().flush();
    let line = tokio::task::spawn_blocking(|| {
        let mut l = String::new();
        std::io::stdin().read_line(&mut l).map(|_| l)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    Ok(line.trim().to_owned())
}

async fn yes(question: &str) -> Result<bool> {
    let a = ask(&format!("{question} [y/N]")).await?;
    Ok(matches!(a.as_str(), "y" | "Y" | "yes"))
}

async fn recovery_code(c: &Client) -> Result<()> {
    let code = trust_act(c, TrustAct::NewRecovery)
        .await?
        .ok_or("no code came back")?;
    println!("Your recovery code:\n\n    {code}\n");
    println!("Keep it somewhere safe, such as a password manager. If you lose all your devices,");
    println!("it approves a new one. It is shown only now and Hopdir keeps no copy; an older code");
    println!("no longer works.");
    Ok(())
}

/// `hopdir approve` (ADR 0107).
async fn approve(c: &Client, with_code: bool, start_over: bool) -> Result<()> {
    if with_code {
        let code = ask("Recovery code:").await?;
        trust_act(c, TrustAct::UseRecovery { code }).await?;
        return join(c).await;
    }
    if start_over {
        println!("Every other device is signed out and must be approved again from this one.");
        if yes("Start the account over?").await? {
            trust_act(c, TrustAct::Reset).await?;
            println!("Done. This is now the account's first device.\n");
            recovery_code(c).await?;
        }
        return Ok(());
    }
    if trust(c).await?.stand != TrustStand::In {
        return join(c).await;
    }
    let waiting = trust(c).await?.waiting;
    if waiting.is_empty() {
        println!("No device waits to be approved. Sign in on the new device first.");
    }
    for w in waiting {
        if !yes(&format!(
            "{} ({}) asks to join your account. Is it yours?",
            w.name, w.os
        ))
        .await?
        {
            continue;
        }
        let device = w.id;
        trust_act(
            c,
            TrustAct::Approve {
                device: device.clone(),
            },
        )
        .await?;
        println!("Waiting for the new device…");
        let code = loop {
            let t = trust(c).await?;
            let now = t.waiting.into_iter().find(|n| n.id == device && n.begun);
            match now {
                None => return Err(t.problem.unwrap_or_else(|| "the device is gone".into())),
                Some(TrustWaiting { code: Some(c), .. }) => break c,
                Some(_) => tokio::time::sleep(Duration::from_millis(300)).await,
            }
        };
        println!("\n    {code}\n");
        let same = yes(&format!("Does {} show the same code?", w.name)).await?;
        trust_act(c, TrustAct::Answer { device, same }).await?;
        if same {
            println!("Approved. Answer yes on {} as well.", w.name);
        } else {
            println!("Not approved; that device is signed out.");
        }
    }
    Ok(())
}

/// This device's own approval, until it is over.
async fn join(c: &Client) -> Result<()> {
    let mut told = false;
    let mut shown = None;
    loop {
        let t = trust(c).await?;
        if t.stand == TrustStand::In {
            println!("This device is approved.");
            return Ok(());
        }
        if !t.asked && t.problem.is_none() {
            trust_act(c, TrustAct::AskAgain).await?;
        }
        if let Some(p) = &t.problem {
            println!("{p}");
            if !yes("Ask for a new code?").await? {
                return Ok(());
            }
            trust_act(c, TrustAct::AskAgain).await?;
            continue;
        }
        if !told {
            told = true;
            if t.others_old {
                println!("Update Hopdir on a device you already have; it approves this one.");
            }
            println!(
                "Open Hopdir on a device you already have (or run `hopdir approve` there) and"
            );
            println!("approve this one. No other device? Press Ctrl+C, then run");
            println!("`hopdir approve --recovery-code` or, without that code, `--start-over`.");
        }
        if let (Some(code), false) = (&t.code, t.same)
            && shown.as_ref() != Some(code)
        {
            shown = Some(code.clone());
            println!("\n    {code}\n");
            let same = yes("Does the other device show the same code?").await?;
            trust_act(c, TrustAct::Joined { same }).await?;
            if same {
                println!("Waiting for the other device…");
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/// `hopdir pair`: opens the pairing window and asks about each device that
/// offers to pair (ADR 0086).
async fn pair(c: &Client) -> Result<()> {
    call(c, Request::PairStart).await?;
    println!("Pairing for 10 minutes. Run `hopdir pair` or press Pair on the other computer too.");
    let mut asked = std::collections::HashSet::new();
    let mut offered: Vec<(String, String)> = Vec::new();
    loop {
        let Response::Status(s) = call(c, Request::Status).await? else {
            return Err("unexpected answer".into());
        };
        let Some(p) = s.pairing else {
            println!();
            let paired: Vec<_> = offered
                .iter()
                .filter(|(_, id)| s.devices.iter().any(|d| &d.id == id))
                .map(|(name, _)| name.as_str())
                .collect();
            if paired.is_empty() {
                println!("The pairing window closed; nothing was paired.");
            } else {
                println!("Paired with {}.", paired.join(", "));
            }
            return Ok(());
        };
        let left = p.seconds_left;
        print!(
            "\rLooking for a computer in pairing mode… {}:{:02} left until the window closes ",
            left / 60,
            left % 60
        );
        let _ = std::io::stdout().flush();
        for o in p.offers {
            if !asked.insert(o.id) {
                continue;
            }
            offered.push((o.name.clone(), o.device_id.clone()));
            print!(
                "\n{} wants to pair. Code: {}\nDoes the other computer show the same code? Pair with it? [y/N] ",
                o.name, o.code
            );
            let _ = std::io::stdout().flush();
            let line = tokio::task::spawn_blocking(|| {
                let mut l = String::new();
                std::io::stdin().read_line(&mut l).map(|_| l)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            let accept = matches!(line.trim(), "y" | "Y" | "yes");
            if let Err(e) = call(c, Request::PairAnswer { id: o.id, accept }).await {
                println!("{e}");
            } else if accept {
                println!("Waiting for the other computer…");
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn status(c: &Client, out: Output) -> Result<()> {
    let started = Instant::now();
    let r = call(c, Request::Status).await?;
    let took = started.elapsed();
    let Response::Status(s) = r else {
        return Err(unexpected(&r));
    };
    print_out(out, &s, || {
        println!(
            "{} ({} pid {}, up {})",
            s.version,
            if app_copy() { "Hopdir app," } else { "daemon" },
            s.pid,
            duration(s.uptime_s)
        );
        println!("status: {}", summary::headline(&s));
        println!("this device: {} ({})", s.name, s.id);
        println!(
            "sharing {} folder(s); keep awake: {}",
            s.shares,
            if s.keep_awake { "on" } else { "off" }
        );
        if let Some(log) = &s.log_file {
            println!("log: {log}");
        }
        match &s.account {
            Some(a) => println!(
                "account: {} on {} as {:?} ({})",
                a.email,
                a.server,
                a.device_name,
                if a.connected {
                    "connected"
                } else {
                    "not connected"
                }
            ),
            None => println!("account: not signed in (`hopdir login`)"),
        }
        if let Some(a) = &s.account {
            if let Some(why) = &a.ended {
                println!("plan: {why}");
            } else if let Some(p) = &a.plan {
                let days = p.until.map(|u| ((u - unix_now()).max(0) + 86_399) / 86_400);
                match (p.state, days) {
                    (hopdir_proto::coord::PlanState::Trial, Some(d)) => {
                        println!("plan: free trial, {d} day(s) left");
                    }
                    (hopdir_proto::coord::PlanState::Trial, None) => println!("plan: free trial"),
                    (hopdir_proto::coord::PlanState::Paid, _) => match &p.name {
                        Some(name) => println!("plan: {name}"),
                        None => println!("plan: subscription active"),
                    },
                }
            }
        }
        match &s.mount {
            Some(m) => println!("mounted on {m}"),
            None => println!("not mounted (`hopdir mount`)"),
        }
        if let Some(v) = &s.update {
            println!("update: version {v} is available (`hopdir update`)");
        }
        match &s.cache {
            Some(c) => println!(
                "cache: {} of {} used, key in {} ({})",
                human_size(c.bytes),
                human_size(c.limit),
                c.key,
                c.dir
            ),
            None => println!("cache: off"),
        }
        if let Some(m) = &s.media {
            match (&m.version, &m.problem) {
                (Some(v), _) => println!(
                    "videos: ffmpeg {v}, {}",
                    if m.hardware.is_empty() {
                        "software encoding".to_owned()
                    } else {
                        format!("hardware: {}", m.hardware.join(", "))
                    }
                ),
                (None, Some(p)) => {
                    println!("videos: {p}; the phone plays only what it can play as it is")
                }
                (None, None) => {}
            }
        }
        print_devices(&s.devices);
        println!("(answered in {:.1} ms)", took.as_secs_f64() * 1e3);
    })
}

fn duration(s: u64) -> String {
    match s {
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min", s / 60),
        _ => format!("{} h {} min", s / 3600, s % 3600 / 60),
    }
}

fn print_devices(devices: &[DeviceInfo]) {
    if devices.is_empty() {
        println!("no other devices yet; add one with `hopdir devices add <name> <id>`");
    }
    for d in devices {
        let state = summary::device_state(d);
        let from = if d.source == "account" {
            " [account]"
        } else {
            ""
        };
        println!("  {}{from}\t{}\t{state}", d.name, d.id);
    }
}

async fn devices(c: &Client, action: Option<DevicesAction>, out: Output) -> Result<()> {
    match action {
        None => match call(c, Request::Devices).await? {
            Response::Devices { devices } => print_out(out, &devices, || print_devices(&devices)),
            r => Err(unexpected(&r)),
        },
        Some(DevicesAction::Add { args, addrs }) => {
            let (name, id) = match args.as_slice() {
                [name, id] => (name.clone(), id.clone()),
                [id] => (String::new(), id.clone()),
                _ => return Err("expected [NAME] ID".into()),
            };
            call(
                c,
                Request::AddDevice {
                    name: name.clone(),
                    id,
                    addrs: addrs.iter().map(ToString::to_string).collect(),
                },
            )
            .await?;
            if name.is_empty() {
                println!("added; it is shown by its own name once it connects");
            } else {
                println!("added {name}");
            }
            Ok(())
        }
        Some(DevicesAction::Remove { name }) => {
            match call(c, Request::RemoveDevice { name: name.clone() }).await? {
                Response::Removed { existed: true } => {
                    println!("removed {name}");
                    Ok(())
                }
                Response::Removed { existed: false } => Err(format!("no device named {name:?}")),
                r => Err(unexpected(&r)),
            }
        }
    }
}

async fn ls(c: &Client, remote: String, timing: bool, out: Output) -> Result<()> {
    let started = Instant::now();
    let r = call(c, Request::List { remote }).await?;
    let Response::Entries { entries } = r else {
        return Err(unexpected(&r));
    };
    if timing {
        eprintln!(
            "listed {} entries in {:.1} ms",
            entries.len(),
            started.elapsed().as_secs_f64() * 1e3
        );
    }
    print_out(out, &entries, || {
        for e in &entries {
            print_entry(e);
        }
    })
}

fn print_entry(e: &EntryInfo) {
    let kind = match e.kind.as_str() {
        "dir" => 'd',
        "file" => '-',
        _ => '?',
    };
    println!(
        "{kind} {:>10}  {}  {}{}",
        human_size(e.size),
        utc_minute(e.mtime_ns),
        e.name,
        if e.kind == "dir" { "/" } else { "" }
    );
}

#[derive(Serialize)]
struct CopyOut<'a> {
    #[serde(flatten)]
    summary: &'a CopySummary,
    mb_per_s: f64,
}

async fn cp(c: &Client, req: Request, done: &str, out: Output) -> Result<()> {
    let mut meter = Meter::new(out.json);
    let r = c
        .call_with_events(req, |e| {
            if let Event::CopyProgress { file, done, total } = e {
                meter.show(&file, done, total);
            }
        })
        .await
        .map_err(|e| e.to_string())?;
    let Response::Copied(s) = r else {
        return Err(unexpected(&r));
    };
    let mb_per_s = if s.seconds > 0.0 {
        (s.bytes - s.resumed_bytes) as f64 / s.seconds / 1e6
    } else {
        0.0
    };
    print_out(
        out,
        &CopyOut {
            summary: &s,
            mb_per_s,
        },
        || {
            eprintln!();
            println!(
                "{done} {} file(s), {} in {:.1} s ({mb_per_s:.1} MB/s){} -> {}",
                s.files,
                human_size(s.bytes),
                s.seconds,
                if s.resumed_bytes > 0 {
                    format!(", resumed after {}", human_size(s.resumed_bytes))
                } else {
                    String::new()
                },
                s.dest
            );
        },
    )
}

/// `hopdird`, next to this program or on the PATH.
fn daemon_exe() -> PathBuf {
    let exe_name = format!("hopdird{}", std::env::consts::EXE_SUFFIX);
    std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::canonicalize(p).ok())
        .and_then(|p| p.parent().map(|d| d.join(&exe_name)))
        .filter(|p| p.exists())
        .unwrap_or_else(|| PathBuf::from(&exe_name))
}

/// Runs `hopdird <args>` and prints what it printed (captured, because on
/// Windows hopdird has no console of its own).
fn run_daemon_tool(args: &[String]) -> Result<()> {
    let daemon = daemon_exe();
    if args[0] == "update" && !args.iter().any(|a| a == "--check") {
        eprintln!("updating; this can take a minute…");
    }
    let out = std::process::Command::new(&daemon)
        .args(args)
        .output()
        .map_err(|e| format!("cannot run {}: {e}", daemon.display()))?;
    print!("{}", String::from_utf8_lossy(&out.stdout));
    eprint!("{}", String::from_utf8_lossy(&out.stderr));
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{} {} failed", daemon.display(), args[0]))
    }
}

/// Runs `hopdird <action>`, found next to this program or on the PATH.
fn service(action: &ServiceAction, home: Option<&Path>) -> Result<()> {
    let daemon = daemon_exe();
    let verb = match action {
        ServiceAction::Install => "install",
        ServiceAction::Uninstall => "uninstall",
        ServiceAction::Status => "status",
    };
    let mut cmd = std::process::Command::new(&daemon);
    cmd.arg(verb);
    if let (ServiceAction::Install, Some(h)) = (action, home) {
        cmd.arg("--home")
            .arg(std::path::absolute(h).map_err(|e| e.to_string())?);
    }
    // Captured, because on Windows hopdird has no console of its own.
    let out = cmd
        .output()
        .map_err(|e| format!("cannot run {}: {e}", daemon.display()))?;
    print!("{}", String::from_utf8_lossy(&out.stdout));
    eprint!("{}", String::from_utf8_lossy(&out.stderr));
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{} {verb} failed", daemon.display()))
    }
}

/// Progress on stderr, at most 10 updates per second.
struct Meter {
    quiet: bool,
    last: Option<Instant>,
    start: Instant,
}

impl Meter {
    fn new(quiet: bool) -> Self {
        Self {
            quiet,
            last: None,
            start: Instant::now(),
        }
    }

    fn show(&mut self, name: &str, done: u64, total: u64) {
        if self.quiet {
            return;
        }
        let now = Instant::now();
        if done < total
            && self
                .last
                .is_some_and(|l| now - l < Duration::from_millis(100))
        {
            return;
        }
        self.last = Some(now);
        let pct = (done * 100).checked_div(total).unwrap_or(100);
        let secs = (now - self.start).as_secs_f64();
        let rate = if secs > 0.0 {
            done as f64 / secs / 1e6
        } else {
            0.0
        };
        let mut err = std::io::stderr();
        let _ = write!(
            err,
            "\r{name}: {pct:3}%  {} / {}  {rate:.1} MB/s   ",
            human_size(done),
            human_size(total),
        );
        let _ = err.flush();
    }
}

fn print_out<T: Serialize + ?Sized>(out: Output, value: &T, human: impl FnOnce()) -> Result<()> {
    if out.json {
        let s = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
        println!("{s}");
    } else {
        human();
    }
    Ok(())
}

fn human_size(n: u64) -> String {
    summary::human_size(n)
}

/// `YYYY-MM-DD HH:MM` in UTC for nanoseconds since the epoch.
fn utc_minute(ns: i64) -> String {
    let secs = ns.div_euclid(1_000_000_000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60
    )
}

/// Seconds since 1970.
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(utc_minute(0), "1970-01-01 00:00");
        assert_eq!(
            utc_minute(1_700_000_000 * 1_000_000_000),
            "2023-11-14 22:13"
        );
        assert_eq!(utc_minute(-60 * 1_000_000_000), "1969-12-31 23:59");
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(1536), "1.5 KiB");
        assert_eq!(duration(59), "59 s");
        assert_eq!(duration(3_700), "1 h 1 min");
    }

    #[test]
    fn versions_compare() {
        assert!(version_key("1.2.0") > version_key("1.1.9"));
        assert!(version_key("1.2.0") > version_key("1.2.0-beta.1"));
        assert!(version_key("0.10.0") > version_key("0.9.9"));
        assert_eq!(version_key("junk"), None);
    }

    #[test]
    fn cli_parses() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
