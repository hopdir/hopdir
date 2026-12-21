//! `hopdird`, the desktop daemon: a thin host around `hopdir-core`
//! (README §5.1, ADR 0023, ADR 0024). It sets up logging and signals and
//! runs [`hopdir_core::Daemon`]; everything else is in the core.
//!
//! ```text
//! hopdird [run] [--home DIR]     run in the foreground (what the service runs)
//! hopdird install [--home DIR]   install and start the per-user service
//! hopdird uninstall              stop and remove it
//! hopdird status                 what the service manager reports
//! hopdird update [--check]       install a newer version (ADR 0038)
//! ```

// On Windows the service runs without a console window.
#![cfg_attr(windows, windows_subsystem = "windows")]
// Printing to the terminal is part of this binary's job.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::{
    fs::{File, OpenOptions},
    io,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Mutex,
};

use clap::{Parser, Subcommand};
use hopdir_core::{Daemon, Home, ipc::paths, service};
use tracing_subscriber::{EnvFilter, fmt, layer::SubscriberExt as _, util::SubscriberInitExt as _};

/// The log is moved to `hopdird.log.1` when it grows past this at start.
const LOG_ROTATE_BYTES: u64 = 10 << 20;

#[derive(Parser)]
#[command(name = "hopdird", version, about = "Hopdir daemon")]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run in the foreground until stopped.
    Run {
        /// Configuration folder (default: HOPDIR_HOME or the OS default).
        #[arg(long)]
        home: Option<PathBuf>,
    },
    /// Install and start the per-user service.
    Install {
        /// Configuration folder for the service, if not the default.
        #[arg(long)]
        home: Option<PathBuf>,
    },
    /// Stop and remove the service.
    Uninstall,
    /// Show what the service manager reports.
    Status,
    /// Install the newest version from the update channel, then restart
    /// the daemon; the old version comes back if the new one fails.
    Update {
        /// Only say whether a newer version exists.
        #[arg(long)]
        check: bool,
        /// Configuration folder, if not the default.
        #[arg(long)]
        home: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let args = Args::parse();
    let result = match args.command.unwrap_or(Command::Run { home: None }) {
        Command::Run { home } => run(home),
        Command::Install { home } => install(home),
        Command::Uninstall => service::uninstall().map_err(|e| e.to_string()),
        Command::Status => status(),
        Command::Update { check, home } => update(check, home),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hopdird: {e}");
            tracing::error!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn install(home: Option<PathBuf>) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let home = home
        .map(|h| std::path::absolute(h).map_err(|e| e.to_string()))
        .transpose()?;
    let state =
        service::install(&service::InstallOptions { exe, home }).map_err(|e| e.to_string())?;
    println!(
        "installed ({}); {}",
        state.location,
        if state.running { "running" } else { "starting" }
    );
    Ok(())
}

fn update(check: bool, home: Option<PathBuf>) -> Result<(), String> {
    use hopdir_core::update::{self, Outcome};
    let home_arg = home.clone();
    let home = match home {
        Some(h) => Home::at(h),
        None => Home::locate().map_err(|e| e.to_string())?,
    };
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|e| e.to_string())?;
    let dir = exe
        .parent()
        .ok_or("cannot tell where hopdird is installed")?
        .to_owned();
    let plan = update::Plan::for_this_build(home.clone(), dir).map_err(|e| e.to_string())?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let restart = || {
        let (home, exe, home_arg) = (home.clone(), exe.clone(), home_arg.clone());
        async move { restart_daemon(&home, home_arg.as_deref(), &exe).await }
    };
    let healthy = |to: String| {
        let home = home.clone();
        async move {
            let Ok(c) = hopdir_core::ipc::Client::connect(home.dir()).await else {
                return false;
            };
            c.daemon_version() == format!("hopdir {to}") && update::Pending::load(&home).is_none()
        }
    };
    if !check {
        println!("checking {} ({})…", plan.channel, plan.base);
    }
    match rt
        .block_on(update::run(&plan, check, restart, healthy))
        .map_err(|e| e.to_string())?
    {
        Outcome::UpToDate(v) => println!("Hopdir {v} is up to date."),
        Outcome::Available { version, notes } => {
            println!(
                "Hopdir {version} is available (this is {}).",
                update::VERSION
            );
            if !notes.trim().is_empty() {
                println!("\n{}", notes.trim());
            }
            println!("\nInstall it with `hopdir update`.");
        }
        Outcome::Advice { version, advice } => {
            println!("Hopdir {version} is available. {advice}");
        }
        Outcome::Updated { from, to } => {
            println!("Updated Hopdir {from} → {to}; the daemon runs the new version.")
        }
        Outcome::RolledBack { to } => {
            return Err(format!(
                "Hopdir {to} was installed but did not start; version {} is back. See the daemon log.",
                update::VERSION
            ));
        }
    }
    Ok(())
}

/// Restarts the daemon after its files changed: through the service if
/// installed, else by stopping the running one and starting the new file.
async fn restart_daemon(home: &Home, home_arg: Option<&Path>, exe: &Path) -> io::Result<()> {
    if service::status().is_ok_and(|s| s.installed) {
        return service::restart();
    }
    if let Ok(c) = hopdir_core::ipc::Client::connect(home.dir()).await {
        let _ = c.call(hopdir_core::ipc::Request::Stop).await;
        for _ in 0..50 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            if hopdir_core::ipc::Client::connect(home.dir()).await.is_err() {
                break;
            }
        }
    }
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("run");
    if let Some(h) = home_arg {
        cmd.arg("--home").arg(h);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
}

fn status() -> Result<(), String> {
    let s = service::status().map_err(|e| e.to_string())?;
    println!(
        "{} ({}){}",
        if s.installed {
            "installed"
        } else {
            "not installed"
        },
        s.location,
        if s.running { ", running" } else { "" }
    );
    Ok(())
}

fn run(home: Option<PathBuf>) -> Result<(), String> {
    // `--home DIR` acts like `HOPDIR_HOME=DIR`: config there, logs in DIR/logs.
    let (home, log_dir) = match home {
        Some(h) => (Home::at(&h), Ok(h.join("logs"))),
        None => (Home::locate().map_err(|e| e.to_string())?, paths::log_dir()),
    };
    let log_file = init_logging(log_dir.ok());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        let daemon = Daemon::start(home, log_file.clone())
            .await
            .map_err(|e| e.to_string())?;
        tracing::info!(version = env!("CARGO_PKG_VERSION"), log = ?log_file, "hopdird started");
        daemon
            .run(shutdown_signal())
            .await
            .map_err(|e| e.to_string())
    })
}

/// Logs to the per-OS log folder and to stderr. Returns the log file, if
/// it could be opened.
fn init_logging(log_dir: Option<PathBuf>) -> Option<PathBuf> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,iroh=warn,noq=warn,noq_proto=warn"));
    let file = log_dir.and_then(|dir| open_log(&dir).ok().map(|f| (dir.join("hopdird.log"), f)));
    let stderr = fmt::layer().with_writer(io::stderr).with_target(false);
    let registry = tracing_subscriber::registry().with(filter).with(stderr);
    match file {
        Some((path, f)) => {
            registry
                .with(fmt::layer().with_ansi(false).with_writer(Mutex::new(f)))
                .init();
            Some(path)
        }
        None => {
            registry.init();
            None
        }
    }
}

fn open_log(dir: &Path) -> io::Result<File> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join("hopdird.log");
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > LOG_ROTATE_BYTES) {
        let _ = std::fs::rename(&path, dir.join("hopdird.log.1"));
    }
    OpenOptions::new().create(true).append(true).open(path)
}

/// Ctrl-C, and SIGTERM on Unix (what service managers send).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
