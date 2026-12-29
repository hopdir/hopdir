//! `hopdir-server`: runs the coordinator and the embedded relay (README §5.7,
//! ADR 0025).
//!
//! ```text
//! hopdir-server run [--config hopdir-server.toml]
//! hopdir-server user add <email>      # local accounts; password from stdin
//! hopdir-server check [--config …]    # validate the configuration and database
//! ```

// Printing is this binary's job.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::{io::BufRead as _, path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand};
use hopdir_coordinator::{Config, Coordinator, Store, auth, billing::PLANS, now};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "hopdir-server",
    version,
    about = "Hopdir coordinator and relay"
)]
struct Cli {
    /// Configuration file.
    #[arg(
        long,
        global = true,
        env = "HOPDIR_CONFIG",
        default_value = "hopdir-server.toml"
    )]
    config: PathBuf,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Serve (default).
    Run,
    /// Check the configuration and the database, then exit.
    Check,
    /// The number of accounts, and the installation counts (ADR 0085) from
    /// `[stats] collect = true`.
    Stats,
    /// Manage built-in accounts.
    User {
        #[command(subcommand)]
        action: UserAction,
    },
}

#[derive(Subcommand)]
enum UserAction {
    /// Create an account or set its password. The password is read from
    /// standard input (one line).
    Add {
        /// E-mail address.
        email: String,
    },
    /// Set until when an account's subscription is paid, on a server with
    /// `[billing] enabled = true` (ADR 0083), until payments set it.
    Paid {
        /// E-mail address.
        email: String,
        /// Last paid day, `YYYY-MM-DD` (paid through its end, UTC), or
        /// `none` to remove the subscription.
        until: String,
        /// The plan it is for: Personal, Family or Team. Kept as it was if
        /// not given.
        #[arg(long, value_parser = plan_name)]
        plan: Option<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,iroh_relay=warn,sqlx=warn")),
        )
        .init();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("hopdir-server: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hopdir-server: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    let config = Config::load(&cli.config).map_err(|e| e.to_string())?;
    match cli.command.unwrap_or(Command::Run) {
        Command::Run => {
            let server = Coordinator::start(config)
                .await
                .map_err(|e| e.to_string())?;
            shutdown_signal().await;
            tracing::info!("stopping");
            server.shutdown().await;
            Ok(())
        }
        Command::Check => {
            let store = Store::open(&config.database)
                .await
                .map_err(|e| e.to_string())?;
            hopdir_coordinator::App::new(config, store.clone()).map_err(|e| e.to_string())?;
            println!("configuration and {} database OK", store.backend());
            Ok(())
        }
        Command::Stats => {
            let store = Store::open(&config.database)
                .await
                .map_err(|e| e.to_string())?;
            let s = store
                .install_stats(now())
                .await
                .map_err(|e| e.to_string())?;
            println!("accounts: {}", s.accounts);
            println!(
                "installations: {} ({} new in the last 7 days; seen on 2 or more days)",
                s.total, s.new_7
            );
            println!("ids that sent anything: {}", s.pinged);
            println!(
                "active: {} today, {} in 7 days, {} in 30 days",
                s.active_1, s.active_7, s.active_30
            );
            let list = |v: &[(String, i64)]| {
                v.iter()
                    .map(|(k, n)| format!("{k} {n}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            println!("by system: {}", list(&s.by_os));
            println!("versions in use (30 days): {}", list(&s.versions));
            Ok(())
        }
        Command::User {
            action: UserAction::Add { email },
        } => {
            if !config.sign_in.local {
                eprintln!("note: [sign_in] local = true is needed for this account to sign in");
            }
            let mut password = String::new();
            std::io::stdin()
                .lock()
                .read_line(&mut password)
                .map_err(|e| e.to_string())?;
            let password = password.trim_end_matches(['\r', '\n']);
            if password.chars().count() < 10 {
                return Err("the password needs at least 10 characters".into());
            }
            let store = Store::open(&config.database)
                .await
                .map_err(|e| e.to_string())?;
            let account = store
                .account_for_email(&email, now())
                .await
                .map_err(|e| e.to_string())?;
            let hash = auth::hash_password(password).map_err(|e| e.to_string())?;
            store
                .set_password(&account.id, &hash)
                .await
                .map_err(|e| e.to_string())?;
            println!("password set for {}", account.email);
            Ok(())
        }
        Command::User {
            action: UserAction::Paid { email, until, plan },
        } => {
            let until = match until.as_str() {
                "none" => None,
                d => {
                    Some(day_end(d).ok_or_else(|| format!("{d:?} is not a date like 2027-12-31"))?)
                }
            };
            if !config.billing.enabled {
                eprintln!("note: [billing] enabled = true is needed for this to have any effect");
            }
            let store = Store::open(&config.database)
                .await
                .map_err(|e| e.to_string())?;
            if !store
                .set_paid_until(&email, until, plan.as_deref())
                .await
                .map_err(|e| e.to_string())?
            {
                return Err(format!("no account with the e-mail {email}"));
            }
            match until {
                Some(_) => println!("{email} is paid through the end of that day (UTC)"),
                None => println!("{email} has no subscription now"),
            }
            Ok(())
        }
    }
}

/// One of the plans, however its letters are typed.
fn plan_name(s: &str) -> Result<String, String> {
    PLANS
        .iter()
        .find(|p| p.eq_ignore_ascii_case(s))
        .map(|p| (*p).to_owned())
        .ok_or_else(|| format!("the plans are {}", PLANS.join(", ")))
}

/// The end of a `YYYY-MM-DD` day in UTC, as Unix seconds (the first second
/// of the next day).
fn day_end(s: &str) -> Option<i64> {
    let mut it = s.splitn(3, '-').map(str::parse::<i64>);
    let (y, m, d) = (it.next()?.ok()?, it.next()?.ok()?, it.next()?.ok()?);
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Days from 1970-01-01 (Howard Hinnant's days_from_civil).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some((days + 1) * 86_400)
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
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

#[cfg(test)]
mod tests {
    use super::day_end;

    #[test]
    fn dates_end_at_midnight_utc() {
        assert_eq!(day_end("1970-01-01"), Some(86_400));
        // 2027-01-01 00:00 UTC is 1798761600.
        assert_eq!(day_end("2026-12-31"), Some(1_798_761_600));
        assert_eq!(day_end("2026-13-01"), None);
        assert_eq!(day_end("soon"), None);
    }
}
