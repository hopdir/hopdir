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
use hopdir_coordinator::{Config, Coordinator, Store, auth, now};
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
    }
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
