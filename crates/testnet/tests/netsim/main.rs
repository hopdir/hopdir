//! Network simulation scenarios for milestone 02 (ADR 0019).
//!
//! Run: `cargo test -p hopdir-testnet` (all) or
//! `cargo test -p hopdir-testnet -- holepunch` (scenarios whose name contains
//! "holepunch"). Measured numbers are printed per scenario; copy them into
//! the plan file's Notes and docs/benchmarks.md.

#![allow(clippy::unwrap_used, clippy::print_stdout, clippy::print_stderr)] // Test runner output.

#[cfg(target_os = "linux")]
mod scenarios;
#[cfg(target_os = "linux")]
mod sim;

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("netsim: network simulation runs on Linux only; skipped.");
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use std::{process::ExitCode, time::Instant};

    let required = std::env::var("HOPDIR_NETSIM_REQUIRED").is_ok_and(|v| v == "1");
    let skip = |why: String| {
        if required {
            eprintln!("netsim: FAILED: {why} (HOPDIR_NETSIM_REQUIRED=1)");
            ExitCode::FAILURE
        } else {
            println!("netsim: SKIPPED: {why}. Set HOPDIR_NETSIM_REQUIRED=1 to make this an error.");
            ExitCode::SUCCESS
        }
    };

    for tool in ["tc", "nft"] {
        if !on_path(tool) {
            return skip(format!(
                "`{tool}` not found (install iproute2 and nftables)"
            ));
        }
    }
    // Must happen before any thread exists, which is why this test has its own main.
    if let Err(e) = patchbay::init_userns() {
        return skip(format!("cannot enter a user namespace: {e:#}"));
    }

    let filter: Option<String> = std::env::args().skip(1).find(|a| !a.starts_with('-'));
    let list = std::env::args().any(|a| a == "--list");
    let selected: Vec<_> = scenarios::ALL
        .iter()
        .filter(|(name, _)| filter.as_deref().is_none_or(|f| name.contains(f)))
        .collect();
    if list {
        for (name, _) in &selected {
            println!("{name}: test");
        }
        return ExitCode::SUCCESS;
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return skip(format!("tokio runtime: {e}")),
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "warn,iroh=error,noq=error".into()),
        )
        .with_test_writer()
        .try_init();

    println!("\nrunning {} netsim scenarios", selected.len());
    let mut failed = Vec::new();
    for (name, run) in selected {
        let start = Instant::now();
        let result = rt.block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(180), run())
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("scenario timed out after 180 s")))
        });
        let took = start.elapsed();
        match result {
            Ok(summary) if summary.starts_with("SKIPPED") => {
                println!("netsim {name} ... skipped\n    {summary}")
            }
            Ok(summary) => println!("netsim {name} ... ok ({took:.1?})\n    {summary}"),
            Err(e) => {
                println!("netsim {name} ... FAILED ({took:.1?})\n    {e:#}");
                failed.push(*name);
            }
        }
    }
    if failed.is_empty() {
        println!("\nnetsim result: ok");
        ExitCode::SUCCESS
    } else {
        println!("\nnetsim result: FAILED: {failed:?}");
        ExitCode::FAILURE
    }
}

#[cfg(target_os = "linux")]
fn on_path(name: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|d| d.join(name).is_file()))
}
