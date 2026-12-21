//! Counting installations (ADR 0085): official releases send a random
//! installation id, the system and the version to Hopdir's server, at the
//! first start and then once a day. Nothing else: no account, no device
//! id, no names, no files. Off with `hopdir stats off`, the switch in the
//! app, or `HOPDIR_NO_STATS=1`; development builds and tests never send.

use std::time::Duration;

use hopdir_proto::coord::{STATS_URL, StatsPing};

use crate::{Home, Settings};

/// The environment variable that turns counting off.
pub const NO_STATS_ENV: &str = "HOPDIR_NO_STATS";

/// Whether counting is on for this home.
pub fn enabled(settings: &Settings) -> bool {
    settings.stats != Some(false) && std::env::var_os(NO_STATS_ENV).is_none_or(|v| v.is_empty())
}

/// This installation's random id, made at the first call.
pub fn install_id(home: &Home) -> std::io::Result<String> {
    let path = home.dir().join("install-id");
    if let Ok(s) = std::fs::read_to_string(&path) {
        let s = s.trim();
        if s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(s.to_owned());
        }
    }
    let id = hex::encode(rand::random::<[u8; 16]>());
    std::fs::write(&path, &id)?;
    Ok(id)
}

/// What is sent.
pub fn ping(id: String) -> StatsPing {
    StatsPing {
        install: id,
        os: match std::env::consts::OS {
            "windows" | "macos" | "linux" => std::env::consts::OS.to_owned(),
            _ => "other".to_owned(),
        },
        arch: match std::env::consts::ARCH {
            "x86_64" | "aarch64" => std::env::consts::ARCH.to_owned(),
            _ => "other".to_owned(),
        },
        version: env!("CARGO_PKG_VERSION").to_owned(),
    }
}

/// Sends the ping a minute after the start and then once a day, while
/// `alive` lives and counting stays on. Official releases only.
pub async fn daily(home: Home, alive: std::sync::Weak<impl Send + Sync>) {
    if crate::update::BUILD_DATE.is_none() {
        return;
    }
    let http = crate::coord::http_client();
    let mut wait = Duration::from_secs(60);
    loop {
        tokio::time::sleep(wait).await;
        if alive.upgrade().is_none() {
            return;
        }
        wait = Duration::from_secs(24 * 3600);
        if !enabled(&Settings::load(&home).unwrap_or_default()) {
            continue;
        }
        let id = match install_id(&home) {
            Ok(id) => id,
            Err(e) => {
                tracing::debug!(error = %e, "no installation id");
                continue;
            }
        };
        match http.post(STATS_URL).json(&ping(id)).send().await {
            Ok(r) => tracing::debug!(status = %r.status(), "counted"),
            Err(e) => {
                tracing::debug!(error = %e, "counting failed");
                // Offline: try again in an hour, not tomorrow.
                wait = Duration::from_secs(3600);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_id_is_made_once_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().to_owned());
        std::fs::create_dir_all(home.dir()).unwrap();
        let a = install_id(&home).unwrap();
        assert_eq!(a.len(), 32);
        assert_eq!(install_id(&home).unwrap(), a);
        let p = ping(a.clone());
        assert_eq!(p.install, a);
        assert!(["windows", "macos", "linux", "other"].contains(&p.os.as_str()));
    }

    #[test]
    fn the_setting_turns_it_off() {
        let off = Settings {
            stats: Some(false),
            ..Settings::default()
        };
        assert!(!enabled(&off));
    }
}
