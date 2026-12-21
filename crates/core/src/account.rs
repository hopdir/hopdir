//! `account.toml`: which coordinator this device is signed in to (ADR 0025).
//! It holds the device token, so it is private to the user (mode 0600 on
//! Unix, inside the 0700 configuration folder).

use std::io;

use serde::{Deserialize, Serialize};

use crate::Home;

/// The hosted coordinator.
pub const DEFAULT_SERVER: &str = "https://api.hopdir.com";

/// A signed-in device.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    /// Coordinator URL.
    pub server: String,
    /// The account's e-mail address.
    pub email: String,
    /// This device's id at the coordinator.
    pub device_id: String,
    /// This device's name in the account.
    pub device_name: String,
    /// Bearer token for the device API.
    pub token: String,
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account")
            .field("server", &self.server)
            .field("email", &self.email)
            .field("device_id", &self.device_id)
            .field("device_name", &self.device_name)
            .finish_non_exhaustive()
    }
}

impl Account {
    /// Reads `account.toml`; `None` when signed out.
    pub fn load(home: &Home) -> io::Result<Option<Self>> {
        match std::fs::read_to_string(home.account_file()) {
            Ok(t) => toml::from_str(&t).map(Some).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("account.toml: {e}"))
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Writes `account.toml`.
    pub fn save(&self, home: &Home) -> io::Result<()> {
        home.ensure()?;
        let text = toml::to_string(self).map_err(|e| io::Error::other(e.to_string()))?;
        let file = home.account_file();
        crate::devices::write_atomic(&file, text.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    /// Deletes `account.toml` (signed out).
    pub fn remove(home: &Home) -> io::Result<()> {
        match std::fs::remove_file(home.account_file()) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn round_trip_and_privacy() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path());
        assert!(Account::load(&home).unwrap().is_none());
        let a = Account {
            server: "https://x".into(),
            email: "a@b".into(),
            device_id: "d".into(),
            device_name: "laptop".into(),
            token: "hdt_secret".into(),
        };
        a.save(&home).unwrap();
        assert_eq!(Account::load(&home).unwrap().unwrap(), a);
        assert!(!format!("{a:?}").contains("hdt_secret"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(home.account_file())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        Account::remove(&home).unwrap();
        Account::remove(&home).unwrap();
        assert!(Account::load(&home).unwrap().is_none());
    }
}
