//! What each of the user's other devices may do on this computer (ADR
//! 0076): everything, or only read. Decided here, by the computer that has
//! the files, and kept in `access.toml`. A device that is not in the file
//! may only read.

use std::{collections::HashSet, io};

use hopdir_ipc::Access;
use iroh::PublicKey;
use serde::{Deserialize, Serialize};

use crate::{Home, devices::write_atomic};

/// One device's entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Its id: the public key of a computer or a phone of the account, or
    /// `phone-…` for a phone paired on the home network.
    pub id: String,
    /// Its name when the entry was made, for whoever reads the file.
    #[serde(default)]
    pub name: String,
    /// What it may do.
    pub access: Access,
}

/// `access.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessBook {
    /// Devices whose access was chosen.
    #[serde(default, rename = "device")]
    pub devices: Vec<Entry>,
}

impl AccessBook {
    /// Reads the file; missing means everyone may only read. A file
    /// that cannot be read is an error, so that no choice is lost unseen.
    pub fn load(home: &Home) -> io::Result<Self> {
        let file = home.access_file();
        match std::fs::read_to_string(&file) {
            Ok(t) => {
                toml::from_str(&t).map_err(|e| io::Error::other(format!("{}: {e}", file.display())))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    /// Writes the file.
    pub fn save(&self, home: &Home) -> io::Result<()> {
        let body = toml::to_string(self).map_err(|e| io::Error::other(e.to_string()))?;
        let text = format!(
            "# What other devices may do here: \"full\" or \"read\" (hopdir access).\n\
             # Devices that are not listed may only read.\n\n{body}"
        );
        home.ensure()?;
        write_atomic(&home.access_file(), text.as_bytes())
    }

    /// What `id` may do.
    pub fn of(&self, id: &str) -> Access {
        self.devices
            .iter()
            .find(|d| d.id == id)
            .map_or(Access::default(), |d| d.access)
    }

    /// Sets it. Only reading is the default, so it needs no entry.
    pub fn set(&mut self, id: &str, name: &str, access: Access) {
        self.devices.retain(|d| d.id != id);
        if access != Access::default() {
            self.devices.push(Entry {
                id: id.to_owned(),
                name: name.to_owned(),
                access,
            });
        }
    }

    /// The keys of the devices that may change files.
    pub fn writers(&self) -> HashSet<PublicKey> {
        self.devices
            .iter()
            .filter(|d| self.of(&d.id) == Access::Full)
            .filter_map(|d| d.id.parse().ok())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn only_reading_unless_set_and_kept_in_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path());
        let key = hopdir_net::DeviceKey::generate().public();
        let mut b = AccessBook::load(&home).unwrap();
        assert_eq!(b.of(&key.to_string()), Access::Read);
        assert!(b.writers().is_empty());
        b.set(&key.to_string(), "laptop", Access::Full);
        b.set("phone-0011", "iPhone", Access::Full);
        b.save(&home).unwrap();
        let mut b = AccessBook::load(&home).unwrap();
        assert_eq!(b.of(&key.to_string()), Access::Full);
        assert_eq!(b.of("phone-0011"), Access::Full);
        assert_eq!(b.writers(), [key].into());
        b.set(&key.to_string(), "laptop", Access::Read);
        assert!(b.writers().is_empty());
        assert_eq!(b.devices.len(), 1);
        // A damaged file is not taken for an empty one.
        std::fs::write(home.access_file(), "[[device]]\nid = 1").unwrap();
        assert!(AccessBook::load(&home).is_err());
    }
}
