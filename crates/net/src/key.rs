//! The device's persistent key pair (README §11, ADR 0018).
//!
//! The public half is the device's identity: other devices dial it and the
//! allow-list names it. The secret half is stored in a file that only the
//! current user can read.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use iroh::{PublicKey, SecretKey};

const HEADER: &str = "hopdir-device-key v1";

/// Errors reading or writing the device key file.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// File system error.
    #[error("device key file {path}: {source}")]
    Io {
        /// The key file.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
    /// The file exists but is not a valid key file.
    #[error("device key file {path} is not a valid Hopdir key file")]
    Invalid {
        /// The key file.
        path: PathBuf,
    },
}

/// The device's key pair.
#[derive(Clone)]
pub struct DeviceKey {
    secret: SecretKey,
}

impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the secret.
        write!(f, "DeviceKey({})", self.public().fmt_short())
    }
}

impl DeviceKey {
    /// A new random key, not stored anywhere. For tests and simulations.
    pub fn generate() -> Self {
        Self {
            secret: SecretKey::generate(),
        }
    }

    /// Loads the key at `path`, or creates and stores a new one if the file does not exist.
    pub fn load_or_create(path: &Path) -> Result<Self, KeyError> {
        match fs::read_to_string(path) {
            Ok(text) => Self::parse(&text).ok_or_else(|| KeyError::Invalid {
                path: path.to_owned(),
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let key = Self::generate();
                key.store(path).map_err(|source| KeyError::Io {
                    path: path.to_owned(),
                    source,
                })?;
                Ok(key)
            }
            Err(source) => Err(KeyError::Io {
                path: path.to_owned(),
                source,
            }),
        }
    }

    /// The public key, which is the device id.
    pub fn public(&self) -> PublicKey {
        self.secret.public()
    }

    /// Signs `msg` with the device key (Ed25519), e.g. to prove to the
    /// coordinator that this device holds its key.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.secret.sign(msg).to_bytes()
    }

    /// The key itself, for what signs with it (`hopdir-trust`).
    pub fn secret_key(&self) -> SecretKey {
        self.secret.clone()
    }

    pub(crate) fn secret(&self) -> &SecretKey {
        &self.secret
    }

    fn parse(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        if lines.next()?.trim() != HEADER {
            return None;
        }
        let hex = lines.next()?.trim();
        if hex.len() != 64 {
            return None;
        }
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
        }
        Some(Self {
            secret: SecretKey::from_bytes(&bytes),
        })
    }

    fn encode(&self) -> String {
        let hex: String = self
            .secret
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("{HEADER}\n{hex}\n")
    }

    /// Writes the key atomically: a private temporary file in the same
    /// directory, then a rename. Never overwrites an existing key.
    fn store(&self, path: &Path) -> io::Result<()> {
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(dir)?;
        let tmp = dir.join(format!(
            ".{}.tmp-{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("device-key"),
            std::process::id()
        ));
        {
            let mut f = private_file::create_new(&tmp)?;
            f.write_all(self.encode().as_bytes())?;
            f.sync_all()?;
        }
        // Refuse to replace a key that appeared meanwhile: losing a device
        // key changes the device's identity.
        if path.exists() {
            let _ = fs::remove_file(&tmp);
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "a device key was created concurrently",
            ));
        }
        fs::rename(&tmp, path)
    }
}

#[cfg(unix)]
mod private_file {
    use std::{fs, io, os::unix::fs::OpenOptionsExt, path::Path};

    /// Creates a new file readable and writable by the owner only (0600).
    pub fn create_new(path: &Path) -> io::Result<fs::File> {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
}

#[cfg(not(unix))]
mod private_file {
    use std::{fs, io, path::Path};

    /// Creates a new file. On Windows the key lives under the user's
    /// profile (`%LOCALAPPDATA%`), whose default ACL already limits access to
    /// the user, SYSTEM and Administrators (ADR 0018).
    pub fn create_new(path: &Path) -> io::Result<fs::File> {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_then_reloads_the_same_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("device.key");
        let a = DeviceKey::load_or_create(&path).unwrap();
        let b = DeviceKey::load_or_create(&path).unwrap();
        assert_eq!(a.public(), b.public());
        let leftovers: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(leftovers.len(), 1, "temporary file left behind");
    }

    #[cfg(unix)]
    #[test]
    fn key_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        DeviceKey::load_or_create(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn corrupt_file_is_an_error_not_a_new_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        fs::write(&path, "garbage").unwrap();
        assert!(matches!(
            DeviceKey::load_or_create(&path),
            Err(KeyError::Invalid { .. })
        ));
        // The corrupt file is left alone for the user to inspect.
        assert_eq!(fs::read_to_string(&path).unwrap(), "garbage");
    }

    #[test]
    fn debug_does_not_leak_the_secret() {
        let k = DeviceKey::generate();
        let hex = k.encode();
        let secret_hex = hex.lines().nth(1).unwrap();
        assert!(!format!("{k:?}").contains(secret_hex));
    }
}
