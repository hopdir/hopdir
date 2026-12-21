//! The cache's encryption key (README §11 "Cache at rest", ADR 0026).
//!
//! One random 256-bit key per device, kept in the OS credential store:
//! Keychain on macOS, Credential Manager on Windows, the Secret Service on
//! Linux. Where there is none (a Linux server without a desktop session),
//! the key lives in a file next to the device key, readable only by the
//! user, and [`KeySource::File`] says so.

use std::{io, path::Path};

/// Service name of the credential store entry.
const SERVICE: &str = "hopdir";

/// Where the key was found or put.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySource {
    /// The OS credential store.
    Keychain,
    /// A file (no credential store available).
    File,
    /// Given by the caller (tests, embedding).
    Given,
}

impl KeySource {
    /// For status output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Keychain => "keychain",
            Self::File => "file",
            Self::Given => "given",
        }
    }
}

/// A cache key. Never printed.
#[derive(Clone)]
pub struct CacheKey {
    bytes: [u8; 32],
    source: KeySource,
}

impl std::fmt::Debug for CacheKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheKey")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl CacheKey {
    /// A key from bytes (tests, embedding).
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self {
            bytes,
            source: KeySource::Given,
        }
    }

    /// Where it came from.
    pub fn source(&self) -> KeySource {
        self.source
    }

    /// A subkey for one purpose.
    pub(crate) fn derive(&self, purpose: &str) -> [u8; 32] {
        blake3::derive_key(purpose, &self.bytes)
    }

    /// The key for `device` (its id), from the credential store or else
    /// from `fallback_file`, created if missing. Blocks (the credential
    /// store may ask the OS).
    pub fn load_or_create(device: &str, fallback_file: &Path) -> io::Result<Self> {
        let account = format!("cache-key:{device}");
        match keychain_get_or_create(&account) {
            Ok(bytes) => {
                // A key that moved into the keychain leaves no file behind.
                let _ = std::fs::remove_file(fallback_file);
                return Ok(Self {
                    bytes,
                    source: KeySource::Keychain,
                });
            }
            Err(e) => {
                tracing::info!(error = %e, "no OS credential store; cache key kept in a file")
            }
        }
        Ok(Self {
            bytes: file_get_or_create(fallback_file)?,
            source: KeySource::File,
        })
    }

    /// The key from `file` only, created if missing (tests, and hosts
    /// that must not touch the credential store).
    pub fn load_or_create_file_only(file: &Path) -> io::Result<Self> {
        Ok(Self {
            bytes: file_get_or_create(file)?,
            source: KeySource::File,
        })
    }

    /// Deletes the key for `device` from the credential store and the file.
    pub fn delete(device: &str, fallback_file: &Path) {
        if let Ok(e) = keyring::Entry::new(SERVICE, &format!("cache-key:{device}")) {
            let _ = e.delete_credential();
        }
        let _ = std::fs::remove_file(fallback_file);
    }
}

fn random() -> io::Result<[u8; 32]> {
    let mut b = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b)
        .map_err(|_| io::Error::other("no randomness"))?;
    Ok(b)
}

fn keychain_get_or_create(account: &str) -> Result<[u8; 32], String> {
    if std::env::var_os("HOPDIR_NO_KEYCHAIN").is_some() {
        return Err("disabled by HOPDIR_NO_KEYCHAIN".into());
    }
    let entry = keyring::Entry::new(SERVICE, account).map_err(|e| e.to_string())?;
    match entry.get_secret() {
        Ok(s) if s.len() == 32 => {
            let mut b = [0u8; 32];
            b.copy_from_slice(&s);
            Ok(b)
        }
        Ok(_) | Err(keyring::Error::NoEntry) => {
            let b = random().map_err(|e| e.to_string())?;
            entry.set_secret(&b).map_err(|e| e.to_string())?;
            // Read back: some stores accept and drop silently.
            match entry.get_secret() {
                Ok(s) if s == b => Ok(b),
                _ => Err("the credential store did not keep the key".into()),
            }
        }
        Err(e) => Err(e.to_string()),
    }
}

fn file_get_or_create(path: &Path) -> io::Result<[u8; 32]> {
    match std::fs::read(path) {
        Ok(b) if b.len() == 32 => {
            let mut k = [0u8; 32];
            k.copy_from_slice(&b);
            return Ok(k);
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let k = random()?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    write_private(&tmp, &k)?;
    std::fs::rename(&tmp, path)?;
    Ok(k)
}

#[cfg(unix)]
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::{io::Write as _, os::unix::fs::OpenOptionsExt as _};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)
}

/// On Windows the file inherits the user profile's ACL (only the user and
/// administrators), like the device key.
#[cfg(not(unix))]
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    std::fs::write(path, data)
}
