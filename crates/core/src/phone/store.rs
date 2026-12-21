//! `phones.toml`: the phones paired on the home network (ADR 0037). Only a
//! hash of each phone's token is kept.

use std::{io, path::Path};

use serde::{Deserialize, Serialize};
use sha2::Digest as _;

/// One paired phone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Phone {
    /// Its name, unique on this computer.
    pub name: String,
    /// `ios` or `android`.
    pub os: String,
    /// When it was paired (Unix seconds).
    pub created: u64,
    /// SHA-256 of its token, hex.
    pub token_sha256: String,
}

impl Phone {
    /// What identifies this pairing in `access.toml` (ADR 0076).
    pub fn id(&self) -> String {
        format!("phone-{}", self.token_sha256.get(..16).unwrap_or_default())
    }
}

/// Every paired phone.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Phones {
    /// By pairing time.
    #[serde(default, rename = "phone")]
    pub phones: Vec<Phone>,
}

/// SHA-256 of `token`, hex.
pub fn hash(token: &str) -> String {
    hex::encode(sha2::Sha256::digest(token.as_bytes()))
}

impl Phones {
    /// Reads `file`; missing means none.
    pub fn load(file: &Path) -> io::Result<Self> {
        match std::fs::read_to_string(file) {
            Ok(t) => {
                toml::from_str(&t).map_err(|e| io::Error::other(format!("{}: {e}", file.display())))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    /// Writes `file`, readable by this user only.
    pub fn save(&self, file: &Path) -> io::Result<()> {
        let text = toml::to_string(self).map_err(|e| io::Error::other(e.to_string()))?;
        super::tls::write_private(file, text.as_bytes())
    }

    /// Every phone's id and name.
    pub fn entries(&self) -> Vec<(String, String)> {
        self.phones
            .iter()
            .map(|p| (p.id(), p.name.clone()))
            .collect()
    }

    /// The phone whose token is `token`.
    pub fn by_token(&self, token: &str) -> Option<&Phone> {
        let h = hash(token);
        self.phones.iter().find(|p| p.token_sha256 == h)
    }

    /// `name`, or `name (2)`, `name (3)`… if taken.
    pub fn unique_name(&self, name: &str) -> String {
        let name = name.trim();
        let name = if name.is_empty() { "Phone" } else { name };
        let name: String = name.chars().filter(|c| !c.is_control()).take(64).collect();
        let taken = |n: &str| self.phones.iter().any(|p| p.name == n);
        if !taken(&name) {
            return name;
        }
        (2..)
            .map(|i| format!("{name} ({i})"))
            .find(|n| !taken(n))
            .unwrap_or(name)
    }

    /// Removes `name`; whether it was there.
    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.phones.len();
        self.phones.retain(|p| p.name != name);
        self.phones.len() != before
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_tokens_and_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("phones.toml");
        let mut ps = Phones::load(&file).unwrap();
        assert!(ps.phones.is_empty());
        for _ in 0..2 {
            let name = ps.unique_name("Pixel 8");
            ps.phones.push(Phone {
                name,
                os: "android".into(),
                created: 1,
                token_sha256: hash(&format!("t{}", ps.phones.len())),
            });
        }
        assert_eq!(ps.phones[1].name, "Pixel 8 (2)");
        ps.save(&file).unwrap();
        let back = Phones::load(&file).unwrap();
        assert_eq!(back, ps);
        assert_eq!(back.by_token("t1").unwrap().name, "Pixel 8 (2)");
        assert!(back.by_token("t9").is_none());
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(!text.contains("\"t1\""));
        let mut ps = back;
        assert!(ps.remove("Pixel 8"));
        assert!(!ps.remove("Pixel 8"));
    }
}
