//! The user's other devices, from `devices.toml`, until the coordinator
//! provides them (milestone 06).
//!
//! ```toml
//! [[device]]
//! name = "laptop"
//! key = "c0ffee…"                 # what `hopdir id` prints on that device
//! addrs = ["192.168.1.20:7843"]   # optional: without it, LAN discovery finds it
//! ```
//!
//! Every device listed here is allowed to connect (README §11).

use std::{
    collections::{BTreeMap, HashMap},
    fmt::Write as _,
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    str::FromStr,
};

use iroh::{EndpointAddr, PublicKey};
use serde::Deserialize;

/// One known device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// Name the user types (`hopdir ls laptop/…`).
    pub name: String,
    /// Its public key (device id).
    pub key: PublicKey,
    /// Known direct addresses, if any.
    pub addrs: Vec<SocketAddr>,
}

impl Device {
    /// The address to dial.
    pub fn endpoint_addr(&self) -> EndpointAddr {
        self.addrs
            .iter()
            .fold(EndpointAddr::new(self.key), |a, ip| a.with_ip_addr(*ip))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    device: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    key: String,
    #[serde(default)]
    addrs: Vec<String>,
}

/// The devices known to this device, by name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceBook {
    devices: BTreeMap<String, Device>,
}

impl DeviceBook {
    /// Reads `devices.toml`. A missing file means no devices.
    pub fn load(file: &Path) -> Result<Self, DeviceError> {
        match std::fs::read_to_string(file) {
            Ok(text) => Self::parse(&text),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(DeviceError::Read(file.to_owned(), e)),
        }
    }

    /// Parses the file's text.
    pub fn parse(text: &str) -> Result<Self, DeviceError> {
        let file: File = toml::from_str(text).map_err(|e| DeviceError::Syntax(e.to_string()))?;
        let mut book = Self::default();
        for e in file.device {
            let key = PublicKey::from_str(e.key.trim())
                .map_err(|err| DeviceError::BadKey(e.name.clone(), err.to_string()))?;
            let addrs = e
                .addrs
                .iter()
                .map(|a| {
                    a.parse::<SocketAddr>()
                        .map_err(|_| DeviceError::BadAddr(e.name.clone(), a.clone()))
                })
                .collect::<Result<_, _>>()?;
            book.insert(Device {
                name: e.name,
                key,
                addrs,
            })?;
        }
        Ok(book)
    }

    /// Adds a device. Names must be unique and usable in remote paths.
    pub fn insert(&mut self, device: Device) -> Result<(), DeviceError> {
        if device.name.is_empty()
            || device.name.contains(['/', '\\', ':'])
            || device.name.chars().any(char::is_control)
        {
            return Err(DeviceError::BadName(device.name));
        }
        if self.devices.values().any(|d| d.key == device.key) {
            return Err(DeviceError::DuplicateKey(device.name));
        }
        if self.devices.contains_key(&device.name) {
            return Err(DeviceError::DuplicateName(device.name));
        }
        self.devices.insert(device.name.clone(), device);
        Ok(())
    }

    /// Removes a device by name.
    pub fn remove(&mut self, name: &str) -> Option<Device> {
        self.devices.remove(name)
    }

    /// Removes the device with this key.
    pub fn remove_key(&mut self, key: &PublicKey) -> Option<Device> {
        let name = self.by_key(key)?.name.clone();
        self.devices.remove(&name)
    }

    /// A device by name.
    pub fn get(&self, name: &str) -> Option<&Device> {
        self.devices.get(name)
    }

    /// A device by key.
    pub fn by_key(&self, key: &PublicKey) -> Option<&Device> {
        self.devices.values().find(|d| &d.key == key)
    }

    /// All devices, by name.
    pub fn iter(&self) -> impl Iterator<Item = &Device> {
        self.devices.values()
    }

    /// The file's text for these devices.
    pub fn to_toml(&self) -> String {
        let mut out = String::from("# Devices this device talks to (hopdir devices add/remove).\n");
        for d in self.devices.values() {
            let _ = write!(
                out,
                "\n[[device]]\nname = {}\nkey = \"{}\"\n",
                toml_string(&d.name),
                d.key
            );
            if !d.addrs.is_empty() {
                let addrs: Vec<String> = d.addrs.iter().map(|a| format!("\"{a}\"")).collect();
                let _ = writeln!(out, "addrs = [{}]", addrs.join(", "));
            }
        }
        out
    }

    /// Writes the file atomically.
    pub fn save(&self, file: &Path) -> io::Result<()> {
        write_atomic(file, self.to_toml().as_bytes())
    }

    /// The same devices, each named by the name it gave itself where one is
    /// known (ADR 0041). Clashes are numbered ` (2)`, ` (3)`… in key order.
    pub fn with_names(&self, names: &HashMap<PublicKey, String>) -> Self {
        let mut all: Vec<Device> = self.devices.values().cloned().collect();
        all.sort_by_key(|d| *d.key.as_bytes());
        let mut out = Self::default();
        for mut d in all {
            let base = names.get(&d.key).cloned().unwrap_or_else(|| d.name.clone());
            let mut name = base.clone();
            let mut n = 2;
            while out.devices.contains_key(&name) {
                name = format!("{base} ({n})");
                n += 1;
            }
            d.name = name;
            out.devices.insert(d.name.clone(), d);
        }
        out
    }
}

/// Longest device name kept, in characters (ADR 0041).
pub const NAME_MAX: usize = 64;

/// A device name as given by the user or another device, made usable in
/// paths: `/`, `\` and `:` become `-`, control characters are dropped, the
/// ends are trimmed and it is cut to [`NAME_MAX`] characters. `None` if
/// nothing is left.
pub fn clean_name(raw: &str) -> Option<String> {
    let mapped: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| {
            if matches!(c, '/' | '\\' | ':') {
                '-'
            } else {
                c
            }
        })
        .collect();
    let cut: String = mapped.trim().chars().take(NAME_MAX).collect();
    let cut = cut.trim_end().to_owned();
    (!cut.is_empty()).then_some(cut)
}

/// This computer's default name (ADR 0041): on macOS the computer name
/// people see in Finder and System Settings, elsewhere the host name, without
/// a `.local` ending.
pub fn default_name() -> String {
    #[cfg(target_os = "macos")]
    if let Ok(out) = std::process::Command::new("/usr/sbin/scutil")
        .args(["--get", "ComputerName"])
        .output()
        && out.status.success()
        && let Some(n) = clean_name(&String::from_utf8_lossy(&out.stdout))
    {
        return n;
    }
    host_name(&gethostname::gethostname().to_string_lossy())
}

fn host_name(raw: &str) -> String {
    let raw = raw.trim();
    let short = raw.strip_suffix(".local").unwrap_or(raw);
    clean_name(short).unwrap_or_else(|| "computer".to_owned())
}

/// The label of a device that has not said its name yet: the start of its id.
pub fn placeholder_name(key: &PublicKey) -> String {
    key.to_string().chars().take(8).collect()
}

/// A TOML basic string.
fn toml_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Writes `data` to `file` via a temporary file and a rename.
pub(crate) fn write_atomic(file: &Path, data: &[u8]) -> io::Result<()> {
    let dir = file.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.tmp",
        file.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("hopdir")
    ));
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, file)
}

/// A problem with `devices.toml`.
#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    /// Cannot read the file.
    #[error("cannot read {0}: {1}")]
    Read(PathBuf, io::Error),
    /// Not valid TOML or unknown keys.
    #[error("devices file: {0}")]
    Syntax(String),
    /// A key does not parse.
    #[error("device {0:?}: invalid key: {1}")]
    BadKey(String, String),
    /// An address does not parse.
    #[error("device {0:?}: invalid address {1:?} (expected ip:port)")]
    BadAddr(String, String),
    /// Empty, or contains `/`, `\`, `:` or control characters.
    #[error("invalid device name {0:?}")]
    BadName(String),
    /// Two devices with one name.
    #[error("two devices are named {0:?}")]
    DuplicateName(String),
    /// Two names for one key.
    #[error("device {0:?} has the same key as another device")]
    DuplicateKey(String),
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn removed_by_key_whatever_its_name() {
        let key: PublicKey = "e36ac0bc42a6d98a8a4a43f3385062814d6afdb9a17144c4ff65ebe17d5ecdd8"
            .parse()
            .unwrap();
        let mut book = DeviceBook::default();
        book.insert(Device {
            name: "mac".into(),
            key,
            addrs: Vec::new(),
        })
        .unwrap();
        assert!(book.remove_key(&key).is_some_and(|d| d.name == "mac"));
        assert!(book.remove_key(&key).is_none());
        assert!(book.get("mac").is_none());
    }

    fn key() -> PublicKey {
        hopdir_net::DeviceKey::generate().public()
    }

    #[test]
    fn host_names_lose_dot_local() {
        assert_eq!(host_name("BG-Mac-2.local\n"), "BG-Mac-2");
        assert_eq!(host_name("nas.example.com"), "nas.example.com");
        assert_eq!(host_name(""), "computer");
        assert!(!default_name().is_empty());
    }

    #[test]
    fn names_are_cleaned() {
        assert_eq!(
            clean_name("  Pavel's Mac  ").as_deref(),
            Some("Pavel's Mac")
        );
        assert_eq!(clean_name("a/b\\c:d").as_deref(), Some("a-b-c-d"));
        assert_eq!(clean_name("x\u{0}y\n").as_deref(), Some("xy"));
        assert_eq!(clean_name(" \t ").as_deref(), None);
        assert_eq!(
            clean_name(&"é".repeat(100)).unwrap().chars().count(),
            NAME_MAX
        );
    }

    #[test]
    fn learned_names_win_and_clashes_are_numbered() {
        let (a, b, c) = (key(), key(), key());
        let mut book = DeviceBook::default();
        for (name, k) in [("typed-a", a), ("typed-b", b), ("typed-c", c)] {
            book.insert(Device {
                name: name.into(),
                key: k,
                addrs: vec![],
            })
            .unwrap();
        }
        let names = HashMap::from([(a, "Studio".to_owned()), (b, "Studio".to_owned())]);
        let named = book.with_names(&names);
        assert_eq!(named.by_key(&c).unwrap().name, "typed-c");
        let mut studios = [&a, &b];
        studios.sort_by_key(|k| *k.as_bytes());
        assert_eq!(named.by_key(studios[0]).unwrap().name, "Studio");
        assert_eq!(named.by_key(studios[1]).unwrap().name, "Studio (2)");
        assert!(named.get("Studio (2)").is_some());
    }

    #[test]
    fn round_trips_through_the_file() {
        let mut book = DeviceBook::default();
        book.insert(Device {
            name: "laptop \"work\"".into(),
            key: key(),
            addrs: vec!["192.168.1.2:7843".parse().unwrap()],
        })
        .unwrap();
        book.insert(Device {
            name: "nas".into(),
            key: key(),
            addrs: vec![],
        })
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("devices.toml");
        book.save(&f).unwrap();
        assert_eq!(DeviceBook::load(&f).unwrap(), book);
        let laptop = book.get("laptop \"work\"").unwrap();
        assert_eq!(book.by_key(&laptop.key).unwrap().name, laptop.name);
        assert_eq!(laptop.endpoint_addr().ip_addrs().count(), 1);
    }

    #[test]
    fn refuses_bad_entries() {
        let k = key();
        for text in [
            "[[device]]\nname = \"a\"\nkey = \"nope\"\n".to_owned(),
            format!("[[device]]\nname = \"a/b\"\nkey = \"{k}\"\n"),
            format!("[[device]]\nname = \"a\"\nkey = \"{k}\"\naddrs = [\"host\"]\n"),
            format!(
                "[[device]]\nname = \"a\"\nkey = \"{k}\"\n[[device]]\nname = \"b\"\nkey = \"{k}\"\n"
            ),
            format!("[[device]]\nname = \"a\"\nkey = \"{k}\"\nextra = 1\n"),
        ] {
            assert!(DeviceBook::parse(&text).is_err(), "{text}");
        }
        assert!(
            DeviceBook::load(Path::new("/no/such/hopdir/devices.toml"))
                .unwrap()
                .iter()
                .next()
                .is_none()
        );
    }
}
