//! The icon of a computer's folder: the one its user chose, or one by its
//! operating system (ADR 0112).
//!
//! Each file manager reads a folder's icon from files in it, asked for by
//! name. A mount answers for them in the folder of each computer and never
//! lists them, so they are not seen, copied or sent anywhere:
//!
//! - Explorer: `desktop.ini`, which names an `.ico` next to it.
//! - Finder: the resource fork of `Icon\r` (in its AppleDouble twin
//!   `._Icon\r`), and a flag in the folder's own twin `._name`.
//! - Dolphin: `.directory`, which names a `.png` next to it. GNOME's Files
//!   and its relatives keep the icon in the user's own metadata instead,
//!   which the FUSE mount sets to the same `.png`.
//!
//! `scripts/make-computer-icons.py` draws the icons.

use std::sync::OnceLock;

/// The icon of a computer: the one its user chose, or by its system.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Icon {
    /// A monitor; Windows.
    Pc,
    /// A laptop; macOS.
    Laptop,
    /// A small box.
    Mini,
    /// A server.
    Server,
    /// A penguin; Linux.
    Penguin,
    /// A grey monitor: the system is another one, or not known.
    Unknown,
}

/// The icon and text files of one icon.
struct Files {
    ico: (&'static str, &'static [u8]),
    desktop_ini: &'static [u8],
    png: (&'static str, &'static [u8]),
    directory: &'static [u8],
    icns: &'static [u8],
}

macro_rules! files {
    ($name:literal) => {
        Files {
            ico: (
                concat!("hopdir-", $name, ".ico"),
                include_bytes!(concat!("../assets/computers/", $name, ".ico")),
            ),
            desktop_ini: concat!(
                "[.ShellClassInfo]\r\nIconResource=hopdir-",
                $name,
                ".ico,0\r\n"
            )
            .as_bytes(),
            png: (
                concat!(".hopdir-", $name, ".png"),
                include_bytes!(concat!("../assets/computers/", $name, ".png")),
            ),
            directory: concat!("[Desktop Entry]\nIcon=./.hopdir-", $name, ".png\n").as_bytes(),
            icns: include_bytes!(concat!("../assets/computers/", $name, ".icns")),
        }
    };
}

static PC: Files = files!("pc");
static LAPTOP: Files = files!("laptop");
static MINI: Files = files!("mini");
static SERVER: Files = files!("server");
static PENGUIN: Files = files!("penguin");
static UNKNOWN: Files = files!("unknown");

impl Icon {
    const ALL: [Self; 6] = [
        Self::Pc,
        Self::Laptop,
        Self::Mini,
        Self::Server,
        Self::Penguin,
        Self::Unknown,
    ];

    /// The icon `chosen` for a computer (one of
    /// [`hopdir_proto::coord::COMPUTER_ICONS`]), or else the one of its
    /// system `os`. A name from a newer version counts as not chosen.
    pub fn of(chosen: Option<&str>, os: Option<&str>) -> Self {
        match chosen {
            Some("pc") => Self::Pc,
            Some("laptop") => Self::Laptop,
            Some("mini") => Self::Mini,
            Some("server") => Self::Server,
            Some("penguin") => Self::Penguin,
            _ => match os {
                Some("windows") => Self::Pc,
                Some("macos") => Self::Laptop,
                Some("linux") => Self::Penguin,
                _ => Self::Unknown,
            },
        }
    }

    fn files(self) -> &'static Files {
        match self {
            Self::Pc => &PC,
            Self::Laptop => &LAPTOP,
            Self::Mini => &MINI,
            Self::Server => &SERVER,
            Self::Penguin => &PENGUIN,
            Self::Unknown => &UNKNOWN,
        }
    }

    /// What Explorer finds as `name` in the folder of a computer with this icon.
    pub fn explorer_file(self, name: &str) -> Option<&'static [u8]> {
        if name.eq_ignore_ascii_case(crate::win::DESKTOP_INI) {
            return Some(self.files().desktop_ini);
        }
        // Every icon, not only this one: after another choice, an open
        // Explorer window still asks for the one it knows.
        Self::ALL
            .iter()
            .map(|i| i.files().ico)
            .find(|(ico, _)| name.eq_ignore_ascii_case(ico))
            .map(|(_, content)| content)
    }

    /// The hidden file `name` in the folder of a computer with this icon on Linux.
    pub fn linux_file(self, name: &str) -> Option<LinuxFile> {
        [LinuxFile::Directory, LinuxFile::Icon]
            .into_iter()
            .find(|f| self.linux_name(*f) == name)
    }

    /// The name of a hidden file on Linux.
    pub fn linux_name(self, file: LinuxFile) -> &'static str {
        match file {
            LinuxFile::Directory => ".directory",
            LinuxFile::Icon => self.files().png.0,
        }
    }

    /// The content of a hidden file on Linux.
    pub fn linux_content(self, file: LinuxFile) -> &'static [u8] {
        match file {
            LinuxFile::Directory => self.files().directory,
            LinuxFile::Icon => self.files().png.1,
        }
    }

    /// `._Icon\r`: the AppleDouble file whose resource fork holds the icon.
    pub fn finder_icon(self) -> &'static [u8] {
        static MADE: [OnceLock<Vec<u8>>; 6] = [const { OnceLock::new() }; 6];
        MADE[self as usize].get_or_init(|| apple_double(INVISIBLE, &icon_fork(self.files().icns)))
    }
}

/// A hidden file in the folder of a computer on Linux.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinuxFile {
    /// `.directory`, read by Dolphin.
    Directory,
    /// The icon.
    Icon,
}

/// Finder flag of a folder or volume with an icon of its own.
pub(crate) const HAS_CUSTOM_ICON: u16 = 0x0400;
/// Finder flag of a file that is not shown.
const INVISIBLE: u16 = 0x4000;

/// The name of the file in a folder that holds its icon on macOS.
pub(crate) const FINDER_ICON: &str = "Icon\r";

/// An AppleDouble file laid out as macOS writes one: Finder info with
/// `flags`, an empty extended-attribute header, then the resource `fork`.
/// macOS ignores a shorter one-entry file.
pub(crate) fn apple_double(flags: u16, fork: &[u8]) -> Vec<u8> {
    const FINDER_INFO_AT: usize = 0x32;
    const FORK_AT: usize = 0xee2;
    let mut b = vec![0_u8; FORK_AT];
    b[0..4].copy_from_slice(&0x0005_1607_u32.to_be_bytes()); // AppleDouble magic
    b[4..8].copy_from_slice(&0x0002_0000_u32.to_be_bytes()); // version 2
    b[8..24].copy_from_slice(b"Mac OS X        ");
    b[24..26].copy_from_slice(&2_u16.to_be_bytes()); // two entries:
    let entries: [(u32, usize, usize); 2] = [
        (9, FINDER_INFO_AT, FORK_AT - FINDER_INFO_AT), // Finder info
        (2, FORK_AT, fork.len()),                      // resource fork
    ];
    for (i, (id, at, len)) in entries.into_iter().enumerate() {
        let e = 26 + i * 12;
        b[e..e + 4].copy_from_slice(&id.to_be_bytes());
        b[e + 4..e + 8].copy_from_slice(&be32(at));
        b[e + 8..e + 12].copy_from_slice(&be32(len));
    }
    // The Finder flags are 8 bytes into the Finder info.
    b[FINDER_INFO_AT + 8..FINDER_INFO_AT + 10].copy_from_slice(&flags.to_be_bytes());
    // An empty extended-attribute header right after the Finder info (and
    // 2 bytes of padding), which macOS expects there.
    let h = FINDER_INFO_AT + 32 + 2;
    b[h..h + 4].copy_from_slice(b"ATTR");
    b[h + 8..h + 12].copy_from_slice(&be32(FORK_AT)); // total size
    b[h + 12..h + 16].copy_from_slice(&be32(h + 36)); // data start
    b.extend_from_slice(fork);
    b
}

fn be32(n: usize) -> [u8; 4] {
    u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes()
}

/// The empty resource fork macOS writes: a header, the text "This resource
/// fork intentionally left blank", and an empty map.
pub(crate) fn empty_fork() -> Vec<u8> {
    const MAP: usize = 0x100;
    let mut b = vec![0_u8; MAP + 30];
    b[0..16].copy_from_slice(&[0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0x1e]);
    b[16..62].copy_from_slice(b"This resource fork intentionally left blank   ");
    b[MAP..MAP + 16].copy_from_slice(&[0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0x1e]);
    b[MAP + 24..].copy_from_slice(&[0, 0x1c, 0, 0x1e, 0xff, 0xff]);
    b
}

/// A resource fork with one resource: the custom icon, type `icns`, number
/// -16455.
fn icon_fork(icns: &[u8]) -> Vec<u8> {
    const DATA_AT: usize = 0x100;
    const MAP_LEN: usize = 50;
    let data_len = 4 + icns.len();
    let mut header = Vec::with_capacity(16);
    for n in [DATA_AT, DATA_AT + data_len, data_len, MAP_LEN] {
        header.extend_from_slice(&be32(n));
    }
    let mut b = header.clone();
    b.resize(DATA_AT, 0);
    b.extend_from_slice(&be32(icns.len()));
    b.extend_from_slice(icns);
    b.extend_from_slice(&header); // the map starts with a copy of the header,
    b.extend_from_slice(&[0; 8]); // then room for the system's own use
    b.extend_from_slice(&28_u16.to_be_bytes()); // type list, from the map
    b.extend_from_slice(&50_u16.to_be_bytes()); // name list: empty, at the end
    b.extend_from_slice(&0_u16.to_be_bytes()); // number of types, less one
    b.extend_from_slice(b"icns");
    b.extend_from_slice(&0_u16.to_be_bytes()); // resources of it, less one
    b.extend_from_slice(&10_u16.to_be_bytes()); // their list, from the type list
    b.extend_from_slice(&(-16455_i16).to_be_bytes());
    b.extend_from_slice(&(-1_i16).to_be_bytes()); // no name
    b.extend_from_slice(&[0; 8]); // attributes, place in the data, handle
    b
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn the_choice_comes_before_the_system() {
        assert_eq!(Icon::of(None, Some("macos")), Icon::Laptop);
        assert_eq!(Icon::of(Some("server"), Some("windows")), Icon::Server);
        assert_eq!(Icon::of(Some("robot"), Some("linux")), Icon::Penguin);
        assert_eq!(Icon::of(None, Some("ios")), Icon::Unknown);
        assert_eq!(Icon::of(None, None), Icon::Unknown);
        for name in hopdir_proto::coord::COMPUTER_ICONS {
            assert_ne!(Icon::of(Some(name), None), Icon::Unknown, "{name}");
        }
    }

    #[test]
    fn the_text_files_name_the_icons() {
        for s in Icon::ALL {
            let ini = std::str::from_utf8(s.explorer_file("Desktop.ini").unwrap()).unwrap();
            let ico = ini
                .split_once("IconResource=")
                .and_then(|(_, r)| r.split_once(','))
                .unwrap()
                .0;
            assert!(s.explorer_file(ico).unwrap().starts_with(&[0, 0, 1, 0]));
            assert_eq!(s.explorer_file("a.txt"), None);

            let dir = std::str::from_utf8(s.linux_content(LinuxFile::Directory)).unwrap();
            let png = dir.trim_end().split_once("Icon=./").unwrap().1;
            assert_eq!(s.linux_file(png), Some(LinuxFile::Icon));
            assert!(s.linux_content(LinuxFile::Icon).starts_with(b"\x89PNG"));
            assert_eq!(s.linux_file("a.txt"), None);
        }
    }

    #[test]
    fn finder_gets_the_icon_as_a_resource() {
        let be = |b: &[u8], at: usize| {
            usize::try_from(u32::from_be_bytes(b[at..at + 4].try_into().unwrap())).unwrap()
        };
        for s in Icon::ALL {
            let b = s.finder_icon();
            let (at, len) = (be(b, 42), be(b, 46));
            assert_eq!(at + len, b.len());
            let fork = &b[at..];
            let (data, map, data_len, map_len) =
                (be(fork, 0), be(fork, 4), be(fork, 8), be(fork, 12));
            assert_eq!(data + data_len, map);
            assert_eq!(map + map_len, fork.len());
            let icns = be(fork, data);
            assert_eq!(&fork[data + 4..data + 8], b"icns");
            assert_eq!(be(fork, data + 8), icns, "the icon's own length");
            assert_eq!(&fork[map + 30..map + 34], b"icns");
            assert_eq!(&fork[map + 38..map + 40], &(-16455_i16).to_be_bytes());
        }
    }
}
