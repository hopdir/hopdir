//! Names as each OS can show them (README §12, ADR 0030). The owner's
//! real names are never changed; mounts that cannot show a name as-is
//! show a reversible variant.
//!
//! - **Windows-forbidden names.** Characters `< > : " \ | ? *` and control
//!   characters, trailing dots and spaces, and reserved device names (`CON`,
//!   `NUL`, `COM1`…) are mapped to the Unicode private-use range
//!   `U+F000 + byte`, the scheme Cygwin and WSL use. So `a:b` shows as
//!   `a\u{F03A}b`, and `CON.txt` as `\u{F043}ON.txt`. Mapping back turns
//!   every `U+F001..=U+F07F` into its ASCII character.
//! - **Names that differ only in case**, on case-insensitive mounts: the
//!   first in the owner's order keeps its name; the others get ` (2)`,
//!   ` (3)`… before the extension, so every file stays reachable.
//! - **Unicode normalization** (macOS, ADR 0031): names are shown as the
//!   owner has them; a lookup that finds no exact match matches a name
//!   with the same NFC form, so `café` typed as NFD finds `café` stored as
//!   NFC.

use std::{borrow::Cow, collections::HashSet};

/// How a mount must present names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NameRules {
    /// Map names Windows cannot hold (Dokany).
    pub windows: bool,
    /// Lookups ignore case, so names equal but for case must differ
    /// (Windows).
    pub case_insensitive: bool,
    /// A lookup without an exact match compares NFC forms (macOS).
    pub unicode_insensitive: bool,
}

impl NameRules {
    /// Names as they are (Linux).
    pub const EXACT: Self = Self {
        windows: false,
        case_insensitive: false,
        unicode_insensitive: false,
    };
    /// Windows (Explorer, Dokany).
    pub const WINDOWS: Self = Self {
        windows: true,
        case_insensitive: true,
        unicode_insensitive: false,
    };
    /// macOS (local NFS): names as they are, served as a case-sensitive
    /// volume; NFD and NFC spellings of a name find the same file.
    pub const MACOS: Self = Self {
        windows: false,
        case_insensitive: false,
        unicode_insensitive: true,
    };
}

const BASE: u32 = 0xF000;

fn forbidden_on_windows(c: char) -> bool {
    matches!(c, '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*') || ('\u{1}'..='\u{1f}').contains(&c)
}

fn private(c: char) -> char {
    char::from_u32(BASE + c as u32).unwrap_or(c)
}

/// Whether `name` (or its part before the first dot) is a DOS device name.
fn reserved_on_windows(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or("").trim_end_matches(' ');
    let upper = base.to_ascii_uppercase();
    match upper.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        _ => upper
            .strip_prefix("COM")
            .or_else(|| upper.strip_prefix("LPT"))
            .is_some_and(|rest| {
                matches!(
                    rest,
                    "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            }),
    }
}

/// `name` as Windows can show it.
pub fn to_windows(name: &str) -> Cow<'_, str> {
    let trailing = name.len() - name.trim_end_matches(['.', ' ']).len();
    let reserved = reserved_on_windows(name);
    if trailing == 0 && !reserved && !name.chars().any(forbidden_on_windows) {
        return Cow::Borrowed(name);
    }
    let keep = name.len() - trailing;
    let mut out = String::with_capacity(name.len() + 8);
    for (i, c) in name.char_indices() {
        let map = forbidden_on_windows(c) || i >= keep || (reserved && i == 0);
        out.push(if map { private(c) } else { c });
    }
    Cow::Owned(out)
}

/// The real name behind a name shown by [`to_windows`].
pub fn from_windows(name: &str) -> Cow<'_, str> {
    let mapped = |c: char| (BASE + 1..=BASE + 0x7F).contains(&(c as u32));
    if !name.chars().any(mapped) {
        return Cow::Borrowed(name);
    }
    Cow::Owned(
        name.chars()
            .map(|c| {
                if mapped(c) {
                    char::from_u32(c as u32 - BASE).unwrap_or(c)
                } else {
                    c
                }
            })
            .collect(),
    )
}

/// `name` in Unicode normalization form C.
pub fn nfc(name: &str) -> Cow<'_, str> {
    use unicode_normalization::{IsNormalized, UnicodeNormalization as _, is_nfc_quick};
    if is_nfc_quick(name.chars()) == IsNormalized::Yes {
        Cow::Borrowed(name)
    } else {
        Cow::Owned(name.nfc().collect())
    }
}

/// The key two names collide on when case is ignored.
pub fn fold(name: &str) -> String {
    name.to_lowercase()
}

/// `name` with ` (n)` before its extension.
fn numbered(name: &str, n: usize) -> String {
    match name.rfind('.') {
        Some(dot) if dot > 0 => format!("{} ({n}){}", &name[..dot], &name[dot..]),
        _ => format!("{name} ({n})"),
    }
}

/// The names to show for `real` names (in the owner's order), one per
/// name: mapped for Windows, and made unique ignoring case where needed.
pub fn shown_names(real: &[&str], rules: NameRules) -> Vec<String> {
    let mapped: Vec<String> = real
        .iter()
        .map(|n| {
            if rules.windows {
                to_windows(n).into_owned()
            } else {
                (*n).to_owned()
            }
        })
        .collect();
    // Mapping can make two names equal (a real `\u{F03A}` and a mapped
    // `:`), and so can ignoring case: number the later ones.
    let key = |n: &str| {
        if rules.case_insensitive {
            fold(n)
        } else {
            n.to_owned()
        }
    };
    let mut taken: HashSet<String> = HashSet::with_capacity(mapped.len());
    // Names that are already unique keep priority over generated ones.
    let mut firsts = HashSet::new();
    let keep: Vec<bool> = mapped.iter().map(|n| firsts.insert(key(n))).collect();
    if keep.iter().all(|k| *k) {
        return mapped;
    }
    for (n, k) in mapped.iter().zip(&keep) {
        if *k {
            taken.insert(key(n));
        }
    }
    mapped
        .into_iter()
        .zip(keep)
        .map(|(n, k)| {
            if k {
                return n;
            }
            (2..)
                .map(|i| numbered(&n, i))
                .find(|c| taken.insert(key(c)))
                .unwrap_or(n)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_names_round_trip() {
        for (real, shown) in [
            ("plain.txt", "plain.txt"),
            ("a:b?.txt", "a\u{F03A}b\u{F03F}.txt"),
            ("back\\slash", "back\u{F05C}slash"),
            ("dots..", "dots\u{F02E}\u{F02E}"),
            ("space ", "space\u{F020}"),
            ("CON", "\u{F043}ON"),
            ("con.txt", "\u{F063}on.txt"),
            ("Com1.log", "\u{F043}om1.log"),
            ("LPT9", "\u{F04C}PT9"),
            ("CONSOLE", "CONSOLE"),
            ("COM10", "COM10"),
            ("bell\u{7}", "bell\u{F007}"),
            ("é😀|", "é😀\u{F07C}"),
            ("éé", "éé"),
        ] {
            assert_eq!(to_windows(real), shown, "{real:?}");
            assert_eq!(from_windows(shown), real, "{shown:?}");
        }
        assert!(matches!(to_windows("plain"), Cow::Borrowed(_)));
        assert!(matches!(from_windows("plain"), Cow::Borrowed(_)));
    }

    #[test]
    fn case_collisions_get_numbers() {
        let real = [
            "Foo.txt",
            "foo.txt",
            "FOO.TXT",
            "foo (2).txt",
            "README",
            "readme",
        ];
        let shown = shown_names(&real, NameRules::WINDOWS);
        assert_eq!(
            shown,
            [
                "Foo.txt",
                "foo (3).txt",
                "FOO (4).TXT",
                "foo (2).txt",
                "README",
                "readme (2)"
            ]
        );
        let unique: HashSet<_> = shown.iter().map(|s| fold(s)).collect();
        assert_eq!(unique.len(), real.len());
        // Linux shows everything as it is.
        assert_eq!(shown_names(&real, NameRules::EXACT), real);
        assert_eq!(numbered(".hidden", 2), ".hidden (2)");
        // A real private-use name and a mapped one must not be confused
        // (found by the `names` fuzz target).
        let real = ["\u{F00B}", "\u{B}"];
        let rules = NameRules {
            case_insensitive: false,
            ..NameRules::WINDOWS
        };
        assert_eq!(shown_names(&real, rules), ["\u{F00B}", "\u{F00B} (2)"]);
    }

    #[test]
    fn nfd_and_nfc_compare_equal() {
        let nfd = "cafe\u{301}";
        assert_eq!(nfc(nfd), "caf\u{e9}");
        assert!(matches!(nfc("plain"), Cow::Borrowed(_)));
        assert!(matches!(nfc("caf\u{e9}"), Cow::Borrowed(_)));
        // macOS shows names as they are.
        assert_eq!(
            shown_names(&[nfd, "A", "a"], NameRules::MACOS),
            [nfd, "A", "a"]
        );
    }
}
