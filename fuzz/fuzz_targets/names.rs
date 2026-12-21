//! Name handling for files that came from another device (milestone 14).
//!
//! - `local_name_for`: the name a copy writes on this computer must be one
//!   component, never `.`/`..`, and valid on the OS it is made for.
//! - `shown_names`: the names a mount shows must be valid on Windows when
//!   mapped for Windows, and unique as the OS compares them, so a lookup
//!   never lands on the wrong file.

#![no_main]

use std::collections::HashSet;

use arbitrary::Arbitrary;
use hopdir_core::copy::local_name_for;
use hopdir_serve::{NameError, PathRules};
use hopdir_vfs::{NameRules, names::shown_names};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct Input {
    names: Vec<String>,
    windows: bool,
    case_insensitive: bool,
    unicode_insensitive: bool,
}

fn valid(rules: PathRules, name: &str) -> bool {
    matches!(rules.check_name(name), Ok(()) | Err(NameError::TooLong))
}

fuzz_target!(|input: Input| {
    for n in &input.names {
        for windows in [false, true] {
            let Some(local) = local_name_for(n, windows) else {
                assert!(PathRules::Unix.check_name(n).is_err(), "{n:?} refused");
                continue;
            };
            assert!(valid(PathRules::Unix, &local), "{n:?} -> {local:?}");
            if windows {
                assert!(valid(PathRules::Windows, &local), "{n:?} -> {local:?}");
            } else {
                assert_eq!(&local, n);
            }
        }
    }

    // A directory never holds the same name twice, and never `.`, `..`,
    // `/` or NUL (the owner's path rules refuse them).
    let mut seen = HashSet::new();
    let real: Vec<&str> = input
        .names
        .iter()
        .map(String::as_str)
        .filter(|n| PathRules::Unix.check_name(n).is_ok() && seen.insert(*n))
        .collect();
    let rules = NameRules {
        windows: input.windows,
        case_insensitive: input.case_insensitive,
        unicode_insensitive: input.unicode_insensitive,
    };
    let shown = shown_names(&real, rules);
    assert_eq!(shown.len(), real.len());
    let mut keys = HashSet::new();
    for (r, s) in real.iter().zip(&shown) {
        if rules.windows {
            assert!(valid(PathRules::Windows, s), "{r:?} shown as {s:?}");
        }
        let key = if rules.case_insensitive {
            s.to_lowercase()
        } else {
            s.clone()
        };
        assert!(keys.insert(key), "{r:?} shown as {s:?}, which another name has: {shown:?}");
    }
});
