//! Random identifiers and secrets, and their stored form.

use rand::RngExt as _;
use sha2::{Digest, Sha256};

/// Letters for user codes: no vowels (no words), no look-alikes.
const CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::rng().fill(&mut b[..]);
    b
}

/// A 128-bit random id, hex.
pub fn id() -> String {
    hex::encode(random_bytes::<16>())
}

/// A 256-bit secret with a readable prefix (`hdt_…` for device tokens).
pub fn token(prefix: &str) -> String {
    format!("{prefix}{}", hex::encode(random_bytes::<32>()))
}

/// A user code `XXXX-XXXX` (20⁸ ≈ 2.6 × 10¹⁰ codes).
pub fn user_code() -> String {
    let mut rng = rand::rng();
    let mut s = String::with_capacity(9);
    for i in 0..8 {
        if i == 4 {
            s.push('-');
        }
        let k = rng.random_range(0..CODE_ALPHABET.len());
        s.push(char::from(CODE_ALPHABET[k]));
    }
    s
}

/// Normalizes what a user typed: upper case, dash inserted, other
/// characters dropped.
pub fn normalize_code(typed: &str) -> String {
    let letters: String = typed
        .chars()
        .filter(char::is_ascii_alphabetic)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if letters.len() == 8 {
        format!("{}-{}", &letters[..4], &letters[4..])
    } else {
        letters
    }
}

/// What the database keeps of a secret: SHA-256, hex.
pub fn hash(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

/// Compares two strings in time independent of where they differ.
pub fn equal(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_tokens() {
        let c = user_code();
        assert_eq!(c.len(), 9);
        assert_eq!(normalize_code(&c.to_lowercase().replace('-', " ")), c);
        assert!(token("hdt_").starts_with("hdt_"));
        assert_eq!(token("x").len(), 65);
        assert_ne!(id(), id());
        assert_eq!(hash("a").len(), 64);
        assert!(equal("abc", "abc"));
        assert!(!equal("abc", "abd"));
        assert!(!equal("abc", "ab"));
    }
}
