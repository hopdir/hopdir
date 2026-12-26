//! The short code two devices show, and the long recovery code.
//!
//! **The short code** is made from both devices' keys, the list the new device
//! is to believe, and a random part from each side. The new device commits to
//! its part first and shows it only after it has the other's. So a server in
//! the middle that gives either side other keys or another list cannot look
//! for values that make the codes agree: it has one chance in a million each
//! time the user compares.

use hopdir_proto::coord::{TrustKind, TrustOffer};
use iroh_base::SecretKey;

/// 32 random bytes, hex.
pub(crate) fn random() -> String {
    hex::encode(SecretKey::generate().to_bytes())
}

fn digest(context: &str, parts: &[&str]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(context);
    for p in parts {
        h.update(&(p.len() as u64).to_le_bytes());
        h.update(p.as_bytes());
    }
    *h.finalize().as_bytes()
}

fn word(kind: TrustKind) -> &'static str {
    match kind {
        TrustKind::Computer => "computer",
        TrustKind::Phone => "phone",
    }
}

/// What the new device with `key` sends before anything else.
pub fn commit(key: &str, kind: TrustKind, nonce: &str) -> String {
    hex::encode(digest(
        "hopdir device approval commitment v1",
        &[key, word(kind), nonce],
    ))
}

/// The code for confirming the new device with `key`: six digits.
pub fn short(key: &str, kind: TrustKind, nonce: &str, offer: &TrustOffer) -> String {
    let d = digest(
        "hopdir device approval code v1",
        &[key, word(kind), nonce, &offer.by, &offer.nonce, &offer.head],
    );
    let n = u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]) % 1_000_000;
    format!("{:03} {:03}", n / 1000, n % 1000)
}

/// Digits and letters that are not taken for one another (Crockford).
const LETTERS: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Random characters of a recovery code: 130 bits.
const RANDOM: usize = 26;
/// And two that catch a typing mistake.
const CHECK: usize = 2;

fn check(random: &str) -> String {
    digest("hopdir recovery code check v1", &[random])[..CHECK]
        .iter()
        .map(|b| char::from(LETTERS[usize::from(b % 32)]))
        .collect()
}

/// A new recovery code: seven groups of four.
pub fn new_recovery() -> String {
    // 32 divides 256, so every character is equally likely.
    let random: String = SecretKey::generate()
        .to_bytes()
        .iter()
        .take(RANDOM)
        .map(|b| char::from(LETTERS[usize::from(b % 32)]))
        .collect();
    let whole = format!("{random}{}", check(&random));
    whole
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

/// The recovery key a code stands for; `None` if the code has a mistake.
/// Case, spaces and dashes do not matter, nor O for 0 and I or L for 1.
pub fn recovery_key(code: &str) -> Option<SecretKey> {
    let mut s = String::new();
    for c in code.chars().filter(|c| !c.is_whitespace() && *c != '-') {
        let c = match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        if !c.is_ascii() || !LETTERS.contains(&(c as u8)) {
            return None;
        }
        s.push(c);
    }
    if s.len() != RANDOM + CHECK || check(&s[..RANDOM]) != s[RANDOM..] {
        return None;
    }
    Some(SecretKey::from_bytes(&digest(
        "hopdir account recovery key v1",
        &[&s[..RANDOM]],
    )))
}
