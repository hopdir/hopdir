//! The `hopdir://pair` link and its QR code (ADR 0063): everything a phone
//! needs to pair, in one scan.

use qrcode::{Color, EcLevel, QrCode};

/// Version of the link format; the app refuses others.
pub const LINK_VERSION: u32 = 1;

/// What goes into the link.
#[derive(Debug)]
pub struct LinkParts<'a> {
    pub computer: &'a str,
    pub addresses: &'a [String],
    pub port: u16,
    pub ca_port: u16,
    pub fingerprint: &'a str,
    pub code: &'a str,
}

/// `hopdir://pair?v=1&name=…&a=…[&a=…]&port=…&ca=…&fp=…&code=…`.
pub fn pair_link(p: &LinkParts<'_>) -> String {
    let mut s = format!("hopdir://pair?v={LINK_VERSION}&name={}", encode(p.computer));
    for a in p.addresses {
        s.push_str("&a=");
        s.push_str(&encode(a));
    }
    s.push_str(&format!(
        "&port={}&ca={}&fp={}&code={}",
        p.port,
        p.ca_port,
        encode(p.fingerprint),
        encode(p.code)
    ));
    s
}

/// The text as a QR code (error correction M): one string of `1` (dark) and
/// `0` (light) per row, without the quiet zone.
pub fn qr_rows(text: &str) -> Vec<String> {
    let Ok(code) = QrCode::with_error_correction_level(text, EcLevel::M) else {
        // Only for texts far longer than a link; hosts then show the text.
        return Vec::new();
    };
    let width = code.width();
    code.to_colors()
        .chunks(width)
        .map(|row| {
            row.iter()
                .map(|c| if *c == Color::Dark { '1' } else { '0' })
                .collect()
        })
        .collect()
}

/// Percent-encodes everything but RFC 3986's unreserved characters.
fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts<'a>(addresses: &'a [String]) -> LinkParts<'a> {
        LinkParts {
            computer: "Pavel's Mac & co",
            addresses,
            port: 47843,
            ca_port: 47844,
            fingerprint: "3F9A 21C7",
            code: "K7QM-4XPA",
        }
    }

    #[test]
    fn the_link_carries_every_address_encoded() {
        let addresses = vec!["192.168.1.20".to_owned(), "mac.local".to_owned()];
        assert_eq!(
            pair_link(&parts(&addresses)),
            "hopdir://pair?v=1&name=Pavel%27s%20Mac%20%26%20co&a=192.168.1.20&a=mac.local\
             &port=47843&ca=47844&fp=3F9A%2021C7&code=K7QM-4XPA"
        );
    }

    #[test]
    fn non_ascii_names_are_utf8_encoded() {
        assert_eq!(encode("Пешо"), "%D0%9F%D0%B5%D1%88%D0%BE");
    }

    #[test]
    fn the_qr_code_is_square_and_has_finder_patterns() {
        let addresses = vec!["192.168.40.117".to_owned(), "my-computer.local".to_owned()];
        let rows = qr_rows(&pair_link(&parts(&addresses)));
        let n = rows.len();
        assert!(n >= 21, "{n} rows");
        assert!(
            rows.iter()
                .all(|r| r.len() == n && r.chars().all(|c| c == '0' || c == '1'))
        );
        // Top-left finder pattern: a dark 7×7 frame.
        assert_eq!(rows[0][..7], *"1111111");
        assert_eq!(rows[1][..7], *"1000001");
        assert_eq!(rows[6][..7], *"1111111");
        // Top-right and bottom-left ones too.
        assert_eq!(rows[0][n - 7..], *"1111111");
        assert_eq!(rows[n - 1][..7], *"1111111");
    }
}
