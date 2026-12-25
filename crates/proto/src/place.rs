//! Telling a home network from the internet.

use std::net::IpAddr;

/// Whether `far` is on the same network as this device, whose own address on
/// the path is `near`: a private address, or a public IPv6 one with the same
/// /64, which homes give to every device. The same address is this computer.
pub fn on_one_network(far: IpAddr, near: Option<IpAddr>) -> bool {
    match (far.to_canonical(), near.map(|a| a.to_canonical())) {
        (f, Some(n)) if f == n => true,
        (IpAddr::V4(f), _) => f.is_private() || f.is_link_local() || f.is_loopback(),
        (IpAddr::V6(f), _)
            if f.is_unique_local() || f.is_unicast_link_local() || f.is_loopback() =>
        {
            true
        }
        (IpAddr::V6(f), Some(IpAddr::V6(n))) => f.segments()[..4] == n.segments()[..4],
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_network_is_told_from_the_internet() {
        let on = |far: &str, near: Option<&str>| {
            on_one_network(far.parse().unwrap(), near.map(|n| n.parse().unwrap()))
        };
        for far in [
            "192.168.0.69",
            "10.1.2.3",
            "172.16.0.1",
            "169.254.1.1",
            "::ffff:192.168.0.69",
            "fe80::1",
            "fd00::1",
            "127.0.0.1",
        ] {
            assert!(on(far, None), "{far}");
        }
        for far in ["203.0.113.7", "100.64.0.1", "172.32.0.1", "2001:db8:1:2::5"] {
            assert!(!on(far, None), "{far}");
        }
        assert!(on("2001:db8:1:2::5", Some("2001:db8:1:2::9")));
        assert!(!on("2001:db8:1:2::5", Some("2001:db8:1:3::9")));
        assert!(on("203.0.113.7", Some("203.0.113.7")));
    }
}
