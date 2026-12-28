//! Status text shared by `hopdir status` and the desktop tray, so both
//! always say the same thing (milestone 12).

use crate::msg::{DeviceInfo, Status};

/// One line for the whole device: paused, or how many of the other devices
/// are online.
pub fn headline(s: &Status) -> String {
    if s.paused {
        return "paused".to_owned();
    }
    let total = s.devices.len();
    let online = s.devices.iter().filter(|d| d.online).count();
    match total {
        0 => "no other devices yet".to_owned(),
        1 if online == 1 => "1 other device online".to_owned(),
        1 => "the other device is offline".to_owned(),
        _ if online == total => format!("{total} other devices online"),
        _ => format!("{online} of {total} other devices online"),
    }
}

/// A device's state: `online, same network, 1.2 ms`, `online, direct, …`
/// (over the internet), `online, via server, …` (through the relay) or
/// `offline (reason)`. The words are those of the phone app.
pub fn device_state(d: &DeviceInfo) -> String {
    if d.online {
        format!(
            "online, {}{}",
            if d.same_network {
                "same network"
            } else if d.path == "relay" {
                "via server"
            } else {
                &d.path
            },
            d.rtt_ms.map(|r| format!(", {r:.1} ms")).unwrap_or_default()
        )
    } else {
        format!(
            "offline{}",
            d.last_error
                .as_ref()
                .map(|e| {
                    // The text `AllowList` closes with (hopdir-net): that
                    // device's list does not have this one, or not yet.
                    if e.contains("device not allowed") {
                        " (it has not let this device in yet)".to_owned()
                    } else {
                        format!(" ({e})")
                    }
                })
                .unwrap_or_default()
        )
    }
}

/// Bytes for people: `512 B`, `1.5 GiB`.
pub fn human_size(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(online: bool) -> DeviceInfo {
        DeviceInfo {
            name: "d".into(),
            id: "00".into(),
            addrs: vec![],
            online,
            path: if online { "direct" } else { "none" }.into(),
            same_network: false,
            rtt_ms: online.then_some(1.25),
            last_error: (!online).then(|| "timed out".into()),
            source: "manual".into(),
            writable: true,
            os: None,
            icon: None,
        }
    }

    #[test]
    fn texts() {
        let mut s = Status {
            version: "hopdir 0".into(),
            id: "00".into(),
            name: "this".into(),
            os: None,
            icon: None,
            pid: 1,
            uptime_s: 0,
            shares: 0,
            devices: vec![],
            keep_awake: false,
            stats_off: false,
            pairing: None,
            log_file: None,
            account: None,
            cache: None,
            mount: None,
            paused: false,
            update: None,
            build_date: None,
            media: None,
        };
        assert_eq!(headline(&s), "no other devices yet");
        s.devices = vec![device(true), device(false)];
        assert_eq!(headline(&s), "1 of 2 other devices online");
        s.devices = vec![device(true), device(true)];
        assert_eq!(headline(&s), "2 other devices online");
        s.devices = vec![device(true)];
        assert_eq!(headline(&s), "1 other device online");
        s.devices = vec![device(false)];
        assert_eq!(headline(&s), "the other device is offline");
        s.paused = true;
        assert_eq!(headline(&s), "paused");
        assert_eq!(device_state(&device(true)), "online, direct, 1.2 ms");
        let near = DeviceInfo {
            same_network: true,
            ..device(true)
        };
        assert_eq!(device_state(&near), "online, same network, 1.2 ms");
        let relayed = DeviceInfo {
            path: "relay".into(),
            ..device(true)
        };
        assert_eq!(device_state(&relayed), "online, via server, 1.2 ms");
        assert_eq!(device_state(&device(false)), "offline (timed out)");
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(3 << 29), "1.5 GiB");
    }
}
