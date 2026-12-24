//! Message type numbers (ADR 0017).
//!
//! Numbers are part of the wire format and never change meaning once
//! released. Ranges:
//!
//! | Range | Use |
//! |---|---|
//! | `0x0001..=0x00FF` | session: handshake, ping, errors |
//! | `0x0100..=0x01FF` | read-only file operations (v1) |
//! | `0x0200..=0x02FF` | write operations (ADR 0075), allowed per device (ADR 0076) |
//! | `0x0300..=0x03FF` | events pushed by the owner (change notifications, lease recalls) |
//! | `0x0400..=0x04FF` | media: probing and HLS sessions (ADR 0070), read-only |
//!
//! A response carries the request's kind with [`MessageKind::RESPONSE_BIT`]
//! set. There is no permanent-delete operation, by design (ADR 0005):
//! `TRASH` moves to the owner's Trash or Recycle Bin.

use std::fmt;

use serde::{Deserialize, Serialize};

/// A 16-bit message type number.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MessageKind(pub u16);

impl MessageKind {
    /// Set on the kind of every response.
    pub const RESPONSE_BIT: u16 = 0x8000;

    // Session.
    /// First message on a control stream, from the dialing side.
    pub const HELLO: Self = Self(0x0001);
    /// Handshake accepted by the listening side.
    pub const HELLO_ACCEPT: Self = Self(0x0002);
    /// Handshake refused, with a reason.
    pub const HELLO_REJECT: Self = Self(0x0003);
    /// Liveness and latency probe.
    pub const PING: Self = Self(0x0010);
    /// Answer to [`Self::PING`].
    pub const PONG: Self = Self(0x0011);
    /// Error answer to any request. The request id says which.
    pub const ERROR: Self = Self(0x00F0);

    // Read-only file operations (README §7.1). Bodies in `crate::fs`.
    /// Resolve a name in a directory.
    pub const LOOKUP: Self = Self(0x0101);
    /// Attributes of a node.
    pub const GETATTR: Self = Self(0x0102);
    /// Directory entries with attributes, in one round trip.
    pub const READDIRPLUS: Self = Self(0x0103);
    /// Open a file for reading.
    pub const OPEN: Self = Self(0x0104);
    /// Read a byte range. Data comes back on a data stream.
    pub const READ: Self = Self(0x0105);
    /// Close a handle.
    pub const CLOSE: Self = Self(0x0106);
    /// Ask for a cache lease.
    pub const LEASE_ACQUIRE: Self = Self(0x0107);
    /// Give a lease back.
    pub const LEASE_RELEASE: Self = Self(0x0108);
    /// Subscribe to change notifications.
    pub const WATCH: Self = Self(0x0109);
    /// Content-defined chunk hashes for delta transfer.
    pub const CHUNK_HASHES: Self = Self(0x010A);
    /// The shares a device serves.
    pub const LIST_SHARES: Self = Self(0x010B);
    /// Read a byte range as blocks that may be zstd-compressed. Data stream.
    pub const READ_PACKED: Self = Self(0x010C);

    // Write operations (ADR 0075). Bodies in `crate::write`.
    /// Write a byte range, which follows on the same data stream.
    pub const WRITE: Self = Self(0x0201);
    /// Flush to stable storage.
    pub const FSYNC: Self = Self(0x0202);
    /// Create a file.
    pub const CREATE: Self = Self(0x0203);
    /// Create a directory.
    pub const MKDIR: Self = Self(0x0204);
    /// Rename or move.
    pub const RENAME: Self = Self(0x0205);
    /// Change attributes.
    pub const SETATTR: Self = Self(0x0206);
    /// Move to the owner's Trash / Recycle Bin. Never a permanent delete.
    pub const TRASH: Self = Self(0x0207);

    // Events from the owner.
    /// The owner recalls a lease (README §8.2).
    pub const LEASE_RECALL: Self = Self(0x0301);
    /// Something changed under a watch.
    pub const CHANGED: Self = Self(0x0302);
    /// The owner's own name for itself (ADR 0041).
    pub const DEVICE_NAME: Self = Self(0x0303);
    /// What this device may do on the owner (ADR 0076).
    pub const ACCESS: Self = Self(0x0304);

    // The phone's home network route (ADR 0077).
    /// How to reach this computer on its local network, for a phone.
    pub const HOME_ROUTE: Self = Self(0x010D);
    /// How a phone reaches this computer from anywhere (ADR 0095).
    pub const PHONE_ROUTE: Self = Self(0x010E);

    // Media (ADR 0070). Bodies in `crate::media`.
    /// What a video contains, and the subtitle files next to it.
    pub const MEDIA_PROBE: Self = Self(0x0401);
    /// Start adapting a video into HLS; answers a session id.
    pub const MEDIA_OPEN: Self = Self(0x0402);
    /// A playlist, segment or subtitle file of a session. Data stream.
    pub const MEDIA_FETCH: Self = Self(0x0403);
    /// End a session.
    pub const MEDIA_CLOSE: Self = Self(0x0404);

    /// All write kinds.
    pub const WRITE_OPS: [Self; 7] = [
        Self::WRITE,
        Self::FSYNC,
        Self::CREATE,
        Self::MKDIR,
        Self::RENAME,
        Self::SETATTR,
        Self::TRASH,
    ];

    /// Whether this is a response kind.
    pub const fn is_response(self) -> bool {
        self.0 & Self::RESPONSE_BIT != 0
    }

    /// The response kind for this request kind.
    pub const fn response(self) -> Self {
        Self(self.0 | Self::RESPONSE_BIT)
    }

    /// The request kind this response answers.
    pub const fn request(self) -> Self {
        Self(self.0 & !Self::RESPONSE_BIT)
    }

    /// Whether this kind (request or response) is in the write range. A
    /// device that may only read gets [`crate::ErrorCode::READ_ONLY`].
    pub const fn is_write(self) -> bool {
        let base = self.request().0;
        base >= 0x0200 && base <= 0x02FF
    }

    /// A short name for logs.
    pub fn name(self) -> &'static str {
        match self.request() {
            Self::HELLO => "hello",
            Self::HELLO_ACCEPT => "hello-accept",
            Self::HELLO_REJECT => "hello-reject",
            Self::PING => "ping",
            Self::PONG => "pong",
            Self::ERROR => "error",
            Self::LOOKUP => "lookup",
            Self::GETATTR => "getattr",
            Self::READDIRPLUS => "readdirplus",
            Self::OPEN => "open",
            Self::READ => "read",
            Self::CLOSE => "close",
            Self::LEASE_ACQUIRE => "lease-acquire",
            Self::LEASE_RELEASE => "lease-release",
            Self::WATCH => "watch",
            Self::CHUNK_HASHES => "chunk-hashes",
            Self::LIST_SHARES => "list-shares",
            Self::READ_PACKED => "read-packed",
            Self::WRITE => "write",
            Self::FSYNC => "fsync",
            Self::CREATE => "create",
            Self::MKDIR => "mkdir",
            Self::RENAME => "rename",
            Self::SETATTR => "setattr",
            Self::TRASH => "trash",
            Self::LEASE_RECALL => "lease-recall",
            Self::CHANGED => "changed",
            Self::DEVICE_NAME => "device-name",
            Self::ACCESS => "access",
            Self::HOME_ROUTE => "home-route",
            Self::PHONE_ROUTE => "phone-route",
            Self::MEDIA_PROBE => "media-probe",
            Self::MEDIA_OPEN => "media-open",
            Self::MEDIA_FETCH => "media-fetch",
            Self::MEDIA_CLOSE => "media-close",
            _ => "unknown",
        }
    }
}

impl fmt::Debug for MessageKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let suffix = if self.is_response() { "/resp" } else { "" };
        write!(f, "{}{}(0x{:04X})", self.name(), suffix, self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_ops_are_in_the_write_range_and_reads_are_not() {
        for k in MessageKind::WRITE_OPS {
            assert!(k.is_write(), "{k:?}");
            assert!(k.response().is_write(), "{k:?}");
        }
        for k in [
            MessageKind::LOOKUP,
            MessageKind::READ,
            MessageKind::HELLO,
            MessageKind::CHANGED,
        ] {
            assert!(!k.is_write(), "{k:?}");
        }
        assert!(MessageKind(0x02FF).is_write());
    }

    #[test]
    fn response_bit_round_trips() {
        let r = MessageKind::GETATTR.response();
        assert!(r.is_response());
        assert_eq!(r.request(), MessageKind::GETATTR);
        assert_eq!(format!("{r:?}"), "getattr/resp(0x8102)");
    }
}
