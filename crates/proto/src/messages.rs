//! Session message bodies: handshake, ping and errors (ADR 0017).
//!
//! The three handshake bodies ([`Hello`], [`HelloAccept`], [`HelloReject`])
//! are **frozen**: every past and future version must be able to decode them,
//! or a version mismatch could not be reported clearly. New handshake data
//! goes into [`Extension`]s; new features are announced with
//! [`Capabilities`] bits.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{Body, MessageKind, VersionRange};

/// Feature bits exchanged in the handshake. A feature is used only if both
/// sides set its bit.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Capabilities(pub u64);

impl Capabilities {
    /// No optional features.
    pub const NONE: Self = Self(0);
    /// Cache leases and recalls (milestone 07).
    pub const LEASES: Self = Self(1 << 0);
    /// Change notifications: `WATCH` and `CHANGED` (milestone 03).
    pub const WATCH: Self = Self(1 << 1);
    /// Chunk hashes for delta transfer (milestone 07).
    pub const CHUNK_HASHES: Self = Self(1 << 2);
    /// zstd-compressed data streams: `READ_PACKED` (milestone 07).
    pub const ZSTD: Self = Self(1 << 3);
    /// Media probing and HLS sessions: `MEDIA_*` (ADR 0070). A computer
    /// without ffmpeg still speaks them and answers
    /// [`ErrorCode::NO_MEDIA_TOOLS`], so the app can say what to install.
    pub const MEDIA: Self = Self(1 << 4);
    /// The phone's home network route: `HOME_ROUTE` (ADR 0077).
    pub const HOME_ROUTE: Self = Self(1 << 5);
    /// The phone's direct route from anywhere: `PHONE_ROUTE` (ADR 0095).
    pub const PHONE_ROUTE: Self = Self(1 << 6);
    /// Write operations and the `ACCESS` event (ADR 0075, 0076).
    pub const WRITE: Self = Self(1 << 63);

    /// What this build offers.
    pub const OURS: Self = Self(
        Self::WATCH.0
            | Self::LEASES.0
            | Self::CHUNK_HASHES.0
            | Self::ZSTD.0
            | Self::MEDIA.0
            | Self::HOME_ROUTE.0
            | Self::PHONE_ROUTE.0
            | Self::WRITE.0,
    );

    /// Features both sides support.
    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Whether every bit of `other` is set.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl fmt::Debug for Capabilities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Capabilities({:#x})", self.0)
    }
}

/// Opaque, typed extra data in the frozen handshake messages. Unknown types
/// are ignored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Extension {
    /// Extension type number.
    pub kind: u16,
    /// Extension payload.
    pub data: Vec<u8>,
}

/// First message on a control stream, sent by the dialing device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// Protocol versions the dialer speaks.
    pub versions: VersionRange,
    /// Optional features the dialer offers.
    pub capabilities: Capabilities,
    /// Human-readable software version, e.g. `hopdir 0.3.1`, for messages and logs.
    pub software: String,
    /// Future additions.
    pub extensions: Vec<Extension>,
}

impl Body for Hello {
    const KIND: MessageKind = MessageKind::HELLO;
}

/// The listening device accepts the handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloAccept {
    /// The version both sides now use.
    pub version: crate::ProtocolVersion,
    /// Features both sides use (the intersection).
    pub capabilities: Capabilities,
    /// The listener's software version.
    pub software: String,
    /// Future additions.
    pub extensions: Vec<Extension>,
}

impl Body for HelloAccept {
    const KIND: MessageKind = MessageKind::HELLO_ACCEPT;
}

/// Why a handshake was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectReason(pub u16);

impl RejectReason {
    /// The two sides share no protocol version.
    pub const VERSION_UNSUPPORTED: Self = Self(1);
    /// The listener does not accept this device.
    pub const NOT_ALLOWED: Self = Self(2);
    /// The listener is shutting down.
    pub const SHUTTING_DOWN: Self = Self(3);
}

/// The listening device refuses the handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloReject {
    /// Machine-readable reason.
    pub reason: RejectReason,
    /// Protocol versions the listener speaks, so the dialer can explain a mismatch.
    pub versions: VersionRange,
    /// The listener's software version.
    pub software: String,
    /// Human-readable explanation from the listener.
    pub message: String,
}

impl Body for HelloReject {
    const KIND: MessageKind = MessageKind::HELLO_REJECT;
}

/// Liveness and latency probe. Answered with [`Pong`] carrying the same nonce.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ping {
    /// Echoed back.
    pub nonce: u64,
}

impl Body for Ping {
    const KIND: MessageKind = MessageKind::PING;
}

/// Answer to [`Ping`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pong {
    /// The ping's nonce.
    pub nonce: u64,
}

impl Body for Pong {
    const KIND: MessageKind = MessageKind::PONG;
}

/// Error codes in [`ErrorBody`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ErrorCode(pub u16);

impl ErrorCode {
    /// The owner lets this device read only (ADR 0076).
    pub const READ_ONLY: Self = Self(1);
    /// The message kind is unknown or not supported by this version.
    pub const UNSUPPORTED: Self = Self(2);
    /// The request could not be decoded.
    pub const BAD_REQUEST: Self = Self(3);
    /// No such file, directory or share.
    pub const NOT_FOUND: Self = Self(4);
    /// Access refused, for example a path outside the share root.
    pub const PERMISSION_DENIED: Self = Self(5);
    /// The handle is unknown or closed.
    pub const BAD_HANDLE: Self = Self(6);
    /// An I/O error on the owner's disk.
    pub const IO: Self = Self(7);
    /// Something unexpected went wrong on the owner.
    pub const INTERNAL: Self = Self(8);
    /// The node is not a directory.
    pub const NOT_A_DIRECTORY: Self = Self(9);
    /// The node is a directory.
    pub const IS_A_DIRECTORY: Self = Self(10);
    /// A limit was reached (open handles, request size).
    pub const LIMIT: Self = Self(11);
    /// The computer has no ffmpeg, so it cannot adapt videos (ADR 0070).
    pub const NO_MEDIA_TOOLS: Self = Self(12);
    /// The computer cannot convert this video (no working encoder).
    pub const CANNOT_CONVERT: Self = Self(13);
    /// The file is not a video or sound ffmpeg can read.
    pub const NOT_MEDIA: Self = Self(14);
    /// The name is already taken.
    pub const ALREADY_EXISTS: Self = Self(15);
    /// The folder is not empty.
    pub const NOT_EMPTY: Self = Self(16);
    /// The owner's disk (or the user's quota on it) is full.
    pub const NO_SPACE: Self = Self(17);
    /// A rename between two disks; copy and delete instead.
    pub const CROSS_DEVICE: Self = Self(18);
    /// The owner could not move it to the Trash; nothing was deleted.
    pub const NO_TRASH: Self = Self(19);
}

/// Error answer to a request; the frame's request id says which.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// Machine-readable code.
    pub code: ErrorCode,
    /// Human-readable explanation. Never contains data from outside the share.
    pub message: String,
}

impl Body for ErrorBody {
    const KIND: MessageKind = MessageKind::ERROR;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Frame, ProtocolVersion};

    /// The handshake bodies are frozen (see module docs). These bytes must
    /// never change; if this test fails, the change breaks every older peer.
    #[test]
    fn handshake_encoding_is_frozen() {
        let hello = Hello {
            versions: VersionRange::new(1, 2),
            capabilities: Capabilities(5),
            software: "hopdir 1".into(),
            extensions: vec![Extension {
                kind: 9,
                data: vec![0xAB],
            }],
        };
        assert_eq!(
            postcard::to_allocvec(&hello).unwrap(),
            [
                1, 2, 5, 8, b'h', b'o', b'p', b'd', b'i', b'r', b' ', b'1', 1, 9, 1, 0xAB
            ]
        );
        let reject = HelloReject {
            reason: RejectReason::VERSION_UNSUPPORTED,
            versions: VersionRange::new(3, 4),
            software: "x".into(),
            message: "y".into(),
        };
        assert_eq!(
            postcard::to_allocvec(&reject).unwrap(),
            [1, 3, 4, 1, b'x', 1, b'y']
        );
        let accept = HelloAccept {
            version: ProtocolVersion(1),
            capabilities: Capabilities::NONE,
            software: String::new(),
            extensions: vec![],
        };
        assert_eq!(postcard::to_allocvec(&accept).unwrap(), [1, 0, 0, 0]);
    }

    #[test]
    fn capabilities_intersect() {
        let a = Capabilities(Capabilities::LEASES.0 | Capabilities::ZSTD.0);
        let b = Capabilities(Capabilities::ZSTD.0 | Capabilities::WATCH.0);
        assert_eq!(a.intersect(b), Capabilities::ZSTD);
        assert!(a.contains(Capabilities::LEASES));
        assert!(Capabilities::OURS.contains(Capabilities::WRITE));
    }

    #[test]
    fn error_frame_round_trips() {
        let f = Frame::response(
            3,
            &ErrorBody {
                code: ErrorCode::READ_ONLY,
                message: "read-only".into(),
            },
        )
        .unwrap();
        assert!(f.kind.is_response());
        assert_eq!(f.decode::<ErrorBody>().unwrap().code, ErrorCode::READ_ONLY);
    }
}
