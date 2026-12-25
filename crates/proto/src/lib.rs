//! Hopdir wire protocol: message type numbers, framing, versioning and the
//! handshake (README §7, ADR 0017). Pure data and logic; no I/O.
//!
//! Every connection between two devices uses the ALPN [`ALPN`]. The first
//! byte of every QUIC stream says what the stream is ([`StreamKind`]). The
//! dialer's first stream is the control stream; it starts with the
//! handshake.

/// Name of this crate.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

pub mod coord;
mod frame;
pub mod fs;
mod handshake;
mod kind;
pub mod media;
mod messages;
mod place;
mod version;
pub mod write;

pub use frame::{Body, Frame, FrameHeader, HEADER_LEN, MAX_BODY_LEN};
pub use handshake::{HandshakeError, Offer, Session};
pub use kind::MessageKind;
pub use messages::{
    Capabilities, ErrorBody, ErrorCode, Extension, Hello, HelloAccept, HelloReject, Ping, Pong,
    RejectReason,
};
pub use place::on_one_network;
pub use version::{OutdatedSide, ProtocolVersion, VersionMismatch, VersionRange};

/// QUIC ALPN for device-to-device connections. Deliberately carries no
/// version number: versions are negotiated in the handshake, so a mismatch
/// produces a clear message instead of a failed TLS handshake.
pub const ALPN: &[u8] = b"hopdir";

/// QUIC ALPN of a phone or TV app that reaches a computer without the server
/// (ADR 0095). Every stream it opens carries one HTTP/1.1 connection to the
/// computer's phone server and nothing else.
///
/// First the app opens one unidirectional stream with [`PHONE_TOKEN_LEN`]
/// ASCII characters it made up (ADR 0106). Every request then carries them as
/// its bearer token, so that another app on the phone cannot use the
/// connection.
pub const PHONE_ALPN: &[u8] = b"hopdir/phone/2";

/// Length of the token on a [`PHONE_ALPN`] connection.
pub const PHONE_TOKEN_LEN: usize = 64;

/// The first byte of every QUIC stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamKind(pub u8);

impl StreamKind {
    /// The control stream: framed messages, opened once per connection by the dialer.
    pub const CONTROL: Self = Self(1);
    /// A data stream: one request frame, then raw bytes back (README §7.2).
    pub const DATA: Self = Self(2);
}

/// Errors from encoding or decoding protocol messages.
#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    /// The length field is smaller than the fixed header.
    #[error("frame too short (length {len})")]
    FrameTooShort {
        /// The length field.
        len: u32,
    },
    /// The body is larger than allowed.
    #[error("frame body of {len} bytes exceeds the limit of {max} bytes")]
    FrameTooLarge {
        /// Body length.
        len: u32,
        /// The limit.
        max: u32,
    },
    /// A message of another type was expected here.
    #[error("expected a {expected:?} message, got {got:?}")]
    UnexpectedKind {
        /// What was expected.
        expected: MessageKind,
        /// What arrived.
        got: MessageKind,
    },
    /// The body could not be encoded.
    #[error("encoding failed: {0}")]
    Encode(postcard::Error),
    /// The body could not be decoded.
    #[error("decoding failed: {0}")]
    Decode(postcard::Error),
}
