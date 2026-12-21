//! Control-message framing (ADR 0017).
//!
//! Every control message is one frame:
//!
//! ```text
//! +-------------+-----------+------------------+----------------------+
//! | len: u32 LE | kind: u16 | request_id: u64  | body: postcard bytes |
//! +-------------+-----------+------------------+----------------------+
//!               |<------------------- len bytes ------------------->|
//! ```
//!
//! The fixed-size header can be read without decoding the body, so a router
//! can dispatch on `kind` and `request_id` cheaply. File data never goes in a
//! frame body; it travels raw on data streams.

use bytes::{BufMut, Bytes, BytesMut};
use serde::{Serialize, de::DeserializeOwned};

use crate::{MessageKind, ProtoError};

/// Bytes before the body: length, kind and request id.
pub const HEADER_LEN: usize = 4 + 2 + 8;

/// Bytes counted by the length field besides the body.
const LEN_COVERED_HEADER: u32 = 2 + 8;

/// Largest body accepted in one control frame. Directory listings that would
/// exceed it are paged by the operation itself.
pub const MAX_BODY_LEN: u32 = 8 * 1024 * 1024;

/// Pairs a message body type with its type number.
pub trait Body: Serialize + DeserializeOwned {
    /// The request kind. Responses use `KIND.response()`.
    const KIND: MessageKind;
}

/// The fixed-size part of a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// Message type.
    pub kind: MessageKind,
    /// Matches responses to requests. Chosen by the requester; 0 for one-way messages.
    pub request_id: u64,
    /// Length of the body that follows.
    pub body_len: u32,
}

impl FrameHeader {
    /// Parses and validates a header.
    pub fn parse(buf: &[u8; HEADER_LEN]) -> Result<Self, ProtoError> {
        let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if len < LEN_COVERED_HEADER {
            return Err(ProtoError::FrameTooShort { len });
        }
        let body_len = len - LEN_COVERED_HEADER;
        if body_len > MAX_BODY_LEN {
            return Err(ProtoError::FrameTooLarge {
                len: body_len,
                max: MAX_BODY_LEN,
            });
        }
        let kind = MessageKind(u16::from_le_bytes([buf[4], buf[5]]));
        let mut id = [0u8; 8];
        id.copy_from_slice(&buf[6..14]);
        Ok(Self {
            kind,
            request_id: u64::from_le_bytes(id),
            body_len,
        })
    }

    fn write(&self, out: &mut BytesMut) {
        out.put_u32_le(self.body_len + LEN_COVERED_HEADER);
        out.put_u16_le(self.kind.0);
        out.put_u64_le(self.request_id);
    }
}

/// One control message: header fields plus the still-encoded body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Message type.
    pub kind: MessageKind,
    /// Request id (see [`FrameHeader::request_id`]).
    pub request_id: u64,
    /// The postcard-encoded body.
    pub body: Bytes,
}

impl Frame {
    /// Builds a frame with an encoded body.
    pub fn new<T: Serialize>(
        kind: MessageKind,
        request_id: u64,
        body: &T,
    ) -> Result<Self, ProtoError> {
        let body = postcard::to_allocvec(body).map_err(ProtoError::Encode)?;
        if body.len() > MAX_BODY_LEN as usize {
            return Err(ProtoError::FrameTooLarge {
                len: u32::try_from(body.len()).unwrap_or(u32::MAX),
                max: MAX_BODY_LEN,
            });
        }
        Ok(Self {
            kind,
            request_id,
            body: body.into(),
        })
    }

    /// Builds a request frame for a typed body.
    pub fn request<T: Body>(request_id: u64, body: &T) -> Result<Self, ProtoError> {
        Self::new(T::KIND, request_id, body)
    }

    /// Builds a response frame for a typed body.
    pub fn response<T: Body>(request_id: u64, body: &T) -> Result<Self, ProtoError> {
        Self::new(T::KIND.response(), request_id, body)
    }

    /// Decodes the body as `T`, checking that the kind matches (request or response).
    pub fn decode<T: Body>(&self) -> Result<T, ProtoError> {
        if self.kind.request() != T::KIND {
            return Err(ProtoError::UnexpectedKind {
                expected: T::KIND,
                got: self.kind,
            });
        }
        self.decode_body()
    }

    /// Decodes the body as `T` without checking the kind.
    pub fn decode_body<T: DeserializeOwned>(&self) -> Result<T, ProtoError> {
        postcard::from_bytes(&self.body).map_err(ProtoError::Decode)
    }

    /// The frame header.
    pub fn header(&self) -> FrameHeader {
        FrameHeader {
            kind: self.kind,
            request_id: self.request_id,
            // `new` and `decode` both enforce MAX_BODY_LEN, which fits in u32.
            body_len: u32::try_from(self.body.len()).unwrap_or(u32::MAX),
        }
    }

    /// Encodes header and body into one buffer.
    pub fn encode(&self) -> Bytes {
        let mut out = BytesMut::with_capacity(HEADER_LEN + self.body.len());
        self.header().write(&mut out);
        out.extend_from_slice(&self.body);
        out.freeze()
    }

    /// Decodes one frame from the start of `buf`.
    ///
    /// Returns `Ok(None)` if `buf` does not yet hold a whole frame, otherwise
    /// the frame and the number of bytes it used.
    pub fn decode_from(buf: &[u8]) -> Result<Option<(Self, usize)>, ProtoError> {
        let Some(head) = buf.first_chunk::<HEADER_LEN>() else {
            return Ok(None);
        };
        let header = FrameHeader::parse(head)?;
        let total = HEADER_LEN + header.body_len as usize;
        if buf.len() < total {
            return Ok(None);
        }
        Ok(Some((
            Self {
                kind: header.kind,
                request_id: header.request_id,
                body: Bytes::copy_from_slice(&buf[HEADER_LEN..total]),
            },
            total,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Ping, Pong};

    #[test]
    fn round_trip() {
        let f = Frame::request(7, &Ping { nonce: 42 }).unwrap();
        let bytes = f.encode();
        assert_eq!(bytes.len(), HEADER_LEN + f.body.len());
        let (g, used) = Frame::decode_from(&bytes).unwrap().unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(g, f);
        assert_eq!(g.decode::<Ping>().unwrap(), Ping { nonce: 42 });
    }

    #[test]
    fn partial_input_needs_more() {
        let bytes = Frame::request(1, &Ping { nonce: 1 }).unwrap().encode();
        for cut in 0..bytes.len() {
            assert_eq!(
                Frame::decode_from(&bytes[..cut]).unwrap(),
                None,
                "cut {cut}"
            );
        }
    }

    #[test]
    fn wrong_kind_is_an_error() {
        let f = Frame::request(1, &Ping { nonce: 1 }).unwrap();
        assert!(matches!(
            f.decode::<Pong>(),
            Err(ProtoError::UnexpectedKind { .. })
        ));
    }

    #[test]
    fn oversized_and_undersized_lengths_are_rejected() {
        let mut h = [0u8; HEADER_LEN];
        h[..4].copy_from_slice(&(MAX_BODY_LEN + LEN_COVERED_HEADER + 1).to_le_bytes());
        assert!(matches!(
            FrameHeader::parse(&h),
            Err(ProtoError::FrameTooLarge { .. })
        ));
        h[..4].copy_from_slice(&3u32.to_le_bytes());
        assert!(matches!(
            FrameHeader::parse(&h),
            Err(ProtoError::FrameTooShort { .. })
        ));
    }

    #[test]
    fn garbage_body_is_a_decode_error_not_a_panic() {
        let f = Frame {
            kind: MessageKind::PING,
            request_id: 0,
            body: Bytes::from_static(&[0xFF; 3]),
        };
        assert!(matches!(f.decode::<Ping>(), Err(ProtoError::Decode(_))));
    }
}
