//! Handshake logic, free of I/O (ADR 0017).
//!
//! 1. The dialer opens the control stream and sends [`Hello`].
//! 2. The listener answers [`HelloAccept`] or [`HelloReject`].
//! 3. Both sides then know the [`Session`] parameters.

use crate::{
    Capabilities, Frame, Hello, HelloAccept, HelloReject, MessageKind, ProtoError, ProtocolVersion,
    RejectReason, VersionMismatch, VersionRange,
};

/// Parameters both sides agreed on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// Negotiated protocol version.
    pub version: ProtocolVersion,
    /// Features both sides use.
    pub capabilities: Capabilities,
    /// The other side's software version, for messages and logs.
    pub peer_software: String,
}

/// What one side offers in a handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    /// Versions spoken.
    pub versions: VersionRange,
    /// Features offered.
    pub capabilities: Capabilities,
    /// Software version string.
    pub software: String,
}

impl Offer {
    /// This build's offer.
    pub fn ours(software: impl Into<String>) -> Self {
        Self {
            versions: VersionRange::OURS,
            capabilities: Capabilities::OURS,
            software: software.into(),
        }
    }

    /// The [`Hello`] the dialer sends.
    pub fn hello(&self) -> Hello {
        Hello {
            versions: self.versions,
            capabilities: self.capabilities,
            software: self.software.clone(),
            extensions: Vec::new(),
        }
    }

    /// Listener side: answers a [`Hello`].
    ///
    /// On success returns the accept message to send and the session. On a
    /// version mismatch returns the reject message to send and the error to
    /// report locally.
    pub fn answer(
        &self,
        hello: &Hello,
    ) -> Result<(HelloAccept, Session), (HelloReject, HandshakeError)> {
        match self.versions.negotiate(hello.versions) {
            Ok(version) => {
                let capabilities = self.capabilities.intersect(hello.capabilities);
                Ok((
                    HelloAccept {
                        version,
                        capabilities,
                        software: self.software.clone(),
                        extensions: Vec::new(),
                    },
                    Session {
                        version,
                        capabilities,
                        peer_software: hello.software.clone(),
                    },
                ))
            }
            Err(mismatch) => Err((
                HelloReject {
                    reason: RejectReason::VERSION_UNSUPPORTED,
                    versions: self.versions,
                    software: self.software.clone(),
                    message: mismatch_from_their_side(mismatch).to_string(),
                },
                HandshakeError::VersionMismatch {
                    mismatch,
                    peer_software: hello.software.clone(),
                },
            )),
        }
    }

    /// Dialer side: interprets the listener's answer frame.
    pub fn read_answer(&self, frame: &Frame) -> Result<Session, HandshakeError> {
        match frame.kind {
            MessageKind::HELLO_ACCEPT => {
                let accept: HelloAccept = frame.decode()?;
                // A listener must pick a version we offered and only features we offered.
                if accept.version < self.versions.min || accept.version > self.versions.max {
                    return Err(HandshakeError::VersionMismatch {
                        mismatch: VersionMismatch {
                            ours: self.versions,
                            theirs: VersionRange {
                                min: accept.version,
                                max: accept.version,
                            },
                        },
                        peer_software: accept.software,
                    });
                }
                Ok(Session {
                    version: accept.version,
                    capabilities: self.capabilities.intersect(accept.capabilities),
                    peer_software: accept.software,
                })
            }
            MessageKind::HELLO_REJECT => {
                let reject: HelloReject = frame.decode()?;
                if reject.reason == RejectReason::VERSION_UNSUPPORTED {
                    // Explain it from our side, with our own version numbers.
                    let mismatch = VersionMismatch {
                        ours: self.versions,
                        theirs: reject.versions,
                    };
                    Err(HandshakeError::VersionMismatch {
                        mismatch,
                        peer_software: reject.software,
                    })
                } else {
                    Err(HandshakeError::Rejected {
                        reason: reject.reason,
                        message: reject.message,
                        peer_software: reject.software,
                    })
                }
            }
            other => Err(HandshakeError::Proto(ProtoError::UnexpectedKind {
                expected: MessageKind::HELLO_ACCEPT,
                got: other,
            })),
        }
    }
}

fn mismatch_from_their_side(m: VersionMismatch) -> VersionMismatch {
    VersionMismatch {
        ours: m.theirs,
        theirs: m.ours,
    }
}

/// The handshake failed.
#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    /// No common protocol version. The message says which device to update.
    #[error("{mismatch} (other device runs {peer_software})")]
    VersionMismatch {
        /// The version ranges involved.
        mismatch: VersionMismatch,
        /// The other side's software version.
        peer_software: String,
    },
    /// The other side refused for another reason.
    #[error("the other device ({peer_software}) refused the connection: {message}")]
    Rejected {
        /// Machine-readable reason.
        reason: RejectReason,
        /// The other side's explanation.
        message: String,
        /// The other side's software version.
        peer_software: String,
    },
    /// Malformed handshake.
    #[error("malformed handshake: {0}")]
    Proto(#[from] ProtoError),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(min: u16, max: u16, caps: u64, sw: &str) -> Offer {
        Offer {
            versions: VersionRange::new(min, max),
            capabilities: Capabilities(caps),
            software: sw.into(),
        }
    }

    #[test]
    fn compatible_peers_agree() {
        let dialer = offer(1, 2, 0b011, "hopdir 0.2");
        let listener = offer(1, 3, 0b110, "hopdir 0.3");
        let (accept, l_session) = listener.answer(&dialer.hello()).unwrap();
        // The handshake answers have kinds of their own; no response bit.
        let frame = Frame::request(0, &accept).unwrap();
        let d_session = dialer.read_answer(&frame).unwrap();
        assert_eq!(d_session.version, ProtocolVersion(2));
        assert_eq!(d_session.capabilities, Capabilities(0b010));
        assert_eq!(d_session.peer_software, "hopdir 0.3");
        assert_eq!(l_session.version, ProtocolVersion(2));
        assert_eq!(l_session.peer_software, "hopdir 0.2");
    }

    #[test]
    fn version_mismatch_is_explained_on_both_sides() {
        let old = offer(1, 1, 0, "hopdir 0.1");
        let new = offer(2, 3, 0, "hopdir 0.9");

        // New device dials an old one.
        let (reject, listener_err) = old.answer(&new.hello()).unwrap_err();
        assert_eq!(
            listener_err.to_string(),
            "incompatible Hopdir versions: this device speaks protocol 1, the other device speaks protocol 2 to 3. Update Hopdir on this device. (other device runs hopdir 0.9)"
        );
        let frame = Frame::request(0, &reject).unwrap();
        let dialer_err = new.read_answer(&frame).unwrap_err();
        assert_eq!(
            dialer_err.to_string(),
            "incompatible Hopdir versions: this device speaks protocol 2 to 3, the other device speaks protocol 1. Update Hopdir on the other device. (other device runs hopdir 0.1)"
        );
        assert!(reject.message.contains("Update Hopdir on the other device"));
    }

    #[test]
    fn listener_picking_an_unoffered_version_is_refused() {
        let dialer = offer(1, 1, 0, "a");
        let bogus = HelloAccept {
            version: ProtocolVersion(5),
            capabilities: Capabilities::NONE,
            software: "b".into(),
            extensions: vec![],
        };
        let frame = Frame::request(0, &bogus).unwrap();
        assert!(matches!(
            dialer.read_answer(&frame),
            Err(HandshakeError::VersionMismatch { .. })
        ));
    }

    #[test]
    fn other_rejections_carry_the_message() {
        let dialer = offer(1, 1, 0, "a");
        let reject = HelloReject {
            reason: RejectReason::NOT_ALLOWED,
            versions: VersionRange::new(1, 1),
            software: "hopdir 0.1".into(),
            message: "this device is not in the account".into(),
        };
        let err = dialer
            .read_answer(&Frame::request(0, &reject).unwrap())
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "the other device (hopdir 0.1) refused the connection: this device is not in the account"
        );
    }
}
