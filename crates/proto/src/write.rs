//! Bodies of the operations that change files (ADR 0075), the event that
//! says whether they are allowed (ADR 0076), and the phone's home network
//! route (ADR 0077).
//!
//! Like the reading operations, they address nodes by path and leave no
//! state on the owner, so a lost connection never leaves a half-open file
//! behind. Every one is checked against the device's rights, then against
//! the share root, before anything is touched.

use serde::{Deserialize, Serialize};

use crate::{
    Body, MessageKind,
    fs::{Attr, NodePath},
};

/// Most bytes one [`Write`] carries.
pub const WRITE_MAX_LEN: u32 = 1 << 20;

/// Start of the name of a file that is still being sent. Uploads write to
/// such a name next to the target and rename it when it is complete, so a
/// half-sent file never has the real name. Not shown in listings.
pub const PART_PREFIX: &str = ".hopdir-part-";

/// `CREATE`: an empty regular file. Answered with [`Done`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Create {
    /// The new file.
    pub node: NodePath,
    /// Fail with `ALREADY_EXISTS` if the name is taken. Otherwise an
    /// existing file is left as it is.
    pub exclusive: bool,
    /// Permission bits (`0o777`) for Unix owners; `None` for the default.
    pub mode: Option<u32>,
}

impl Body for Create {
    const KIND: MessageKind = MessageKind::CREATE;
}

/// `WRITE`: bytes into an existing file. Sent on a data stream: this frame,
/// then exactly `len` raw bytes, then the end of the stream. Answered on
/// the same stream with the postcard form of [`Done`], or reset with an
/// error code. Writing past the end grows the file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Write {
    /// The file.
    pub node: NodePath,
    /// Where the bytes go.
    pub offset: u64,
    /// How many follow (at most [`WRITE_MAX_LEN`]).
    pub len: u32,
}

impl Body for Write {
    const KIND: MessageKind = MessageKind::WRITE;
}

/// `FSYNC`: what was written to the file is on the disk when this answers
/// ([`Done`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fsync {
    /// The file.
    pub node: NodePath,
}

impl Body for Fsync {
    const KIND: MessageKind = MessageKind::FSYNC;
}

/// `MKDIR`: a new folder; its parent must exist. Answered with [`Done`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MkDir {
    /// The new folder.
    pub node: NodePath,
}

impl Body for MkDir {
    const KIND: MessageKind = MessageKind::MKDIR;
}

/// `RENAME`: renames or moves a file or folder, also to another share of
/// the same owner on the same disk. Answered with [`Done`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rename {
    /// What to move.
    pub from: NodePath,
    /// Its new place and name.
    pub to: NodePath,
    /// Replace a file (or an empty folder, by a folder) that is there, in
    /// one step. Otherwise fail with `ALREADY_EXISTS`.
    pub replace: bool,
}

impl Body for Rename {
    const KIND: MessageKind = MessageKind::RENAME;
}

/// `SETATTR`: changes what is given and leaves the rest. Answered with
/// [`Done`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetAttr {
    /// The file or folder.
    pub node: NodePath,
    /// New size of a file: cut, or grown with zeros.
    pub size: Option<u64>,
    /// New modification time, nanoseconds since the Unix epoch.
    pub mtime_ns: Option<i64>,
    /// New permission bits (`0o777`); ignored by Windows owners.
    pub mode: Option<u32>,
}

impl Body for SetAttr {
    const KIND: MessageKind = MessageKind::SETATTR;
}

/// `TRASH`: moves a file, or a folder with everything in it, to the owner's
/// Trash or Recycle Bin. Never a permanent delete: if the owner has no
/// Trash for that disk, it answers `NO_TRASH` and leaves the item alone.
/// Answered with [`Trashed`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trash {
    /// What to delete.
    pub node: NodePath,
    /// `rmdir`: remove it only if it is an empty folder, else answer
    /// `NOT_EMPTY` or `NOT_A_DIRECTORY`. What a mounted drive asks for after
    /// it deleted a folder's files one by one.
    pub empty_dir_only: bool,
}

impl Body for Trash {
    const KIND: MessageKind = MessageKind::TRASH;
}

/// Answer to [`Trash`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trashed {}

impl Body for Trashed {
    const KIND: MessageKind = MessageKind::TRASH;
}

/// The node's attributes after the change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Done {
    /// Attributes, with the new version.
    pub attr: Attr,
}

impl Done {
    /// From the bytes that answer a [`Write`] on its stream.
    pub fn from_stream(bytes: &[u8]) -> Result<Self, crate::ProtoError> {
        postcard::from_bytes(bytes).map_err(crate::ProtoError::Decode)
    }
}

impl Body for Done {
    const KIND: MessageKind = MessageKind::SETATTR;
}

/// `ACCESS`: the owner tells a connected device what it may do, once the
/// connection is up and again whenever the owner changes it. Only sent when
/// both sides have the `WRITE` capability; only information, the owner
/// checks every request itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Access {
    /// It may change files, not only read them.
    pub write: bool,
}

impl Body for Access {
    const KIND: MessageKind = MessageKind::ACCESS;
}

/// `HOME_ROUTE`: a phone's gateway asks how the phone can reach this
/// computer directly when both are on one network. Answered with
/// [`HomeRoute`]; `PERMISSION_DENIED` for devices that are not gateways.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetHomeRoute {}

impl Body for GetHomeRoute {
    const KIND: MessageKind = MessageKind::HOME_ROUTE;
}

/// Answer to [`GetHomeRoute`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeRoute {
    /// Private addresses to try (`192.168.1.20`).
    pub addresses: Vec<String>,
    /// HTTPS port of the phone server.
    pub port: u16,
    /// The certificate authority (DER) that signs the server's certificate;
    /// the app trusts only it for this computer.
    pub ca: Vec<u8>,
    /// Bearer token for this computer's own shares. It stops working when
    /// the phone is signed out or the computer restarts.
    pub token: String,
}

impl Body for HomeRoute {
    const KIND: MessageKind = MessageKind::HOME_ROUTE;
}

/// `PHONE_ROUTE`: a phone's gateway asks this computer to let the phone in
/// from anywhere, with the phone's own key ([`crate::PHONE_ALPN`], ADR 0095).
/// A gateway has one phone: a new key replaces the one before. Answered with
/// [`PhoneRoute`]; `PERMISSION_DENIED` for devices that are not gateways.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetPhoneRoute {
    /// The phone's public key. The app makes a new pair at every start.
    pub key: [u8; 32],
}

impl Body for GetPhoneRoute {
    const KIND: MessageKind = MessageKind::PHONE_ROUTE;
}

/// Answer to [`GetPhoneRoute`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhoneRoute {
    /// This computer's public key: the phone accepts no other.
    pub node: [u8; 32],
    /// The relay it can be found through, if it uses one.
    pub relay: Option<String>,
    /// Its known addresses (`203.0.113.7:51820`).
    pub addresses: Vec<String>,
    /// The bearer token of [`HomeRoute`].
    pub token: String,
}

impl Body for PhoneRoute {
    const KIND: MessageKind = MessageKind::PHONE_ROUTE;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Frame;

    /// The wire form of the bodies: a change breaks older peers.
    #[test]
    fn bodies_keep_their_encoding() {
        let node = NodePath {
            share: "S".into(),
            path: vec!["a".into()],
        };
        let enc = |f: Result<Frame, crate::ProtoError>| f.unwrap().body.to_vec();
        let n = [1, b'S', 1, 1, b'a'];
        let with = |tail: &[u8]| [&n[..], tail].concat();
        assert_eq!(
            enc(Frame::request(
                1,
                &Write {
                    node: node.clone(),
                    offset: 300,
                    len: 2
                }
            )),
            with(&[0xAC, 2, 2])
        );
        assert_eq!(
            enc(Frame::request(
                1,
                &Create {
                    node: node.clone(),
                    exclusive: true,
                    mode: None
                }
            )),
            with(&[1, 0])
        );
        assert_eq!(
            enc(Frame::request(
                1,
                &Trash {
                    node: node.clone(),
                    empty_dir_only: false
                }
            )),
            with(&[0])
        );
        assert_eq!(
            enc(Frame::request(
                1,
                &SetAttr {
                    node: node.clone(),
                    size: Some(1),
                    mtime_ns: Some(-1),
                    mode: None
                }
            )),
            with(&[1, 1, 1, 1, 0])
        );
        assert_eq!(
            enc(Frame::request(
                1,
                &Rename {
                    from: node.clone(),
                    to: node,
                    replace: true
                }
            )),
            [&n[..], &n[..], &[1]].concat()
        );
        assert_eq!(enc(Frame::request(0, &Access { write: true })), [1]);
        assert_eq!(
            enc(Frame::request(1, &GetPhoneRoute { key: [7; 32] })),
            [7; 32]
        );
        assert_eq!(
            enc(Frame::request(
                1,
                &PhoneRoute {
                    node: [9; 32],
                    relay: Some("r".into()),
                    addresses: vec!["a".into()],
                    token: "t".into(),
                }
            )),
            [&[9; 32][..], &[1, 1, b'r', 1, 1, b'a', 1, b't']].concat()
        );
    }
}
