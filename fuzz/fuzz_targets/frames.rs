//! The frame parser and every message body decoder, on arbitrary bytes.
//! Must never panic, hang or allocate without bound.

#![no_main]

use hopdir_proto::{
    ErrorBody, Frame, FrameHeader, HEADER_LEN, Hello, HelloAccept, HelloReject, Offer, Ping, Pong,
    fs, media,
};
use libfuzzer_sys::fuzz_target;

fn bodies(frame: &Frame) {
    if let Ok(hello) = frame.decode_body::<Hello>() {
        let _ = Offer::ours("fuzz").answer(&hello);
    }
    let _ = frame.decode_body::<HelloAccept>();
    let _ = frame.decode_body::<HelloReject>();
    let _ = frame.decode_body::<Ping>();
    let _ = frame.decode_body::<Pong>();
    let _ = frame.decode_body::<ErrorBody>();
    let _ = frame.decode_body::<fs::ListShares>();
    let _ = frame.decode_body::<fs::SharesList>();
    let _ = frame.decode_body::<fs::Lookup>();
    let _ = frame.decode_body::<fs::GetAttr>();
    let _ = frame.decode_body::<fs::AttrReply>();
    let _ = frame.decode_body::<fs::ReadDirPlus>();
    let _ = frame.decode_body::<fs::DirPage>();
    let _ = frame.decode_body::<fs::Open>();
    let _ = frame.decode_body::<fs::Opened>();
    let _ = frame.decode_body::<fs::Read>();
    let _ = frame.decode_body::<fs::Close>();
    let _ = frame.decode_body::<fs::Watch>();
    let _ = frame.decode_body::<fs::Changed>();
    let _ = frame.decode_body::<media::MediaProbe>();
    let _ = frame.decode_body::<media::MediaProbed>();
    let _ = frame.decode_body::<media::MediaOpen>();
    let _ = frame.decode_body::<media::MediaOpened>();
    let _ = frame.decode_body::<media::MediaFetch>();
    if let Ok(f) = frame.decode_body::<media::MediaFetch>() {
        // A parsed name is always one of the session's own files.
        if let Some(file) = media::MediaFile::parse(&f.name) {
            assert!(!f.name.contains(['/', '\\', ':']) && !f.name.starts_with('.'));
            let _ = file.content_type();
        }
        let _ = media::is_session_id(&f.session);
    }
    let _ = frame.decode_body::<media::MediaClose>();
    let _ = Offer::ours("fuzz").read_answer(frame);
    let _ = frame.kind.name();
    let _ = frame.kind.is_write();
}

fuzz_target!(|data: &[u8]| {
    if let Some(head) = data.first_chunk::<HEADER_LEN>() {
        let _ = FrameHeader::parse(head);
    }
    // A stream of frames, as read from a control stream.
    let mut rest = data;
    while let Ok(Some((frame, used))) = Frame::decode_from(rest) {
        bodies(&frame);
        assert_eq!(Frame::decode_from(&frame.encode()).unwrap().unwrap().0, frame);
        rest = &rest[used..];
    }
    // The whole input as one body, whatever the header says.
    bodies(&Frame {
        kind: hopdir_proto::MessageKind(0),
        request_id: 0,
        body: bytes::Bytes::copy_from_slice(data),
    });
});
