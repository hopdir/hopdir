//! The request handler of a serving device, fed arbitrary requests.
//!
//! The share is a temporary folder with files, sub-folders and (on Unix)
//! links that leave it. Every input is checked for three properties:
//! the handler never panics or hangs, nothing outside the share is ever
//! served, and nothing in the share is ever modified.

#![no_main]

use std::{num::NonZeroUsize, path::PathBuf, sync::OnceLock};

use bytes::Bytes;
use hopdir_proto::{
    ErrorBody, Frame, MessageKind,
    fs::{self, NodePath},
    media,
};
use hopdir_serve::{ServeSession, Server, ShareEntry, ShareRegistry};
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

/// Content of the file outside the share. Must never be served. Random per
/// run: a constant would let the fuzzer learn it from the comparison below
/// and echo it in a request (error messages quote request names).
fn secret() -> &'static [u8] {
    static S: OnceLock<Vec<u8>> = OnceLock::new();
    S.get_or_init(|| {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!("secret-{t:x}-{:x}", std::process::id()).into_bytes()
    })
}

struct World {
    rt: tokio::runtime::Runtime,
    session: ServeSession,
    share: PathBuf,
    _dir: tempfile::TempDir,
}

fn world() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("secret.txt"), secret()).unwrap();
        let share = dir.path().join("share");
        std::fs::create_dir_all(share.join("sub").join("deeper")).unwrap();
        std::fs::write(share.join("a.txt"), b"hello").unwrap();
        std::fs::write(share.join("sub").join("b.bin"), vec![7u8; 3 << 20]).unwrap();
        std::fs::write(share.join("sub").join("deeper").join("c"), b"c").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink("../secret.txt", share.join("escape")).unwrap();
            symlink("/", share.join("root")).unwrap();
            symlink("a.txt", share.join("alias")).unwrap();
            symlink("..", share.join("sub").join("up")).unwrap();
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let shares = ShareRegistry::from_entries([ShareEntry {
            name: "S".into(),
            path: share.clone(),
        }])
        .unwrap();
        let cache = dir.path().join("media-cache");
        let session = rt.block_on(async {
            let server = Server::new(shares, NonZeroUsize::new(2).unwrap()).unwrap();
            // Media requests without ffmpeg: no processes while fuzzing.
            server.enable_media(cache);
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            std::mem::forget(rx); // events are not inspected
            server.session(tx)
        });
        World {
            rt,
            session,
            share: std::fs::canonicalize(share).unwrap(),
            _dir: dir,
        }
    })
}

/// Names the fuzzer can combine. Mixed with arbitrary strings.
#[derive(Arbitrary, Debug)]
enum Name {
    Known(u8),
    Raw(String),
}

const KNOWN: &[&str] = &[
    "a.txt", "sub", "b.bin", "deeper", "c", "escape", "root", "alias", "up", "..", ".", "",
    "secret.txt", "/", "/etc/passwd", "C:", "C:\\Windows", "\\\\srv\\x", "a.txt:s", "a.txt::$DATA",
    "CON", "nul.txt", "a.txt.", "a.txt ", "etc", "passwd", "S", "\0",
];

impl Name {
    fn get(self) -> String {
        match self {
            Name::Known(i) => KNOWN[i as usize % KNOWN.len()].to_owned(),
            Name::Raw(s) => s,
        }
    }
}

#[derive(Arbitrary, Debug)]
struct Path {
    share_is_s: bool,
    share: String,
    names: Vec<Name>,
}

impl Path {
    fn get(self) -> NodePath {
        NodePath {
            share: if self.share_is_s { "S".into() } else { self.share },
            path: self.names.into_iter().take(40).map(Name::get).collect(),
        }
    }
}

#[derive(Arbitrary, Debug)]
enum Op {
    ListShares,
    Lookup(Path, Name),
    GetAttr(Path),
    ReadDir(Path, u64, u32),
    Open(Path),
    Read { handle: u8, offset: u64, len: u32 },
    ReadOnControl { handle: u8, offset: u64, len: u32 },
    Close(u8),
    Watch(String, bool),
    MediaProbe(Path),
    MediaOpen { node: Path, video: Option<u32>, audio: Option<u32>, subtitles: Vec<(Name, u32)> },
    MediaFetch { session: String, name: Name, on_control: bool },
    MediaClose(String),
    Raw { kind: u16, data_stream: bool, body: Vec<u8> },
}

fuzz_target!(|ops: Vec<Op>| {
    let w = world();
    w.rt.block_on(async {
        let mut handles: Vec<u64> = Vec::new();
        for op in ops.into_iter().take(16) {
            let (frame, data) = match op {
                Op::ListShares => (Frame::request(1, &fs::ListShares {}), false),
                Op::Lookup(dir, name) => (
                    Frame::request(1, &fs::Lookup { dir: dir.get(), name: name.get() }),
                    false,
                ),
                Op::GetAttr(p) => (Frame::request(1, &fs::GetAttr { node: p.get() }), false),
                Op::ReadDir(p, cookie, max) => (
                    Frame::request(
                        1,
                        &fs::ReadDirPlus { dir: p.get(), cookie, max_entries: max },
                    ),
                    false,
                ),
                Op::Open(p) => (Frame::request(1, &fs::Open { node: p.get() }), false),
                Op::Read { handle, offset, len } => {
                    let handle = pick(&handles, handle);
                    // Keep reads small enough to stay fast.
                    let len = len % (5 << 20);
                    (Frame::request(1, &fs::Read { handle, offset, len }), true)
                }
                Op::ReadOnControl { handle, offset, len } => {
                    let handle = pick(&handles, handle);
                    (Frame::request(1, &fs::Read { handle, offset, len }), false)
                }
                Op::Close(h) => (Frame::request(1, &fs::Close { handle: pick(&handles, h) }), false),
                Op::Watch(share, on) => {
                    // Watching starts OS watchers; only the real share, to stay fast.
                    let share = if share.is_empty() { "S".to_owned() } else { share };
                    (Frame::request(1, &fs::Watch { share, on }), false)
                }
                Op::MediaProbe(p) => (Frame::request(1, &media::MediaProbe { node: p.get() }), false),
                Op::MediaOpen { node, video, audio, subtitles } => (
                    Frame::request(
                        1,
                        &media::MediaOpen {
                            node: node.get(),
                            video,
                            audio,
                            convert_video: false,
                            convert_audio: false,
                            audio_channels: 2,
                            max_height: 0,
                            video_kbps: 0,
                            subtitles: subtitles
                                .into_iter()
                                .take(40)
                                .map(|(file, stream)| media::SubtitleChoice {
                                    file: file.get(),
                                    stream,
                                    ..Default::default()
                                })
                                .collect(),
                        },
                    ),
                    false,
                ),
                Op::MediaFetch { session, name, on_control } => (
                    Frame::request(1, &media::MediaFetch { session, name: name.get() }),
                    !on_control,
                ),
                Op::MediaClose(session) => (Frame::request(1, &media::MediaClose { session }), false),
                Op::Raw { kind, data_stream, body } => (
                    Ok(Frame { kind: MessageKind(kind), request_id: 1, body: Bytes::from(body) }),
                    data_stream,
                ),
            };
            let Ok(frame) = frame else { continue };
            if data {
                let mut out = Vec::new();
                let res = w.session.handle_data(&frame, &mut out).await;
                if frame.kind.is_write() {
                    assert!(res.is_err() && out.is_empty(), "write op served data");
                }
                check_not_secret(&out);
            } else {
                let reply = w.session.handle(&frame).await;
                assert_eq!(reply.request_id, frame.request_id);
                assert!(reply.kind.is_response());
                if frame.kind.is_write() {
                    let e: ErrorBody = reply.decode().expect("write op not refused");
                    assert_eq!(e.code, hopdir_proto::ErrorCode::READ_ONLY);
                }
                if let Ok(o) = reply.decode::<fs::Opened>() {
                    if reply.kind == MessageKind::OPEN.response() {
                        handles.push(o.handle);
                        // An opened file must be inside the share: the secret
                        // has a unique size.
                        assert_ne!(o.attr.size, secret().len() as u64, "secret opened");
                    }
                }
                // Error messages may quote the request; only answers that
                // carry file system data are checked.
                if reply.kind.request() != MessageKind::ERROR {
                    check_not_secret(&reply.body);
                }
            }
        }
        for h in handles {
            let _ = w.session.handle(&Frame::request(1, &fs::Close { handle: h }).unwrap()).await;
        }
    });
    // Nothing in the share changed.
    assert_eq!(std::fs::read(w.share.join("a.txt")).unwrap(), b"hello");
});

fn pick(handles: &[u64], i: u8) -> u64 {
    if handles.is_empty() || i >= 200 {
        u64::from(i)
    } else {
        handles[i as usize % handles.len()]
    }
}

fn check_not_secret(bytes: &[u8]) {
    assert!(
        !bytes.windows(secret().len()).any(|w| w == secret()),
        "data from outside the share was served"
    );
}
