//! The `MEDIA_*` requests through a serving session (ADR 0070): refusals
//! without ffmpeg, path safety, and a whole session against a real ffmpeg
//! (skipped where it is not installed).

#![allow(clippy::unwrap_used)]

use std::num::NonZeroUsize;

use hopdir_proto::{
    ErrorBody, ErrorCode, Frame, MessageKind,
    fs::NodePath,
    media::{
        MediaClose, MediaFetch, MediaOpen, MediaOpened, MediaProbe, MediaProbed, SubtitleChoice,
    },
};
use hopdir_serve::{
    ServeSession, Server, ShareEntry, ShareRegistry,
    media::{Tools, ToolsSettings},
};

fn node(path: &[&str]) -> NodePath {
    NodePath {
        share: "S".into(),
        path: path.iter().map(|s| (*s).to_owned()).collect(),
    }
}

struct World {
    server: Server,
    session: ServeSession,
    dir: tempfile::TempDir,
}

fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let share = dir.path().join("share");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::write(
        dir.path().join("Clip.secret.srt"),
        "1\n00:00:01,000 --> 00:00:02,000\nsecret\n",
    )
    .unwrap();
    let shares = ShareRegistry::from_entries([ShareEntry {
        name: "S".into(),
        path: share,
    }])
    .unwrap();
    let server = Server::new(shares, NonZeroUsize::new(2).unwrap()).unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    std::mem::forget(rx);
    let session = server.session(tx);
    World {
        server,
        session,
        dir,
    }
}

async fn error_of<T: hopdir_proto::Body>(s: &ServeSession, req: &T) -> ErrorCode {
    let reply = s.handle(&Frame::request(1, req).unwrap()).await;
    let e: ErrorBody = reply.decode().expect("an error");
    e.code
}

async fn fetch(s: &ServeSession, session: &str, name: &str) -> Result<Vec<u8>, ErrorCode> {
    let frame = Frame::request(
        1,
        &MediaFetch {
            session: session.into(),
            name: name.into(),
        },
    )
    .unwrap();
    let mut out = Vec::new();
    s.handle_data(&frame, &mut out).await.map(|()| out)
}

fn open_req(path: &[&str]) -> MediaOpen {
    MediaOpen {
        node: node(path),
        video: Some(0),
        audio: None,
        convert_video: false,
        convert_audio: false,
        audio_channels: 2,
        max_height: 0,
        video_kbps: 0,
        subtitles: Vec::new(),
    }
}

#[tokio::test]
async fn refused_without_media_or_without_ffmpeg() {
    let w = world();
    let probe = MediaProbe {
        node: node(&["a.mkv"]),
    };
    assert_eq!(error_of(&w.session, &probe).await, ErrorCode::UNSUPPORTED);
    assert_eq!(
        fetch(&w.session, &"0".repeat(32), "master.m3u8").await,
        Err(ErrorCode::UNSUPPORTED)
    );
    w.server.enable_media(w.dir.path().join("cache"));
    assert_eq!(
        error_of(&w.session, &probe).await,
        ErrorCode::NO_MEDIA_TOOLS
    );
    assert_eq!(
        error_of(&w.session, &open_req(&["a.mkv"])).await,
        ErrorCode::NO_MEDIA_TOOLS
    );
    // Closing an unknown session is fine; fetching from one is not.
    let reply = w
        .session
        .handle(
            &Frame::request(
                1,
                &MediaClose {
                    session: "x".into(),
                },
            )
            .unwrap(),
        )
        .await;
    assert_eq!(reply.kind, MessageKind::MEDIA_CLOSE.response());
    assert_eq!(
        fetch(&w.session, &"0".repeat(32), "master.m3u8").await,
        Err(ErrorCode::NOT_FOUND)
    );
    assert_eq!(
        fetch(&w.session, "../x", "../../etc/passwd").await,
        Err(ErrorCode::NOT_FOUND)
    );
    assert_eq!(
        fetch(&w.session, &"a".repeat(65), "x").await,
        Err(ErrorCode::BAD_REQUEST)
    );
}

#[tokio::test]
async fn a_whole_session() {
    let Ok(tools) = Tools::find(&ToolsSettings::default()).await else {
        return;
    };
    let w = world();
    let share = w.dir.path().join("share");
    let mkv = share.join("Clip.mkv");
    let ok = tokio::process::Command::new(&tools.ffmpeg)
        .args(["-hide_banner", "-loglevel", "error", "-nostdin", "-y"])
        .args([
            "-f",
            "lavfi",
            "-i",
            "testsrc2=size=320x240:rate=25",
            "-t",
            "20",
        ])
        .args(["-c:v", "mpeg4", "-g", "50"])
        .arg(&mkv)
        .status()
        .await
        .unwrap()
        .success();
    assert!(ok);
    std::fs::write(
        share.join("Clip.bg.srt"),
        "1\n00:00:01,000 --> 00:00:03,000\nЗдравей\n",
    )
    .unwrap();
    let media = w.server.enable_media(w.dir.path().join("cache"));
    media.set_tools(Some(tools));

    // Probing: inside the share only.
    let reply = w
        .session
        .handle(
            &Frame::request(
                1,
                &MediaProbe {
                    node: node(&["Clip.mkv"]),
                },
            )
            .unwrap(),
        )
        .await;
    let probed: MediaProbed = reply.decode().unwrap();
    assert_eq!(probed.info.video[0].codec, "mpeg4");
    assert_eq!(probed.info.sidecars.len(), 1, "{:?}", probed.info.sidecars);
    assert_eq!(
        error_of(
            &w.session,
            &MediaProbe {
                node: node(&["..", "Clip.secret.srt"])
            }
        )
        .await,
        ErrorCode::BAD_REQUEST
    );
    assert_eq!(
        error_of(
            &w.session,
            &MediaProbe {
                node: node(&["nothing.mkv"])
            }
        )
        .await,
        ErrorCode::NOT_FOUND
    );

    // Opening: only streams and subtitle files the video has.
    let mut bad = open_req(&["Clip.mkv"]);
    bad.audio = Some(7);
    assert_eq!(error_of(&w.session, &bad).await, ErrorCode::BAD_REQUEST);
    let mut bad = open_req(&["Clip.mkv"]);
    bad.subtitles.push(SubtitleChoice {
        file: "../Clip.secret.srt".into(),
        ..Default::default()
    });
    assert_eq!(error_of(&w.session, &bad).await, ErrorCode::BAD_REQUEST);
    let mut bad = open_req(&["Clip.mkv"]);
    bad.subtitles = vec![SubtitleChoice::default(); 33];
    assert_eq!(error_of(&w.session, &bad).await, ErrorCode::BAD_REQUEST);

    let mut req = open_req(&["Clip.mkv"]);
    req.subtitles.push(SubtitleChoice {
        file: "Clip.bg.srt".into(),
        name: "Bulgarian".into(),
        language: "bg".into(),
        ..Default::default()
    });
    let reply = w.session.handle(&Frame::request(1, &req).unwrap()).await;
    let opened: MediaOpened = reply.decode().unwrap();
    assert!(
        (19_900..=20_100).contains(&opened.duration_ms),
        "{}",
        opened.duration_ms
    );
    let id = opened.session;

    let master = String::from_utf8(fetch(&w.session, &id, "master.m3u8").await.unwrap()).unwrap();
    assert!(
        master.contains("NAME=\"Bulgarian\",LANGUAGE=\"bg\""),
        "{master}"
    );
    let playlist = String::from_utf8(fetch(&w.session, &id, "media.m3u8").await.unwrap()).unwrap();
    assert!(playlist.contains("seg0.m4s") && playlist.contains("#EXT-X-ENDLIST"));
    let init = fetch(&w.session, &id, "init.mp4").await.unwrap();
    assert_eq!(&init[4..8], b"ftyp");
    let seg = fetch(&w.session, &id, "seg1.m4s").await.unwrap();
    assert!(seg.len() > 1000);
    let sub = String::from_utf8(fetch(&w.session, &id, "sub0_0.vtt").await.unwrap()).unwrap();
    assert!(sub.contains("Здравей"), "{sub}");
    assert_eq!(
        fetch(&w.session, &id, "seg999.m4s").await,
        Err(ErrorCode::NOT_FOUND)
    );
    assert_eq!(
        fetch(&w.session, &id, "sub5_0.vtt").await,
        Err(ErrorCode::NOT_FOUND)
    );
    assert_eq!(
        fetch(&w.session, &id, "../init.mp4").await,
        Err(ErrorCode::NOT_FOUND)
    );

    // Unsharing ends it.
    w.server
        .set_shares(ShareRegistry::from_entries([]).unwrap());
    assert_eq!(
        fetch(&w.session, &id, "init.mp4").await,
        Err(ErrorCode::NOT_FOUND)
    );
    assert_eq!(media.sessions(), 0);
}
