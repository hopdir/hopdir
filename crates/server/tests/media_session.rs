//! Media sessions against a real ffmpeg (ADR 0070). Skipped where ffmpeg
//! is not installed.

#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use hopdir_serve::media::{Recipe, Session, Tools, ToolsSettings, session::SEGMENT_MS};

async fn tools() -> Option<Tools> {
    Tools::find(&ToolsSettings::default()).await.ok()
}

async fn ffmpeg(tools: &Tools, args: &[&str]) -> bool {
    tokio::process::Command::new(&tools.ffmpeg)
        .args(["-hide_banner", "-loglevel", "error", "-nostdin", "-y"])
        .args(args)
        .status()
        .await
        .unwrap()
        .success()
}

/// A 60 s H.264 MKV with a keyframe every 10 s and AC-3 sound; none if
/// this ffmpeg has no H.264 encoder that can make it.
async fn mkv(tools: &Tools, dir: &Path) -> Option<PathBuf> {
    let out = dir.join("Film.mkv");
    let ok = ffmpeg(
        tools,
        &[
            "-f",
            "lavfi",
            "-i",
            "testsrc2=size=640x360:rate=24",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440",
            "-t",
            "60",
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-x264-params",
            "keyint=240:min-keyint=240:scenecut=0",
            "-c:a",
            "ac3",
            out.to_str().unwrap(),
        ],
    )
    .await;
    ok.then_some(out)
}

/// First and last video timestamps and whether it starts on a keyframe, of
/// init + the segment's pieces.
async fn check(tools: &Tools, init: &Path, pieces: &[PathBuf], dir: &Path) -> (f64, f64, bool) {
    let mut bytes = std::fs::read(init).unwrap();
    for p in pieces {
        bytes.extend(std::fs::read(p).unwrap());
    }
    let joined = dir.join("joined.mp4");
    std::fs::write(&joined, bytes).unwrap();
    let out = tokio::process::Command::new(&tools.ffprobe)
        .args([
            "-v",
            "error",
            "-select_streams",
            "v:0",
            "-show_entries",
            "packet=pts_time,flags",
            "-of",
            "csv=p=0",
        ])
        .arg(&joined)
        .output()
        .await
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let mut pts: Vec<(f64, bool)> = text
        .lines()
        .filter_map(|l| {
            let mut f = l.split(',');
            Some((f.next()?.parse().ok()?, f.next()?.starts_with('K')))
        })
        .collect();
    let key_first = pts.first().map(|p| p.1).unwrap_or(false);
    pts.sort_by(|a, b| a.0.total_cmp(&b.0));
    (pts.first().unwrap().0, pts.last().unwrap().0, key_first)
}

fn copy_recipe() -> Recipe {
    Recipe {
        video: Some(0),
        audio: Some(1),
        convert_video: false,
        convert_audio: true,
        audio_channels: 2,
        max_height: 0,
        video_kbps: 0,
        hevc: false,
        bandwidth: 0,
        subtitles: Vec::new(),
    }
}

#[tokio::test]
async fn repackaging_cuts_at_the_keyframes_and_seeks() {
    let Some(tools) = tools().await else { return };
    let d = tempfile::tempdir().unwrap();
    let Some(film) = mkv(&tools, d.path()).await else {
        return;
    };
    let s = Session::new(
        tools.clone(),
        film.clone(),
        d.path().join("s1"),
        copy_recipe(),
        60_000,
    )
    .await
    .unwrap();
    assert_eq!(s.bounds(), [0, 10_000, 20_000, 30_000, 40_000, 50_000]);
    assert!(s.playlist().contains("#EXTINF:10.000,\nseg5.m4s\n"));
    let init = s.init().await.unwrap();
    let p = s.segment(0).await.unwrap();
    let (first, last, key) = check(&tools, &init, &p, d.path()).await;
    assert!(key, "segment 0 starts on a keyframe");
    assert!(
        first < 0.1 && (9.8..10.1).contains(&last),
        "{first}..{last}"
    );
    let p = s.segment(3).await.unwrap();
    let (first, last, key) = check(&tools, &init, &p, d.path()).await;
    assert!(key);
    assert!(
        (first - 30.0).abs() < 0.1 && (39.8..40.1).contains(&last),
        "{first}..{last}"
    );
    s.end().await;

    // Seeking straight to the end: a run that starts there.
    let s = Session::new(
        tools.clone(),
        film,
        d.path().join("s2"),
        copy_recipe(),
        60_000,
    )
    .await
    .unwrap();
    let p = s.segment(5).await.unwrap();
    let init = s.init().await.unwrap();
    let (first, last, key) = check(&tools, &init, &p, d.path()).await;
    assert!(key);
    assert!((first - 50.0).abs() < 0.1 && last > 59.0, "{first}..{last}");
    s.end().await;
    assert!(!d.path().join("s2").exists());
}

#[tokio::test]
async fn converting_an_xvid_avi_puts_keyframes_every_6_s() {
    let Some(tools) = tools().await else { return };
    if tools.encoder_for("h264").is_none() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let avi = d.path().join("Old.avi");
    assert!(
        ffmpeg(
            &tools,
            &[
                "-f",
                "lavfi",
                "-i",
                "testsrc2=size=640x480:rate=25",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=330",
                "-t",
                "30",
                "-c:v",
                "mpeg4",
                "-vtag",
                "XVID",
                "-g",
                "300",
                "-c:a",
                "mp3",
                avi.to_str().unwrap(),
            ],
        )
        .await
    );
    let recipe = Recipe {
        video: Some(0),
        audio: Some(1),
        convert_video: true,
        convert_audio: true,
        audio_channels: 2,
        max_height: 1080,
        video_kbps: 2000,
        hevc: false,
        bandwidth: 0,
        subtitles: Vec::new(),
    };
    let s = Session::new(tools.clone(), avi, d.path().join("s"), recipe, 30_000)
        .await
        .unwrap();
    assert_eq!(s.bounds().len(), 5);
    assert_eq!(s.bounds()[1], SEGMENT_MS);
    // Straight to the middle.
    let p = s.segment(2).await.unwrap();
    let init = s.init().await.unwrap();
    let (first, last, key) = check(&tools, &init, &p, d.path()).await;
    assert!(key);
    assert!(
        (first - 12.0).abs() < 0.05 && (17.8..18.0).contains(&last),
        "{first}..{last}"
    );
    let p = s.segment(3).await.unwrap();
    let (first, _, key) = check(&tools, &init, &p, d.path()).await;
    assert!(key && (first - 18.0).abs() < 0.05, "{first}");
    s.end().await;
}

#[tokio::test]
async fn subtitle_tracks_from_a_file_and_from_inside_the_video() {
    use hopdir_serve::media::{SubSource, SubTrack};
    let Some(tools) = tools().await else { return };
    let d = tempfile::tempdir().unwrap();
    let srt = d.path().join("inside.srt");
    std::fs::write(&srt, "1\n00:00:02,000 --> 00:00:04,000\nInside the file\n").unwrap();
    let mkv = d.path().join("Clip.mkv");
    assert!(
        ffmpeg(
            &tools,
            &[
                "-f",
                "lavfi",
                "-i",
                "testsrc2=size=320x240:rate=25",
                "-i",
                srt.to_str().unwrap(),
                "-t",
                "40",
                "-map",
                "0:0",
                "-map",
                "1:0",
                "-c:v",
                "mpeg4",
                "-c:s",
                "srt",
                mkv.to_str().unwrap(),
            ],
        )
        .await
    );
    // "Здравей" at 0:01 and "Втори" at 0:35, in Windows-1251.
    let bg = d.path().join("Clip.bg.srt");
    std::fs::write(
        &bg,
        b"1\r\n00:00:01,000 --> 00:00:03,000\r\n\xC7\xE4\xF0\xE0\xE2\xE5\xE9\r\n\r\n2\r\n00:00:35,000 --> 00:00:36,000\r\n\xC2\xF2\xEE\xF0\xE8\r\n",
    )
    .unwrap();
    let recipe = Recipe {
        video: Some(0),
        audio: None,
        convert_video: false,
        convert_audio: false,
        audio_channels: 2,
        max_height: 0,
        video_kbps: 0,
        hevc: false,
        bandwidth: 500_000,
        subtitles: vec![
            SubTrack {
                source: SubSource::File(bg),
                name: "Bulgarian".into(),
                language: "bg".into(),
                forced: false,
            },
            SubTrack {
                source: SubSource::Stream(1),
                name: "Inside".into(),
                language: String::new(),
                forced: false,
            },
        ],
    };
    let s = Session::new(tools, mkv, d.path().join("s"), recipe, 40_000)
        .await
        .unwrap();
    let m = s.master();
    assert!(m.contains("URI=\"subs0.m3u8\"") && m.contains("URI=\"subs1.m3u8\""));
    assert!(s.subtitle_playlist(1).unwrap().contains("sub1_1.vtt"));
    assert!(s.subtitle_playlist(2).is_none());
    let first = s.subtitle_segment(0, 0).await.unwrap();
    assert!(
        first.starts_with("WEBVTT\nX-TIMESTAMP-MAP=MPEGTS:0,LOCAL:00:00:00.000\n"),
        "{first}"
    );
    assert!(
        first.contains("Здравей") && !first.contains("Втори"),
        "{first}"
    );
    assert!(s.subtitle_segment(0, 1).await.unwrap().contains("Втори"));
    assert!(
        s.subtitle_segment(1, 0)
            .await
            .unwrap()
            .contains("Inside the file")
    );
    assert!(s.subtitle_segment(1, 2).await.is_err(), "past the end");
    s.end().await;
}
