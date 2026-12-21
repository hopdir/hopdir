//! Try a media session in a real player: serves one file as HLS over plain
//! HTTP on localhost, with a page that plays it.
//!
//! ```text
//! cargo run -p hopdir-serve --example media_try -- <file> [copy|audio|video] [port]
//! ```
//! Then open `http://localhost:<port>/` in Safari (iOS simulator or Mac).
//! For development only: no paths from the network, no sign-in.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::print_stderr
)]

use std::{path::PathBuf, sync::Arc};

use hopdir_serve::media::{Prober, Recipe, Session, SubSource, SubTrack, Tools, ToolsSettings};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
};

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let file = PathBuf::from(args.next().expect("a file"));
    let mode = args.next().unwrap_or_else(|| "copy".into());
    let port: u16 = args.next().and_then(|p| p.parse().ok()).unwrap_or(8090);
    let tools = Tools::find(&ToolsSettings::default())
        .await
        .expect("ffmpeg");
    let dir = file.parent().unwrap().canonicalize().unwrap();
    let root = hopdir_serve::ShareRoot::new(&dir).unwrap();
    let name = file.file_name().unwrap().to_str().unwrap().to_owned();
    let info = Prober::default()
        .probe(&tools, &root, &[name])
        .await
        .expect("probe");
    println!("{info:#?}");
    let recipe = Recipe {
        video: info.video.first().map(|v| v.index),
        audio: info.audio.first().map(|a| a.index),
        convert_video: mode == "video",
        convert_audio: mode != "copy",
        audio_channels: 2,
        max_height: 1080,
        video_kbps: 4000,
        hevc: info.video.first().is_some_and(|v| v.codec == "hevc"),
        bandwidth: info.bit_rate,
        subtitles: info
            .sidecars
            .iter()
            .map(|s| SubTrack {
                source: SubSource::File(dir.join(&s.name)),
                name: if s.language.is_empty() {
                    s.name.clone()
                } else {
                    s.language.clone()
                },
                language: s.language.clone(),
                forced: s.forced,
            })
            .chain(
                info.subtitles
                    .iter()
                    .filter(|s| !s.image)
                    .map(|s| SubTrack {
                        source: SubSource::Stream(s.index),
                        name: format!("{} (in file)", s.language),
                        language: s.language.clone(),
                        forced: s.forced,
                    }),
            )
            .collect(),
    };
    let work = std::env::temp_dir().join("hopdir-media-try");
    let _ = std::fs::remove_dir_all(&work);
    let s = Arc::new(
        Session::new(
            tools,
            dir.join(file.file_name().unwrap()),
            work,
            recipe,
            info.duration_ms,
        )
        .await
        .expect("session"),
    );
    println!("segments: {}", s.bounds().len());
    let l = TcpListener::bind(("0.0.0.0", port)).await.unwrap();
    println!("open http://localhost:{port}/");
    loop {
        let (mut c, _) = l.accept().await.unwrap();
        let s = s.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            let n = c.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req.split_whitespace().nth(1).unwrap_or("/").to_owned();
            let started = std::time::Instant::now();
            let (ctype, body): (&str, Vec<u8>) = match path.as_str() {
                "/" => ("text/html", b"<!doctype html><meta name=viewport content='width=device-width'><body style='margin:0;background:#000'><video src='/master.m3u8' controls autoplay playsinline style='width:100%'></video>".to_vec()),
                "/master.m3u8" => ("application/vnd.apple.mpegurl", s.master().into_bytes()),
                "/media.m3u8" => ("application/vnd.apple.mpegurl", s.playlist().into_bytes()),
                p if p.starts_with("/subs") => {
                    let k: usize = p.trim_start_matches("/subs").trim_end_matches(".m3u8").parse().unwrap_or(usize::MAX);
                    ("application/vnd.apple.mpegurl", s.subtitle_playlist(k).unwrap_or_default().into_bytes())
                }
                p if p.starts_with("/sub") => {
                    let (k, n) = p.trim_start_matches("/sub").trim_end_matches(".vtt").split_once('_').unwrap_or(("x", "x"));
                    match s.subtitle_segment(k.parse().unwrap_or(usize::MAX), n.parse().unwrap_or(u64::MAX)).await {
                        Ok(v) => {
                            // Experiments with the header that ties cue times to the video.
                            let v = match std::env::var("TSMAP").ok().as_deref() {
                                Some("none") => v.replace("X-TIMESTAMP-MAP=MPEGTS:0,LOCAL:00:00:00.000\n", ""),
                                Some(other) => v.replace("MPEGTS:0,", &format!("MPEGTS:{other},")),
                                None => v,
                            };
                            ("text/vtt", v.into_bytes())
                        }
                        Err(e) => {
                            eprintln!("{path}: {e}");
                            ("text/plain", Vec::new())
                        }
                    }
                }
                "/init.mp4" => ("video/mp4", s.init().await.map(|p| std::fs::read(p).unwrap()).unwrap_or_default()),
                p if p.starts_with("/seg") => {
                    let j: usize = p.trim_start_matches("/seg").trim_end_matches(".m4s").parse().unwrap_or(usize::MAX);
                    match s.segment(j).await {
                        Ok(pieces) => ("video/mp4", pieces.iter().flat_map(|p| std::fs::read(p).unwrap()).collect()),
                        Err(e) => {
                            eprintln!("{path}: {e}");
                            ("text/plain", Vec::new())
                        }
                    }
                }
                _ => ("text/plain", Vec::new()),
            };
            println!(
                "{path} {} bytes in {} ms",
                body.len(),
                started.elapsed().as_millis()
            );
            let status = if body.is_empty() {
                "404 Not Found"
            } else {
                "200 OK"
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = c.write_all(head.as_bytes()).await;
            let _ = c.write_all(&body).await;
        });
    }
}
