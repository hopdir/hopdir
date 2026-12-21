//! What a video contains (ADR 0070): its streams from `ffprobe`, and the
//! subtitle files next to it.
//!
//! ffprobe gets only the one file: the `file:` protocol and nothing else,
//! and only the demuxers of real media files, so a playlist or a concat
//! list in a share cannot make it read files outside the share.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Mutex,
    time::{Duration, SystemTime},
};

use hopdir_proto::media::{AudioStream, MediaInfo, Sidecar, SubtitleStream, VideoStream};
use serde::Deserialize;

use super::Tools;
use crate::path::{PathError, ShareRoot};

/// The demuxers ffprobe and ffmpeg may use on a shared file: video and
/// audio containers only. Not `hls`, `concat`, `image2` or `tee`, which
/// read other files that the name or the content points to.
pub const MEDIA_FORMATS: &str = "mov,mp4,m4a,3gp,3g2,mj2,matroska,webm,avi,asf,flv,mpegts,mpeg,ogg,wav,mp3,aac,ac3,eac3,dts,flac";

/// The protocols they may use.
pub const PROTOCOLS: &str = "file";

/// Subtitle file extensions that are found next to a video.
pub const SIDECAR_FORMATS: [&str; 5] = ["srt", "vtt", "ass", "ssa", "smi"];

/// How long ffprobe may take.
const PROBE_LIMIT: Duration = Duration::from_secs(20);

/// Most probes kept.
const CACHE_LEN: usize = 512;

/// Why a file cannot be probed.
#[derive(Debug, thiserror::Error)]
pub enum ProbeError {
    /// The path is refused or does not exist.
    #[error(transparent)]
    Path(#[from] PathError),
    /// Not a file.
    #[error("not a file")]
    NotAFile,
    /// ffprobe failed or does not know the format.
    #[error("cannot read this video: {0}")]
    Unreadable(String),
}

/// Probes files, keeping the answers for unchanged files.
#[derive(Default)]
pub struct Prober {
    cache: Mutex<HashMap<PathBuf, (u64, SystemTime, MediaInfo)>>,
}

impl Prober {
    /// What `path` in `root` contains, and the subtitle files next to it.
    pub async fn probe(
        &self,
        tools: &Tools,
        root: &ShareRoot,
        path: &[String],
    ) -> Result<MediaInfo, ProbeError> {
        let (dir, name) = match path.split_last() {
            Some((name, dir)) => (dir, name),
            None => return Err(ProbeError::NotAFile),
        };
        let file = root.resolve(path)?;
        let meta = std::fs::metadata(&file).map_err(PathError::from)?;
        if !meta.is_file() {
            return Err(ProbeError::NotAFile);
        }
        let stamp = (
            meta.len(),
            meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
        );
        let cached = self.cached(&file, stamp);
        let mut info = match cached {
            Some(i) => i,
            None => {
                let i = run_ffprobe(&tools.ffprobe, &file).await?;
                self.keep(file, stamp, i.clone());
                i
            }
        };
        // Subtitle files can come and go without the video changing.
        let folder = root.resolve(dir)?;
        info.sidecars = sidecars_in(root, &folder, name);
        Ok(info)
    }

    fn cached(&self, file: &Path, stamp: (u64, SystemTime)) -> Option<MediaInfo> {
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .get(file)
            .filter(|(len, time, _)| (*len, *time) == stamp)
            .map(|(.., i)| i.clone())
    }

    fn keep(&self, file: PathBuf, stamp: (u64, SystemTime), info: MediaInfo) {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= CACHE_LEN {
            cache.clear();
        }
        cache.insert(file, (stamp.0, stamp.1, info));
    }
}

/// The input argument for a local file: always through the `file:`
/// protocol, so a name like `concat:a|b` is only a name.
pub fn input(file: &Path) -> std::ffi::OsString {
    let mut s = std::ffi::OsString::from("file:");
    s.push(file.as_os_str());
    s
}

async fn run_ffprobe(ffprobe: &Path, file: &Path) -> Result<MediaInfo, ProbeError> {
    let mut cmd = tokio::process::Command::new(ffprobe);
    cmd.args([
        "-hide_banner",
        "-v",
        "error",
        "-protocol_whitelist",
        PROTOCOLS,
        "-format_whitelist",
        MEDIA_FORMATS,
        "-print_format",
        "json",
        "-show_format",
        "-show_streams",
        "-i",
    ])
    .arg(input(file))
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let out = tokio::time::timeout(PROBE_LIMIT, cmd.output())
        .await
        .map_err(|_| ProbeError::Unreadable("ffprobe took too long".into()))?
        .map_err(|e| ProbeError::Unreadable(e.to_string()))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let last = err
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("");
        // ffprobe repeats the path; keep only what went wrong.
        let why = last.rsplit(": ").next().unwrap_or(last).trim();
        return Err(ProbeError::Unreadable(why.to_owned()));
    }
    parse_ffprobe(&out.stdout).map_err(ProbeError::Unreadable)
}

#[derive(Deserialize)]
struct Probe {
    #[serde(default)]
    format: Format,
    #[serde(default)]
    streams: Vec<Stream>,
}

#[derive(Default, Deserialize)]
struct Format {
    #[serde(default)]
    format_name: String,
    duration: Option<String>,
    bit_rate: Option<String>,
}

#[derive(Default, Deserialize)]
struct Stream {
    index: u32,
    #[serde(default)]
    codec_type: String,
    #[serde(default)]
    codec_name: String,
    #[serde(default)]
    profile: String,
    #[serde(default)]
    width: u32,
    #[serde(default)]
    height: u32,
    #[serde(default)]
    pix_fmt: String,
    bits_per_raw_sample: Option<String>,
    #[serde(default)]
    color_transfer: String,
    #[serde(default)]
    avg_frame_rate: String,
    #[serde(default)]
    channels: u8,
    #[serde(default)]
    tags: HashMap<String, String>,
    #[serde(default)]
    disposition: HashMap<String, u8>,
}

impl Stream {
    fn tag(&self, key: &str) -> String {
        self.tags
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    fn flag(&self, key: &str) -> bool {
        self.disposition.get(key).is_some_and(|v| *v != 0)
    }
}

/// Subtitle codecs that are pictures, not text.
const IMAGE_SUBTITLES: [&str; 4] = ["hdmv_pgs_subtitle", "dvd_subtitle", "dvb_subtitle", "xsub"];

/// Reads `ffprobe -print_format json -show_format -show_streams`.
pub fn parse_ffprobe(json: &[u8]) -> Result<MediaInfo, String> {
    let p: Probe = serde_json::from_slice(json).map_err(|e| e.to_string())?;
    let mut info = MediaInfo {
        container: p.format.format_name,
        duration_ms: p
            .format
            .duration
            .and_then(|d| d.parse::<f64>().ok())
            .filter(|d| d.is_finite() && *d > 0.0)
            .map_or(0, |d| (d * 1000.0).round() as u64),
        bit_rate: p.format.bit_rate.and_then(|b| b.parse().ok()).unwrap_or(0),
        ..MediaInfo::default()
    };
    for s in p.streams {
        match s.codec_type.as_str() {
            "video" if !s.flag("attached_pic") => info.video.push(VideoStream {
                index: s.index,
                codec: s.codec_name.clone(),
                profile: s.profile.clone(),
                width: s.width,
                height: s.height,
                bit_depth: bit_depth(&s),
                hdr: match s.color_transfer.as_str() {
                    "smpte2084" => "pq".into(),
                    "arib-std-b67" => "hlg".into(),
                    _ => String::new(),
                },
                fps_milli: fps_milli(&s.avg_frame_rate),
            }),
            "audio" => info.audio.push(AudioStream {
                index: s.index,
                codec: s.codec_name.clone(),
                profile: s.profile.clone(),
                channels: s.channels,
                language: s.tag("language"),
                title: s.tag("title"),
                default: s.flag("default"),
            }),
            "subtitle" => info.subtitles.push(SubtitleStream {
                index: s.index,
                image: IMAGE_SUBTITLES.contains(&s.codec_name.as_str()),
                codec: s.codec_name.clone(),
                language: s.tag("language"),
                title: s.tag("title"),
                default: s.flag("default"),
                forced: s.flag("forced"),
            }),
            _ => {}
        }
    }
    if info.video.is_empty() && info.audio.is_empty() {
        return Err("no video or audio in this file".into());
    }
    Ok(info)
}

fn bit_depth(s: &Stream) -> u8 {
    if let Some(b) = s
        .bits_per_raw_sample
        .as_deref()
        .and_then(|b| b.parse().ok())
    {
        return b;
    }
    // `yuv420p10le`, `p010le`, `yuv444p12le`.
    let f = s.pix_fmt.as_str();
    if f.contains("12") {
        12
    } else if f.contains("10") {
        10
    } else {
        8
    }
}

fn fps_milli(rate: &str) -> u32 {
    let Some((n, d)) = rate.split_once('/') else {
        return 0;
    };
    match (n.parse::<u64>(), d.parse::<u64>()) {
        (Ok(n), Ok(d)) if d > 0 => u32::try_from(n * 1000 / d).unwrap_or(0),
        _ => 0,
    }
}

/// The subtitle files for the video `video` among the names in its folder:
/// `<stem>.<ext>` or `<stem>.<tags…>.<ext>`, the stem compared without
/// case. The first tag gives the language (two or three letters, or
/// `pt-BR`); any tag can be
/// `forced` or `sdh`/`cc`/`hi`.
pub fn match_sidecars<'a>(video: &str, names: impl IntoIterator<Item = &'a str>) -> Vec<Sidecar> {
    let stem = match video.rsplit_once('.') {
        Some((s, _)) if !s.is_empty() => s,
        _ => video,
    };
    let mut found: Vec<Sidecar> = names
        .into_iter()
        .filter_map(|name| {
            let (rest, ext) = name.rsplit_once('.')?;
            let format = ext.to_ascii_lowercase();
            if !SIDECAR_FORMATS.contains(&format.as_str()) {
                return None;
            }
            let head = rest.get(..stem.len())?;
            if !head.eq_ignore_ascii_case(stem) {
                return None;
            }
            let tags = &rest[stem.len()..];
            if !(tags.is_empty() || tags.starts_with('.')) {
                return None;
            }
            let mut s = Sidecar {
                name: name.to_owned(),
                format,
                ..Sidecar::default()
            };
            for (i, t) in tags.split('.').filter(|t| !t.is_empty()).enumerate() {
                let l = t.to_ascii_lowercase();
                match l.as_str() {
                    "forced" => s.forced = true,
                    "sdh" | "cc" | "hi" => s.sdh = true,
                    // Only the first tag, as Plex names them: `Movie.en.forced.srt`.
                    _ if i == 0 && is_language(t) => s.language = l,
                    _ => {}
                }
            }
            Some(s)
        })
        .collect();
    found.sort_by(|a, b| a.name.cmp(&b.name));
    found
}

fn is_language(t: &str) -> bool {
    let (base, region) = match t.split_once(['-', '_']) {
        Some((b, r)) => (b, Some(r)),
        None => (t, None),
    };
    (2..=3).contains(&base.len())
        && base.chars().all(|c| c.is_ascii_alphabetic())
        && region.is_none_or(|r| {
            (2..=4).contains(&r.len()) && r.chars().all(|c| c.is_ascii_alphanumeric())
        })
}

/// The subtitle files for `video` in `folder` (resolved, inside `root`):
/// only regular files whose names pass the share's rules, and links only if
/// they stay inside the share.
fn sidecars_in(root: &ShareRoot, folder: &Path, video: &str) -> Vec<Sidecar> {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    let names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let link = e.file_type().ok()?.is_symlink();
            let (name, path) = root.resolve_entry(folder, &e.file_name(), link)?;
            std::fs::metadata(&path).ok()?.is_file().then_some(name)
        })
        .filter(|n| n.as_str() != video)
        .collect();
    match_sidecars(video, names.iter().map(String::as_str))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const MKV: &str = r#"{
      "streams": [
        {"index": 0, "codec_name": "hevc", "profile": "Main 10", "codec_type": "video",
         "width": 3840, "height": 2160, "pix_fmt": "yuv420p10le", "color_transfer": "smpte2084",
         "avg_frame_rate": "24000/1001", "disposition": {"default": 1, "attached_pic": 0}},
        {"index": 1, "codec_name": "dts", "profile": "DTS-HD MA", "codec_type": "audio",
         "channels": 6, "tags": {"language": "eng", "title": "Surround"}, "disposition": {"default": 1}},
        {"index": 2, "codec_name": "ac3", "codec_type": "audio", "channels": 2,
         "tags": {"LANGUAGE": "bul"}, "disposition": {"default": 0}},
        {"index": 3, "codec_name": "subrip", "codec_type": "subtitle",
         "tags": {"language": "bul"}, "disposition": {"default": 0, "forced": 1}},
        {"index": 4, "codec_name": "hdmv_pgs_subtitle", "codec_type": "subtitle",
         "tags": {"language": "eng"}},
        {"index": 5, "codec_name": "mjpeg", "codec_type": "video", "width": 600, "height": 900,
         "disposition": {"attached_pic": 1}},
        {"index": 6, "codec_name": "ttf", "codec_type": "attachment"}
      ],
      "format": {"format_name": "matroska,webm", "duration": "7265.432000", "bit_rate": "41234567"}
    }"#;

    #[test]
    fn reads_an_mkv() {
        let i = parse_ffprobe(MKV.as_bytes()).unwrap();
        assert_eq!(i.container, "matroska,webm");
        assert_eq!(i.duration_ms, 7_265_432);
        assert_eq!(i.bit_rate, 41_234_567);
        assert_eq!(i.video.len(), 1, "the cover picture is left out");
        let v = &i.video[0];
        assert_eq!(
            (v.codec.as_str(), v.width, v.height, v.bit_depth),
            ("hevc", 3840, 2160, 10)
        );
        assert_eq!(v.hdr, "pq");
        assert_eq!(v.fps_milli, 23_976);
        assert_eq!(i.audio.len(), 2);
        assert_eq!(i.audio[0].codec, "dts");
        assert_eq!(i.audio[0].channels, 6);
        assert_eq!(i.audio[0].language, "eng");
        assert!(i.audio[0].default);
        assert_eq!(i.audio[1].language, "bul", "tag names in any case");
        assert_eq!(i.subtitles.len(), 2);
        assert!(!i.subtitles[0].image && i.subtitles[0].forced);
        assert!(i.subtitles[1].image);
    }

    #[test]
    fn refuses_what_is_not_media() {
        assert!(parse_ffprobe(b"not json").is_err());
        assert!(parse_ffprobe(br#"{"streams": [], "format": {"format_name": "avi"}}"#).is_err());
        let i = parse_ffprobe(
            br#"{"streams": [{"index": 0, "codec_type": "audio", "codec_name": "mp3", "channels": 2}],
                 "format": {"format_name": "mp3", "duration": "N/A"}}"#,
        )
        .unwrap();
        assert_eq!(i.duration_ms, 0);
    }

    #[test]
    fn sidecars_by_name() {
        let names = [
            "Movie.mkv",
            "Movie.srt",
            "movie.ENG.srt",
            "Movie.bg.forced.srt",
            "Movie.en.sdh.vtt",
            "Movie.pt-BR.ass",
            "Movie.Directors.Cut.srt",
            "Movie 2.srt",
            "Movies.srt",
            "Movie.nfo",
            "Other.srt",
        ];
        let s = match_sidecars("Movie.mkv", names);
        let got: Vec<(&str, &str, bool, bool)> = s
            .iter()
            .map(|s| (s.name.as_str(), s.language.as_str(), s.forced, s.sdh))
            .collect();
        assert_eq!(
            got,
            [
                ("Movie.Directors.Cut.srt", "", false, false),
                ("Movie.bg.forced.srt", "bg", true, false),
                ("Movie.en.sdh.vtt", "en", false, true),
                ("Movie.pt-BR.ass", "pt-br", false, false),
                ("Movie.srt", "", false, false),
                ("movie.ENG.srt", "eng", false, false),
            ]
        );
        assert_eq!(s[2].format, "vtt");
    }

    #[test]
    fn sidecars_for_a_name_without_extension() {
        let s = match_sidecars("Movie", ["Movie.srt", "Movie"]);
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn input_always_uses_the_file_protocol() {
        let i = input(Path::new("concat:/a|/b"));
        assert_eq!(i, "file:concat:/a|/b");
    }

    #[cfg(unix)]
    #[test]
    fn sidecar_links_out_of_the_share_are_left_out() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.srt"), b"x").unwrap();
        let share = tempfile::tempdir().unwrap();
        std::fs::write(share.path().join("Movie.mkv"), b"x").unwrap();
        std::fs::write(share.path().join("Movie.en.srt"), b"x").unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("secret.srt"),
            share.path().join("Movie.bg.srt"),
        )
        .unwrap();
        std::fs::create_dir(share.path().join("Movie.fr.srt")).unwrap();
        let root = ShareRoot::new(share.path()).unwrap();
        let s = sidecars_in(&root, root.path(), "Movie.mkv");
        assert_eq!(
            s.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            ["Movie.en.srt"]
        );
    }

    /// Runs only where ffmpeg is installed.
    #[tokio::test]
    async fn probes_a_real_avi_with_a_subtitle_file() {
        let Ok(tools) = Tools::find(&super::super::ToolsSettings::default()).await else {
            return;
        };
        let share = tempfile::tempdir().unwrap();
        let avi = share.path().join("Clip.avi");
        let ok = tokio::process::Command::new(&tools.ffmpeg)
            .args(["-hide_banner", "-loglevel", "error", "-nostdin", "-y"])
            .args(["-f", "lavfi", "-i", "testsrc2=size=320x240:rate=25"])
            .args(["-f", "lavfi", "-i", "sine=frequency=440"])
            .args(["-t", "2", "-c:v", "mpeg4", "-c:a", "mp3"])
            .arg(&avi)
            .status()
            .await
            .unwrap()
            .success();
        assert!(ok);
        std::fs::write(
            share.path().join("Clip.bg.srt"),
            "1\n00:00:00,000 --> 00:00:01,000\nЗдравей\n",
        )
        .unwrap();
        // A playlist dressed as a video must not be read.
        std::fs::write(
            share.path().join("evil.mp4"),
            "#EXTM3U\n#EXT-X-TARGETDURATION:3\n#EXTINF:3,\n/etc/hosts\n#EXT-X-ENDLIST\n",
        )
        .unwrap();
        let root = ShareRoot::new(share.path()).unwrap();
        let p = Prober::default();
        let i = p.probe(&tools, &root, &["Clip.avi".into()]).await.unwrap();
        assert_eq!(i.container, "avi");
        assert_eq!(i.video[0].codec, "mpeg4");
        assert_eq!(i.audio[0].codec, "mp3");
        assert!((1900..=2100).contains(&i.duration_ms), "{}", i.duration_ms);
        assert_eq!(i.sidecars.len(), 1);
        assert_eq!(i.sidecars[0].language, "bg");
        // Second time from the cache, sidecars still looked up.
        std::fs::remove_file(share.path().join("Clip.bg.srt")).unwrap();
        let again = p.probe(&tools, &root, &["Clip.avi".into()]).await.unwrap();
        assert!(again.sidecars.is_empty());
        assert!(matches!(
            p.probe(&tools, &root, &["evil.mp4".into()]).await,
            Err(ProbeError::Unreadable(_))
        ));
        assert!(matches!(
            p.probe(&tools, &root, &["..".into(), "x".into()]).await,
            Err(ProbeError::Path(_))
        ));
    }
}
