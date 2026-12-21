//! Subtitles as tracks of the HLS stream (ADR 0070): subtitle files next to
//! the video and text subtitles inside it, converted to WebVTT by ffmpeg,
//! so the system player lists them in its own subtitle menu.

use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use super::{
    SessionError, Tools,
    probe::{MEDIA_FORMATS, PROTOCOLS, input},
};

/// Subtitle demuxers ffmpeg may use on a subtitle file next to a video.
const SUBTITLE_FORMATS: &str = "srt,webvtt,ass,sami";

/// Languages whose old subtitle files are usually Windows-1251.
const CYRILLIC: [&str; 12] = [
    "bg", "bul", "ru", "rus", "uk", "ukr", "sr", "srp", "mk", "mkd", "be", "bel",
];

/// Where a track comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// A subtitle file next to the video (resolved inside the share).
    File(PathBuf),
    /// A text subtitle stream inside the video (file index).
    Stream(u32),
}

/// A subtitle track of a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubTrack {
    /// Where it comes from.
    pub source: Source,
    /// Shown in the player's menu.
    pub name: String,
    /// Language code, empty if unknown.
    pub language: String,
    /// Shown only for foreign speech.
    pub forced: bool,
}

/// The character set of a subtitle file, for `-sub_charenc`; none for
/// UTF-8 (with or without a byte order mark). Old files are often in a
/// Windows code page: Windows-1251 when the name says a Cyrillic language
/// or most letters are above ASCII, else Windows-1252.
pub fn charset(bytes: &[u8], language: &str) -> Option<&'static str> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return Some("UTF-16LE");
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return Some("UTF-16BE");
    }
    if std::str::from_utf8(bytes).is_ok() {
        return None;
    }
    let lang = language
        .split(['-', '_'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if CYRILLIC.contains(&lang.as_str()) {
        return Some("CP1251");
    }
    let high = bytes.iter().filter(|b| **b >= 0xC0).count();
    let ascii = bytes.iter().filter(|b| b.is_ascii_alphabetic()).count();
    if high > ascii {
        Some("CP1251")
    } else {
        Some("CP1252")
    }
}

/// `WEBVTT` with the header that ties cue times to the video's timeline,
/// which starts at 0 (`-copyts -start_at_zero`).
pub fn with_timestamp_map(vtt: &str) -> String {
    let body = vtt
        .strip_prefix('\u{feff}')
        .unwrap_or(vtt)
        .strip_prefix("WEBVTT")
        .unwrap_or(vtt);
    // Keep anything on the `WEBVTT` line itself.
    let (first, rest) = body.split_once('\n').unwrap_or((body, ""));
    format!("WEBVTT{first}\nX-TIMESTAMP-MAP=MPEGTS:0,LOCAL:00:00:00.000\n{rest}")
}

/// Length of a subtitle segment.
pub const SUB_SEGMENT_MS: u64 = 30_000;

/// The playlist of subtitle track `k`: segments of 30 s, `sub{k}_{i}.vtt`.
/// One segment for the whole film is not enough: after a seek, Apple's
/// player places it at the seek point.
pub fn subtitle_playlist(k: usize, duration_ms: u64) -> String {
    let n = duration_ms.max(1).div_ceil(SUB_SEGMENT_MS);
    let mut p = format!(
        "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:{}\n#EXT-X-MEDIA-SEQUENCE:0\n#EXT-X-PLAYLIST-TYPE:VOD\n",
        SUB_SEGMENT_MS / 1000
    );
    for i in 0..n {
        let d = (duration_ms - i * SUB_SEGMENT_MS).min(SUB_SEGMENT_MS);
        p.push_str(&format!(
            "#EXTINF:{}.{:03},\nsub{k}_{i}.vtt\n",
            d / 1000,
            d % 1000
        ));
    }
    p.push_str("#EXT-X-ENDLIST\n");
    p
}

/// `HH:MM:SS.mmm` or `MM:SS.mmm` in milliseconds.
fn cue_time(s: &str) -> Option<u64> {
    let (hms, ms) = s.trim().split_once('.')?;
    let mut total = 0u64;
    for part in hms.split(':') {
        total = total * 60 + part.parse::<u64>().ok()?;
    }
    Some(total * 1000 + ms.get(..3)?.parse::<u64>().ok()?)
}

/// The cues of `vtt` (with its header) that show between `from` and `to`
/// (milliseconds), for subtitle segment `[from, to)`. Times stay as they
/// are: the header ties them to the video's timeline.
pub fn cues_between(vtt: &str, from: u64, to: u64) -> String {
    let text = vtt.replace("\r\n", "\n");
    let mut blocks = text.split("\n\n");
    let mut out = blocks.next().unwrap_or("WEBVTT").to_owned();
    out.push_str("\n\n");
    for b in blocks {
        let Some(timing) = b.lines().find(|l| l.contains("-->")) else {
            continue;
        };
        let mut ends = timing.split("-->");
        let start = ends.next().and_then(cue_time);
        let end = ends
            .next()
            .and_then(|e| e.split_whitespace().next())
            .and_then(cue_time);
        if let (Some(s), Some(e)) = (start, end)
            && s < to
            && e > from
        {
            out.push_str(b.trim_end());
            out.push_str("\n\n");
        }
    }
    out
}

fn quoted(s: &str) -> String {
    // Quoted strings in playlists cannot hold `"` or line breaks.
    s.chars()
        .map(|c| if c == '"' || c.is_control() { '\'' } else { c })
        .collect()
}

/// The master playlist: the media playlist `media.m3u8`, with the subtitle
/// tracks `subs{k}.m3u8`.
pub fn master_playlist(tracks: &[SubTrack], bandwidth: u64) -> String {
    let mut p = String::from("#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-INDEPENDENT-SEGMENTS\n");
    for (k, t) in tracks.iter().enumerate() {
        p.push_str(&format!(
            "#EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID=\"subs\",NAME=\"{}\",{}DEFAULT=NO,AUTOSELECT={},FORCED={},URI=\"subs{k}.m3u8\"\n",
            quoted(&t.name),
            if t.language.is_empty() {
                String::new()
            } else {
                format!("LANGUAGE=\"{}\",", quoted(&t.language))
            },
            if t.forced { "YES" } else { "NO" },
            if t.forced { "YES" } else { "NO" },
        ));
    }
    p.push_str(&format!(
        "#EXT-X-STREAM-INF:BANDWIDTH={}{}\nmedia.m3u8\n",
        bandwidth.max(100_000),
        if tracks.is_empty() {
            ""
        } else {
            ",SUBTITLES=\"subs\""
        }
    ));
    p
}

/// Converts `track` of `video` to WebVTT at `out`.
pub async fn to_webvtt(
    tools: &Tools,
    video: &Path,
    track: &SubTrack,
    out: &Path,
) -> Result<(), SessionError> {
    let mut cmd = tokio::process::Command::new(&tools.ffmpeg);
    cmd.args(["-hide_banner", "-loglevel", "error", "-nostdin", "-y"])
        .args(["-protocol_whitelist", PROTOCOLS]);
    match &track.source {
        Source::File(path) => {
            let bytes = tokio::fs::read(path).await?;
            if let Some(cs) = charset(&bytes, &track.language) {
                cmd.args(["-sub_charenc", cs]);
            }
            cmd.args(["-format_whitelist", SUBTITLE_FORMATS])
                .arg("-i")
                .arg(input(path))
                .args(["-map", "0:s:0"]);
        }
        Source::Stream(index) => {
            cmd.args(["-format_whitelist", MEDIA_FORMATS])
                .arg("-i")
                .arg(input(video))
                .args(["-map", &format!("0:{index}")]);
        }
    }
    let tmp = out.with_extension("tmp.vtt");
    cmd.args(["-c:s", "webvtt", "-f", "webvtt"])
        .arg(&tmp)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    // A track inside a large file means reading all of it.
    let o = tokio::time::timeout(Duration::from_secs(600), cmd.output())
        .await
        .map_err(|_| SessionError::Ffmpeg("subtitles took too long".into()))?
        .map_err(|e| SessionError::Ffmpeg(e.to_string()))?;
    if !o.status.success() {
        let _ = std::fs::remove_file(&tmp);
        let err = String::from_utf8_lossy(&o.stderr);
        return Err(SessionError::Ffmpeg(
            err.lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("")
                .trim()
                .to_owned(),
        ));
    }
    let vtt = std::fs::read_to_string(&tmp)?;
    std::fs::write(out, with_timestamp_map(&vtt))?;
    let _ = std::fs::remove_file(&tmp);
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn charsets() {
        assert_eq!(charset("Здравей".as_bytes(), ""), None);
        assert_eq!(charset(b"\xEF\xBB\xBFhello", ""), None);
        assert_eq!(charset(b"\xFF\xFEh\0i\0", ""), Some("UTF-16LE"));
        // "Здравей, свят" in Windows-1251.
        let cp1251 = b"\xC7\xE4\xF0\xE0\xE2\xE5\xE9, \xF1\xE2\xFF\xF2";
        assert_eq!(charset(cp1251, ""), Some("CP1251"));
        assert_eq!(charset(cp1251, "bg"), Some("CP1251"));
        // "Café crème" in Windows-1252.
        assert_eq!(charset(b"Caf\xE9 cr\xE8me", ""), Some("CP1252"));
        // The name's language wins when the text is short.
        assert_eq!(charset(b"\xC0 b", "ru"), Some("CP1251"));
    }

    #[test]
    fn timestamp_map_after_the_header() {
        let v = with_timestamp_map("WEBVTT\n\n00:01.000 --> 00:02.000\nHi\n");
        assert_eq!(
            v,
            "WEBVTT\nX-TIMESTAMP-MAP=MPEGTS:0,LOCAL:00:00:00.000\n\n00:01.000 --> 00:02.000\nHi\n"
        );
        assert!(with_timestamp_map("\u{feff}WEBVTT\n\n").starts_with("WEBVTT\nX-TIMESTAMP-MAP"));
    }

    #[test]
    fn master_lists_the_tracks() {
        let tracks = [
            SubTrack {
                source: Source::Stream(3),
                name: "English".into(),
                language: "eng".into(),
                forced: false,
            },
            SubTrack {
                source: Source::File("/x/Movie.bg.forced.srt".into()),
                name: "Bulgarian \"forced\"".into(),
                language: "bg".into(),
                forced: true,
            },
        ];
        let m = master_playlist(&tracks, 4_000_000);
        assert!(m.contains("NAME=\"English\",LANGUAGE=\"eng\",DEFAULT=NO,AUTOSELECT=NO,FORCED=NO,URI=\"subs0.m3u8\""));
        assert!(m.contains("NAME=\"Bulgarian 'forced'\",LANGUAGE=\"bg\",DEFAULT=NO,AUTOSELECT=YES,FORCED=YES,URI=\"subs1.m3u8\""));
        assert!(
            m.ends_with("#EXT-X-STREAM-INF:BANDWIDTH=4000000,SUBTITLES=\"subs\"\nmedia.m3u8\n")
        );
        let m = master_playlist(&[], 0);
        assert!(m.ends_with("#EXT-X-STREAM-INF:BANDWIDTH=100000\nmedia.m3u8\n"));
    }

    #[test]
    fn subtitle_playlist_covers_the_film() {
        let p = subtitle_playlist(2, 65_500);
        assert!(p.contains("#EXT-X-TARGETDURATION:30\n"));
        assert!(p.contains("#EXTINF:30.000,\nsub2_0.vtt\n#EXTINF:30.000,\nsub2_1.vtt\n#EXTINF:5.500,\nsub2_2.vtt\n#EXT-X-ENDLIST"));
    }

    #[test]
    fn cues_of_a_segment() {
        let vtt = "WEBVTT\nX-TIMESTAMP-MAP=MPEGTS:0,LOCAL:00:00:00.000\n\n00:01.000 --> 00:03.500\nOne\n\n00:29.000 --> 00:31.000 line:90%\nTwo\n\n01:00:00.000 --> 01:00:02.000\nThree\n";
        let a = cues_between(vtt, 0, 30_000);
        assert!(a.starts_with("WEBVTT\nX-TIMESTAMP-MAP"));
        assert!(a.contains("One") && a.contains("Two") && !a.contains("Three"));
        let b = cues_between(vtt, 30_000, 60_000);
        assert!(
            !b.contains("One") && b.contains("Two"),
            "a cue across the border is in both"
        );
        let c = cues_between(vtt, 3_600_000, 3_630_000);
        assert!(c.contains("Three") && !c.contains("Two"));
        assert_eq!(cue_time("01:02:03.004"), Some(3_723_004));
        assert_eq!(cue_time("02:03.004"), Some(123_004));
    }
}
