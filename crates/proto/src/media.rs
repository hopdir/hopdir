//! What a video contains, as the sharing computer reports it so the phone
//! or the TV can choose how to play it (ADR 0070).

use serde::{Deserialize, Serialize};

use crate::{Body, MessageKind, fs::NodePath};

/// A probed video (or audio) file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaInfo {
    /// The container, as ffmpeg names its demuxer: `matroska,webm`,
    /// `mov,mp4,m4a,3gp,3g2,mj2`, `avi`, ….
    pub container: String,
    /// Length in milliseconds; 0 if unknown.
    pub duration_ms: u64,
    /// Overall bit rate in bits per second; 0 if unknown.
    pub bit_rate: u64,
    /// Video streams, in file order (cover pictures left out).
    pub video: Vec<VideoStream>,
    /// Audio streams, in file order.
    pub audio: Vec<AudioStream>,
    /// Subtitle streams inside the file, in file order.
    pub subtitles: Vec<SubtitleStream>,
    /// Subtitle files next to the video.
    pub sidecars: Vec<Sidecar>,
}

/// A video stream.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoStream {
    /// Its index in the file (ffmpeg's stream index).
    pub index: u32,
    /// `h264`, `hevc`, `mpeg4`, `vp9`, `av1`, ….
    pub codec: String,
    /// `High`, `Main 10`, …; empty if unknown.
    pub profile: String,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Bits per sample: 8, 10, 12.
    pub bit_depth: u8,
    /// HDR: `pq` (HDR10), `hlg`, or empty for SDR.
    pub hdr: String,
    /// Frames per second times 1000; 0 if unknown.
    pub fps_milli: u32,
}

/// An audio stream.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioStream {
    /// Its index in the file.
    pub index: u32,
    /// `aac`, `ac3`, `eac3`, `dts`, `truehd`, `mp3`, `flac`, `opus`, ….
    pub codec: String,
    /// `LC`, `DTS-HD MA`, …; empty if unknown.
    pub profile: String,
    /// Number of channels.
    pub channels: u8,
    /// Language code from the file (`eng`, `bul`), empty if none.
    pub language: String,
    /// Title from the file, empty if none.
    pub title: String,
    /// Marked as the default track.
    pub default: bool,
}

/// A subtitle stream inside the file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubtitleStream {
    /// Its index in the file.
    pub index: u32,
    /// `subrip`, `ass`, `mov_text`, `webvtt`, `hdmv_pgs_subtitle`,
    /// `dvd_subtitle`, ….
    pub codec: String,
    /// Pictures (PGS, VOBSUB), which can only be burned into the video.
    pub image: bool,
    /// Language code, empty if none.
    pub language: String,
    /// Title, empty if none.
    pub title: String,
    /// Marked as the default track.
    pub default: bool,
    /// Marked as forced (shown only for foreign speech).
    pub forced: bool,
}

/// A subtitle file next to a video: `Movie.srt`, `Movie.eng.srt`,
/// `Movie.bg.forced.srt` for `Movie.mkv`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sidecar {
    /// Its name, in the video's folder.
    pub name: String,
    /// `srt`, `vtt`, `ass`, `ssa` or `smi`.
    pub format: String,
    /// Language code from the name, empty if none.
    pub language: String,
    /// `forced` in the name.
    pub forced: bool,
    /// `sdh`, `cc` or `hi` in the name (for the deaf or hard of hearing).
    pub sdh: bool,
}

// Requests (ADR 0070). A device that does not speak them answers
// `UNSUPPORTED`; one without ffmpeg answers `NO_MEDIA_TOOLS`.

/// Most subtitle tracks in one session.
pub const MAX_SUBTITLE_TRACKS: usize = 32;

/// Longest session id or file name in [`MediaFetch`] and [`MediaClose`].
pub const MAX_MEDIA_NAME: usize = 64;

/// `MEDIA_PROBE`: what a file contains. Answered with [`MediaProbed`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaProbe {
    /// The file.
    pub node: NodePath,
}

impl Body for MediaProbe {
    const KIND: MessageKind = MessageKind::MEDIA_PROBE;
}

/// Answer to [`MediaProbe`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaProbed {
    /// What the file contains.
    pub info: MediaInfo,
}

impl Body for MediaProbed {
    const KIND: MessageKind = MessageKind::MEDIA_PROBE;
}

/// A subtitle track to offer in a session. In JSON (the app API) every
/// field may be left out.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SubtitleChoice {
    /// A subtitle file next to the video, by its name as [`Sidecar::name`]
    /// gives it; empty for a stream inside the video.
    pub file: String,
    /// The subtitle stream inside the video (file index), when `file` is
    /// empty.
    pub stream: u32,
    /// Shown in the player's subtitle menu.
    pub name: String,
    /// Language code, empty if unknown.
    pub language: String,
    /// Shown only for foreign speech.
    pub forced: bool,
}

/// `MEDIA_OPEN`: start adapting a video into HLS. Answered with
/// [`MediaOpened`]. The app chose the streams and what to convert.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaOpen {
    /// The file.
    pub node: NodePath,
    /// The video stream (file index); none for music.
    pub video: Option<u32>,
    /// The audio stream (file index).
    pub audio: Option<u32>,
    /// Convert the video (else copy it).
    pub convert_video: bool,
    /// Convert the audio to AAC (else copy it).
    pub convert_audio: bool,
    /// Channels of the converted audio (2 or 6).
    pub audio_channels: u8,
    /// Tallest converted picture; 0 keeps the size.
    pub max_height: u32,
    /// Bit rate of the converted video, in kbit/s; 0 for the computer's
    /// choice.
    pub video_kbps: u32,
    /// Subtitle tracks, at most [`MAX_SUBTITLE_TRACKS`].
    pub subtitles: Vec<SubtitleChoice>,
}

impl Body for MediaOpen {
    const KIND: MessageKind = MessageKind::MEDIA_OPEN;
}

/// Answer to [`MediaOpen`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaOpened {
    /// The session id: 32 hex digits, unguessable. Players fetch HLS
    /// without credentials, so the id is the key.
    pub session: String,
    /// Length of the video in milliseconds.
    pub duration_ms: u64,
}

impl Body for MediaOpened {
    const KIND: MessageKind = MessageKind::MEDIA_OPEN;
}

/// `MEDIA_FETCH`, on a data stream: a file of a session, as raw bytes:
/// `master.m3u8`, `media.m3u8`, `init.mp4`, `seg{j}.m4s`, `subs{k}.m3u8`
/// or `sub{k}_{i}.vtt`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaFetch {
    /// The session id.
    pub session: String,
    /// The file.
    pub name: String,
}

impl Body for MediaFetch {
    const KIND: MessageKind = MessageKind::MEDIA_FETCH;
}

/// `MEDIA_CLOSE`: end a session. Answered with [`MediaClosed`], also for an
/// unknown session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaClose {
    /// The session id.
    pub session: String,
}

impl Body for MediaClose {
    const KIND: MessageKind = MessageKind::MEDIA_CLOSE;
}

/// Answer to [`MediaClose`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaClosed {}

impl Body for MediaClosed {
    const KIND: MessageKind = MessageKind::MEDIA_CLOSE;
}

/// A file of a session, parsed from its [`MediaFetch::name`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaFile {
    /// `master.m3u8`.
    Master,
    /// `media.m3u8`.
    Media,
    /// `init.mp4`.
    Init,
    /// `seg{j}.m4s`.
    Segment(usize),
    /// `subs{k}.m3u8`.
    SubtitlePlaylist(usize),
    /// `sub{k}_{i}.vtt`.
    Subtitle(usize, u64),
}

impl MediaFile {
    /// Parses a file name; `None` for anything else.
    pub fn parse(name: &str) -> Option<Self> {
        fn num<T: std::str::FromStr>(s: &str) -> Option<T> {
            // Digits only: no sign, no spaces, and no leading zeros.
            let ok = !s.is_empty()
                && s.len() <= 12
                && s.bytes().all(|b| b.is_ascii_digit())
                && (s == "0" || !s.starts_with('0'));
            if ok { s.parse().ok() } else { None }
        }
        match name {
            "master.m3u8" => Some(Self::Master),
            "media.m3u8" => Some(Self::Media),
            "init.mp4" => Some(Self::Init),
            _ => {
                if let Some(j) = name
                    .strip_prefix("seg")
                    .and_then(|r| r.strip_suffix(".m4s"))
                {
                    return num(j).map(Self::Segment);
                }
                if let Some(k) = name
                    .strip_prefix("subs")
                    .and_then(|r| r.strip_suffix(".m3u8"))
                {
                    return num(k).map(Self::SubtitlePlaylist);
                }
                let (k, i) = name
                    .strip_prefix("sub")?
                    .strip_suffix(".vtt")?
                    .split_once('_')?;
                Some(Self::Subtitle(num(k)?, num(i)?))
            }
        }
    }

    /// The content type to serve it with.
    pub fn content_type(self) -> &'static str {
        match self {
            Self::Master | Self::Media | Self::SubtitlePlaylist(_) => {
                "application/vnd.apple.mpegurl"
            }
            Self::Init | Self::Segment(_) => "video/mp4",
            Self::Subtitle(..) => "text/vtt; charset=utf-8",
        }
    }
}

/// Whether `s` looks like a session id: 32 lowercase hex digits.
pub fn is_session_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Frame;

    #[test]
    fn file_names() {
        assert_eq!(MediaFile::parse("master.m3u8"), Some(MediaFile::Master));
        assert_eq!(MediaFile::parse("seg0.m4s"), Some(MediaFile::Segment(0)));
        assert_eq!(
            MediaFile::parse("seg412.m4s"),
            Some(MediaFile::Segment(412))
        );
        assert_eq!(
            MediaFile::parse("subs3.m3u8"),
            Some(MediaFile::SubtitlePlaylist(3))
        );
        assert_eq!(
            MediaFile::parse("sub3_17.vtt"),
            Some(MediaFile::Subtitle(3, 17))
        );
        for bad in [
            "",
            "seg.m4s",
            "seg-1.m4s",
            "seg+1.m4s",
            "seg01.m4s",
            "seg1.m4s.",
            "../init.mp4",
            "init.mp4/",
            "sub1.vtt",
            "sub1_.vtt",
            "sub_1.vtt",
            "sub1_2_3.vtt",
            "seg 1.m4s",
            "seg99999999999999.m4s",
            "MASTER.m3u8",
        ] {
            assert_eq!(MediaFile::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn session_ids() {
        assert!(is_session_id("0123456789abcdef0123456789abcdef"));
        assert!(!is_session_id("0123456789ABCDEF0123456789abcdef"));
        assert!(!is_session_id("0123456789abcdef"));
        assert!(!is_session_id("../../../../../../../../etc/pass"));
    }

    #[test]
    fn requests_round_trip() {
        let open = MediaOpen {
            node: NodePath {
                share: "Films".into(),
                path: vec!["a.mkv".into()],
            },
            video: Some(0),
            audio: Some(2),
            convert_video: false,
            convert_audio: true,
            audio_channels: 6,
            max_height: 0,
            video_kbps: 0,
            subtitles: vec![SubtitleChoice {
                file: "a.bg.srt".into(),
                name: "Bulgarian".into(),
                language: "bg".into(),
                ..Default::default()
            }],
        };
        let f = Frame::request(9, &open).unwrap();
        assert_eq!(f.kind, MessageKind::MEDIA_OPEN);
        assert_eq!(f.decode::<MediaOpen>().unwrap(), open);
        let f = Frame::request(
            9,
            &MediaFetch {
                session: "s".into(),
                name: "seg1.m4s".into(),
            },
        )
        .unwrap();
        assert_eq!(f.kind, MessageKind::MEDIA_FETCH);
    }
}
