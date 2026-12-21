//! The media requests of the protocol (ADR 0070): probing a file, opening
//! an HLS session on it, fetching the session's files and closing it.
//! Shared by every connection of a [`crate::Server`].

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Mutex, RwLock, Weak},
    time::Duration,
};

use bytes::Bytes;
use hopdir_proto::media::{MAX_SUBTITLE_TRACKS, MediaFile, MediaInfo, MediaOpen, is_session_id};

use super::{
    ProbeError, Prober, Recipe, SessionError, Sessions, SubSource, SubTrack, Tools,
    sessions::DEFAULT_CAP,
};
use crate::path::ShareRoot;

/// Converted video bit rate when the app leaves it to the computer, by
/// the height of the picture.
fn default_kbps(height: u32) -> u32 {
    match height {
        0..=480 => 2_000,
        481..=720 => 4_000,
        721..=1080 => 8_000,
        _ => 16_000,
    }
}

/// Why a media request is refused.
#[derive(Debug, thiserror::Error)]
pub enum MediaError {
    /// No ffmpeg on this computer.
    #[error("this computer has no ffmpeg")]
    NoTools,
    /// The file.
    #[error(transparent)]
    Probe(#[from] ProbeError),
    /// The request names something the file does not have.
    #[error("{0}")]
    Bad(String),
    /// No such session, or no such file in it.
    #[error("no such media session or file")]
    NotFound,
    /// The session.
    #[error(transparent)]
    Session(#[from] SessionError),
}

/// Media sessions of one computer.
pub struct Media {
    tools: RwLock<Option<Tools>>,
    prober: Prober,
    sessions: Sessions,
    /// The share (name and root) of each session, to end it when the share
    /// goes away.
    owners: Mutex<HashMap<String, (String, PathBuf)>>,
}

impl std::fmt::Debug for Media {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Media")
            .field("sessions", &self.sessions.len())
            .finish_non_exhaustive()
    }
}

impl Media {
    /// Media with its temporary files in `cache_dir` (emptied now).
    pub fn new(cache_dir: PathBuf) -> Self {
        Self {
            tools: RwLock::new(None),
            prober: Prober::default(),
            sessions: Sessions::new(cache_dir, DEFAULT_CAP),
            owners: Mutex::new(HashMap::new()),
        }
    }

    /// Sets (or clears) the ffmpeg found on this computer.
    pub fn set_tools(&self, tools: Option<Tools>) {
        *self.tools.write().unwrap_or_else(|e| e.into_inner()) = tools;
    }

    fn tools(&self) -> Result<Tools, MediaError> {
        self.tools
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or(MediaError::NoTools)
    }

    fn owners(&self) -> std::sync::MutexGuard<'_, HashMap<String, (String, PathBuf)>> {
        self.owners.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Number of open sessions.
    pub fn sessions(&self) -> usize {
        self.sessions.len()
    }

    /// What `path` in the share contains.
    pub async fn probe(&self, root: &ShareRoot, path: &[String]) -> Result<MediaInfo, MediaError> {
        let tools = self.tools()?;
        Ok(self.prober.probe(&tools, root, path).await?)
    }

    /// Opens a session on `req.node`, in the share `share` at `root`.
    /// Returns its id and the video's length.
    pub async fn open(
        &self,
        share: &str,
        root: &ShareRoot,
        req: MediaOpen,
    ) -> Result<(String, u64), MediaError> {
        let tools = self.tools()?;
        if req.subtitles.len() > MAX_SUBTITLE_TRACKS {
            return Err(MediaError::Bad(format!(
                "more than {MAX_SUBTITLE_TRACKS} subtitle tracks"
            )));
        }
        let info = self.prober.probe(&tools, root, &req.node.path).await?;
        let video = match req.video {
            Some(i) => Some(
                info.video
                    .iter()
                    .find(|v| v.index == i)
                    .ok_or_else(|| MediaError::Bad(format!("no video stream {i}")))?,
            ),
            None => None,
        };
        if let Some(i) = req.audio
            && !info.audio.iter().any(|a| a.index == i)
        {
            return Err(MediaError::Bad(format!("no audio stream {i}")));
        }
        if video.is_none() && req.audio.is_none() {
            return Err(MediaError::Bad("no stream chosen".into()));
        }
        if req.convert_video && (video.is_none() || tools.encoder_for("h264").is_none()) {
            return Err(SessionError::NoEncoder.into());
        }
        let file = root.resolve(&req.node.path).map_err(ProbeError::from)?;
        let dir = &req.node.path[..req.node.path.len().saturating_sub(1)];
        let mut subtitles = Vec::with_capacity(req.subtitles.len());
        for s in req.subtitles {
            let source = if s.file.is_empty() {
                if !info
                    .subtitles
                    .iter()
                    .any(|t| t.index == s.stream && !t.image)
                {
                    return Err(MediaError::Bad(format!(
                        "no text subtitle stream {}",
                        s.stream
                    )));
                }
                SubSource::Stream(s.stream)
            } else {
                // Only a subtitle file the probe found next to this video.
                if !info.sidecars.iter().any(|c| c.name == s.file) {
                    return Err(MediaError::Bad(format!("no subtitle file {:?}", s.file)));
                }
                let mut p = dir.to_vec();
                p.push(s.file);
                SubSource::File(root.resolve(&p).map_err(ProbeError::from)?)
            };
            subtitles.push(SubTrack {
                source,
                name: s.name.chars().take(100).collect(),
                language: s.language.chars().take(35).collect(),
                forced: s.forced,
            });
        }
        let height = video.map_or(0, |v| v.height);
        let out_height = match req.max_height {
            0 => height,
            h => h.min(height),
        };
        let video_kbps = match req.video_kbps {
            0 => default_kbps(out_height),
            k => k.clamp(300, 80_000),
        };
        let bandwidth = if req.convert_video {
            u64::from(video_kbps) * 1000 + 256_000
        } else {
            info.bit_rate
        };
        let recipe = Recipe {
            video: req.video,
            audio: req.audio,
            convert_video: req.convert_video,
            convert_audio: req.convert_audio,
            audio_channels: if req.audio_channels >= 6 { 6 } else { 2 },
            max_height: req.max_height,
            video_kbps,
            hevc: !req.convert_video && video.is_some_and(|v| v.codec == "hevc"),
            bandwidth,
            subtitles,
        };
        let (id, _) = self
            .sessions
            .open(tools, file, recipe, info.duration_ms)
            .await?;
        self.owners()
            .insert(id.clone(), (share.to_owned(), root.path().to_owned()));
        Ok((id, info.duration_ms))
    }

    /// A file of a session, as bytes in chunks of at most 1 MiB.
    /// `still_shared(share, root)` says whether its share is still served.
    pub async fn fetch(
        &self,
        id: &str,
        name: &str,
        still_shared: impl Fn(&str, &std::path::Path) -> bool,
    ) -> Result<Vec<Bytes>, MediaError> {
        if !is_session_id(id) {
            return Err(MediaError::NotFound);
        }
        let file = MediaFile::parse(name).ok_or(MediaError::NotFound)?;
        let owner = self.owners().get(id).cloned();
        let (Some((share, root)), Some(s)) = (owner, self.sessions.get(id)) else {
            return Err(MediaError::NotFound);
        };
        if !still_shared(&share, &root) {
            self.close(id).await;
            return Err(MediaError::NotFound);
        }
        let text = |t: String| Ok(vec![Bytes::from(t)]);
        match file {
            MediaFile::Master => text(s.master()),
            MediaFile::Media => text(s.playlist()),
            MediaFile::SubtitlePlaylist(k) => s
                .subtitle_playlist(k)
                .map_or(Err(MediaError::NotFound), text),
            MediaFile::Subtitle(k, i) => match s.subtitle_segment(k, i).await {
                Ok(t) => text(t),
                Err(SessionError::NoSegment(_)) => Err(MediaError::NotFound),
                Err(e) => Err(e.into()),
            },
            MediaFile::Init => read_all(vec![s.init().await?]).await,
            MediaFile::Segment(j) => match s.segment(j).await {
                Ok(parts) => read_all(parts).await,
                Err(SessionError::NoSegment(_)) => Err(MediaError::NotFound),
                Err(e) => Err(e.into()),
            },
        }
    }

    /// Ends a session; nothing for an unknown id.
    pub async fn close(&self, id: &str) {
        self.owners().remove(id);
        self.sessions.close(id).await;
    }

    /// Housekeeping every 30 s while `media` lives: idle sessions end,
    /// old pieces go, and the folder stays under its cap.
    pub async fn tick_while(media: Weak<Self>) {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let Some(m) = media.upgrade() else { return };
            m.sessions.tick().await;
            let open: Vec<String> = m.owners().keys().cloned().collect();
            for id in open {
                if m.sessions.get(&id).is_none() {
                    m.owners().remove(&id);
                }
            }
        }
    }

    /// Ends every session.
    pub async fn close_all(&self) {
        self.owners().clear();
        self.sessions.close_all().await;
    }
}

/// Reads files, in order, as chunks of at most 1 MiB.
async fn read_all(paths: Vec<PathBuf>) -> Result<Vec<Bytes>, MediaError> {
    let mut out = Vec::new();
    for p in paths {
        let data = tokio::fs::read(&p).await.map_err(SessionError::Io)?;
        let data = Bytes::from(data);
        let mut at = 0;
        while at < data.len() {
            let end = (at + (1 << 20)).min(data.len());
            out.push(data.slice(at..end));
            at = end;
        }
    }
    Ok(out)
}
