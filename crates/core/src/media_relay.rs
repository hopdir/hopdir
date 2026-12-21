//! Videos adapted by a computer, relayed to a player (ADR 0070): the app
//! API's `/v1/app/media/…` calls, shared by the server's gateway and the
//! computer's phone server. The playlist and segment addresses carry the
//! computer's unguessable session id and no credentials, so this keeps
//! which device each session it opened is on, and fetches only those.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use hopdir_ipc::app::{self, MediaInfo};
use hopdir_proto::{
    ErrorCode,
    media::{MediaFile, MediaOpen, is_session_id},
};

use crate::{client::ClientError, instance::Instance, remote::RemotePath};

/// Sessions kept; the least recently used goes first.
const MAX_SESSIONS: usize = 64;

/// A session unused this long is forgotten (the computer ends it at 10).
const FORGET_AFTER: Duration = Duration::from_secs(15 * 60);

/// The most bytes one fetched file may have (a long piece of a 4K film).
const MAX_FILE: usize = 256 << 20;

/// A refused media call: an HTTP status and a message for the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaFail {
    /// HTTP status.
    pub status: u16,
    /// For the user.
    pub message: String,
}

impl MediaFail {
    fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn of(device: &str, e: &ClientError) -> Self {
        match e {
            ClientError::Remote { code, message } => match *code {
                ErrorCode::UNSUPPORTED => Self::new(
                    501,
                    format!(
                        "{device} runs an older Hopdir that cannot adapt videos. Update Hopdir there."
                    ),
                ),
                ErrorCode::NO_MEDIA_TOOLS => Self::new(
                    424,
                    format!(
                        "{device} has no ffmpeg to adapt this video. Install ffmpeg there, or update Hopdir."
                    ),
                ),
                ErrorCode::CANNOT_CONVERT => Self::new(
                    422,
                    format!(
                        "{device} cannot convert this video: it has no video encoder that works."
                    ),
                ),
                ErrorCode::NOT_MEDIA => Self::new(415, message.clone()),
                ErrorCode::NOT_FOUND => Self::new(404, message.clone()),
                ErrorCode::BAD_REQUEST
                | ErrorCode::PERMISSION_DENIED
                | ErrorCode::IS_A_DIRECTORY => Self::new(400, message.clone()),
                _ => Self::new(502, message.clone()),
            },
            other => Self::new(502, other.to_string()),
        }
    }
}

struct Relayed {
    device: String,
    used: Instant,
}

/// The media sessions this device opened for players.
#[derive(Default)]
pub struct MediaRelay {
    sessions: Mutex<HashMap<String, Relayed>>,
}

impl std::fmt::Debug for MediaRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaRelay").finish_non_exhaustive()
    }
}

fn parse(remote: &str) -> Result<(RemotePath, hopdir_proto::fs::NodePath), MediaFail> {
    let r = RemotePath::parse(remote).map_err(|e| MediaFail::new(400, e.to_string()))?;
    let node = r
        .node()
        .filter(|n| !n.path.is_empty())
        .ok_or_else(|| MediaFail::new(400, "give a file as device/share/path"))?;
    Ok((r, node))
}

impl MediaRelay {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<String, Relayed>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What the video at `remote` (`device/share/…`) contains.
    pub async fn info(&self, inst: &Instance, remote: &str) -> Result<MediaInfo, MediaFail> {
        let (r, node) = parse(remote)?;
        let fs = inst
            .remote(&r.device)
            .await
            .map_err(|e| MediaFail::new(404, e.to_string()))?;
        fs.media_probe(&node)
            .await
            .map_err(|e| MediaFail::of(&r.device, &e))
    }

    /// Opens a session; the answer's `url` is relative to the API base.
    pub async fn open(
        &self,
        inst: &Instance,
        req: app::MediaOpen,
    ) -> Result<app::MediaOpened, MediaFail> {
        let (r, node) = parse(&req.path)?;
        let fs = inst
            .remote(&r.device)
            .await
            .map_err(|e| MediaFail::new(404, e.to_string()))?;
        let opened = fs
            .media_open(&MediaOpen {
                node,
                video: req.video,
                audio: req.audio,
                convert_video: req.convert_video,
                convert_audio: req.convert_audio,
                audio_channels: req.audio_channels,
                max_height: req.max_height,
                video_kbps: req.video_kbps,
                subtitles: req.subtitles,
            })
            .await
            .map_err(|e| MediaFail::of(&r.device, &e))?;
        if !is_session_id(&opened.session) {
            return Err(MediaFail::new(502, "the computer gave a bad session id"));
        }
        let ended = {
            let mut map = self.map();
            let now = Instant::now();
            map.retain(|_, s| now.duration_since(s.used) < FORGET_AFTER);
            map.insert(
                opened.session.clone(),
                Relayed {
                    device: r.device.clone(),
                    used: now,
                },
            );
            let mut ended = Vec::new();
            while map.len() > MAX_SESSIONS {
                let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, s)| s.used)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                ended.extend(map.remove(&oldest).map(|s| (oldest, s.device)));
            }
            ended
        };
        for (id, device) in ended {
            if let Ok(fs) = inst.remote(&device).await {
                let _ = fs.media_close(&id).await;
            }
        }
        Ok(app::MediaOpened {
            url: format!("/v1/app/media/s/{}/master.m3u8", opened.session),
            session: opened.session,
            duration_ms: opened.duration_ms,
        })
    }

    /// Whether this device opened session `id` and still keeps it.
    pub fn has(&self, id: &str) -> bool {
        self.map().contains_key(id)
    }

    /// A file of a session: its content type and bytes.
    pub async fn fetch(
        &self,
        inst: &Instance,
        id: &str,
        name: &str,
    ) -> Result<(&'static str, Vec<u8>), MediaFail> {
        let not_found = || MediaFail::new(404, "no such video session");
        let file = MediaFile::parse(name).ok_or_else(not_found)?;
        let device = {
            let mut map = self.map();
            let s = map.get_mut(id).ok_or_else(not_found)?;
            s.used = Instant::now();
            s.device.clone()
        };
        let fs = inst
            .remote(&device)
            .await
            .map_err(|e| MediaFail::new(502, e.to_string()))?;
        let data = fs
            .media_fetch(id, name, MAX_FILE)
            .await
            .map_err(|e| MediaFail::of(&device, &e))?;
        Ok((file.content_type(), data))
    }

    /// Ends a session this device opened; nothing for any other id.
    pub async fn close(&self, inst: &Instance, id: &str) {
        let Some(s) = self.map().remove(id) else {
            return;
        };
        if let Ok(fs) = inst.remote(&s.device).await {
            let _ = fs.media_close(id).await;
        }
    }
}
