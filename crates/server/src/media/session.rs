//! A video adapted while it plays: HLS from ffmpeg (ADR 0070).
//!
//! The player gets a VOD playlist whose segments are known before ffmpeg
//! starts, so it can seek anywhere:
//!
//! - **Copying the video** (`repackage`, `audio`): segments may only start
//!   at keyframes. Their bounds are the keyframe at or before every 6 s,
//!   found through the file's own index with ffprobe (`-read_intervals`, a
//!   seek each, no full read). That is exactly where ffmpeg lands when it
//!   starts there, so the bounds do not depend on where a run started.
//! - **Converting the video**: the bounds are every 6 s, and ffmpeg is told
//!   to put keyframes there.
//!
//! ffmpeg writes one fMP4 piece per keyframe interval (`-hls_time` near 0),
//! keeping the file's own timestamps (`-copyts`); a segment is served as the
//! pieces that fall inside it, one after the other. A request far from what
//! the current run has written starts a new run there. `-readrate` keeps a
//! run from copying the whole file at disk speed; pieces long behind the
//! player are deleted.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Mutex,
    time::{Duration, Instant},
};

use super::{
    Tools,
    probe::{MEDIA_FORMATS, PROTOCOLS, input},
    subtitles::{self, SubTrack},
};

/// Target segment length.
pub const SEGMENT_MS: u64 = 6000;

/// Timestamps closer than this are the same.
const TOLERANCE_MS: u64 = 20;

/// A request this many segments past what the current run has written
/// waits for it; further, a new run starts there.
const AHEAD: usize = 4;

/// Pieces of segments this far behind the last request are deleted.
const KEEP_BEHIND: usize = 5;

/// The longest wait for one segment.
const SEGMENT_WAIT: Duration = Duration::from_secs(30);

/// Intervals per ffprobe call (a 4-hour film has 2400; Windows command
/// lines are limited to 32 KiB).
const INTERVALS_PER_CALL: usize = 400;

/// What ffmpeg does with the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipe {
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
    /// Bit rate of the converted video, in kbit/s.
    pub video_kbps: u32,
    /// The video is HEVC (copied, it is tagged `hvc1` for Apple's players).
    pub hevc: bool,
    /// Bits per second of the result, for the master playlist.
    pub bandwidth: u64,
    /// Subtitle tracks.
    pub subtitles: Vec<SubTrack>,
}

/// Why a session cannot go on.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// No such segment.
    #[error("no segment {0}")]
    NoSegment(usize),
    /// ffmpeg cannot convert this video here.
    #[error("this computer cannot convert the video: no working hardware encoder")]
    NoEncoder,
    /// ffmpeg or ffprobe failed.
    #[error("ffmpeg failed: {0}")]
    Ffmpeg(String),
    /// The cache folder.
    #[error("cache folder: {0}")]
    Io(#[from] std::io::Error),
    /// Waited too long.
    #[error("segment {0} was not ready in time")]
    Timeout(usize),
}

/// Where the segments start, in milliseconds from the start of the file;
/// the first is 0.
pub fn grid(duration_ms: u64) -> Vec<u64> {
    (0..duration_ms.max(1).div_ceil(SEGMENT_MS))
        .map(|j| j * SEGMENT_MS)
        .collect()
}

/// Segment starts from the keyframes found at or before each grid point:
/// sorted, without repeats, the first set to 0.
pub fn bounds_from_keyframes(keys: impl IntoIterator<Item = u64>, duration_ms: u64) -> Vec<u64> {
    let mut b: Vec<u64> = keys.into_iter().filter(|k| *k < duration_ms).collect();
    b.sort_unstable();
    b.dedup_by(|a, b| a.abs_diff(*b) <= TOLERANCE_MS);
    match b.first_mut() {
        // Segment 0 starts at the start of the file, whatever its first
        // keyframe's time.
        Some(f) if *f <= 1000 => *f = 0,
        _ => b.insert(0, 0),
    }
    b
}

/// The media playlist: segment `j` is `seg{j}.m4s`, the init `init.mp4`.
pub fn media_playlist(bounds: &[u64], duration_ms: u64) -> String {
    let durs: Vec<u64> = bounds
        .iter()
        .enumerate()
        .map(|(j, s)| {
            bounds
                .get(j + 1)
                .copied()
                .unwrap_or(duration_ms)
                .saturating_sub(*s)
        })
        .collect();
    let target = durs
        .iter()
        .max()
        .copied()
        .unwrap_or(SEGMENT_MS)
        .div_ceil(1000)
        .max(1);
    let mut p = format!(
        "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:{target}\n#EXT-X-MEDIA-SEQUENCE:0\n#EXT-X-PLAYLIST-TYPE:VOD\n#EXT-X-INDEPENDENT-SEGMENTS\n#EXT-X-MAP:URI=\"init.mp4\"\n"
    );
    for (j, d) in durs.iter().enumerate() {
        p.push_str(&format!(
            "#EXTINF:{}.{:03},\nseg{j}.m4s\n",
            d / 1000,
            d % 1000
        ));
    }
    p.push_str("#EXT-X-ENDLIST\n");
    p
}

/// One piece ffmpeg wrote: its start (ms from the start of the file) and
/// file name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Piece {
    /// Start, in milliseconds.
    pub start_ms: u64,
    /// End, in milliseconds.
    pub end_ms: u64,
    /// File name in the run's folder.
    pub name: String,
}

/// The pieces in ffmpeg's own playlist of a run that started at
/// `start_ms`.
pub fn parse_pieces(playlist: &str, start_ms: u64) -> Vec<Piece> {
    let mut at = start_ms as f64;
    let mut dur = None;
    let mut out = Vec::new();
    for line in playlist.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("#EXTINF:") {
            dur = rest.split(',').next().and_then(|d| d.parse::<f64>().ok());
        } else if !line.is_empty() && !line.starts_with('#') {
            let start = at;
            at += dur.take().unwrap_or(0.0) * 1000.0;
            out.push(Piece {
                start_ms: start.round() as u64,
                end_ms: at.round() as u64,
                name: line.to_owned(),
            });
        }
    }
    out
}

/// The segment a time falls in.
pub fn segment_at(bounds: &[u64], ms: u64) -> usize {
    bounds
        .partition_point(|b| *b <= ms + TOLERANCE_MS)
        .saturating_sub(1)
}

/// Keyframes at or before each grid point, through the file's index:
/// milliseconds from the start of the file.
pub async fn keyframes(
    tools: &Tools,
    file: &Path,
    video: u32,
    duration_ms: u64,
) -> Result<Vec<u64>, SessionError> {
    let points = grid(duration_ms);
    let mut found = Vec::with_capacity(points.len());
    let mut start = None;
    for chunk in points.chunks(INTERVALS_PER_CALL) {
        let intervals: Vec<String> = chunk
            .iter()
            .map(|ms| format!("{}.{:03}%+#1", ms / 1000, ms % 1000))
            .collect();
        let out = run_ffprobe(
            &tools.ffprobe,
            &[
                "-select_streams".into(),
                format!("{video}").into(),
                "-read_intervals".into(),
                intervals.join(",").into(),
                "-show_entries".into(),
                "packet=pts_time,flags:format=start_time".into(),
                "-of".into(),
                "csv=p=0".into(),
                "-i".into(),
                input(file),
            ],
        )
        .await?;
        for line in out.lines() {
            let mut f = line.split(',');
            let (Some(a), b) = (f.next(), f.next()) else {
                continue;
            };
            match b {
                // `packet` lines: pts_time,flags.
                Some(flags) if flags.starts_with('K') => {
                    if let Ok(t) = a.parse::<f64>() {
                        found.push(t);
                    }
                }
                // The `format` line: start_time.
                None => start = start.or_else(|| a.parse::<f64>().ok()),
                _ => {}
            }
        }
    }
    let start = start.unwrap_or(0.0);
    Ok(found
        .into_iter()
        .map(|t| ((t - start).max(0.0) * 1000.0).round() as u64)
        .collect())
}

async fn run_ffprobe(ffprobe: &Path, args: &[OsString]) -> Result<String, SessionError> {
    let mut cmd = tokio::process::Command::new(ffprobe);
    cmd.args(["-hide_banner", "-v", "error"])
        .args([
            "-protocol_whitelist",
            PROTOCOLS,
            "-format_whitelist",
            MEDIA_FORMATS,
        ])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let out = tokio::time::timeout(Duration::from_secs(60), cmd.output())
        .await
        .map_err(|_| SessionError::Ffmpeg("ffprobe took too long".into()))?
        .map_err(|e| SessionError::Ffmpeg(e.to_string()))?;
    if !out.status.success() {
        return Err(SessionError::Ffmpeg(last_line(&out.stderr)));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn last_line(stderr: &[u8]) -> String {
    let s = String::from_utf8_lossy(stderr);
    s.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_owned()
}

/// The option that makes a forced keyframe a real one (IDR), for encoders
/// that need it.
fn forced_idr(encoder: &str) -> Option<&'static str> {
    if encoder.ends_with("_nvenc") {
        Some("-forced-idr")
    } else if encoder.ends_with("_qsv") || encoder.ends_with("_amf") {
        Some("-forced_idr")
    } else {
        None
    }
}

/// The arguments of a run that starts at `start_ms`. It writes into the
/// folder it runs in: given a path, ffmpeg looks only for `/` in it and on
/// Windows puts `init.mp4` elsewhere (and a `%` in it would be a pattern).
pub fn ffmpeg_args(
    tools: &Tools,
    file: &Path,
    recipe: &Recipe,
    start_ms: u64,
) -> Result<Vec<OsString>, SessionError> {
    let mut a: Vec<OsString> = Vec::new();
    let mut push = |s: &str| a.push(s.into());
    for s in ["-hide_banner", "-loglevel", "error", "-nostdin", "-y"] {
        push(s);
    }
    for s in [
        "-protocol_whitelist",
        PROTOCOLS,
        "-format_whitelist",
        MEDIA_FORMATS,
    ] {
        push(s);
    }
    // At most twice as fast as it plays, after the first 30 s.
    for s in ["-readrate", "2", "-readrate_initial_burst", "30"] {
        push(s);
    }
    if start_ms > 0 {
        // Copying: a hair past the keyframe, so the seek lands on it and not
        // on the one before. Converting: the exact time.
        let at = if recipe.convert_video {
            start_ms
        } else {
            start_ms + 1
        };
        push("-ss");
        push(&format!("{}.{:03}", at / 1000, at % 1000));
    }
    for s in ["-copyts", "-start_at_zero"] {
        push(s);
    }
    a.push("-i".into());
    a.push(input(file));
    let mut push = |s: &str| a.push(s.into());
    if let Some(v) = recipe.video {
        push("-map");
        push(&format!("0:{v}"));
    }
    if let Some(au) = recipe.audio {
        push("-map");
        push(&format!("0:{au}"));
    }
    if recipe.video.is_some() {
        if recipe.convert_video {
            let enc = tools.encoder_for("h264").ok_or(SessionError::NoEncoder)?;
            let mut filters = Vec::new();
            if recipe.max_height > 0 {
                filters.push(format!("scale=-2:'min(ih,{})'", recipe.max_height));
            }
            filters.push("format=nv12".to_owned());
            if enc.name.ends_with("_vaapi") {
                filters.push("hwupload".to_owned());
            }
            if enc.name.ends_with("_vaapi") {
                // Before the filters that use it.
                let pos = a.iter().position(|s| s == "-i").unwrap_or(0);
                a.insert(pos, "/dev/dri/renderD128".into());
                a.insert(pos, "-vaapi_device".into());
            }
            let kbps = recipe.video_kbps.max(500);
            for s in [
                "-c:v".to_owned(),
                enc.name.clone(),
                "-vf".to_owned(),
                filters.join(","),
                "-b:v".to_owned(),
                format!("{kbps}k"),
                "-maxrate".to_owned(),
                format!("{}k", kbps * 3 / 2),
                "-bufsize".to_owned(),
                format!("{}k", kbps * 2),
                // `t` here counts from the start of the run, which is on
                // the grid (a list of times would be absolute instead).
                "-force_key_frames".to_owned(),
                format!("expr:gte(t,n_forced*{})", SEGMENT_MS / 1000),
                // No other keyframes, so no tiny pieces.
                "-g".to_owned(),
                "9999".to_owned(),
                "-profile:v".to_owned(),
                "high".to_owned(),
            ] {
                a.push(s.into());
            }
            // These make a plain I-frame when asked for a keyframe, which
            // starts no piece: the whole film would be one segment.
            if let Some(idr) = forced_idr(&enc.name) {
                a.push(idr.into());
                a.push("1".into());
            }
        } else {
            a.push("-c:v".into());
            a.push("copy".into());
            if recipe.hevc {
                // Apple's players want HEVC tagged `hvc1` in fMP4.
                a.push("-tag:v".into());
                a.push("hvc1".into());
            }
        }
    }
    if recipe.audio.is_some() {
        if recipe.convert_audio {
            let ch = recipe.audio_channels.clamp(1, 6);
            for s in [
                "-c:a".to_owned(),
                tools.aac.clone(),
                "-ac".to_owned(),
                ch.to_string(),
                "-b:a".to_owned(),
                format!("{}k", u32::from(ch) * 64),
            ] {
                a.push(s.into());
            }
        } else {
            a.push("-c:a".into());
            a.push("copy".into());
        }
    }
    let piece_time = if recipe.video.is_some() { "0.001" } else { "6" };
    for s in [
        "-sn",
        "-dn",
        "-map_metadata",
        "-1",
        "-map_chapters",
        "-1",
        "-f",
        "hls",
        "-hls_time",
        piece_time,
        "-hls_segment_type",
        "fmp4",
        "-hls_fmp4_init_filename",
        "init.mp4",
        "-hls_list_size",
        "0",
        "-hls_flags",
        "temp_file",
        // Each fragment keeps the film's own time, and every run writes the
        // same init segment; otherwise a run's times start near 0 and its
        // own init carries the offset, which the player never gets.
        "-hls_segment_options",
        "movflags=+frag_discont",
        "-hls_segment_filename",
        "p%d.m4s",
        "run.m3u8",
    ] {
        a.push(s.into());
    }
    Ok(a)
}

/// One ffmpeg run.
struct Run {
    /// Its folder.
    dir: PathBuf,
    /// The segment it started at.
    first: usize,
    /// None once it has ended.
    child: Option<tokio::process::Child>,
    /// Ended without an error (reached the end of the file).
    done: bool,
    /// Why it failed, if it did.
    failed: Option<String>,
    /// When a request last used it.
    used: Instant,
}

impl Run {
    /// Stops ffmpeg and deletes its folder. Windows deletes nothing that a
    /// program still has open, so this waits until ffmpeg is gone.
    async fn end(mut self) {
        if let Some(c) = self.child.as_mut() {
            let _ = c.kill().await;
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }

    fn pieces(&self, bounds: &[u64]) -> Vec<Piece> {
        let start = bounds.get(self.first).copied().unwrap_or(0);
        std::fs::read_to_string(self.dir.join("run.m3u8"))
            .map(|p| parse_pieces(&p, start))
            .unwrap_or_default()
    }

    /// Updates `done`/`failed` if ffmpeg has ended.
    fn poll(&mut self) {
        let Some(c) = self.child.as_mut() else { return };
        if let Ok(Some(status)) = c.try_wait() {
            self.child = None;
            if status.success() {
                self.done = true;
            } else {
                self.failed = Some(status.to_string());
            }
        }
    }
}

struct State {
    runs: Vec<Run>,
    next_run: usize,
    last_request: usize,
}

/// A video being adapted for one player.
pub struct Session {
    tools: Tools,
    file: PathBuf,
    dir: PathBuf,
    recipe: Recipe,
    duration_ms: u64,
    bounds: Vec<u64>,
    state: tokio::sync::Mutex<State>,
    used: Mutex<Instant>,
    /// Each subtitle track, once converted.
    subs: Vec<tokio::sync::OnceCell<Result<PathBuf, String>>>,
}

impl Session {
    /// Prepares a session for `file` in `dir` (created; emptied when the
    /// session ends). Finds the segment bounds; starts no ffmpeg yet.
    pub async fn new(
        tools: Tools,
        file: PathBuf,
        dir: PathBuf,
        recipe: Recipe,
        duration_ms: u64,
    ) -> Result<Self, SessionError> {
        if recipe.convert_video && recipe.video.is_some() && tools.encoder_for("h264").is_none() {
            return Err(SessionError::NoEncoder);
        }
        let bounds = match recipe.video {
            Some(v) if !recipe.convert_video => {
                let keys = keyframes(&tools, &file, v, duration_ms).await?;
                bounds_from_keyframes(keys, duration_ms)
            }
            _ => grid(duration_ms),
        };
        std::fs::create_dir_all(&dir)?;
        let subs = recipe
            .subtitles
            .iter()
            .map(|_| tokio::sync::OnceCell::new())
            .collect();
        Ok(Self {
            subs,
            tools,
            file,
            dir,
            recipe,
            duration_ms,
            bounds,
            state: tokio::sync::Mutex::new(State {
                runs: Vec::new(),
                next_run: 0,
                last_request: 0,
            }),
            used: Mutex::new(Instant::now()),
        })
    }

    /// The media playlist (`media.m3u8`).
    pub fn playlist(&self) -> String {
        media_playlist(&self.bounds, self.duration_ms)
    }

    /// The master playlist: the media playlist and the subtitle tracks.
    pub fn master(&self) -> String {
        subtitles::master_playlist(&self.recipe.subtitles, self.recipe.bandwidth)
    }

    /// The playlist of subtitle track `k` (`subs{k}.m3u8`).
    pub fn subtitle_playlist(&self, k: usize) -> Option<String> {
        (k < self.subs.len()).then(|| subtitles::subtitle_playlist(k, self.duration_ms))
    }

    /// Segment `i` of subtitle track `k` (`sub{k}_{i}.vtt`).
    pub async fn subtitle_segment(&self, k: usize, i: u64) -> Result<String, SessionError> {
        let from = i * subtitles::SUB_SEGMENT_MS;
        if from >= self.duration_ms.max(1) {
            return Err(SessionError::NoSegment(i as usize));
        }
        let vtt = std::fs::read_to_string(self.subtitle(k).await?)?;
        Ok(subtitles::cues_between(
            &vtt,
            from,
            from + subtitles::SUB_SEGMENT_MS,
        ))
    }

    /// Subtitle track `k` as WebVTT, converted on first use.
    pub async fn subtitle(&self, k: usize) -> Result<PathBuf, SessionError> {
        let (Some(cell), Some(track)) = (self.subs.get(k), self.recipe.subtitles.get(k)) else {
            return Err(SessionError::NoSegment(k));
        };
        self.touch();
        let out = self.dir.join(format!("sub{k}.vtt"));
        cell.get_or_init(|| async {
            subtitles::to_webvtt(&self.tools, &self.file, track, &out)
                .await
                .map(|()| out.clone())
                .map_err(|e| e.to_string())
        })
        .await
        .clone()
        .map_err(SessionError::Ffmpeg)
    }

    /// Segment start times, in milliseconds.
    pub fn bounds(&self) -> &[u64] {
        &self.bounds
    }

    /// How long ago the player last asked for something.
    pub fn idle(&self) -> Duration {
        self.used
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .elapsed()
    }

    fn touch(&self) {
        *self.used.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    /// The init segment, once a run has written it.
    pub async fn init(&self) -> Result<PathBuf, SessionError> {
        self.touch();
        let started = Instant::now();
        loop {
            {
                let mut st = self.state.lock().await;
                for r in st.runs.iter_mut() {
                    r.poll();
                }
                // ffmpeg creates the file empty and fills it later; it is
                // whole once the run has listed its first piece.
                if let Some(p) = st
                    .runs
                    .iter()
                    .filter(|r| !r.pieces(&self.bounds).is_empty())
                    .map(|r| r.dir.join("init.mp4"))
                    .find(|p| p.is_file())
                {
                    return Ok(p);
                }
                if st.runs.is_empty() {
                    self.start_run(&mut st, 0).await?;
                } else if let Some(why) = st.runs.last().and_then(|r| r.failed.clone()) {
                    return Err(SessionError::Ffmpeg(why));
                }
            }
            if started.elapsed() > SEGMENT_WAIT {
                return Err(SessionError::Timeout(0));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// The pieces that make segment `j`, in order, once they are written.
    /// The player gets them one after the other as one segment.
    pub async fn segment(&self, j: usize) -> Result<Vec<PathBuf>, SessionError> {
        if j >= self.bounds.len() {
            return Err(SessionError::NoSegment(j));
        }
        self.touch();
        let started = Instant::now();
        loop {
            {
                let mut st = self.state.lock().await;
                st.last_request = j;
                for r in st.runs.iter_mut() {
                    r.poll();
                }
                // Newest run first.
                for r in st.runs.iter_mut().rev() {
                    if let Some(p) = self.ready(r, j) {
                        r.used = Instant::now();
                        return Ok(p);
                    }
                }
                // A run that will get there soon.
                let soon = st.runs.iter_mut().find(|r| {
                    let written = r
                        .pieces(&self.bounds)
                        .last()
                        .map_or(r.first, |p| segment_at(&self.bounds, p.start_ms));
                    r.failed.is_none() && !r.done && r.first <= j && j <= written + AHEAD
                });
                let wait = match soon {
                    Some(r) => {
                        r.used = Instant::now();
                        true
                    }
                    None => false,
                };
                if !wait {
                    if let Some(why) = st
                        .runs
                        .iter()
                        .rev()
                        .find(|r| r.first == j)
                        .and_then(|r| r.failed.clone())
                    {
                        return Err(SessionError::Ffmpeg(why));
                    }
                    self.start_run(&mut st, j).await?;
                }
            }
            if started.elapsed() > SEGMENT_WAIT {
                return Err(SessionError::Timeout(j));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Segment `j` from run `r`, if `r` has written all of it.
    fn ready(&self, r: &Run, j: usize) -> Option<Vec<PathBuf>> {
        if r.first > j {
            return None;
        }
        let pieces = r.pieces(&self.bounds);
        let next = self.bounds.get(j + 1).copied();
        // ffmpeg lists a piece once it is written: done when the listed
        // pieces reach the next segment.
        let complete = match next {
            Some(n) => pieces.iter().any(|p| p.end_ms + TOLERANCE_MS >= n),
            None => r.done,
        };
        if !complete {
            return None;
        }
        let from = self.bounds[j];
        let inside: Vec<PathBuf> = pieces
            .iter()
            .filter(|p| {
                (j == 0 || p.start_ms + TOLERANCE_MS >= from)
                    && next.is_none_or(|n| p.start_ms + TOLERANCE_MS < n)
            })
            .map(|p| r.dir.join(&p.name))
            .collect();
        (!inside.is_empty() && inside.iter().all(|p| p.is_file())).then_some(inside)
    }

    async fn start_run(&self, st: &mut State, j: usize) -> Result<(), SessionError> {
        // At most two runs: the one the player watches and one for a late
        // request from before a seek, so that neither stops the other.
        while st.runs.len() > 1 {
            let lru = (0..st.runs.len())
                .min_by_key(|i| st.runs[*i].used)
                .unwrap_or(0);
            let old = st.runs.remove(lru);
            old.end().await;
        }
        let dir = self.dir.join(format!("r{}", st.next_run));
        st.next_run += 1;
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let args = ffmpeg_args(&self.tools, &self.file, &self.recipe, self.bounds[j])?;
        let mut cmd = tokio::process::Command::new(std::path::absolute(&self.tools.ffmpeg)?);
        cmd.args(&args)
            .current_dir(&dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        let child = cmd
            .spawn()
            .map_err(|e| SessionError::Ffmpeg(e.to_string()))?;
        tracing::debug!(segment = j, dir = %dir.display(), "ffmpeg run started");
        st.runs.push(Run {
            dir,
            first: j,
            child: Some(child),
            done: false,
            failed: None,
            used: Instant::now(),
        });
        Ok(())
    }

    /// Deletes pieces long behind the player.
    pub async fn trim(&self) {
        let st = self.state.lock().await;
        let keep_from = st.last_request.saturating_sub(KEEP_BEHIND);
        let Some(from_ms) = self.bounds.get(keep_from).copied() else {
            return;
        };
        for r in &st.runs {
            let pieces = r.pieces(&self.bounds);
            for (i, p) in pieces.iter().enumerate() {
                // Keep the last listed piece: ffmpeg may still be writing
                // after it.
                if p.start_ms + TOLERANCE_MS < from_ms && i + 1 < pieces.len() {
                    let _ = std::fs::remove_file(r.dir.join(&p.name));
                }
            }
        }
    }

    /// Stops ffmpeg and deletes the session's folder.
    pub async fn end(&self) {
        let mut st = self.state.lock().await;
        for r in st.runs.drain(..) {
            r.end().await;
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn grid_covers_the_file() {
        assert_eq!(grid(0), [0]);
        assert_eq!(grid(6000), [0]);
        assert_eq!(grid(6001), [0, 6000]);
        assert_eq!(grid(20_000), [0, 6000, 12_000, 18_000]);
    }

    #[test]
    fn bounds_from_keyframes_every_10_s() {
        // Keyframes every 10 s: the one at or before 0, 6, 12, 18, 24, 30.
        let keys = [0, 0, 10_000, 10_000, 20_000, 30_000];
        assert_eq!(
            bounds_from_keyframes(keys, 35_000),
            [0, 10_000, 20_000, 30_000]
        );
        // A first keyframe a little after 0, and repeats within the tolerance.
        assert_eq!(
            bounds_from_keyframes([42, 6_000, 6_010, 12_000], 15_000),
            [0, 6_000, 12_000]
        );
        // No keyframes found at all.
        assert_eq!(bounds_from_keyframes([], 15_000), [0]);
        // Keyframes past the end are dropped.
        assert_eq!(
            bounds_from_keyframes([0, 6_000, 99_000], 15_000),
            [0, 6_000]
        );
        // A first keyframe well after 0.
        assert_eq!(
            bounds_from_keyframes([2_000, 8_000], 15_000),
            [0, 2_000, 8_000]
        );
    }

    #[test]
    fn playlist_lists_every_segment() {
        let p = media_playlist(&[0, 10_000, 20_000], 25_500);
        assert!(p.contains("#EXT-X-TARGETDURATION:10\n"));
        assert!(p.contains("#EXT-X-MAP:URI=\"init.mp4\"\n"));
        assert!(p.contains(
            "#EXTINF:10.000,\nseg0.m4s\n#EXTINF:10.000,\nseg1.m4s\n#EXTINF:5.500,\nseg2.m4s\n"
        ));
        assert!(p.ends_with("#EXT-X-ENDLIST\n"));
    }

    #[test]
    fn pieces_from_ffmpeg_playlist() {
        let p = "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-MAP:URI=\"init.mp4\"\n#EXTINF:10.000000,\np0.m4s\n#EXTINF:9.958000,\np1.m4s\n#EXTINF:0.042000,\np2.m4s\n";
        assert_eq!(
            parse_pieces(p, 120_000),
            [
                Piece {
                    start_ms: 120_000,
                    end_ms: 130_000,
                    name: "p0.m4s".into()
                },
                Piece {
                    start_ms: 130_000,
                    end_ms: 139_958,
                    name: "p1.m4s".into()
                },
                Piece {
                    start_ms: 139_958,
                    end_ms: 140_000,
                    name: "p2.m4s".into()
                },
            ]
        );
    }

    #[test]
    fn keyframes_are_real_ones() {
        assert_eq!(forced_idr("h264_nvenc"), Some("-forced-idr"));
        assert_eq!(forced_idr("h264_qsv"), Some("-forced_idr"));
        assert_eq!(forced_idr("h264_amf"), Some("-forced_idr"));
        assert_eq!(forced_idr("h264_videotoolbox"), None);
    }

    #[test]
    fn segment_at_a_time() {
        let b = [0, 10_000, 20_000];
        assert_eq!(segment_at(&b, 0), 0);
        assert_eq!(segment_at(&b, 9_970), 0);
        assert_eq!(segment_at(&b, 9_990), 1, "within the tolerance");
        assert_eq!(segment_at(&b, 15_000), 1);
        assert_eq!(segment_at(&b, 99_000), 2);
    }
}
