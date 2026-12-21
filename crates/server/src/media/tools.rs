//! Finding `ffmpeg` and `ffprobe` on this computer (ADR 0070 §5) and the
//! hardware video encoders that actually work here.
//!
//! Hopdir ships its own ffmpeg (ADR 0071) in the folder `ffmpeg` next to its
//! program: the Windows installer and the Mac app do. Without it, the one
//! installed on the computer is used, from `PATH` or from the usual install
//! folders (a Mac app started from Finder gets a short `PATH` without
//! Homebrew's folder). The settings (`[media] ffmpeg`) override both.

use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use serde::{Deserialize, Serialize};

/// `[media]` in `config.toml`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ToolsSettings {
    /// The `ffmpeg` program; default: the one shipped with Hopdir, else
    /// found on `PATH` or in the usual install folders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ffmpeg: Option<PathBuf>,
    /// The `ffprobe` program; default: next to `ffmpeg`, else as `ffmpeg`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ffprobe: Option<PathBuf>,
}

/// A hardware video encoder that ffmpeg has and that encoded a test clip
/// on this computer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Encoder {
    /// ffmpeg's name for it, such as `h264_videotoolbox`.
    pub name: String,
    /// `h264` or `hevc`.
    pub codec: String,
    /// For people: `VideoToolbox`, `Quick Sync`, `NVENC`, `AMF`, `VAAPI`.
    pub kind: String,
}

/// ffmpeg and ffprobe, found and working.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tools {
    /// The `ffmpeg` program.
    pub ffmpeg: PathBuf,
    /// The `ffprobe` program.
    pub ffprobe: PathBuf,
    /// ffmpeg's version, such as `7.1.1`.
    pub version: String,
    /// Working hardware encoders, best first; empty means software only.
    pub hardware: Vec<Encoder>,
    /// The AAC encoder: the OS's own where ffmpeg has it (`aac_at` on
    /// macOS, `aac_mf` on Windows, ADR 0071), else ffmpeg's `aac`.
    pub aac: String,
}

/// Why the tools cannot be used.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ToolsError {
    /// Not in the settings, on `PATH` or in the usual folders.
    #[error("{0} is not installed")]
    Missing(&'static str),
    /// Found but does not run, or does not answer as ffmpeg does.
    #[error("{program} does not work: {why}")]
    Broken {
        /// The program.
        program: PathBuf,
        /// What went wrong.
        why: String,
    },
}

/// How long one test run may take.
const RUN_LIMIT: Duration = Duration::from_secs(15);

/// Hardware encoders to try on this OS, best first: `(name, codec, kind)`.
pub fn candidates() -> &'static [(&'static str, &'static str, &'static str)] {
    if cfg!(target_os = "macos") {
        &[
            ("hevc_videotoolbox", "hevc", "VideoToolbox"),
            ("h264_videotoolbox", "h264", "VideoToolbox"),
        ]
    } else if cfg!(windows) {
        &[
            ("hevc_nvenc", "hevc", "NVENC"),
            ("h264_nvenc", "h264", "NVENC"),
            ("hevc_qsv", "hevc", "Quick Sync"),
            ("h264_qsv", "h264", "Quick Sync"),
            ("hevc_amf", "hevc", "AMF"),
            ("h264_amf", "h264", "AMF"),
        ]
    } else {
        &[
            ("hevc_nvenc", "hevc", "NVENC"),
            ("h264_nvenc", "h264", "NVENC"),
            ("hevc_qsv", "hevc", "Quick Sync"),
            ("h264_qsv", "h264", "Quick Sync"),
            ("hevc_vaapi", "hevc", "VAAPI"),
            ("h264_vaapi", "h264", "VAAPI"),
        ]
    }
}

/// Folders where ffmpeg is usually installed, tried after `PATH`.
fn usual_dirs() -> Vec<PathBuf> {
    if cfg!(target_os = "macos") {
        vec![
            "/opt/homebrew/bin".into(),
            "/usr/local/bin".into(),
            "/opt/local/bin".into(),
        ]
    } else if cfg!(windows) {
        let mut v = Vec::new();
        for var in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(p) = std::env::var_os(var) {
                v.push(PathBuf::from(&p).join("ffmpeg").join("bin"));
            }
        }
        if let Some(p) = std::env::var_os("LOCALAPPDATA") {
            // winget's links folder.
            v.push(
                PathBuf::from(p)
                    .join("Microsoft")
                    .join("WinGet")
                    .join("Links"),
            );
        }
        v.push(r"C:\ffmpeg\bin".into());
        v
    } else {
        vec![
            "/usr/local/bin".into(),
            "/usr/bin".into(),
            "/snap/bin".into(),
        ]
    }
}

fn exe(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    }
}

/// The first `name` in `dirs` that is a file.
pub fn find_in(name: &str, dirs: impl IntoIterator<Item = PathBuf>) -> Option<PathBuf> {
    let file = exe(name);
    dirs.into_iter()
        .map(|d| d.join(&file))
        .find(|p| p.is_file())
}

/// Where the ffmpeg shipped with Hopdir is, for a Hopdir program at `exe`.
fn shipped_dir(exe: &Path) -> Option<PathBuf> {
    Some(exe.parent()?.join("ffmpeg"))
}

fn search(name: &str) -> Option<PathBuf> {
    let shipped = std::env::current_exe().ok().and_then(|e| shipped_dir(&e));
    let path = std::env::var_os("PATH").unwrap_or_default();
    find_in(
        name,
        shipped
            .into_iter()
            .chain(std::env::split_paths(&path))
            .chain(usual_dirs()),
    )
}

/// The version from the first line of `ffmpeg -version`:
/// `ffmpeg version 7.1.1 Copyright …` gives `7.1.1`; builds named after a
/// date or a commit (`N-118000-g…`) are kept as they are.
pub fn parse_version(out: &str) -> Option<String> {
    let line = out.lines().next()?;
    let mut words = line.split_whitespace();
    while let Some(w) = words.next() {
        if w == "version" {
            return words.next().map(str::to_owned);
        }
    }
    None
}

/// The encoder names in `ffmpeg -encoders`: lines such as
/// ` V....D h264_videotoolbox    VideoToolbox H.264 Encoder`, after the
/// ` ------` line.
pub fn parse_encoders(out: &str) -> Vec<String> {
    out.lines()
        .skip_while(|l| !l.trim_start().starts_with("---"))
        .skip(1)
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let flags = w.next()?;
            (flags.len() == 6).then_some(())?;
            w.next().map(str::to_owned)
        })
        .collect()
}

/// Runs `program args`, at most [`RUN_LIMIT`]: stdout, or why it failed
/// (with the end of stderr).
async fn run(program: &Path, args: &[&OsStr]) -> Result<String, String> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        // No console window flashing up from the tray app.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = tokio::time::timeout(RUN_LIMIT, cmd.output())
        .await
        .map_err(|_| format!("no answer in {} s", RUN_LIMIT.as_secs()))?
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        let last = err
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("");
        Err(format!("{} {}", out.status, last.trim()).trim().to_owned())
    }
}

/// The arguments that encode one second of a test picture with `encoder`
/// and throw the result away.
pub fn test_args(encoder: &str) -> Vec<String> {
    let mut a: Vec<String> = ["-hide_banner", "-loglevel", "error", "-nostdin"]
        .map(String::from)
        .to_vec();
    if encoder.ends_with("_vaapi") {
        a.extend(["-vaapi_device", "/dev/dri/renderD128"].map(String::from));
    }
    a.extend(
        [
            "-f",
            "lavfi",
            "-i",
            "testsrc2=size=640x360:rate=30",
            "-frames:v",
            "30",
        ]
        .map(String::from),
    );
    if encoder.ends_with("_vaapi") {
        a.extend(["-vf", "format=nv12,hwupload"].map(String::from));
    }
    a.extend(["-c:v", encoder, "-f", "null", "-"].map(String::from));
    a
}

impl Tools {
    /// Finds ffmpeg and ffprobe, checks that they run, and tries each
    /// hardware encoder ffmpeg lists for this OS. Takes up to a few seconds.
    pub async fn find(settings: &ToolsSettings) -> Result<Self, ToolsError> {
        let ffmpeg = match &settings.ffmpeg {
            Some(p) => p.clone(),
            None => search("ffmpeg").ok_or(ToolsError::Missing("ffmpeg"))?,
        };
        let ffprobe = match &settings.ffprobe {
            Some(p) => p.clone(),
            None => ffmpeg
                .parent()
                .and_then(|d| find_in("ffprobe", [d.to_path_buf()]))
                .or_else(|| search("ffprobe"))
                .ok_or(ToolsError::Missing("ffprobe"))?,
        };
        let broken = |program: &Path| {
            let program = program.to_path_buf();
            move |why: String| ToolsError::Broken { program, why }
        };
        let out = run(&ffmpeg, &["-hide_banner".as_ref(), "-version".as_ref()])
            .await
            .map_err(broken(&ffmpeg))?;
        let version = parse_version(&out)
            .ok_or_else(|| broken(&ffmpeg)("no version in its answer".into()))?;
        run(&ffprobe, &["-hide_banner".as_ref(), "-version".as_ref()])
            .await
            .map_err(broken(&ffprobe))?;
        let listed = run(&ffmpeg, &["-hide_banner".as_ref(), "-encoders".as_ref()])
            .await
            .map(|o| parse_encoders(&o))
            .unwrap_or_default();
        let mut hardware = Vec::new();
        for (name, codec, kind) in candidates() {
            if !listed.iter().any(|l| l == name) {
                continue;
            }
            let args = test_args(name);
            let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
            match run(&ffmpeg, &args).await {
                Ok(_) => hardware.push(Encoder {
                    name: (*name).to_owned(),
                    codec: (*codec).to_owned(),
                    kind: (*kind).to_owned(),
                }),
                Err(why) => tracing::debug!(encoder = name, %why, "hardware encoder does not work"),
            }
        }
        let aac = ["aac_at", "aac_mf"]
            .into_iter()
            .find(|e| listed.iter().any(|l| l == e))
            .unwrap_or("aac")
            .to_owned();
        Ok(Self {
            ffmpeg,
            ffprobe,
            version,
            hardware,
            aac,
        })
    }

    /// The best working hardware encoder for `codec` (`h264` or `hevc`).
    pub fn encoder_for(&self, codec: &str) -> Option<&Encoder> {
        self.hardware.iter().find(|e| e.codec == codec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_next_to_the_program() {
        let dir = Path::new("apps").join("Hopdir");
        assert_eq!(
            shipped_dir(&dir.join("hopdir-desktop")),
            Some(dir.join("ffmpeg"))
        );
    }

    #[test]
    fn version_from_a_release() {
        let out = "ffmpeg version 7.1.1 Copyright (c) 2000-2025 the FFmpeg developers\nbuilt with Apple clang";
        assert_eq!(parse_version(out).as_deref(), Some("7.1.1"));
    }

    #[test]
    fn version_from_a_git_build() {
        let out = "ffmpeg version N-118000-gabcdef-20250101 Copyright (c) 2000-2025\n";
        assert_eq!(
            parse_version(out).as_deref(),
            Some("N-118000-gabcdef-20250101")
        );
        assert_eq!(parse_version("nonsense"), None);
        assert_eq!(parse_version(""), None);
    }

    #[test]
    fn encoders_after_the_line() {
        let out = "Encoders:\n V..... = Video\n A..... = Audio\n ------\n V....D libx264              libx264 H.264 / AVC\n V....D h264_videotoolbox    VideoToolbox H.264 Encoder (codec h264)\n A....D aac                  AAC (Advanced Audio Coding)\n";
        assert_eq!(parse_encoders(out), ["libx264", "h264_videotoolbox", "aac"]);
        assert!(parse_encoders("no list here").is_empty());
    }

    #[test]
    fn test_args_for_vaapi_upload_the_frames() {
        let a = test_args("h264_vaapi");
        assert!(
            a.windows(2)
                .any(|w| w == ["-vaapi_device", "/dev/dri/renderD128"])
        );
        assert!(a.windows(2).any(|w| w == ["-vf", "format=nv12,hwupload"]));
        let a = test_args("h264_nvenc");
        assert!(!a.iter().any(|s| s.contains("vaapi") || s == "-vf"));
        assert_eq!(a[a.len() - 5..], ["-c:v", "h264_nvenc", "-f", "null", "-"]);
    }

    #[test]
    fn candidates_are_for_this_os() {
        assert!(!candidates().is_empty());
        for (name, codec, _) in candidates() {
            assert!(name.starts_with(codec), "{name}");
        }
    }

    #[test]
    fn find_in_takes_the_first_folder_that_has_it() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        assert_eq!(find_in("ffmpeg", [a.path().into(), b.path().into()]), None);
        std::fs::write(b.path().join(exe("ffmpeg")), b"").unwrap();
        assert_eq!(
            find_in("ffmpeg", [a.path().into(), b.path().into()]),
            Some(b.path().join(exe("ffmpeg")))
        );
        // A folder of that name is not the program.
        std::fs::create_dir(a.path().join(exe("ffmpeg"))).unwrap();
        assert_eq!(
            find_in("ffmpeg", [a.path().into(), b.path().into()]),
            Some(b.path().join(exe("ffmpeg")))
        );
    }

    #[tokio::test]
    async fn missing_and_broken_programs() {
        let dir = tempfile::tempdir().unwrap();
        let s = ToolsSettings {
            ffmpeg: Some(dir.path().join("no-such-ffmpeg")),
            ffprobe: Some(dir.path().join("no-such-ffprobe")),
        };
        assert!(matches!(
            Tools::find(&s).await,
            Err(ToolsError::Broken { .. })
        ));
    }

    /// Runs only where ffmpeg is installed.
    #[tokio::test]
    async fn finds_an_installed_ffmpeg() {
        let Ok(t) = Tools::find(&ToolsSettings::default()).await else {
            return;
        };
        assert!(!t.version.is_empty());
        assert!(t.ffprobe.is_file());
        for e in &t.hardware {
            assert!(candidates().iter().any(|(n, ..)| *n == e.name));
        }
    }
}
