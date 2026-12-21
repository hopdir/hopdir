//! Playing any video on the phone and the TV by adapting it here, while it
//! plays, as Plex does (ADR 0070).
//!
//! - [`tools`]: finding `ffmpeg` and `ffprobe` and the hardware encoders
//!   that work on this computer.
//! - [`probe`]: what a video contains, and the subtitle files next to it.
//! - [`session`]: a video adapted into HLS while it plays; [`sessions`]:
//!   all of them, with ids, idle end and a size cap.
//! - [`subtitles`]: subtitle files and text subtitles as WebVTT tracks.
//! - [`service`]: the `MEDIA_*` requests of the protocol.

pub mod probe;
pub mod service;
pub mod session;
pub mod sessions;
pub mod subtitles;
pub mod tools;

pub use probe::{ProbeError, Prober};
pub use service::{Media, MediaError};
pub use session::{Recipe, Session, SessionError};
pub use sessions::Sessions;
pub use subtitles::{Source as SubSource, SubTrack};
pub use tools::{Encoder, Tools, ToolsError, ToolsSettings};
