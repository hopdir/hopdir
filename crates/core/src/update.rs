//! Updates from a signed manifest (README §5.8, ADR 0038).
//!
//! - [`Manifest`]: one per channel at `<releases>/<channel>.json`, signed
//!   with minisign in `<channel>.json.minisig`. Checked with
//!   [`release_key`] before anything is used.
//! - [`InstallSource`]: who updates this installation. Only `archive`
//!   installs replace their own files.
//! - [`stage`], [`swap`] and [`roll_back`]: the files of an archive
//!   install, kept as `*.old` for a rollback.
//! - [`Pending`]: `update.toml`, through which a new daemon counts its
//!   attempts to start and gives up after [`MAX_ATTEMPTS`].

use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sha2::Digest as _;

use crate::Home;

/// The release public key (minisign, base64, key id DC90A5D7AD4075C1),
/// made by the owner on 2026-12-13; the private key stays with the owner.
/// A build made with `HOPDIR_UPDATE_KEY` uses that key instead (tests).
pub const RELEASE_KEY: &str = "RWTBdUCt16WQ3Df7kYxWoRRn59827j2KrrG8QHrPjc1bLbJbniBf6yuY";

/// Where manifests are served.
pub const RELEASES_URL: &str = "https://releases.hopdir.com";

/// Where this build looks for releases unless `update_url` is set:
/// `HOPDIR_RELEASES_URL` at build time (self-built releases, and test
/// builds that point at a server on this computer), else [`RELEASES_URL`].
pub fn releases_url() -> &'static str {
    option_env!("HOPDIR_RELEASES_URL")
        .filter(|u| !u.trim().is_empty())
        .unwrap_or(RELEASES_URL)
}

/// This build's version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// When this release was built, `YYYY-MM-DD HH:MM UTC`: `HOPDIR_BUILD_DATE`
/// at build time, set once per release by `scripts/publish-release.ps1`.
pub const BUILD_DATE: Option<&str> = option_env!("HOPDIR_BUILD_DATE");

/// This build's Rust target, e.g. `x86_64-unknown-linux-gnu`.
pub const TARGET: &str = env!("HOPDIR_TARGET");

/// Starts of a new daemon before it gives up and restores the old files.
pub const MAX_ATTEMPTS: u32 = 3;

/// How long a new daemon runs before its update counts as healthy.
pub const HEALTHY_AFTER: Duration = Duration::from_secs(10);

/// The files an archive install updates.
pub const FILES: [&str; 2] = ["hopdir", "hopdird"];

/// The key updates are checked with: `HOPDIR_UPDATE_KEY` at build time,
/// else [`RELEASE_KEY`].
pub fn release_key() -> Option<&'static str> {
    option_env!("HOPDIR_UPDATE_KEY")
        .filter(|k| !k.trim().is_empty())
        .or_else(|| (!RELEASE_KEY.is_empty()).then_some(RELEASE_KEY))
}

/// The file name of a channel's manifest for this system. macOS (ADR 0074)
/// and Linux (ADR 0113) have their own, so that no system's release waits
/// for another's or takes its files out of the manifest.
pub fn manifest_name(channel: &str) -> String {
    if cfg!(target_os = "macos") {
        format!("{channel}-macos.json")
    } else if cfg!(target_os = "linux") {
        format!("{channel}-linux.json")
    } else {
        format!("{channel}.json")
    }
}

/// Where the desktop app's updater looks, and its key (ADR 0053): the
/// channel's manifest URL from the settings in `home`, and the release key
/// as a base64 minisign public key file, the form Tauri's updater takes.
pub fn app_source(home: &Home) -> Result<(String, String), UpdateError> {
    let key = release_key().ok_or(UpdateError::NoKey)?;
    let settings = crate::Settings::load(home).unwrap_or_default();
    let base = settings
        .update_url
        .unwrap_or_else(|| releases_url().to_owned());
    let channel = settings
        .update_channel
        .unwrap_or_else(|| "stable".to_owned());
    let url = format!("{}/{}", base.trim_end_matches('/'), manifest_name(&channel));
    let file = format!("untrusted comment: Hopdir release key\n{}\n", key.trim());
    Ok((
        url,
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, file),
    ))
}

/// What can go wrong.
#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    /// No release key in this build.
    #[error("updates are not set up in this build (no release key)")]
    NoKey,
    /// The release site could not be reached or answered an error.
    #[error("cannot reach {0}: {1}")]
    Fetch(String, String),
    /// The signature does not match the key: nothing was changed.
    #[error("the update's signature is not valid ({0}); nothing was changed")]
    Signature(String),
    /// The manifest is not what we expect.
    #[error("the update manifest is not valid: {0}")]
    Manifest(String),
    /// A downloaded file is not what the manifest says.
    #[error("{0} does not match the signed manifest; nothing was changed")]
    Mismatch(String),
    /// No files for this computer.
    #[error("version {0} has no files for this computer ({1})")]
    NoBuild(String, String),
    /// Reading or writing files failed.
    #[error("{0}")]
    Io(#[from] io::Error),
}

/// One file of an update.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRef {
    /// Where to download it.
    pub url: String,
    /// Its size in bytes.
    pub size: u64,
    /// Its SHA-256, hex.
    pub sha256: String,
}

/// The update manifest of a channel. A superset of the Tauri updater's
/// static JSON, so the GUI reads the same file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    /// The version, e.g. `1.2.0`.
    pub version: String,
    /// Release notes.
    #[serde(default)]
    pub notes: String,
    /// Release time (RFC 3339).
    #[serde(default)]
    pub pub_date: String,
    /// Oldest protocol version this release still talks to.
    #[serde(default)]
    pub min_protocol: u32,
    /// The GUI bundles, as the Tauri updater reads them.
    #[serde(default)]
    pub platforms: BTreeMap<String, serde_json::Value>,
    /// By Rust target: `hopdir` and `hopdird`.
    #[serde(default)]
    pub artifacts: BTreeMap<String, BTreeMap<String, FileRef>>,
}

impl Manifest {
    /// Whether this release is newer than `current`.
    pub fn is_newer_than(&self, current: &str) -> bool {
        match (
            semver::Version::parse(&self.version),
            semver::Version::parse(current),
        ) {
            (Ok(new), Ok(cur)) => new > cur,
            _ => false,
        }
    }

    /// The files for `target`.
    pub fn files_for(&self, target: &str) -> Result<&BTreeMap<String, FileRef>, UpdateError> {
        self.artifacts
            .get(target)
            .filter(|f| FILES.iter().all(|n| f.contains_key(*n)))
            .ok_or_else(|| UpdateError::NoBuild(self.version.clone(), target.to_owned()))
    }

    /// Whether a copy installed from `source`, built for `target`, can
    /// update to this release. One release may come out for one system
    /// before another (ADR 0073); package managers are asked elsewhere.
    pub fn is_for(&self, source: &InstallSource, target: &str) -> bool {
        match source {
            InstallSource::Archive => self.files_for(target).is_ok(),
            InstallSource::App => platform(target).is_some_and(|p| self.platforms.contains_key(&p)),
            InstallSource::Package(_) => true,
        }
    }
}

/// The name the Tauri updater gives the Rust target `target`, as in the
/// manifest's `platforms`: `darwin-aarch64`, `windows-x86_64`.
pub fn platform(target: &str) -> Option<String> {
    let arch = target.split('-').next()?;
    let os = ["darwin", "windows", "linux"]
        .into_iter()
        .find(|os| target.contains(os))?;
    Some(format!("{os}-{arch}"))
}

/// Checks `json` against `signature` (a `.minisig` file's text) and `key`
/// (base64, or a whole `.pub` file), then parses it.
pub fn verify_manifest(json: &[u8], signature: &str, key: &str) -> Result<Manifest, UpdateError> {
    let key_line = key
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("untrusted comment:"))
        .unwrap_or_default();
    let pk = minisign_verify::PublicKey::from_base64(key_line)
        .map_err(|e| UpdateError::Signature(format!("release key: {e}")))?;
    let sig = minisign_verify::Signature::decode(signature)
        .map_err(|e| UpdateError::Signature(e.to_string()))?;
    pk.verify(json, &sig, false)
        .map_err(|e| UpdateError::Signature(e.to_string()))?;
    let m: Manifest =
        serde_json::from_slice(json).map_err(|e| UpdateError::Manifest(e.to_string()))?;
    semver::Version::parse(&m.version)
        .map_err(|e| UpdateError::Manifest(format!("version {:?}: {e}", m.version)))?;
    Ok(m)
}

/// HTTP client for the release site: Mozilla roots, a read timeout but no
/// overall one (downloads can be large).
fn http() -> reqwest::Client {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    #[allow(deprecated)] // ring, as in iroh; see hopdir_coordinator::tls_provider.
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map(|b| b.with_root_certificates(roots).with_no_client_auth());
    let mut b = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(60))
        .user_agent(concat!("hopdir/", env!("CARGO_PKG_VERSION")));
    if let Ok(tls) = tls {
        b = b.tls_backend_preconfigured(tls);
    }
    b.build().unwrap_or_default()
}

async fn get(url: &str) -> Result<bytes::Bytes, UpdateError> {
    let fail = |e: String| UpdateError::Fetch(url.to_owned(), e);
    let r = http()
        .get(url)
        .send()
        .await
        .map_err(|e| fail(e.to_string()))?;
    if !r.status().is_success() {
        return Err(fail(r.status().to_string()));
    }
    r.bytes().await.map_err(|e| fail(e.to_string()))
}

/// Fetches and checks the manifest of `channel` from `base` (default
/// [`RELEASES_URL`]).
pub async fn fetch(base: &str, channel: &str, key: &str) -> Result<Manifest, UpdateError> {
    let base = base.trim_end_matches('/');
    let name = manifest_name(channel);
    let json = get(&format!("{base}/{name}")).await?;
    let sig = get(&format!("{base}/{name}.minisig")).await?;
    verify_manifest(&json, &String::from_utf8_lossy(&sig), key)
}

/// Who updates an installation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallSource {
    /// A folder with `hopdir` and `hopdird`: updates itself.
    Archive,
    /// The Windows or macOS app installer: updated from the app.
    App,
    /// A package manager (`deb`, `rpm`, `homebrew`, `winget`, `scoop`).
    Package(String),
}

impl InstallSource {
    /// Detects it for the executables in `dir`: the `install-source` file
    /// the installer wrote, else the path.
    pub fn detect(dir: &Path) -> Self {
        if let Ok(t) = std::fs::read_to_string(dir.join("install-source")) {
            return match t.trim() {
                "archive" => Self::Archive,
                "app" => Self::App,
                other if !other.is_empty() => Self::Package(other.to_owned()),
                _ => Self::Archive,
            };
        }
        let p = dir.to_string_lossy().replace('\\', "/").to_lowercase();
        if p.contains("/cellar/") || p.contains("/homebrew/") || p.contains("/linuxbrew/") {
            Self::Package("homebrew".into())
        } else if p.contains("/scoop/apps/") {
            Self::Package("scoop".into())
        } else if p.contains("/winget/packages/") {
            Self::Package("winget".into())
        } else if p.contains(".app/contents/") {
            Self::App
        } else if p == "/usr/bin" || p == "/usr/sbin" {
            Self::Package("system".into())
        } else {
            Self::Archive
        }
    }

    /// What to tell the user instead of updating, if not an archive install.
    pub fn advice(&self) -> Option<String> {
        match self {
            Self::Archive => None,
            Self::App => Some(
                "Hopdir was installed with its app: update it from the app (tray menu › Check for updates)."
                    .into(),
            ),
            Self::Package(p) => Some(match p.as_str() {
                "homebrew" => "Hopdir was installed with Homebrew: run `brew upgrade hopdir`.".into(),
                "winget" => "Hopdir was installed with winget: run `winget upgrade Hopdir.Hopdir`.".into(),
                "scoop" => "Hopdir was installed with Scoop: run `scoop update hopdir`.".into(),
                "deb" => "Hopdir was installed as a .deb package: update it with `sudo apt upgrade hopdir`.".into(),
                "rpm" => "Hopdir was installed as an .rpm package: update it with `sudo dnf upgrade hopdir`.".into(),
                other => format!("Hopdir was installed by {other}: update it the same way."),
            }),
        }
    }
}

fn exe(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
}

fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// Downloads `files` into `dir` as `*.new`, checking each size and hash.
/// On any mismatch nothing is left behind.
pub async fn stage(dir: &Path, files: &BTreeMap<String, FileRef>) -> Result<(), UpdateError> {
    let mut written = vec![];
    let result = async {
        for name in FILES {
            let f = &files[name];
            let body = get(&f.url).await?;
            let hash = hex::encode(sha2::Sha256::digest(&body));
            if body.len() as u64 != f.size || !hash.eq_ignore_ascii_case(&f.sha256) {
                return Err(UpdateError::Mismatch(name.to_owned()));
            }
            let new = with_suffix(&exe(dir, name), ".new");
            written.push(new.clone());
            std::fs::write(&new, &body)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755))?;
            }
        }
        Ok(())
    }
    .await;
    if result.is_err() {
        for p in written {
            let _ = std::fs::remove_file(p);
        }
    }
    result
}

/// Puts the staged `*.new` files in place, keeping the current ones as
/// `*.old`. Undone if any step fails.
pub fn swap(dir: &Path) -> io::Result<()> {
    let mut done: Vec<&str> = vec![];
    for name in FILES {
        let cur = exe(dir, name);
        let (old, new) = (with_suffix(&cur, ".old"), with_suffix(&cur, ".new"));
        let step = (|| {
            let _ = std::fs::remove_file(&old);
            std::fs::rename(&cur, &old)?;
            if let Err(e) = std::fs::rename(&new, &cur) {
                let _ = std::fs::rename(&old, &cur);
                return Err(e);
            }
            Ok(())
        })();
        if let Err(e) = step {
            for n in done {
                let cur = exe(dir, n);
                let _ = std::fs::rename(&cur, with_suffix(&cur, ".new"));
                let _ = std::fs::rename(with_suffix(&cur, ".old"), &cur);
            }
            return Err(e);
        }
        done.push(name);
    }
    Ok(())
}

/// Puts the `*.old` files back. The failed ones are deleted; on Windows a
/// running one cannot be, and stays as `*.failed` until the next update.
pub fn roll_back(dir: &Path) -> io::Result<()> {
    for name in FILES {
        let cur = exe(dir, name);
        let old = with_suffix(&cur, ".old");
        if !old.exists() {
            continue;
        }
        let failed = with_suffix(&cur, ".failed");
        let _ = std::fs::remove_file(&failed);
        std::fs::rename(&cur, &failed)?;
        std::fs::rename(&old, &cur)?;
        let _ = std::fs::remove_file(&failed);
    }
    Ok(())
}

/// An update in progress: `update.toml` in the configuration folder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    /// The version replaced.
    pub from: String,
    /// The version installed.
    pub to: String,
    /// The folder of the executables.
    pub dir: PathBuf,
    /// Starts of the new version so far.
    #[serde(default)]
    pub attempts: u32,
}

impl Pending {
    fn file(home: &Home) -> PathBuf {
        home.dir().join("update.toml")
    }

    /// The pending update, if any.
    pub fn load(home: &Home) -> Option<Self> {
        let t = std::fs::read_to_string(Self::file(home)).ok()?;
        toml::from_str(&t).ok()
    }

    /// Writes it.
    pub fn save(&self, home: &Home) -> io::Result<()> {
        let t = toml::to_string(self).map_err(|e| io::Error::other(e.to_string()))?;
        home.ensure()?;
        crate::devices::write_atomic(&Self::file(home), t.as_bytes())
    }

    /// Removes it (the update is healthy, or rolled back).
    pub fn clear(home: &Home) {
        let _ = std::fs::remove_file(Self::file(home));
    }
}

/// What a daemon of `version` does at start about a pending update.
#[derive(Debug, PartialEq, Eq)]
pub enum Startup {
    /// Nothing pending for this version.
    Normal,
    /// This is the new version: mark it healthy after [`HEALTHY_AFTER`].
    Trial,
    /// Too many failed starts: the old files are back; exit so the service
    /// manager starts them.
    RolledBack(String),
}

/// Counts this start of `version` against a pending update.
pub fn on_start(home: &Home, version: &str) -> Startup {
    let Some(mut p) = Pending::load(home) else {
        return Startup::Normal;
    };
    if p.to != version {
        if p.from == version {
            // The old version runs again: the updater or a rollback put it back.
            tracing::warn!(from = %p.from, to = %p.to, "the update did not take; running the old version");
            Pending::clear(home);
        }
        return Startup::Normal;
    }
    p.attempts += 1;
    if p.attempts > MAX_ATTEMPTS {
        let r = roll_back(&p.dir);
        Pending::clear(home);
        return Startup::RolledBack(match r {
            Ok(()) => format!(
                "version {} failed to start {MAX_ATTEMPTS} times; version {} is back",
                p.to, p.from
            ),
            Err(e) => format!(
                "version {} failed to start, and the rollback failed: {e}",
                p.to
            ),
        });
    }
    if let Err(e) = p.save(home) {
        tracing::warn!(error = %e, "cannot count the update attempt");
    }
    Startup::Trial
}

/// The last daily check, kept in `update-check.json` (also read by the CLI
/// for its notice).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastCheck {
    /// When (Unix seconds).
    pub checked: u64,
    /// The newest version on the channel that this copy can update to.
    pub latest: String,
    /// Its notes.
    #[serde(default)]
    pub notes: String,
}

impl LastCheck {
    /// What checking `m` at `checked` (Unix seconds) means for a copy from
    /// `source` built for `target`: a release without files for it is no
    /// update.
    pub fn of(m: Manifest, checked: u64, source: &InstallSource, target: &str) -> Self {
        if m.is_for(source, target) {
            Self {
                checked,
                latest: m.version,
                notes: m.notes,
            }
        } else {
            Self {
                checked,
                latest: VERSION.to_owned(),
                notes: String::new(),
            }
        }
    }

    /// The file.
    pub fn file(home: &Home) -> PathBuf {
        home.dir().join("update-check.json")
    }

    /// The last result, if any.
    pub fn load(home: &Home) -> Option<Self> {
        serde_json::from_slice(&std::fs::read(Self::file(home)).ok()?).ok()
    }

    /// Writes it.
    pub fn save(&self, home: &Home) -> io::Result<()> {
        let j = serde_json::to_vec(self).map_err(|e| io::Error::other(e.to_string()))?;
        crate::devices::write_atomic(&Self::file(home), &j)
    }

    /// The newer version, if the last check found one.
    pub fn newer(&self) -> Option<&str> {
        let m = Manifest {
            version: self.latest.clone(),
            notes: String::new(),
            pub_date: String::new(),
            min_protocol: 0,
            platforms: BTreeMap::new(),
            artifacts: BTreeMap::new(),
        };
        m.is_newer_than(VERSION).then_some(self.latest.as_str())
    }
}

/// How long the updater waits for the new daemon to report healthy.
pub const HEALTH_WAIT: Duration = Duration::from_secs(40);

/// What [`run`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Already the newest.
    UpToDate(String),
    /// `--check`: a newer version exists.
    Available {
        /// It.
        version: String,
        /// Its notes.
        notes: String,
    },
    /// Not an archive install: what the user should do.
    Advice {
        /// The newer version.
        version: String,
        /// What to do.
        advice: String,
    },
    /// Installed and healthy.
    Updated {
        /// Old version.
        from: String,
        /// New version.
        to: String,
    },
    /// Installed, but it did not start: the old version is back.
    RolledBack {
        /// The version that failed.
        to: String,
    },
}

/// Where and how to update.
#[derive(Clone, Debug)]
pub struct Plan {
    /// The configuration folder.
    pub home: Home,
    /// The folder of `hopdir` and `hopdird`.
    pub dir: PathBuf,
    /// Releases site.
    pub base: String,
    /// `stable` or `beta`.
    pub channel: String,
    /// Release key.
    pub key: String,
    /// The running version.
    pub version: String,
    /// The Rust target.
    pub target: String,
    /// How long to wait for the new daemon (default [`HEALTH_WAIT`]).
    pub health_wait: Duration,
}

impl Plan {
    /// For this build, with the settings in `home`.
    pub fn for_this_build(home: Home, dir: PathBuf) -> Result<Self, UpdateError> {
        let key = release_key().ok_or(UpdateError::NoKey)?.to_owned();
        let settings = crate::Settings::load(&home).unwrap_or_default();
        Ok(Self {
            base: settings
                .update_url
                .clone()
                .unwrap_or_else(|| releases_url().to_owned()),
            channel: settings
                .update_channel
                .clone()
                .unwrap_or_else(|| "stable".to_owned()),
            home,
            dir,
            key,
            version: VERSION.to_owned(),
            target: TARGET.to_owned(),
            health_wait: HEALTH_WAIT,
        })
    }
}

/// Checks the channel and, unless `check_only`, installs a newer version:
/// stage, swap, `restart` the daemon, wait until `healthy` says yes (for
/// at most `plan.health_wait`), else put the old files back and `restart`
/// again.
pub async fn run<R, RF, H, HF>(
    plan: &Plan,
    check_only: bool,
    restart: R,
    healthy: H,
) -> Result<Outcome, UpdateError>
where
    R: Fn() -> RF,
    RF: std::future::Future<Output = io::Result<()>>,
    H: Fn(String) -> HF,
    HF: std::future::Future<Output = bool>,
{
    let m = fetch(&plan.base, &plan.channel, &plan.key).await?;
    if !m.is_newer_than(&plan.version) {
        return Ok(Outcome::UpToDate(plan.version.clone()));
    }
    if check_only {
        return Ok(Outcome::Available {
            version: m.version,
            notes: m.notes,
        });
    }
    if let Some(advice) = InstallSource::detect(&plan.dir).advice() {
        return Ok(Outcome::Advice {
            version: m.version,
            advice,
        });
    }
    let files = m.files_for(&plan.target)?;
    stage(&plan.dir, files).await?;
    Pending {
        from: plan.version.clone(),
        to: m.version.clone(),
        dir: plan.dir.clone(),
        attempts: 0,
    }
    .save(&plan.home)?;
    if let Err(e) = swap(&plan.dir) {
        Pending::clear(&plan.home);
        return Err(e.into());
    }
    tracing::info!(from = %plan.version, to = %m.version, "update installed; restarting the daemon");
    let restarted = restart().await;
    if let Err(e) = &restarted {
        tracing::warn!(error = %e, "cannot restart the daemon");
    }
    let deadline = tokio::time::Instant::now() + plan.health_wait;
    let mut ok = false;
    if restarted.is_ok() {
        while tokio::time::Instant::now() < deadline {
            if healthy(m.version.clone()).await {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    if ok {
        return Ok(Outcome::Updated {
            from: plan.version.clone(),
            to: m.version,
        });
    }
    tracing::warn!(to = %m.version, "the new version did not start; rolling back");
    roll_back(&plan.dir)?;
    Pending::clear(&plan.home);
    if let Err(e) = restart().await {
        tracing::warn!(error = %e, "cannot restart the old version");
    }
    Ok(Outcome::RolledBack { to: m.version })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_release_counts_only_where_it_has_files() {
        assert_eq!(
            platform("aarch64-apple-darwin").as_deref(),
            Some("darwin-aarch64")
        );
        assert_eq!(
            platform("x86_64-pc-windows-msvc").as_deref(),
            Some("windows-x86_64")
        );
        assert_eq!(
            platform("x86_64-unknown-linux-gnu").as_deref(),
            Some("linux-x86_64")
        );
        assert_eq!(platform("wasm32-unknown-unknown"), None);

        let m = Manifest {
            version: "999.0.0".into(),
            notes: "new".into(),
            pub_date: String::new(),
            min_protocol: 0,
            platforms: [("windows-x86_64".to_owned(), serde_json::json!({}))].into(),
            artifacts: BTreeMap::new(),
        };
        let check = |source: InstallSource, target: &str| {
            LastCheck::of(m.clone(), 1, &source, target)
                .newer()
                .map(str::to_owned)
        };
        let (win, mac) = ("x86_64-pc-windows-msvc", "aarch64-apple-darwin");
        assert_eq!(check(InstallSource::App, win).as_deref(), Some("999.0.0"));
        assert_eq!(check(InstallSource::App, mac), None);
        assert_eq!(check(InstallSource::Archive, win), None);
        assert!(check(InstallSource::Package("homebrew".into()), mac).is_some());
    }

    #[test]
    fn versions_and_sources() {
        let m = |v: &str| Manifest {
            version: v.into(),
            notes: String::new(),
            pub_date: String::new(),
            min_protocol: 0,
            platforms: BTreeMap::new(),
            artifacts: BTreeMap::new(),
        };
        assert!(m("1.2.0").is_newer_than("1.1.9"));
        assert!(m("1.2.0").is_newer_than("1.2.0-beta.1"));
        assert!(!m("1.2.0").is_newer_than("1.2.0"));
        assert!(!m("junk").is_newer_than("1.0.0"));
        assert!(m("1.0.0").files_for(TARGET).is_err());

        let d = tempfile::tempdir().unwrap();
        assert_eq!(InstallSource::detect(d.path()), InstallSource::Archive);
        std::fs::write(d.path().join("install-source"), "deb\n").unwrap();
        assert_eq!(
            InstallSource::detect(d.path()),
            InstallSource::Package("deb".into())
        );
        assert!(
            InstallSource::detect(d.path())
                .advice()
                .unwrap()
                .contains("apt")
        );
        assert_eq!(
            InstallSource::detect(Path::new("/opt/homebrew/Cellar/hopdir/1.0/bin")),
            InstallSource::Package("homebrew".into())
        );
        assert_eq!(
            InstallSource::detect(Path::new("/Applications/Hopdir.app/Contents/MacOS")),
            InstallSource::App
        );
        assert_eq!(
            InstallSource::detect(Path::new(r"C:\Users\a\scoop\apps\hopdir\current")),
            InstallSource::Package("scoop".into())
        );
    }

    #[test]
    fn swap_and_roll_back() {
        let d = tempfile::tempdir().unwrap();
        for n in FILES {
            std::fs::write(exe(d.path(), n), format!("{n} 1")).unwrap();
            std::fs::write(with_suffix(&exe(d.path(), n), ".new"), format!("{n} 2")).unwrap();
        }
        swap(d.path()).unwrap();
        for n in FILES {
            assert_eq!(
                std::fs::read_to_string(exe(d.path(), n)).unwrap(),
                format!("{n} 2")
            );
        }
        roll_back(d.path()).unwrap();
        for n in FILES {
            assert_eq!(
                std::fs::read_to_string(exe(d.path(), n)).unwrap(),
                format!("{n} 1")
            );
        }
        // A missing new file leaves everything as it was.
        std::fs::write(with_suffix(&exe(d.path(), "hopdir"), ".new"), "x").unwrap();
        assert!(swap(d.path()).is_err());
        for n in FILES {
            assert_eq!(
                std::fs::read_to_string(exe(d.path(), n)).unwrap(),
                format!("{n} 1")
            );
        }
    }

    #[test]
    fn a_failing_new_version_gives_up() {
        let d = tempfile::tempdir().unwrap();
        let home = Home::at(d.path().join("home"));
        let bin = d.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        for n in FILES {
            std::fs::write(exe(&bin, n), "new").unwrap();
            std::fs::write(with_suffix(&exe(&bin, n), ".old"), "old").unwrap();
        }
        assert_eq!(on_start(&home, "2.0.0"), Startup::Normal);
        Pending {
            from: "1.0.0".into(),
            to: "2.0.0".into(),
            dir: bin.clone(),
            attempts: 0,
        }
        .save(&home)
        .unwrap();
        for _ in 0..MAX_ATTEMPTS {
            assert_eq!(on_start(&home, "2.0.0"), Startup::Trial);
        }
        assert!(matches!(on_start(&home, "2.0.0"), Startup::RolledBack(_)));
        assert_eq!(
            std::fs::read_to_string(exe(&bin, "hopdird")).unwrap(),
            "old"
        );
        assert!(Pending::load(&home).is_none());
    }
}
