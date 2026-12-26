//! `hopdir-server.toml` (README §5.7): one file, with secrets either inline
//! or as `env:NAME` to read them from the environment. A few settings can
//! also come from the environment directly (`HOPDIR_PUBLIC_URL`,
//! `HOPDIR_DATABASE`, `HOPDIR_LISTEN`), which suits containers.

use std::{net::SocketAddr, path::PathBuf};

use serde::Deserialize;

/// Configuration problem.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file could not be read.
    #[error("cannot read {0}: {1}")]
    Read(PathBuf, std::io::Error),
    /// The file is not valid.
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

/// The whole configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The URL users and devices reach this server at, e.g.
    /// `https://api.hopdir.com`. Used in links and cookies.
    pub public_url: String,
    /// Address to listen on for the API and web pages (plain HTTP: put a
    /// reverse proxy that terminates TLS in front, like Caddy in the compose
    /// file).
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// `sqlite:///path/hopdir.db` (default for self-hosting) or
    /// `postgres://…`.
    #[serde(default = "default_database")]
    pub database: String,
    /// Page shown to users for the sign-in code; defaults to
    /// `<public_url>/activate`. The hosted service uses
    /// `https://hopdir.com/activate`, which redirects here.
    #[serde(default)]
    pub activate_url: Option<String>,
    /// The embedded relay.
    #[serde(default)]
    pub relay: RelayConfig,
    /// How people sign in on the web pages.
    #[serde(default)]
    pub sign_in: SignInConfig,
    /// Phones and TVs; `[gateway]` in files from before ADR 0106.
    #[serde(default, alias = "gateway")]
    pub phones: PhonesConfig,
    /// Telling phones that a new device waits (ADR 0108); off by default.
    #[serde(default)]
    pub push: PushConfig,
    /// Charging for the use of this server (ADR 0083); off by default.
    #[serde(default)]
    pub billing: BillingConfig,
    /// Counting installations (ADR 0085); off by default.
    #[serde(default)]
    pub stats: StatsConfig,
}

/// Push notifications (ADR 0108). Apple and Google accept only the keys of
/// whoever publishes the app, so another server can use this only with its
/// own build of the apps.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushConfig {
    /// iPhones and iPads.
    #[serde(default)]
    pub apple: Option<ApplePush>,
    /// Android.
    #[serde(default)]
    pub google: Option<GooglePush>,
}

/// Apple Push Notification service.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplePush {
    /// Apple developer team id.
    pub team_id: String,
    /// Id of a key for the Apple Push Notifications service.
    pub key_id: String,
    /// The key (`.p8`, PEM).
    pub private_key_file: PathBuf,
    /// The app's bundle id.
    #[serde(default = "default_push_app_id")]
    pub app_id: String,
    /// `https://api.sandbox.push.apple.com` for development builds.
    #[serde(default = "default_apple_push_url")]
    pub url: String,
}

fn default_push_app_id() -> String {
    "com.hopdir.app".to_owned()
}

fn default_apple_push_url() -> String {
    "https://api.push.apple.com".to_owned()
}

/// Firebase Cloud Messaging.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GooglePush {
    /// The key file of a Firebase service account (JSON).
    pub service_account_file: PathBuf,
    /// Another address (tests).
    #[serde(default = "default_google_push_url")]
    pub url: String,
}

fn default_google_push_url() -> String {
    "https://fcm.googleapis.com".to_owned()
}

/// Counting installations (ADR 0085): official releases send a random
/// installation id, the system and the version to `api.hopdir.com`. Only
/// that server needs this; elsewhere `POST /v1/stats` answers 404.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatsConfig {
    /// Accept and store the pings.
    #[serde(default)]
    pub collect: bool,
}

/// Charging for the use of this server (ADR 0083). Off unless `enabled`:
/// self-hosted servers check nothing. When on, a new account gets a free
/// trial, then needs a subscription (`paid_until`, set with
/// `hopdir-server user paid`) to use the device API, the relay and the
/// phone gateway. The home network works without the server either way.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BillingConfig {
    /// Charge for the use of this server.
    #[serde(default)]
    pub enabled: bool,
    /// Days of free use after an account is created.
    #[serde(default = "default_trial_days")]
    pub trial_days: u32,
    /// Where people subscribe or manage their subscription, shown to them.
    #[serde(default)]
    pub manage_url: Option<String>,
}

impl Default for BillingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            trial_days: default_trial_days(),
            manage_url: None,
        }
    }
}

fn default_trial_days() -> u32 {
    14
}

/// Phones and TVs. Their files never pass through this server (ADR 0106).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhonesConfig {
    /// Let them sign in (default on).
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Where servers before ADR 0106 kept a key for each phone. Such keys
    /// are deleted at the start; nothing is written here any more.
    #[serde(default = "default_gateway_dir")]
    pub dir: PathBuf,
    /// No longer used; accepted so that older files still load.
    #[serde(default)]
    pub idle_s: Option<u64>,
    /// No longer used, as [`Self::idle_s`].
    #[serde(default)]
    pub udp_ports: Option<(u16, u16)>,
}

impl Default for PhonesConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            dir: default_gateway_dir(),
            idle_s: None,
            udp_ports: None,
        }
    }
}

fn default_gateway_dir() -> PathBuf {
    PathBuf::from("hopdir-gateway")
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 8080))
}

fn default_database() -> String {
    "sqlite://hopdir.db".to_owned()
}

/// Certificate chain and key, PEM.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsFiles {
    /// Certificate chain.
    pub cert: PathBuf,
    /// Private key.
    pub key: PathBuf,
}

/// The relay devices use when no direct path exists.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    /// Run the relay in this process.
    #[serde(default)]
    pub enabled: bool,
    /// The relay's public URL, given to devices (e.g.
    /// `https://relay.hopdir.com`). Defaults to `public_url` when `enabled`
    /// (the proxy then sends the relay's paths to `http_bind`). Can name an
    /// external relay when `enabled` is false.
    #[serde(default)]
    pub url: Option<String>,
    /// HTTP address of the embedded relay (put a TLS proxy in front, or set
    /// `tls`).
    #[serde(default = "default_relay_bind")]
    pub http_bind: SocketAddr,
    /// Serve the relay over HTTPS itself, which also enables QUIC address
    /// discovery on UDP `quic_bind`.
    #[serde(default)]
    pub tls: Option<RelayTls>,
    /// QUIC address discovery with its own certificate, for a relay that
    /// serves plain HTTP behind a TLS proxy (ADR 0094).
    #[serde(default)]
    pub quic: Option<RelayQuic>,
    /// Let only devices registered here use the relay (default on).
    #[serde(default = "yes")]
    pub registered_devices_only: bool,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: None,
            http_bind: default_relay_bind(),
            tls: None,
            quic: None,
            registered_devices_only: true,
        }
    }
}

fn default_relay_bind() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 3340))
}

fn yes() -> bool {
    true
}

/// HTTPS and QUIC for the embedded relay.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayTls {
    /// HTTPS address (normally port 443 of the relay's own IP or host).
    pub https_bind: SocketAddr,
    /// UDP address for QUIC address discovery (normally port 7842).
    #[serde(default)]
    pub quic_bind: Option<SocketAddr>,
    /// Certificate chain and key, PEM.
    #[serde(flatten)]
    pub files: TlsFiles,
}

/// QUIC address discovery: devices learn their public address from it, which
/// they need to connect directly through routers. A proxy cannot forward it,
/// so the server needs the certificate of the host in `relay.url` itself.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayQuic {
    /// UDP address. Devices always ask port 7842.
    pub bind: SocketAddr,
    /// Certificate chain and key, PEM.
    #[serde(flatten)]
    pub files: TlsFiles,
}

/// Sign-in methods. At least one must be on.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignInConfig {
    /// Built-in accounts with a password (`hopdir-server user add`).
    #[serde(default)]
    pub local: bool,
    /// Sign-in links by e-mail.
    #[serde(default)]
    pub email: Option<EmailConfig>,
    /// GitHub OAuth app.
    #[serde(default)]
    pub github: Option<OAuthApp>,
    /// Sign in with Apple.
    #[serde(default)]
    pub apple: Option<AppleConfig>,
    /// OpenID Connect providers (Google, Authentik, Keycloak, …).
    #[serde(default)]
    pub oidc: Vec<OidcProvider>,
}

/// SMTP settings for sign-in links.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailConfig {
    /// `smtps://user:password@host:465` or `smtp://host:587` (STARTTLS).
    pub smtp_url: Secret,
    /// Sender, e.g. `Hopdir <no-reply@example.com>`.
    pub from: String,
}

/// An OAuth client registration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthApp {
    /// Client id.
    pub client_id: String,
    /// Client secret.
    pub client_secret: Secret,
}

/// Sign in with Apple: the client secret is a JWT signed with this key.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppleConfig {
    /// The Services ID.
    pub client_id: String,
    /// Apple developer team id.
    pub team_id: String,
    /// Id of the Sign in with Apple key.
    pub key_id: String,
    /// The key (`.p8`, PEM).
    pub private_key_file: PathBuf,
    /// Bundle ids of the apps whose native Sign in with Apple tokens this
    /// server accepts (`POST /v1/app/login/apple`, ADR 0064).
    #[serde(default = "default_apple_app_ids")]
    pub app_ids: Vec<String>,
}

fn default_apple_app_ids() -> Vec<String> {
    vec!["com.hopdir.app".to_owned()]
}

/// An OpenID Connect provider.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcProvider {
    /// Short id used in URLs (`google`).
    pub id: String,
    /// Button text (`Google`).
    pub label: String,
    /// Issuer URL; `/.well-known/openid-configuration` is fetched from it.
    pub issuer: String,
    /// Client id.
    pub client_id: String,
    /// Client secret.
    pub client_secret: Secret,
}

/// A secret value: inline, or `env:NAME`.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    /// The value, reading the environment for `env:NAME`.
    pub fn value(&self) -> Result<String, ConfigError> {
        match self.0.strip_prefix("env:") {
            Some(var) => std::env::var(var).map_err(|_| {
                ConfigError::Invalid(format!("environment variable {var} is not set"))
            }),
            None => Ok(self.0.clone()),
        }
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0.starts_with("env:") {
            write!(f, "{:?}", self.0)
        } else {
            f.write_str("\"<secret>\"")
        }
    }
}

impl From<&str> for Secret {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl Config {
    /// Parses TOML text, then applies environment overrides.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let mut c: Self = toml::from_str(text).map_err(|e| ConfigError::Invalid(e.to_string()))?;
        if let Ok(v) = std::env::var("HOPDIR_PUBLIC_URL") {
            c.public_url = v;
        }
        if let Ok(v) = std::env::var("HOPDIR_GATEWAY_DIR") {
            c.phones.dir = PathBuf::from(v);
        }
        if let Ok(v) = std::env::var("HOPDIR_DATABASE") {
            c.database = v;
        }
        if let Ok(v) = std::env::var("HOPDIR_LISTEN") {
            c.listen = v
                .parse()
                .map_err(|_| ConfigError::Invalid(format!("HOPDIR_LISTEN {v:?}")))?;
        }
        c.validate()?;
        Ok(c)
    }

    /// Reads and parses a file.
    pub fn load(path: &std::path::Path) -> Result<Self, ConfigError> {
        let text =
            std::fs::read_to_string(path).map_err(|e| ConfigError::Read(path.to_owned(), e))?;
        Self::parse(&text)
    }

    fn validate(&mut self) -> Result<(), ConfigError> {
        let url = url::Url::parse(&self.public_url)
            .map_err(|e| ConfigError::Invalid(format!("public_url: {e}")))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(ConfigError::Invalid("public_url must be http(s)".into()));
        }
        self.public_url = self.public_url.trim_end_matches('/').to_owned();
        let s = &self.sign_in;
        if !s.local
            && s.email.is_none()
            && s.github.is_none()
            && s.apple.is_none()
            && s.oidc.is_empty()
        {
            return Err(ConfigError::Invalid(
                "no sign-in method: enable [sign_in] local, email, github, apple or oidc".into(),
            ));
        }
        for (i, p) in s.oidc.iter().enumerate() {
            let reserved = ["local", "email", "github", "apple"];
            if p.id.is_empty()
                || !p.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                || reserved.contains(&p.id.as_str())
                || s.oidc[..i].iter().any(|q| q.id == p.id)
            {
                return Err(ConfigError::Invalid(format!(
                    "oidc id {:?} is invalid or taken",
                    p.id
                )));
            }
        }
        if self.relay.quic.is_some() {
            if !self.relay.enabled {
                return Err(ConfigError::Invalid(
                    "[relay.quic] needs [relay] enabled = true".into(),
                ));
            }
            if self
                .relay
                .tls
                .as_ref()
                .is_some_and(|t| t.quic_bind.is_some())
            {
                return Err(ConfigError::Invalid(
                    "set either [relay.quic] or quic_bind in [relay.tls], not both".into(),
                ));
            }
        }
        // Behind one proxy the relay shares the public hostname (its paths,
        // /relay, /ping and /generate_204, do not clash with the API's).
        if self.relay.enabled && self.relay.url.is_none() {
            self.relay.url = Some(self.public_url.clone());
        }
        if let Some(u) = &self.relay.url {
            let parsed =
                url::Url::parse(u).map_err(|e| ConfigError::Invalid(format!("relay.url: {e}")))?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(ConfigError::Invalid("relay.url must be http(s)".into()));
            }
        }
        Ok(())
    }

    /// Where users type the code.
    pub fn activate_url(&self) -> String {
        self.activate_url
            .clone()
            .unwrap_or_else(|| format!("{}/activate", self.public_url))
    }

    /// Whether cookies need the `Secure` flag.
    pub fn https(&self) -> bool {
        self.public_url.starts_with("https://")
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn parses_a_full_file_and_refuses_mistakes() {
        let c = Config::parse(
            r#"
            public_url = "https://hopdir.example.com/"
            database = "postgres://h@db/hopdir"
            [relay]
            enabled = true
            url = "https://relay.example.com"
            [sign_in]
            local = true
            [sign_in.github]
            client_id = "id"
            client_secret = "env:HOPDIR_TEST_UNSET_VAR"
            [[sign_in.oidc]]
            id = "google"
            label = "Google"
            issuer = "https://accounts.google.com"
            client_id = "x"
            client_secret = "inline"
            "#,
        )
        .unwrap();
        assert_eq!(c.public_url, "https://hopdir.example.com");
        assert_eq!(c.activate_url(), "https://hopdir.example.com/activate");
        assert!(c.sign_in.github.unwrap().client_secret.value().is_err());
        assert_eq!(c.sign_in.oidc[0].client_secret.value().unwrap(), "inline");
        assert_eq!(
            format!("{:?}", c.sign_in.oidc[0].client_secret),
            "\"<secret>\""
        );

        for bad in [
            "public_url = \"https://x\"",                        // no sign-in
            "public_url = \"ftp://x\"\n[sign_in]\nlocal = true", // scheme
            "public_url = \"https://x\"\ntypo = 1\n[sign_in]\nlocal = true", // unknown key
            "public_url = \"https://x\"\n[relay]\nurl = \"x\"\n[sign_in]\nlocal = true", // relay url
        ] {
            assert!(Config::parse(bad).is_err(), "{bad}");
        }
        let c = Config::parse(
            "public_url = \"https://h.example/\"\n[relay]\nenabled = true\n[sign_in]\nlocal = true",
        )
        .unwrap();
        assert_eq!(c.relay.url.as_deref(), Some("https://h.example"));
    }

    #[test]
    fn relay_quic() {
        let base = "public_url = \"https://x\"\n[sign_in]\nlocal = true\n[relay]\n";
        let quic = "[relay.quic]\nbind = \"0.0.0.0:7842\"\ncert = \"c.pem\"\nkey = \"k.pem\"\n";
        let tls = "[relay.tls]\nhttps_bind = \"0.0.0.0:443\"\ncert = \"c.pem\"\nkey = \"k.pem\"\n";

        let c = Config::parse(&format!("{base}enabled = true")).unwrap();
        assert!(c.relay.quic.is_none());
        let c = Config::parse(&format!("{base}enabled = true\n{quic}")).unwrap();
        let q = c.relay.quic.unwrap();
        assert_eq!(q.bind.port(), 7842);
        assert_eq!(q.files.cert, PathBuf::from("c.pem"));
        assert_eq!(q.files.key, PathBuf::from("k.pem"));
        assert!(c.relay.tls.is_none());

        // With [relay.tls]: its own quic_bind still works, either one alone.
        let c = Config::parse(&format!(
            "{base}enabled = true\n{tls}quic_bind = \"0.0.0.0:7842\""
        ))
        .unwrap();
        assert!(c.relay.tls.unwrap().quic_bind.is_some());
        Config::parse(&format!("{base}enabled = true\n{tls}{quic}")).unwrap();

        for (bad, why) in [
            (format!("{base}enabled = false\n{quic}"), "enabled = true"),
            (
                format!("{base}enabled = true\n{tls}quic_bind = \"0.0.0.0:7842\"\n{quic}"),
                "not both",
            ),
            (
                format!("{base}enabled = true\n[relay.quic]\nbind = \"0.0.0.0:7842\""),
                "cert",
            ),
        ] {
            let e = Config::parse(&bad).unwrap_err().to_string();
            assert!(e.contains(why), "{e}");
        }
    }

    #[test]
    fn files_from_before_still_load() {
        let base = "public_url = \"https://x\"\n[sign_in]\nlocal = true\n";
        let old = "[gateway]\ndir = \"g\"\nidle_s = 60\nudp_ports = [47850, 47881]\n";
        let c = Config::parse(&format!("{base}{old}")).unwrap();
        assert!(c.phones.enabled && c.phones.dir == std::path::Path::new("g"));
        let c = Config::parse(&format!("{base}[phones]\nenabled = false\n")).unwrap();
        assert!(!c.phones.enabled);
    }
}
