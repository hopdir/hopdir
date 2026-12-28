//! Coordinator: accounts, device sign-in, the device registry, presence and
//! relay hosting (README §5.6, §5.7, ADR 0025). Never sees file contents or
//! file names.
//!
//! [`Coordinator::start`] runs the HTTP API and web pages on one listener and,
//! if configured, the relay on its own ports. `hopdir-server` is a thin host
//! around it.

pub mod api;
pub mod auth;
pub mod billing;
pub mod config;
pub mod phones;
pub mod presence;
pub mod push;
pub mod relay;
pub mod secret;
pub mod store;
pub mod trust;
pub mod web;

use std::{net::SocketAddr, ops::Deref, sync::Arc, time::Duration};

use axum::{
    Router,
    routing::{any, get, post},
};
pub use config::Config;
pub use store::{Store, StoreError};
use tokio::sync::oneshot;

/// The TLS crypto provider: ring, as everywhere else in Hopdir (iroh uses
/// it, and aws-lc would need CMake on every platform, ADR 0016). rustls
/// 0.23.48 deprecated it for lacking post-quantum key exchange; revisit when
/// iroh moves.
#[allow(deprecated)]
pub fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Unix seconds now.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Could not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The database.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Another setting.
    #[error(transparent)]
    Config(#[from] config::ConfigError),
    /// A sign-in method's settings.
    #[error(transparent)]
    Auth(#[from] auth::AuthError),
    /// The listener.
    #[error("cannot listen on {0}: {1}")]
    Listen(SocketAddr, std::io::Error),
    /// The relay.
    #[error("relay: {0}")]
    Relay(String),
}

/// Shared state of the server.
#[derive(Debug)]
pub struct AppInner {
    /// Configuration.
    pub config: Config,
    /// Database.
    pub store: Store,
    /// Who is online.
    pub presence: presence::Presence,
    /// HTTPS client for sign-in providers.
    pub http: reqwest::Client,
    /// OAuth flows in progress.
    pub states: auth::States,
    /// OpenID Connect providers, Apple included.
    pub oidc: Vec<auth::Oidc>,
    /// GitHub, if configured.
    pub github: Option<auth::GitHub>,
    /// Apple's and Google's push services, if configured.
    pub push: Arc<push::Push>,
    /// E-mail links, if configured.
    pub mailer: Option<auth::Mailer>,
    attempts: web::Attempts,
    /// New installation ids per address in the current hour (ADR 0085).
    pub(crate) new_installs: api::NewInstalls,
}

/// Cheap handle to the shared state.
#[derive(Clone, Debug)]
pub struct App(Arc<AppInner>);

impl Deref for App {
    type Target = AppInner;
    fn deref(&self) -> &AppInner {
        &self.0
    }
}

impl App {
    /// Builds the state from a configuration and an open store.
    pub fn new(config: Config, store: Store) -> Result<Self, StartError> {
        let s = &config.sign_in;
        let mut oidc = s
            .oidc
            .iter()
            .map(auth::Oidc::new)
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(a) = &s.apple {
            oidc.push(auth::Oidc::apple(a)?);
        }
        let github = s.github.as_ref().map(auth::GitHub::new).transpose()?;
        let mailer = s.email.as_ref().map(auth::Mailer::new).transpose()?;
        let presence = presence::Presence::new(
            store.clone(),
            config.relay.url.clone(),
            config.billing.clone(),
        );
        let push = Arc::new(push::Push::new(&config.push)?);
        phones::forget_old_keys(&config.phones.dir);
        Ok(Self(Arc::new(AppInner {
            presence,
            http: auth::http_client(),
            states: auth::States::default(),
            oidc,
            github,
            push,
            mailer,
            attempts: web::Attempts::default(),
            new_installs: api::NewInstalls::default(),
            store,
            config,
        })))
    }

    /// Replaces GitHub's endpoints (tests).
    #[must_use]
    pub fn with_github_endpoints(self, web: &str, api: &str) -> Self {
        let mut inner = self.into_inner();
        if let Some(gh) = &mut inner.github {
            gh.web = web.to_owned();
            gh.api = api.to_owned();
        }
        Self(Arc::new(inner))
    }

    /// Replaces Apple's issuer, `https://appleid.apple.com` (tests).
    #[must_use]
    pub fn with_apple_issuer(self, issuer: &str) -> Self {
        let mut inner = self.into_inner();
        for p in inner.oidc.iter_mut().filter(|p| p.id == "apple") {
            p.set_issuer(issuer);
        }
        Self(Arc::new(inner))
    }

    fn into_inner(self) -> AppInner {
        Arc::try_unwrap(self.0).unwrap_or_else(|a| AppInner {
            config: a.config.clone(),
            store: a.store.clone(),
            presence: a.presence.clone(),
            http: a.http.clone(),
            states: a.states.clone(),
            oidc: a.oidc.clone(),
            github: a.github.clone(),
            push: a.push.clone(),
            mailer: a.mailer.clone(),
            attempts: web::Attempts::default(),
            new_installs: api::NewInstalls::default(),
        })
    }

    /// Sign-in methods offered, for `/.well-known/hopdir`.
    pub fn sign_in_methods(&self) -> Vec<String> {
        let mut v: Vec<String> = self.oidc.iter().map(|p| p.id.clone()).collect();
        if self.github.is_some() {
            v.push("github".into());
        }
        if self.mailer.is_some() {
            v.push("email".into());
        }
        if self.config.sign_in.local {
            v.push("local".into());
        }
        v
    }

    /// The OAuth redirect URI for a provider.
    pub fn callback_uri(&self, provider: &str) -> String {
        format!("{}/auth/{provider}/callback", self.config.public_url)
    }

    pub(crate) fn code_attempt_allowed(&self, account: &str) -> bool {
        self.attempts.allowed(account)
    }

    pub(crate) fn code_attempt_failed(&self, account: &str) {
        self.attempts.failed(account);
    }

    /// The HTTP routes.
    pub fn router(&self) -> Router {
        Router::new()
            .route(hopdir_proto::coord::WELL_KNOWN_PATH, get(api::well_known))
            .route("/v1/login/start", post(api::login_start))
            .route("/v1/login/poll", post(api::login_poll))
            .route("/v1/devices", get(api::devices))
            .route("/v1/devices/icon", post(api::set_icon))
            .route("/v1/devices/name", post(api::set_name))
            .route("/v1/devices/{id}/revoke", post(api::revoke_device))
            .route("/v1/trust", get(trust::view).post(trust::post))
            .route("/v1/logout", post(api::logout))
            .route("/v1/events", get(api::events))
            .route("/v1/stats", post(api::stats))
            .route("/v1/app/login/start", post(phones::login_start))
            .route("/v1/app/login/poll", post(phones::login_poll))
            .route("/v1/app/login/apple", post(phones::login_apple))
            .route("/v1/app/key", post(phones::set_key))
            .route("/v1/app/computers", get(phones::computers))
            .route("/v1/app/push", get(push::available).post(push::set))
            .route("/v1/app/account", get(phones::account))
            .route("/v1/app/account/delete", post(phones::account_delete))
            .route("/v1/app/{*old}", any(phones::gone))
            .route("/", get(web::home))
            .route("/favicon.ico", get(web::favicon_ico))
            .route("/favicon.svg", get(web::favicon_svg))
            .route("/apple-touch-icon.png", get(web::touch_icon))
            .route("/web.js", get(web::script))
            .route("/signin", get(web::signin_page))
            .route("/signin/local", post(web::signin_local))
            .route("/signin/email", post(web::signin_email))
            .route("/signin/link", get(web::signin_link))
            .route("/auth/{provider}/start", get(web::oauth_start))
            .route(
                "/auth/{provider}/callback",
                get(web::oauth_callback_get).post(web::oauth_callback_post),
            )
            .route(
                "/activate",
                get(web::activate_page).post(web::activate_post),
            )
            .route("/devices", get(web::devices_page))
            .route("/devices/{id}/revoke", post(web::devices_revoke))
            .route("/signout", post(web::signout))
            .route(
                "/account/delete",
                get(web::delete_page).post(web::delete_post),
            )
            .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
            .with_state(self.clone())
    }
}

/// A running coordinator.
#[derive(Debug)]
pub struct Coordinator {
    addr: SocketAddr,
    app: App,
    relay: Option<relay::Relay>,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl Coordinator {
    /// Opens the database, starts the relay if enabled, and serves.
    pub async fn start(config: Config) -> Result<Self, StartError> {
        let store = Store::open(&config.database).await?;
        let app = App::new(config, store)?;
        Self::start_app(app).await
    }

    /// Serves an already built [`App`].
    pub async fn start_app(app: App) -> Result<Self, StartError> {
        let relay = if app.config.relay.enabled {
            Some(
                relay::Relay::start(
                    &app.config.relay,
                    app.store.clone(),
                    app.config.billing.clone(),
                )
                .await
                .map_err(StartError::Relay)?,
            )
        } else {
            None
        };
        let listen = app.config.listen;
        let listener = tokio::net::TcpListener::bind(listen)
            .await
            .map_err(|e| StartError::Listen(listen, e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| StartError::Listen(listen, e))?;
        let (stop, stopped) = oneshot::channel::<()>();
        let router = app.router();
        let purge = app.store.clone();
        let task = tokio::spawn(async move {
            let cleaner = tokio::spawn(async move {
                loop {
                    if let Err(e) = purge.purge_expired(now()).await {
                        tracing::warn!(error = %e, "purging expired rows failed");
                    }
                    tokio::time::sleep(Duration::from_secs(600)).await;
                }
            });
            let r = axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await;
            cleaner.abort();
            if let Err(e) = r {
                tracing::error!(error = %e, "HTTP server failed");
            }
        });
        tracing::info!(%addr, backend = app.store.backend(), "coordinator listening");
        Ok(Self {
            addr,
            app,
            relay,
            stop: Some(stop),
            task,
        })
    }

    /// Where the API listens.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The shared state.
    pub fn app(&self) -> &App {
        &self.app
    }

    /// The embedded relay's HTTP address, if running.
    pub fn relay_http_addr(&self) -> Option<SocketAddr> {
        self.relay.as_ref().and_then(relay::Relay::http_addr)
    }

    /// Stops serving (open event channels end; devices reconnect elsewhere).
    pub async fn shutdown(mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        self.task.abort();
        let _ = (&mut self.task).await;
        if let Some(r) = self.relay.take() {
            r.shutdown().await;
        }
    }
}
